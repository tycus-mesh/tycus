//! The local application's requests (the app socket).

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Result, anyhow, bail, ensure};
use link_sched as ls;
use mesh_core::msg::{Capability, NetRevocation};
use mesh_core::{Defer, GroupTag, MsgId, NodeId, SEC, SendRefused};
use tokio::net::UnixListener;
use tokio::sync::{mpsc, oneshot};

use super::ingress::{MAX_GROUP_PAYLOAD, MAX_UNICAST};
use super::step::{Effects, Held};
use super::transport::Transport;
use super::{Daemon, Event, kind_name, now_us};
use crate::app::{
    AppDelivery, Request, Response, Sent, Status, StorageStats, check_app_name, read_frame,
    write_frame,
};
use crate::crypto::KeySigner;
use crate::invite::Token;
use crate::store::{Idem, SubApp};

/// Maximum concurrent blocking threads serving local `app.sock` clients.
const MAX_APP_CLIENTS: usize = 32;
/// Upper bound on `Request::Next { wait_ms }` (1 hour in ms) to avoid `u64`
/// overflow and unbounded waiter parking.
const MAX_NEXT_WAIT_MS: u64 = 3_600_000;

struct AppClientGuard(Arc<AtomicUsize>);
impl Drop for AppClientGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(super) fn spawn_app<X: Send + 'static>(
    path: &Path,
    tx: mpsc::UnboundedSender<Event<X>>,
) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    // Only the node's user (spec/app.md §2, §7); the data directory is
    // already closed to others, so nobody reaches it before this.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    let active = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            if active
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                    (n < MAX_APP_CLIENTS).then_some(n + 1)
                })
                .is_err()
            {
                // Best-effort non-blocking refusal so a full peer buffer can
                // never stall the Tokio accept loop.
                let mut frame = Vec::new();
                if write_frame(
                    &mut frame,
                    &Response::Err("too many app connections".into()),
                )
                .is_ok()
                {
                    let _ = stream.try_write(&frame);
                }
                continue;
            }
            let guard = AppClientGuard(active.clone());
            let Ok(std_stream) = stream.into_std() else {
                continue;
            };
            let _ = std_stream.set_nonblocking(false);
            serve_client_guarded(std_stream, tx.clone(), Some(guard));
        }
    });
    Ok(())
}

/// Serve one application connection (spec/app.md §7) with blocking frame
/// I/O on a thread of its own: an accepted `app.sock` connection, or one
/// end of an in-process socket pair.
pub(super) fn serve_client<X: Send + 'static>(
    s: std::os::unix::net::UnixStream,
    tx: mpsc::UnboundedSender<Event<X>>,
) {
    serve_client_guarded(s, tx, None);
}

fn serve_client_guarded<X: Send + 'static>(
    mut s: std::os::unix::net::UnixStream,
    tx: mpsc::UnboundedSender<Event<X>>,
    _guard: Option<AppClientGuard>,
) {
    let _ = std::thread::Builder::new()
        .name("app-client".into())
        .spawn(move || -> Result<()> {
            let _guard = _guard;
            // The first frame names the application (spec/app.md §7); a
            // name refused is answered once, and closed. A connection
            // closed before naming itself is just gone; a frame that isn't
            // a name is refused.
            let app = match read_frame::<String>(&mut s) {
                Ok(a) => check_app_name(&a).map(|()| a),
                Err(e) if e.downcast_ref::<std::io::Error>().is_some() => return Ok(()),
                Err(e) => Err(e),
            };
            let app = match app {
                Ok(a) => a,
                Err(e) => {
                    write_frame(&mut s, &Response::Err(format!("{e:#}")))?;
                    return Ok(());
                }
            };
            loop {
                let req: Request = read_frame(&mut s)?;
                let (rtx, rrx) = oneshot::channel();
                tx.send(Event::App(app.clone(), req, rtx))
                    .map_err(|_| anyhow!("node stopped"))?;
                let resp = rrx.blocking_recv().unwrap_or(Response::Delivery(None));
                write_frame(&mut s, &resp)?;
            }
        });
}

impl<T: Transport> Daemon<T> {
    /// Answer `reply` with application `app`'s first unacknowledged inbox
    /// row, read on the store once every step appended so far is durable
    /// (so it never shows a delivery that a crash could undo). None at
    /// once if memory holds no row for it: neither will the store then.
    pub(super) fn answer_next(
        &mut self,
        app: String,
        reply: oneshot::Sender<Response>,
    ) -> Result<()> {
        if !self.engine.inbox.holds(&app) {
            let _ = reply.send(Response::Delivery(None));
            return Ok(());
        }
        self.engine.read(move |s| {
            let resp = match s.inbox_next(&app) {
                Ok(row) => Response::Delivery(row.map(|r| AppDelivery {
                    group: r.group.map(GroupTag),
                    msg_id: MsgId(r.msg_id),
                    src: NodeId(r.src),
                    payload: r.payload,
                    meta: r.meta,
                })),
                Err(e) => Response::Err(format!("{e:#}")),
            };
            let _ = reply.send(resp);
        })
    }

    /// A delivery became durable: answer the waiting reads of the
    /// applications it is for.
    pub(super) fn wake_waiters(&mut self) -> Result<()> {
        let (ready, keep): (Vec<_>, Vec<_>) = std::mem::take(&mut self.waiters)
            .into_iter()
            .partition(|(_, app, _)| self.engine.inbox_ready(app));
        self.waiters = keep;
        for (_, app, w) in ready {
            self.answer_next(app, w)?;
        }
        Ok(())
    }

    pub(super) fn expire_waiters(&mut self) -> Result<()> {
        let now = now_us();
        let (late, keep): (Vec<_>, Vec<_>) =
            self.waiters.drain(..).partition(|(at, ..)| *at <= now);
        self.waiters = keep;
        for (.., w) in late {
            let _ = w.send(Response::Delivery(None));
        }
        Ok(())
    }

    pub(super) fn on_app(
        &mut self,
        app: String,
        req: Request,
        reply: oneshot::Sender<Response>,
    ) -> Result<()> {
        if let Request::Enroll { token } = req {
            // The exchange is network I/O: run it off the loop and finish in
            // `on_enrolled`.
            match Token::decode(&token) {
                Ok(token) => self.start_enroll(token, reply),
                Err(e) => {
                    self.engine
                        .hold(Held::App(reply, Response::Err(format!("{e:#}"))));
                }
            }
            return Ok(());
        }
        if let Request::RemoteInvite { ttl_s, offer } = req {
            self.start_remote_invite(ttl_s, offer, reply);
            return Ok(());
        }
        if let Request::PushRegister {
            peer,
            push_url,
            auth_token,
            tags,
        } = req
        {
            #[cfg(feature = "push")]
            self.start_push_request(
                peer,
                crate::push::PushReq::Register {
                    push_url,
                    auth_token: auth_token.into_string(),
                    tags,
                },
                reply,
            );
            #[cfg(not(feature = "push"))]
            {
                let _ = (peer, push_url, auth_token, tags);
                self.engine.hold(Held::App(
                    reply,
                    Response::Err("this build was compiled without the `push` feature".into()),
                ));
            }
            return Ok(());
        }
        if let Request::PushUnregister { peer } = req {
            #[cfg(feature = "push")]
            self.start_push_request(peer, crate::push::PushReq::Unregister, reply);
            #[cfg(not(feature = "push"))]
            {
                let _ = peer;
                self.engine.hold(Held::App(
                    reply,
                    Response::Err("this build was compiled without the `push` feature".into()),
                ));
            }
            return Ok(());
        }
        if let Request::Next { wait_ms } = req {
            if wait_ms > 0 && !self.engine.inbox_ready(&app) {
                // Park until a delivery is durable or the wait runs out.
                let until =
                    now_us().saturating_add(wait_ms.min(MAX_NEXT_WAIT_MS).saturating_mul(1000));
                self.waiters.push((until, app, reply));
                return Ok(());
            }
            return self.answer_next(app, reply);
        }
        if let Request::Status { rows } = req {
            return self.status(rows, reply);
        }
        if let Request::ExportNode = req {
            return self.export_node(reply);
        }
        let resp = match self.app(&app, req) {
            Ok(r) => r,
            Err(e) => {
                // Nothing of a failed request survives (a failed step or
                // commit is already rolled back; this covers a request
                // that failed between its step and its commit).
                self.roll_back(false)?;
                Response::Err(format!("{e:#}"))
            }
        };
        self.engine.hold(Held::App(reply, resp));
        Ok(())
    }

    /// What an earlier request of `app` with idempotency key `idem`
    /// produced, if its key is still kept.
    fn idem_seen(&self, app: &str, idem: Option<[u8; 16]>) -> Option<Sent> {
        let i = self.engine.idem.get(&(app.to_owned(), idem?))?;
        Some(self.sent(*i))
    }

    /// The answer to a send of the message `idem` names: its id, and the
    /// seconds until it expires (none if it has) plus the slack.
    fn sent(&self, idem: Idem) -> Sent {
        let left = idem.expires - (now_us() / SEC) as i64;
        let slack = self.cfg.core.expiry_slack_s as i64;
        Sent {
            msg_id: idem.msg_id,
            expires_s: u32::try_from(left.max(0) + slack).unwrap_or(u32::MAX),
        }
    }

    /// Record the idempotency key `idem` of `app` for message `id`, which
    /// expires `lifetime_s` from now, in `fx`; returns the answer.
    fn record_send(
        &self,
        fx: &mut Effects,
        app: &str,
        idem: Option<[u8; 16]>,
        id: MsgId,
        lifetime_s: u32,
    ) -> Sent {
        let i = Idem {
            msg_id: id,
            expires: (now_us() / SEC) as i64 + i64::from(lifetime_s),
        };
        fx.idem = idem.map(|k| ((app.to_owned(), k), i));
        self.sent(i)
    }

    /// Fail unless `tag` has no local subscription or `app` made it (one
    /// application per group, spec/app.md §4), and the mailbox doesn't
    /// serve it.
    fn own_group(&self, app: &str, tag: GroupTag) -> Result<()> {
        ensure!(
            !self.serves(tag),
            "group {tag:?} is served by this node's mailbox"
        );
        if let Some(s) = self.engine.subs.get(&tag) {
            ensure!(
                s.app == app,
                "group {tag:?} is subscribed by application {:?}",
                s.app
            );
        }
        Ok(())
    }

    pub(super) fn app(&mut self, app: &str, req: Request) -> Result<Response> {
        Ok(match req {
            Request::Subscribe {
                tag,
                roots,
                cap,
                mailboxes,
            } => {
                self.own_group(app, tag)?;
                crate::app::check_mailboxes(&mailboxes, self.engine.state.node.id)?;
                if let Some(c) = &cap {
                    ensure!(
                        c.valid_with(
                            &crate::crypto::Ed25519,
                            tag,
                            self.engine.state.node.id,
                            mesh_core::msg::Right::Subscribe,
                        ),
                        "not a valid subscribe capability for this node and group"
                    );
                }
                let is_admin = cap
                    .as_ref()
                    .is_some_and(|c| c.admin_pub == self.key.public());
                let ((), mut fx) = self.run_core(|n, env| n.subscribe(env, tag, roots, cap))?;
                // A repeat keeps where pulling stands.
                let prev = self.engine.subs.get(&tag).cloned();
                let was = prev.clone().unwrap_or_default();
                let new_mailboxes = mailboxes.clone();
                fx.sub_app = Some((
                    tag,
                    Some(SubApp {
                        app: app.to_owned(),
                        mailboxes,
                        ..was.clone()
                    }),
                ));
                self.commit_step(fx, None)?;
                match prev {
                    Some(old) if old.mailboxes != new_mailboxes => {
                        self.on_mailboxes_changed(
                            tag,
                            &old.mailboxes,
                            &new_mailboxes,
                            old.pulled_from,
                            is_admin,
                            true,
                        )?;
                    }
                    _ => {
                        if !new_mailboxes.is_empty() && !is_admin {
                            self.pull_group(tag)?;
                        }
                    }
                }
                Response::Ok
            }
            Request::SetMailboxes { tag, mailboxes } => {
                self.own_group(app, tag)?;
                crate::app::check_mailboxes(&mailboxes, self.engine.state.node.id)?;
                let Some(was) = self.engine.subs.get(&tag).cloned() else {
                    bail!("group {tag:?} is not subscribed by application {app:?}");
                };
                if was.mailboxes == mailboxes {
                    return Ok(Response::Ok);
                }
                let is_admin = self
                    .engine
                    .state
                    .node
                    .subs
                    .get(&tag)
                    .and_then(|s| s.cap.as_ref())
                    .is_some_and(|c| c.admin_pub == self.key.public());
                let new_mailboxes = mailboxes.clone();
                let mut fx = Effects::default();
                fx.sub_app = Some((
                    tag,
                    Some(SubApp {
                        mailboxes,
                        ..was.clone()
                    }),
                ));
                let r = self.engine.commit_rows(fx);
                self.committed(r)?;
                self.on_mailboxes_changed(
                    tag,
                    &was.mailboxes,
                    &new_mailboxes,
                    was.pulled_from,
                    is_admin,
                    false,
                )?;
                Response::Ok
            }
            Request::Unsubscribe { tag } => {
                self.own_group(app, tag)?;
                let ((), mut fx) = self.run_core(|n, env| n.unsubscribe(env, tag))?;
                fx.sub_app = Some((tag, None));
                // Undelivered messages for the group are discarded
                // (spec/app.md §4): acknowledged, as the application would.
                fx.acks.extend(self.engine.inbox.of_group(tag));
                self.commit_step(fx, None)?;
                self.pulls.remove(&tag);
                self.pull_retries.clear(tag);
                Response::Ok
            }
            Request::GrantPublish { cap } => {
                self.step(None, |n, _| {
                    // Kept across a state reset, and checked again then:
                    // never store one this node can't use.
                    ensure!(
                        cap.valid_with(
                            &crate::crypto::Ed25519,
                            cap.tag(),
                            n.id,
                            mesh_core::msg::Right::Publish,
                        ),
                        "not a valid publish capability for this node"
                    );
                    n.grant_publish(cap);
                    Ok(())
                })?;
                Response::Ok
            }
            Request::Send { tag, payload, idem } => {
                if let Some(s) = self.idem_seen(app, idem) {
                    return Ok(Response::Sent(s));
                }
                ensure!(!self.storage_low(), "send refused: storage_low");
                ensure!(
                    payload.len() <= MAX_GROUP_PAYLOAD,
                    "payload over {MAX_GROUP_PAYLOAD} bytes"
                );
                // Refused by the core (no branch has room) before anything
                // is recorded; partly refused, the full branches fail
                // explicitly and catch up later.
                let (id, mut fx) = self.run_core(|n, env| n.send_group(env, tag, payload))?;
                let sent = self.record_send(&mut fx, app, idem, id, self.cfg.core.msg_ttl_s as u32);
                log!(
                    "app send {:?} next_msg {} tx {}",
                    &id.0[..2],
                    self.engine.state.driver.next_msg,
                    fx.admitted
                );
                self.commit_step(
                    fx,
                    Some(("app_send_before_commit", "app_send_after_commit", "data")),
                )?;
                Response::Sent(sent)
            }
            Request::SendTo {
                dest,
                payload,
                idem,
            } => {
                if let Some(s) = self.idem_seen(app, idem) {
                    return Ok(Response::Sent(s));
                }
                ensure!(!self.storage_low(), "send refused: storage_low");
                ensure!(payload.len() <= MAX_UNICAST, "unicast payload too large");
                #[cfg(feature = "push")]
                let push_eligible = dest != self.engine.state.node.id
                    && !matches!(payload.first(), Some(0x10..=0x1F));
                let (sent, mut fx) =
                    self.run_core(|n, env| match n.send_unicast(env, dest, payload) {
                        Ok(id) => Ok(Ok(id)),
                        Err(e) => e.downcast::<SendRefused>().map(Err),
                    })?;
                let id = match sent {
                    Ok(id) => id,
                    Err(SendRefused(Defer::NoRoute)) => {
                        // The seqno request the refusal sent, if the
                        // route table allowed one, stays (spec/net.md,
                        // Routing, Seqno requests): its step commits.
                        // Without one there is nothing to keep.
                        if fx.admitted > 0 {
                            self.commit_step(fx, None)?;
                        }
                        #[cfg(feature = "push")]
                        if push_eligible {
                            self.notify_push_unicast(dest);
                        }
                        bail!("no route to {dest:?}");
                    }
                    // Refused before anything was recorded.
                    Err(r) => return Err(r.into()),
                };
                ensure!(fx.admitted > 0, "no route to {dest:?}");
                #[cfg(feature = "push")]
                if push_eligible {
                    fx.push_unicast.push(dest);
                }
                // The core's lifetime for unicast it originates.
                let core = &self.cfg.core;
                let lifetime = core.unicast_ttl_s.unwrap_or(core.msg_ttl_s) as u32;
                let sent = self.record_send(&mut fx, app, idem, id, lifetime);
                self.commit_step(fx, None)?;
                Response::Sent(sent)
            }
            Request::IssueCap {
                nonce,
                node,
                right,
                version,
            } => Response::Cap(Capability::issue_with(
                &KeySigner(&self.key),
                nonce,
                node,
                right,
                version,
            )),
            Request::Revoke {
                tag,
                nonce,
                subject,
                rights,
                version,
            } => {
                self.step(None, |n, env| {
                    n.revoke(env, tag, nonce, subject, &rights, version)
                        .map(|_| ())
                })?;
                Response::Ok
            }
            Request::Next { .. } | Request::Status { .. } | Request::ExportNode => {
                unreachable!("handled in on_app")
            }
            Request::Ack { src, msg_id } => {
                // Only its own; an acknowledged row (or none) is no one's
                // to refuse: acknowledging it again changes nothing.
                if let Some(owner) = self.engine.inbox.app_of(src.0, msg_id.0) {
                    ensure!(owner == app, "not a delivery to this application");
                }
                let mut fx = Effects::default();
                fx.acks.push((src.0, msg_id.0));
                let r = self.engine.commit_rows(fx);
                self.committed(r)?;
                Response::Ok
            }
            Request::Invite {
                flags,
                ttl_s,
                offer,
            } => {
                let (text, _) = self.mint_invite(flags, ttl_s, offer, None)?;
                Response::Token(text)
            }
            Request::RemoteInvite { .. }
            | Request::Enroll { .. }
            | Request::PushRegister { .. }
            | Request::PushUnregister { .. } => {
                unreachable!("handled in on_app")
            }
            Request::RevokeNode { node } => {
                let r = self.net_revocation(node)?;
                self.step(None, |n, env| {
                    n.revoke_node(env, r)?;
                    super::mailbox::drop_revoked_admins(n, env)
                })?;
                Response::Ok
            }
            Request::ResumeDelegatedEnroll => {
                ensure!(
                    self.network()
                        .is_some_and(|n| n.origination == self.key.public()),
                    "only the origination node manages delegated enrollment"
                );
                if self.delegated_enroll_paused {
                    self.engine
                        .sync(|s| s.step(|t| t.set_delegated_enroll_paused(false)))?;
                    self.delegated_enroll_paused = false;
                    warn!("delegated enrollment resumed by operator");
                    self.bump_status();
                }
                Response::Ok
            }
            Request::Peers => Response::Peers(
                self.links
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| self.live(l))
                    .map(|(i, l)| crate::app::PeerInfo {
                        name: l.name.clone(),
                        node_id: NodeId(l.peer()),
                        up: self.net.is_up(i),
                    })
                    .collect(),
            ),
            Request::Resolve { service } => {
                ensure!(
                    mesh_core::msg::valid_service(service.as_bytes()),
                    "a service is 1 to {} of a-z, 0-9 and - (spec/app.md §4)",
                    mesh_core::msg::MAX_SERVICE_LEN
                );
                Response::Resolved(self.engine.state.node.resolve(&service))
            }
            #[cfg(feature = "blobs")]
            Request::BlobPut { tag, blob_id, path } => {
                let sub = self
                    .engine
                    .subs
                    .get(&tag)
                    .filter(|s| s.app == app)
                    .ok_or_else(|| {
                        anyhow!("group {tag:?} is not subscribed by application {app:?}")
                    })?;
                ensure!(
                    !sub.mailboxes.is_empty(),
                    "group {tag:?} lists no mailboxes"
                );
                let cap = self
                    .engine
                    .state
                    .node
                    .publish
                    .get(&tag)
                    .cloned()
                    .ok_or_else(|| anyhow!("no publish capability for group {tag:?}"))?;
                let targets = self.mailbox_targets(&sub.mailboxes);
                ensure!(
                    !targets.is_empty(),
                    "no dialable mailbox address for group {tag:?}"
                );
                ensure!(self.network().is_some(), "this node belongs to no network");
                self.blobs.start_put(
                    app,
                    tag,
                    blob_id,
                    std::path::PathBuf::from(path),
                    cap,
                    targets,
                )?;
                Response::Ok
            }
            #[cfg(feature = "blobs")]
            Request::BlobGet { tag, blob_id, path } => {
                let sub = self
                    .engine
                    .subs
                    .get(&tag)
                    .filter(|s| s.app == app)
                    .ok_or_else(|| {
                        anyhow!("group {tag:?} is not subscribed by application {app:?}")
                    })?;
                ensure!(
                    !sub.mailboxes.is_empty(),
                    "group {tag:?} lists no mailboxes"
                );
                let cap = self
                    .engine
                    .state
                    .node
                    .subs
                    .get(&tag)
                    .and_then(|s| s.cap.clone())
                    .ok_or_else(|| anyhow!("no subscribe capability for group {tag:?}"))?;
                let targets = self.mailbox_targets(&sub.mailboxes);
                ensure!(
                    !targets.is_empty(),
                    "no dialable mailbox address for group {tag:?}"
                );
                ensure!(self.network().is_some(), "this node belongs to no network");
                self.blobs.start_get(
                    app,
                    tag,
                    blob_id,
                    std::path::PathBuf::from(path),
                    cap,
                    targets,
                )?;
                Response::Ok
            }
            #[cfg(feature = "blobs")]
            Request::BlobStatus { tag, blob_id } => {
                Response::BlobState(self.blobs.status(app, tag, blob_id))
            }
            #[cfg(feature = "blobs")]
            Request::BlobCancel { tag, blob_id } => {
                self.blobs.cancel(app, tag, blob_id);
                Response::Ok
            }
            #[cfg(not(feature = "blobs"))]
            Request::BlobPut { .. }
            | Request::BlobGet { .. }
            | Request::BlobStatus { .. }
            | Request::BlobCancel { .. } => {
                bail!("this build was compiled without the `blobs` feature")
            }
        })
    }

    /// Mint and persist an invitation token locally (shared by `Request::Invite`,
    /// local `Request::RemoteInvite`, and inbound `msg-admin/1` `CreateInvite`).
    /// Persist the remote sponsor alongside the token before returning its text and serial.
    fn mint_invite(
        &mut self,
        flags: u8,
        ttl_s: u32,
        offer: Option<String>,
        sponsor: Option<NodeId>,
    ) -> Result<(String, u32)> {
        self.may_invite(flags)?;
        let enroll = self
            .cfg
            .enroll
            .ok_or_else(|| anyhow!("no enrollment listener configured"))?;
        let secret: [u8; 16] = rand::random();
        // The issuer's wall clock: only the issuer reads the expiry.
        let now_s = (crate::clock::wall_us() / SEC) as i64;
        let expires = now_s + i64::from(ttl_s);
        // With a public address, its host: the enrollment port is
        // forwarded unchanged (spec/enroll.md §6).
        let enroll = match &self.cfg.public {
            Some(p) => p.with_port(enroll.port()),
            None => enroll.into(),
        };
        let token = Token {
            issuer: self.key.public(),
            enroll,
            secret,
            expires: u32::try_from(expires)?,
            flags,
            // Opaque: the application's own text.
            offer,
        };
        // Encode before recording, so a token that can't be written
        // leaves no invitation behind.
        let text = token.encode()?;
        self.invites = self.engine.sync(move |s| {
            s.step(|t| {
                t.prune_invites(now_s)?;
                t.add_invite(&secret, flags, expires, sponsor)
            })?;
            s.invites()
        })?;
        let serial = self
            .invites
            .iter()
            .find(|i| i.secret == secret)
            .ok_or_else(|| anyhow!("missing newly issued invitation"))?
            .serial;
        self.refresh_enroll_open()?;
        Ok((text, serial))
    }

    /// Handle `Request::RemoteInvite`: mint locally when this node hosts an
    /// enrollment listener, otherwise dial this node's issuer over
    /// `msg-admin/1` off the event loop (spec/enroll.md §7).
    fn start_remote_invite(
        &mut self,
        ttl_s: u32,
        offer: Option<String>,
        reply: oneshot::Sender<Response>,
    ) {
        if let Err(e) = crate::admin::validate_create_invite(ttl_s, offer.as_deref()) {
            self.engine
                .hold(Held::App(reply, Response::Err(format!("{e:#}"))));
            return;
        }
        if let Err(e) = self.may_invite(0) {
            self.engine
                .hold(Held::App(reply, Response::Err(format!("{e:#}"))));
            return;
        }
        if self.cfg.enroll.is_some() {
            let resp = match self.mint_invite(0, ttl_s, offer, None) {
                Ok((t, _)) => Response::Token(t),
                Err(e) => Response::Err(format!("{e:#}")),
            };
            self.engine.hold(Held::App(reply, resp));
            return;
        }
        let Some(issuer) = self.network().and_then(|n| {
            n.chain
                .first()
                .map(|c| NodeId(identity::node_id_of(&c.issuer)))
        }) else {
            self.engine.hold(Held::App(
                reply,
                Response::Err("no enrollment listener configured and no issuer to ask".into()),
            ));
            return;
        };
        let hosts = self.peer_hosts(issuer);
        if hosts.is_empty() {
            self.engine.hold(Held::App(
                reply,
                Response::Err("no reachable address for home node".into()),
            ));
            return;
        }
        self.admin_dialer
            .request_invite(issuer, hosts, ttl_s, offer, reply);
    }

    /// Handle an inbound `msg-admin/1` `CreateInvite` request on the event loop
    /// (spec/enroll.md §7). Always mints `flags = 0` (standard node) and is
    /// served only on the origination node in v1.
    pub(super) fn on_admin_invite(
        &mut self,
        requester: NodeId,
        admitted: &crate::quic::Admitted,
        req: crate::admin::CreateInviteReq,
    ) -> crate::admin::AdminReply {
        use crate::admin::{
            AdminErrorCode, AdminReply, MAX_OPEN_INVITES, MAX_OPEN_INVITES_PER_ADMIN,
        };
        if !self
            .network()
            .is_some_and(|n| n.origination == self.key.public())
        {
            return AdminReply::err(
                AdminErrorCode::NotAuthorized,
                "only the origination node serves delegated invitations",
            );
        }
        let revoked = &self.engine.state.node.net_revoked;
        if !admitted.may_add
            || revoked.contains_key(&requester)
            || admitted.chain.iter().any(|id| revoked.contains_key(id))
        {
            return AdminReply::err(AdminErrorCode::NotAuthorized, "requester is not authorized");
        }
        if self.delegated_enroll_paused {
            return AdminReply::err(
                AdminErrorCode::NotAuthorized,
                "delegated enrollment is paused after origin restore until administrators are reconciled",
            );
        }
        if self.cfg.enroll.is_none() {
            return AdminReply::err(
                AdminErrorCode::NoEnrollListener,
                "this node has no enrollment listener configured",
            );
        }
        if let Err(e) = self.may_invite(0) {
            return AdminReply::err(AdminErrorCode::NotAuthorized, format!("{e:#}"));
        }
        if let Err(e) = crate::admin::validate_create_invite(req.ttl_s, req.offer.as_deref()) {
            return AdminReply::err(AdminErrorCode::Malformed, format!("{e:#}"));
        }
        let now = (crate::clock::wall_us() / SEC) as i64;
        let mut total = 0;
        let mut per_admin = 0;
        for invite in self.usable_invites(now) {
            total += 1;
            if invite.sponsor == Some(requester) {
                per_admin += 1;
            }
        }
        if total >= MAX_OPEN_INVITES {
            return AdminReply::err(
                AdminErrorCode::RateLimited,
                "too many open invitations; try again later",
            );
        }
        if per_admin >= MAX_OPEN_INVITES_PER_ADMIN {
            return AdminReply::err(
                AdminErrorCode::RateLimited,
                "too many open invitations for this admin; try again later",
            );
        }
        match self.mint_invite(0, req.ttl_s, req.offer, Some(requester)) {
            Ok((token, serial)) => {
                warn!(
                    "admin invite serial={serial} requested by {requester:?} (ttl {}s)",
                    req.ttl_s
                );
                AdminReply::Token(token)
            }
            Err(e) => AdminReply::err(AdminErrorCode::Malformed, format!("{e:#}")),
        }
    }

    /// Dial `peer` (or this node's issuer when `peer` is `None`) over
    /// `msg-push/1` off the event loop.
    #[cfg(feature = "push")]
    fn start_push_request(
        &mut self,
        peer: Option<NodeId>,
        req: crate::push::PushReq,
        reply: oneshot::Sender<Response>,
    ) {
        if let Err(e) = req.validate() {
            self.engine
                .hold(Held::App(reply, Response::Err(format!("{e:#}"))));
            return;
        }
        let target = peer.or_else(|| {
            self.network().and_then(|n| {
                n.chain
                    .first()
                    .map(|c| NodeId(identity::node_id_of(&c.issuer)))
            })
        });
        let Some(target) = target else {
            self.engine.hold(Held::App(
                reply,
                Response::Err("this node has no issuer to register push notifications with".into()),
            ));
            return;
        };
        let hosts = self.peer_hosts(target);
        if hosts.is_empty() {
            self.engine.hold(Held::App(
                reply,
                Response::Err("no reachable address for push server".into()),
            ));
            return;
        }
        self.push_dialer.send(target, hosts, req, reply);
    }

    /// Handle an inbound `msg-push/1` request on the event loop.
    #[cfg(feature = "push")]
    pub(super) fn on_push_req(
        &mut self,
        requester: NodeId,
        admitted: &crate::quic::Admitted,
        req: crate::push::PushReq,
    ) -> crate::push::PushReply {
        use crate::push::{PushErrorCode, PushReply, PushReq};

        let Some(push) = self.push.as_mut() else {
            return PushReply::err(
                PushErrorCode::Disabled,
                "push notifications require mailbox to be enabled on this server",
            );
        };
        let revoked = &self.engine.state.node.net_revoked;
        if revoked.contains_key(&requester)
            || admitted.chain.iter().any(|id| revoked.contains_key(id))
        {
            return PushReply::err(PushErrorCode::NotAuthorized, "requester is revoked");
        }
        if !push.take_reg_token(requester, now_us()) {
            return PushReply::err(
                PushErrorCode::RateLimited,
                "too many push registration updates; try again later",
            );
        }
        if let Err(e) = req.validate() {
            return PushReply::err(PushErrorCode::Malformed, format!("{e:#}"));
        }
        match req {
            PushReq::Register {
                push_url,
                auth_token,
                tags,
            } => {
                let tags = match crate::push::dedup_tags(&tags) {
                    Ok(t) => t,
                    Err(e) => return PushReply::err(PushErrorCode::Malformed, format!("{e:#}")),
                };
                let now_s = (crate::clock::wall_us() / SEC) as i64;
                let url_db = push_url.clone();
                let tok_db = auth_token.clone();
                let tags_db = tags.clone();
                if let Err(e) = self.engine.sync(move |s| {
                    s.step(|t| t.put_push_endpoint(&requester, &url_db, &tok_db, &tags_db, now_s))
                }) {
                    warn!("push register persist failed for {requester:?}: {e:#}");
                    return PushReply::err(
                        PushErrorCode::Disabled,
                        "failed to persist push registration",
                    );
                }
                if let Some(push) = self.push.as_mut() {
                    push.register(requester, push_url, auth_token, tags);
                }
                PushReply::Ok
            }
            PushReq::Unregister => {
                if let Err(e) = self.engine.sync(move |s| {
                    s.step(|t| {
                        t.delete_push_endpoint(&requester)?;
                        Ok(())
                    })
                }) {
                    warn!("push unregister persist failed for {requester:?}: {e:#}");
                    return PushReply::err(
                        PushErrorCode::Disabled,
                        "failed to remove push registration",
                    );
                }
                if let Some(push) = self.push.as_mut() {
                    push.unregister(requester);
                }
                PushReply::Ok
            }
        }
    }

    /// Resolve deduplicated dialable `Host`s for `peer` from active stream
    /// links, configured peer lines, and route-table announces.
    fn peer_hosts(&self, peer: NodeId) -> Vec<mesh_core::Host> {
        let mut hosts: Vec<mesh_core::Host> = Vec::new();
        let mut push_host = |h: &mesh_core::Host| {
            if super::gateways::dialable(h) && !hosts.contains(h) {
                hosts.push(h.clone());
            }
        };
        for l in &self.links {
            if l.is_stream()
                && l.peer() == peer.0
                && let Some(h) = &l.addr
            {
                push_host(h);
            }
        }
        for p in &self.cfg.peers {
            if p.id == peer.0 {
                push_host(&p.addr);
            }
        }
        if let Some(h) = self
            .engine
            .state
            .node
            .route_table()
            .and_then(|t| t.route(peer))
            .and_then(|r| r.announce)
            .and_then(|a| a.addr.as_ref())
        {
            push_host(h);
        }
        hosts
    }

    /// Resolve each mailbox in `mailboxes` (preserving Welcome order) to its
    /// deduplicated dialable `Host`s from active stream links, configured peer
    /// lines, and route-table announces (spec/media.md §1, §6).
    #[cfg(feature = "blobs")]
    fn mailbox_targets(&self, mailboxes: &[NodeId]) -> Vec<(NodeId, Vec<mesh_core::Host>)> {
        let mut out = Vec::new();
        for &mb in mailboxes {
            let hosts = self.peer_hosts(mb);
            if !hosts.is_empty() {
                out.push((mb, hosts));
            }
        }
        out
    }

    /// A record revoking `node` from this node's network, signed as its
    /// origination node, the only one that revokes (spec/net.md, Network
    /// revocation; spec/enroll.md §1).
    fn net_revocation(&self, node: NodeId) -> Result<NetRevocation> {
        let net = self
            .network()
            .ok_or_else(|| anyhow!("this node belongs to no network"))?;
        ensure!(
            net.origination == self.key.public(),
            "only the origination node may revoke a node"
        );
        Ok(NetRevocation::issue(&KeySigner(&self.key), node))
    }

    /// Status: what memory knows, completed on the store (its counters,
    /// and the table sizes if `rows`) once every step appended so far is
    /// durable, which answers `reply`.
    pub(super) fn status(&mut self, rows: bool, reply: oneshot::Sender<Response>) -> Result<()> {
        let (pending_max_steps, pending_max_bytes) = self.engine.sink.pending_max;
        let mut pipeline = self.pipeline.clone();
        pipeline.pending_max_steps = pending_max_steps;
        pipeline.pending_max_bytes = pending_max_bytes;
        if let Some(p) = &self.probe {
            let p = p.lock().expect("probe");
            pipeline.timer_lateness = p.0.clone();
            pipeline.timer_lateness_max_micros = p.1;
        }
        let mut st = Status {
            node_id: self.engine.state.node.id,
            links_up: self
                .links
                .iter()
                .enumerate()
                .filter(|(i, _)| self.net.is_up(*i))
                .map(|(_, l)| crate::app::LinkUp {
                    name: l.name.clone(),
                    iface: l.id().iface.to_string(),
                })
                .collect(),
            pending_outbox: self.engine.sched.get().pending_len(),
            done_rows: (
                self.engine.sched.get().settled_len() as u64,
                self.engine.inbox.acked_len(),
            ),
            seen: self.engine.state.node.seen.len(),
            trees: self.engine.state.node.trees.len(),
            metrics: self.engine.state.driver.metrics.clone(),
            hops: self.stats.clone(),
            pending_by_kind: {
                let mut by = BTreeMap::new();
                for e in self.engine.sched.get().entries() {
                    if e.state == ls::State::Pending {
                        let name = self
                            .links
                            .iter()
                            .find(|l| l.peer() == e.peer.0)
                            .map_or_else(|| e.peer.to_string(), |l| l.name.clone());
                        let key = format!("{name}/{}", kind_name(&e.kind));
                        *by.entry(key).or_default() += 1;
                    }
                }
                by
            },
            storage: StorageStats {
                rows: self.engine.state.stats,
                pipeline,
                ..StorageStats::default()
            },
            dropped: self.engine.dropped.clone(),
            net_revoked: self.engine.state.node.net_revoked.keys().copied().collect(),
            routes: self
                .engine
                .state
                .node
                .routes
                .iter()
                .map(|(d, v)| (*d, *v))
                .collect(),
            issuer: self.network().and_then(|n| {
                n.chain
                    .first()
                    .map(|c| NodeId(identity::node_id_of(&c.issuer)))
            }),
            can_invite: self.may_invite(0).is_ok()
                && !self
                    .engine
                    .state
                    .node
                    .net_revoked
                    .contains_key(&self.engine.state.node.id),
            radio: self.net.radio_stats().into_iter().collect(),
            media: Vec::new(),
            delegated_enroll_paused: self.delegated_enroll_paused,
            readiness: {
                let mut r = self.readiness.clone();
                for (link, l) in self.links.iter().enumerate() {
                    r.peers.entry(l.name.clone()).or_default().dial_attempts =
                        self.net.connect_attempts(link);
                }
                r
            },
        };
        self.engine.read(move |s| {
            let resp = (|| -> Result<Response> {
                st.media = s
                    .media()?
                    .into_iter()
                    .map(|m| (m.name.clone(), m.radio))
                    .collect();
                let (db_bytes, wal_bytes) = s.file_sizes();
                let g = &mut st.storage;
                g.io = s.io();
                g.commits = s.commits().clone();
                g.db_bytes = db_bytes;
                g.wal_bytes = wal_bytes;
                g.batches = s.batches.clone();
                g.written = s.written().clone();
                // A count per table: O(state), so only on request.
                g.table_rows = rows.then(|| s.row_counts()).transpose()?;
                Ok(Response::Status(Box::new(st)))
            })();
            let _ = reply.send(resp.unwrap_or_else(|e| Response::Err(format!("{e:#}"))));
        })
    }

    /// Return a consistent point-in-time CBOR node snapshot directly in memory
    /// once all pending steps are durable (spec/app.md §6, spec/backup.md §6).
    #[cfg(feature = "backup")]
    pub(super) fn export_node(&mut self, reply: oneshot::Sender<Response>) -> Result<()> {
        let next_msg = self.engine.state.driver.next_msg;
        let node_name = self.cfg.name.clone();
        let quic_ifaces: std::collections::BTreeSet<crate::config::InterfaceId> =
            self.cfg.quic_interfaces().map(|q| q.id.clone()).collect();
        let lora_ifaces: std::collections::BTreeSet<crate::config::InterfaceId> =
            self.cfg.lora_interfaces().map(|l| l.id.clone()).collect();
        self.engine.read(move |s| {
            let resp = (|| -> Result<Response> {
                let snap = crate::backup::NodeSnapshot::from_store(
                    s,
                    node_name,
                    &quic_ifaces,
                    &lora_ifaces,
                    Some(next_msg),
                )?;
                let mut bytes = crate::backup::encode_node_snapshot(&snap)?;
                Ok(Response::NodeSnapshot(crate::app::SecretBytes::new(
                    std::mem::take(&mut *bytes),
                )))
            })();
            let _ = reply.send(resp.unwrap_or_else(|e| Response::Err(format!("{e:#}"))));
        })
    }

    #[cfg(not(feature = "backup"))]
    pub(super) fn export_node(&mut self, reply: oneshot::Sender<Response>) -> Result<()> {
        let _ = reply.send(Response::Err(
            "this build was compiled without the `backup` feature".into(),
        ));
        Ok(())
    }
}
