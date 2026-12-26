//! Enrollment: a node joining through an invitation, on either side
//! (spec/enroll.md §3–§4).

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use mesh_core::SEC;
use mesh_core::cred::{self, Credential, FLAGS_KNOWN, MAY_ADD, Network};
use tokio::sync::oneshot;

use super::Daemon;
use super::links::Link;
use super::transport::Transport;
use crate::app::Response;
use crate::config::{LinkId, PeerId};
use crate::crypto::{Ed25519, KeySigner};
use crate::failpoint;
use crate::invite::{EnrollRequest, EnrollResponse, Token};
use crate::store::InviteRow;

pub(super) use crate::store::ENROLL_RETRY_S;

/// This node's network, once it originates or enrolls in one. Shared with
/// the transport, which presents its credentials and admits neighbors by
/// it.
pub(super) type SharedNetwork = std::sync::Arc<std::sync::RwLock<Option<Network>>>;

/// The node ids this node holds network revocation records for: the
/// core's records as committed, shared with the transport, which checks
/// chains against them (rule 5) and sends their digest.
pub(super) type SharedRevoked =
    std::sync::Arc<std::sync::RwLock<std::collections::BTreeSet<mesh_core::NodeId>>>;

/// Create radio medium `name` with radio parameters `radio` on a stopped
/// origination node (`node medium`): a random 32-byte link key
/// (spec/link.md), held with its enrollment and handed to every node it
/// enrolls, with the parameters, which pass it on in turn (spec/enroll.md
/// §4). Refused if the name is taken: a medium never changes, and other
/// parameters or another key make another medium.
pub fn create_medium(
    cfg: &crate::config::NodeConfig,
    paths: &super::Paths,
    name: &str,
    radio: crate::invite::RadioParams,
) -> Result<()> {
    use rand::RngCore as _;
    crate::config::check_medium_name(name)?;
    radio.validate()?;
    ensure!(
        paths.key().exists(),
        "no node key in {}",
        paths.data.display()
    );
    let key = identity::NodeKey::load_or_create(&paths.key())?;
    let db = cfg.db.clone().unwrap_or_else(|| paths.db());
    ensure!(db.exists(), "no node database at {}", db.display());
    let mut store = super::open_store(cfg, paths)
        .context("opening the node database (is the node stopped?)")?;
    ensure!(
        store.network()?.is_some_and(|(o, _)| o == key.public()),
        "only a network's origination node creates its media"
    );
    ensure!(
        !store.media()?.iter().any(|m| m.name == name),
        "medium {name} already exists"
    );
    let mut m = crate::invite::Medium {
        name: name.to_owned(),
        key: [0; 32],
        radio,
    };
    rand::rng().fill_bytes(&mut m.key);
    store.step(|t| t.put_medium(&m))
}

/// First issuer-clock second at which the invitation no longer works.
pub(super) fn invite_deadline(i: &InviteRow) -> i64 {
    match i.used_at {
        None => i.expires.saturating_add(1),
        Some(at) => at.saturating_add(ENROLL_RETRY_S).min(i.expires),
    }
}

impl<T: Transport> Daemon<T> {
    /// Whether `i` is still usable at issuer wall-clock second `now`.
    pub(super) fn invite_is_usable(&self, i: &InviteRow, now: i64) -> bool {
        now < invite_deadline(i)
            && i.sponsor
                .is_none_or(|id| !self.engine.state.node.net_revoked.contains_key(&id))
    }

    /// The same set governs redemption, the listener and remote-mint quotas.
    pub(super) fn usable_invites(&self, now: i64) -> impl Iterator<Item = &InviteRow> {
        self.invites
            .iter()
            .filter(move |i| self.invite_is_usable(i, now))
    }

    /// Whether any cached invitation is permanently unusable and ready to prune.
    pub(super) fn has_prunable_invites(&self, now: i64) -> bool {
        self.invites.iter().any(|i| !self.invite_is_usable(i, now))
    }

    /// Drop permanently unusable invitations from memory after scheduling a
    /// matching SQLite prune at `now`.
    pub(super) fn retain_usable_invites(&mut self, now: i64) {
        let revoked = &self.engine.state.node.net_revoked;
        self.invites.retain(|i| {
            now < invite_deadline(i) && i.sponsor.is_none_or(|id| !revoked.contains_key(&id))
        });
    }

    /// This node's network, if it has one.
    pub(super) fn network(&self) -> Option<Network> {
        self.network.read().expect("network lock").clone()
    }

    /// What this node's own `Announce` carries: its services, and — when
    /// `public` is configured and this node is either the origination node
    /// (0-byte cred) or holds an unrevoked depth-1 `MAY_GATEWAY` credential
    /// (70-byte compact cred) — its public address (spec/enroll.md §6;
    /// spec/net.md, Announce).
    pub(super) fn announce_offer(
        &self,
    ) -> (Option<mesh_core::Host>, Vec<String>, Option<Credential>) {
        let services = self.cfg.services.clone();
        let Some(addr) = self.cfg.public.clone() else {
            return (None, services, None);
        };
        let Some(net) = self.network() else {
            warn!(
                "public address {addr} is configured, but this node belongs to no network yet; \
                 not announcing as a gateway until enrolled with --gateway"
            );
            return (None, services, None);
        };
        if net.origination == self.key.public() {
            return (Some(addr), services, None);
        }
        if self
            .engine
            .state
            .node
            .net_revoked
            .contains_key(&self.engine.state.node.id)
        {
            warn!(
                "public address {addr} is configured, but this node has been revoked from the \
                 network; not announcing as a gateway"
            );
            return (None, services, None);
        }
        if let [c] = net.chain.as_slice()
            && c.flags & cred::MAY_GATEWAY != 0
        {
            return (Some(addr), services, Some(*c));
        }
        warn!(
            "public address {addr} is configured, but this node lacks a MAY_GATEWAY credential; \
             not announcing as a gateway (re-enroll with `node invite --gateway`)"
        );
        (None, services, None)
    }

    /// Whether this node may issue an invitation whose credential carries
    /// `flags`: the origination node may set any; a network admin (one
    /// credential, with *may add*) only none.
    pub(super) fn may_invite(&self, flags: u8) -> Result<()> {
        ensure!(
            flags & !FLAGS_KNOWN == 0,
            "unknown credential flags {flags:#x}"
        );
        let net = self
            .network()
            .ok_or_else(|| anyhow!("this node belongs to no network, so it may not invite"))?;
        if net.origination == self.key.public() {
            return Ok(());
        }
        ensure!(
            !self
                .engine
                .state
                .node
                .net_revoked
                .contains_key(&self.engine.state.node.id),
            "this node has been revoked from the network"
        );
        ensure!(
            matches!(net.chain.as_slice(), [c] if c.flags & MAY_ADD != 0),
            "only the origination node or a network admin may invite"
        );
        ensure!(
            flags == 0,
            "only the origination node may set credential flags"
        );
        Ok(())
    }

    /// Open the enrollment listener while an invite is usable: unused and
    /// unexpired, or used and still in its retry window.
    pub(super) fn refresh_enroll_open(&mut self) -> Result<()> {
        // Invites carry the issuer's wall-clock time.
        let now = (crate::clock::wall_us() / SEC) as i64;
        let open = self.usable_invites(now).next().is_some();
        self.enroll_open
            .store(open, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }

    /// An enrollment request on our listener. `client_pub` is the key the
    /// client proved in its TLS handshake; the proof must be bound to it.
    /// On first use, the use and the new peer commit together. A retry by
    /// the key that used the invitation gets the same credential again.
    pub(super) fn on_enroll(
        &mut self,
        client_pub: [u8; 32],
        req: EnrollRequest,
    ) -> Result<EnrollResponse> {
        let now = (crate::clock::wall_us() / SEC) as i64;
        let me = self.key.node_id();
        let invite = self
            .usable_invites(now)
            .find(|i| crate::invite::proof_matches(&i.secret, &client_pub, &me, &req.proof))
            .cloned();
        let Some(invite) = invite else {
            return Ok(EnrollResponse::Refused("no matching invitation".into()));
        };
        if invite.used_by.is_some_and(|k| k != client_pub) {
            return Ok(EnrollResponse::Refused("invitation already used".into()));
        }
        let id = identity::node_id_of(&client_pub);
        if id == me {
            return Ok(EnrollResponse::Refused(
                "a node can't enroll with itself".into(),
            ));
        }
        let revoked = &self.engine.state.node.net_revoked;
        if revoked.contains_key(&mesh_core::NodeId(id)) {
            return Ok(EnrollResponse::Refused(
                "requesting node has been revoked from the network".into(),
            ));
        }
        // Still allowed to issue it: this node may have enrolled again
        // since, with a credential that carries less authority.
        if let Err(e) = self.may_invite(invite.flags) {
            return Ok(EnrollResponse::Refused(format!("{e:#}")));
        }
        let net = self
            .network()
            .ok_or_else(|| anyhow!("an invitation is open, but this node has no network"))?;
        let mut chain = vec![Credential::issue(
            &KeySigner(&self.key),
            client_pub,
            invite.flags,
            invite.serial,
        )];
        chain.extend_from_slice(&net.chain);
        // Every medium this node holds the link key of, created here or
        // received on its own enrollment (spec/enroll.md §4).
        let media = self.engine.sync(|s| s.media())?;
        let ok = EnrollResponse::Accepted {
            origination: net.origination,
            chain,
            issuer_name: self.cfg.name.clone(),
            // Where links reach us from outside, with a public address
            // (spec/enroll.md §6).
            issuer_port: self
                .cfg
                .public
                .as_ref()
                .map_or(self.cfg.primary().listen.port(), |p| p.port()),
            media,
        };
        if invite.used_by.is_some() {
            // The same key again, inside the retry window: the use and
            // the peer are already committed (we crashed before replying,
            // or the reply was lost).
            return Ok(ok);
        }
        let new_peer = self.quic_link(id).is_none();
        let name: String = req.name.chars().take(32).collect();
        let link = LinkId::new(self.cfg.primary().id.clone(), PeerId(id));
        let row = crate::store::PeerRow {
            link: link.clone(),
            name: name.clone(),
            addr: req.listen.clone(),
            // The enrollee dials us; it may not be reachable.
            dial: false,
            inviter: false,
        };
        let secret = invite.secret;
        self.invites = self.engine.sync(move |s| {
            s.step(|t| {
                t.use_invite(&secret, &client_pub, now)?;
                t.prune_invites(now)?;
                if new_peer {
                    t.add_peer(&row)?;
                }
                Ok(())
            })?;
            s.invites()
        })?;
        failpoint::hit("enroll_after_commit");
        if new_peer {
            self.cancel_dialing_gateway(mesh_core::NodeId(id));
            let idx = self.links.len();
            let mut l = Link::quic(link, name);
            l.cost = self.cfg.primary().cost;
            l.addr = req.listen;
            self.add_link(idx, l)?;
        }
        self.refresh_enroll_open()?;
        Ok(ok)
    }

    /// Run our side of an enrollment off the event loop. Refuses immediately
    /// (without dialing) if this node is already its network's origination node.
    pub(super) fn start_enroll(&mut self, token: Token, reply: oneshot::Sender<Response>) {
        if self
            .network()
            .is_some_and(|n| n.origination == self.key.public())
        {
            self.engine.hold(super::step::Held::App(
                reply,
                Response::Err(
                    "this is its network's origination node, which holds no credentials".into(),
                ),
            ));
            return;
        }
        self.enroller.start(
            token,
            self.cfg.name.clone(),
            self.cfg.primary().listen,
            reply,
        );
    }

    /// The issuer accepted us: check the credentials it gave, then record
    /// them with the issuer as our inviter, and dial it. The link to it is
    /// no route by itself (spec/enroll.md §6): routes come from announces.
    pub(super) fn on_enrolled(
        &mut self,
        token: Token,
        result: std::result::Result<EnrollResponse, String>,
    ) -> Result<()> {
        let resp = result.map_err(|e| anyhow!(e))?;
        let (origination, chain, issuer_name, issuer_port, media) = match resp {
            EnrollResponse::Accepted {
                origination,
                chain,
                issuer_name,
                issuer_port,
                media,
            } => (origination, chain, issuer_name, issuer_port, media),
            EnrollResponse::Refused(why) => bail!("enrollment refused: {why}"),
        };
        let own = chain
            .first()
            .ok_or_else(|| anyhow!("the issuer sent no credential"))?;
        ensure!(
            own.issuer == token.issuer,
            "the credential was not issued by the token's issuer"
        );
        let revoked = &self.engine.state.node.net_revoked;
        cred::check_chain(&Ed25519, &self.key.public(), &chain, &origination, &|n| {
            revoked.contains_key(&n)
        })
        .context("the issuer's credentials don't check")?;
        if let Some(net) = self.network() {
            ensure!(
                net.origination != self.key.public(),
                "this is its network's origination node, which holds no credentials"
            );
            ensure!(
                net.origination == origination,
                "this node already belongs to another network"
            );
        }
        if let (Some(addr), [c]) = (&self.cfg.public, chain.as_slice())
            && c.flags & cred::MAY_GATEWAY != 0
        {
            let len = mesh_core::msg::Announce {
                seq: 0,
                addr: Some(addr.clone()),
                services: self.cfg.services.clone(),
                gateway_cred: Some(cred::encode_compact(c)),
                metric: 0,
            }
            .message_len()?;
            ensure!(
                len <= mesh_core::msg::MAX_ANNOUNCE_LEN,
                "the services, public address, and gateway credential make a {len}-byte announce, \
                 above {} (spec/net.md, Announce): shorten public or offer fewer services",
                mesh_core::msg::MAX_ANNOUNCE_LEN
            );
        }
        let id = token.issuer_id();
        // The host we just reached it at; its own view of its address may
        // be a LAN or unspecified one (spec/enroll.md §4).
        let issuer_addr = token.enroll.with_port(issuer_port);
        self.cancel_dialing_gateway(mesh_core::NodeId(id));
        let existing_idx = self.quic_link(id);
        let link = LinkId::new(self.cfg.primary().id.clone(), PeerId(id));
        let row = crate::store::PeerRow {
            link: link.clone(),
            name: issuer_name.clone(),
            addr: Some(issuer_addr.clone()),
            dial: true,
            inviter: true,
        };
        let chain_b = cred::encode_chain(&chain);
        self.engine.sync(move |s| {
            // A radio medium never changes once created (spec/enroll.md §4):
            // refuse any re-enrollment reply that attempts to overwrite an
            // existing medium with different key or radio parameters.
            let existing_media = s.media()?;
            for m in &media {
                if let Some(prev) = existing_media.iter().find(|e| e.name == m.name) {
                    ensure!(
                        prev.key == m.key && prev.radio == m.radio,
                        "issuer offered conflicting radio medium {:?}",
                        m.name
                    );
                }
            }
            s.step(|t| {
                t.put_network(&origination, &chain_b)?;
                // The media, keys and radio parameters, for this node's
                // radio interfaces (`config::LoraInterface::medium`).
                for m in &media {
                    t.put_medium(m)?;
                }
                t.set_inviter(&row)?;
                Ok(())
            })
        })?;
        *self.network.write().expect("network lock") = Some(Network { origination, chain });
        #[cfg(feature = "blobs")]
        self.blobs.reset_pool(b"reenrolled");
        self.engine.origination = Some(origination);
        let (addr, services, gw_cred) = self.announce_offer();
        self.step(None, |n, env| {
            n.set_announce(env, addr, services, gw_cred.as_ref())
        })?;
        let issuer = mesh_core::NodeId(id);
        self.issuer_id = Some(issuer);
        self.last_issuer_hop = self.engine.state.node.routes.get(&issuer).copied();
        // A new chain: radio neighbors are told (spec/net.md, LinkHello).
        self.net.chain_changed();
        match existing_idx {
            None => {
                let idx = self.links.len();
                let mut l = Link::quic(link, issuer_name);
                l.cost = self.cfg.primary().cost;
                l.addr = Some(issuer_addr);
                l.dial = true;
                self.add_link(idx, l)?;
            }
            Some(idx) => {
                self.links[idx].name = issuer_name;
                self.links[idx].addr = Some(issuer_addr);
                self.links[idx].dial = true;
                self.links[idx].gateway = false;
                let updated = self.links[idx].clone();
                self.net.set_dial(idx, &updated);
            }
        }
        self.choose_gateways()?;
        self.bump_status();
        Ok(())
    }
}
