//! A scripted neighbor played by the test: it dials real daemons (the
//! links are configured on its side), answers *their* hop requests from a
//! script and records every attempt. It can also send to them (like
//! `Mallory`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use identity::NodeKey;
use mesh_core::msg::{Capability, Dest, NetMessage};
use mesh_core::{MsgId, NodeId};
use node::hop::{HopReply, HopRequest, Incoming};

use super::Cluster;

/// Decides the reply to the `n`th attempt (1-based) of message `m`;
/// `None` drops the stream without replying.
pub type Script = Box<dyn FnMut(&NetMessage, usize) -> Option<HopReply> + Send>;

#[derive(Default)]
struct State {
    attempts: BTreeMap<(NodeId, MsgId), usize>,
    log: Vec<(NetMessage, usize)>,
    /// Capabilities seen in full, so `net` v5 `CompactRef` messages (which
    /// omit `src` and `dest` on the wire) are hydrated identically to a real
    /// receiver before indexing attempts and running scripts.
    caps: BTreeMap<[u8; 8], Capability>,
}

pub struct Fake {
    pub key: NodeKey,
    tls: identity::tls::Identity,
    /// Its credentials: a member of the cluster's network.
    pub net: mesh_core::cred::Network,
    pub id: NodeId,
    rt: tokio::runtime::Runtime,
    ep: quinn::Endpoint,
    script: Arc<Mutex<Script>>,
    state: Arc<Mutex<State>>,
    conns: Arc<Mutex<BTreeMap<NodeId, quinn::Connection>>>,
}

fn listen_of(c: &Cluster, name: &str) -> SocketAddr {
    super::listen_of(c, name)
}

async fn serve(conn: quinn::Connection, script: Arc<Mutex<Script>>, state: Arc<Mutex<State>>) {
    while let Ok((tx, mut rx)) = conn.accept_bi().await {
        let (script, state) = (script.clone(), state.clone());
        tokio::spawn(async move {
            let Ok(Incoming::Request(req)) = node::quic::read_request(&mut rx).await else {
                return;
            };
            let Ok(mut m) = NetMessage::decode(&req.bytes, &node::crypto::Ed25519) else {
                return;
            };
            let n = {
                let mut s = state.lock().unwrap();
                if let Some(cap) = &m.cap {
                    s.caps.insert(cap.reference(), cap.clone());
                } else if let Some(r) = m.cap_ref
                    && m.src == NodeId([0; 16])
                    && let Some(cap) = s.caps.get(&r).cloned()
                {
                    m.src = cap.node;
                    m.dest = Dest::Group(cap.tag());
                }
                let n = s.attempts.entry((m.src, m.id)).or_default();
                *n += 1;
                let n = *n;
                s.log.push((m.clone(), n));
                n
            };
            let rep = (script.lock().unwrap())(&m, n);
            if let Some(rep) = rep {
                let _ = node::quic::reply(tx, &rep).await;
            }
        });
    }
}

impl Fake {
    /// Play cluster node `name` (never started; its links are configured
    /// on its side, so it dials). Accepts everything until [`Fake::script`]
    /// says otherwise.
    pub fn new(c: &Cluster, name: &str) -> Self {
        let key = NodeKey::load_or_create(&c.nodes[c.idx(name)].dir.join("node.key")).unwrap();
        let id = NodeId(key.node_id());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let net = c.network(name);
        let tls = identity::tls::Identity::new(&key).unwrap();
        let ep = rt
            .block_on(async { node::quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        let script: Arc<Mutex<Script>> = Arc::new(Mutex::new(Box::new(|m, _| {
            Some(HopReply::Accepted { msg_id: m.id.0 })
        })));
        let state = Arc::new(Mutex::new(State::default()));
        let conns = Arc::new(Mutex::new(BTreeMap::new()));
        Self {
            net,
            key,
            tls,
            id,
            rt,
            ep,
            script,
            state,
            conns,
        }
    }

    pub fn script(&self, f: impl FnMut(&NetMessage, usize) -> Option<HopReply> + Send + 'static) {
        *self.script.lock().unwrap() = Box::new(f);
    }

    /// Dial daemon `to` (the daemon keeps the newest connection and sends
    /// on it).
    pub fn connect(&self, c: &Cluster, to: &str) {
        let peer = c.nodes[c.idx(to)].id;
        let addr = listen_of(c, to);
        let conn = self
            .rt
            .block_on(node::quic::connect(
                &self.ep,
                &self.tls,
                addr,
                peer.0,
                &self.net,
                &Default::default(),
            ))
            .unwrap()
            .0;
        self.conns.lock().unwrap().insert(peer, conn.clone());
        self.rt
            .spawn(serve(conn, self.script.clone(), self.state.clone()));
    }

    /// Drop the connection to `to` (the daemon sees its link go down).
    pub fn disconnect(&self, c: &Cluster, to: &str) {
        let peer = c.nodes[c.idx(to)].id;
        if let Some(conn) = self.conns.lock().unwrap().remove(&peer) {
            conn.close(0u32.into(), b"bye");
        }
    }

    /// The newest live connection to `peer`, dialing if there is none.
    fn conn_to(&self, c: &Cluster, to: &str) -> quinn::Connection {
        let peer = c.nodes[c.idx(to)].id;
        let live = self
            .conns
            .lock()
            .unwrap()
            .get(&peer)
            .filter(|c| c.close_reason().is_none())
            .cloned();
        match live {
            Some(conn) => conn,
            None => {
                self.connect(c, to);
                self.conns.lock().unwrap()[&peer].clone()
            }
        }
    }

    /// Hand `msgs` to daemon `to`, one hop request each; the replies. A
    /// request lost to a connection replaced by a newer one is resent on
    /// the newest one: the receiver dedups.
    pub fn send(&self, c: &Cluster, to: &str, msgs: &[NetMessage]) -> Vec<HopReply> {
        let mut out = Vec::new();
        for m in msgs {
            let req = HopRequest {
                msg_id: m.id.0,
                bytes: m.encode().unwrap(),
            };
            let mut tries = 0;
            loop {
                let conn = self.conn_to(c, to);
                match self.rt.block_on(node::quic::send(&conn, &req)) {
                    Ok(rep) => {
                        out.push(rep);
                        break;
                    }
                    Err(e) => {
                        tries += 1;
                        assert!(tries < 10, "fake: sending to {to}: {e:#}");
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        }
        out
    }

    /// Raw bytes as one hop request to `to`; the raw reply.
    pub fn send_raw(&self, c: &Cluster, to: &str, bytes: Vec<u8>) -> Vec<u8> {
        let peer = c.nodes[c.idx(to)].id;
        if !self.conns.lock().unwrap().contains_key(&peer) {
            self.connect(c, to);
        }
        let conn = self.conns.lock().unwrap()[&peer].clone();
        self.rt.block_on(async {
            let (mut tx, mut rx) = conn.open_bi().await.unwrap();
            tx.write_all(&bytes).await.unwrap();
            tx.finish().unwrap();
            rx.read_to_end(1024).await.unwrap()
        })
    }

    /// Attempts so far at message (src, id).
    pub fn attempts(&self, src: NodeId, id: MsgId) -> usize {
        self.state
            .lock()
            .unwrap()
            .attempts
            .get(&(src, id))
            .copied()
            .unwrap_or(0)
    }

    /// Every request received, with its attempt number, in order.
    pub fn log(&self) -> Vec<(NetMessage, usize)> {
        self.state.lock().unwrap().log.clone()
    }

    /// Wait until some received message satisfies `f`; returns it.
    pub fn wait_for(
        &self,
        what: &str,
        timeout: Duration,
        mut f: impl FnMut(&NetMessage, usize) -> bool,
    ) -> NetMessage {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some((m, _)) = self.log().into_iter().find(|(m, n)| f(m, *n)) {
                return m;
            }
            assert!(
                Instant::now() < deadline,
                "fake: timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}
