//! Harness for `node`'s integration tests. The cluster of real `node`
//! processes lives in `node-testkit` (shared with the simulator workspace's
//! equivalence tests); this adds the binary under test and the
//! hostile-neighbor helpers only these tests use.
#![allow(dead_code)]

pub mod app_radio;
pub mod fake;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use identity::NodeKey;
use mesh_core::NodeId;
use mesh_core::msg::Capability;
use node::crypto::KeySigner;
use tokio::net::UdpSocket;

// Each test binary uses a different subset.
#[allow(unused_imports)]
pub use node_testkit::{
    Cluster, IFACE, NodeProc, data_dir, drain, expect, listen_of, status, wait_until,
};

/// The `node` binary built for this test run.
pub const NODE_BIN: &str = env!("CARGO_BIN_EXE_node");

/// A message signed by `key` (pass `sign: false` for an unsigned one). A
/// join carrying another node's capability is a router join.
#[allow(clippy::too_many_arguments)]
pub fn message(
    key: &NodeKey,
    sign: bool,
    kind: mesh_core::msg::Kind,
    src: NodeId,
    dest: mesh_core::msg::Dest,
    id: mesh_core::MsgId,
    cap: Option<Capability>,
    payload: Vec<u8>,
    hops: u8,
    lifetime_s: u32,
) -> mesh_core::msg::NetMessage {
    use mesh_core::msg::{Signer as _, SourceAuth};
    let mut m = mesh_core::msg::NetMessage {
        id,
        kind,
        src,
        dest,
        hop_limit: 8,
        hops,
        router_join: kind == mesh_core::msg::Kind::Subscribe
            && cap.as_ref().is_some_and(|c| c.node != src),
        age_ms: 0,
        lifetime_s,
        priority: 0,
        cap,
        cap_ref: None,
        payload,
        auth: None,
    };
    if sign {
        let s = KeySigner(key);
        m.auth = Some(SourceAuth {
            public: s.public(),
            sig: s.sign(b"msg", &m.source_fields()),
        });
    }
    m
}

/// Join payload: candidate roots then a 4-byte revocation digest.
pub fn join_payload(roots: &[NodeId]) -> Vec<u8> {
    let mut p: Vec<u8> = roots.iter().flat_map(|r| r.0).collect();
    p.extend_from_slice(&[0; 4]);
    p
}

/// A configured neighbor played by the test process (it has a key in the
/// cluster but no running node).
pub struct Mallory {
    pub key: NodeKey,
    tls: identity::tls::Identity,
    /// Its credentials: a member of the cluster's network.
    pub net: mesh_core::cred::Network,
    pub id: NodeId,
    rt: tokio::runtime::Runtime,
    ep: quinn::Endpoint,
    conns: BTreeMap<String, quinn::Connection>,
}

impl Mallory {
    pub fn new(c: &Cluster, name: &str) -> Self {
        let key = NodeKey::load_or_create(&c.nodes[c.idx(name)].dir.join("node.key")).unwrap();
        let id = NodeId(key.node_id());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let tls = identity::tls::Identity::new(&key).unwrap();
        let ep = rt
            .block_on(async { node::quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        Self {
            net: c.network(name),
            key,
            tls,
            id,
            rt,
            ep,
            conns: BTreeMap::new(),
        }
    }

    /// Hand `msgs` to node `to` (a configured neighbor of ours), one hop
    /// request each, returning the replies.
    pub fn send(
        &mut self,
        c: &Cluster,
        to: &str,
        msgs: &[mesh_core::msg::NetMessage],
    ) -> Vec<node::hop::HopReply> {
        let i = c.idx(to);
        let peer = c.nodes[i].id.0;
        let addr = listen_of(c, to);
        let conn = match self.conns.get(to) {
            Some(c) if c.close_reason().is_none() => c.clone(),
            _ => {
                let conn = self
                    .rt
                    .block_on(node::quic::connect(
                        &self.ep,
                        &self.tls,
                        addr,
                        peer,
                        &self.net,
                        &Default::default(),
                    ))
                    .unwrap()
                    .0;
                self.conns.insert(to.to_owned(), conn.clone());
                conn
            }
        };
        self.rt.block_on(async {
            let mut out = Vec::new();
            for m in msgs {
                let req = node::hop::HopRequest {
                    msg_id: m.id.0,
                    bytes: m.encode().unwrap(),
                };
                out.push(node::quic::send(&conn, &req).await.unwrap());
            }
            out
        })
    }
}

/// A UDP relay from `listen` to `target`, one upstream socket per client;
/// while `open` is false it drops everything (a cut link). Send errors
/// (ICMP from a port not yet bound, say) are a datagram lost, as on a real
/// path: the relay goes on.
pub fn relay(
    rt: &tokio::runtime::Runtime,
    listen: SocketAddr,
    target: SocketAddr,
    open: Arc<AtomicBool>,
) {
    let front = rt.block_on(UdpSocket::bind(listen)).unwrap();
    rt.spawn(async move {
        let front = Arc::new(front);
        let mut ups: std::collections::HashMap<SocketAddr, Arc<UdpSocket>> = Default::default();
        let mut buf = vec![0u8; 65536];
        loop {
            let Ok((n, from)) = front.recv_from(&mut buf).await else {
                continue;
            };
            if !open.load(Ordering::SeqCst) {
                continue;
            }
            let up = match ups.get(&from) {
                Some(u) => u.clone(),
                None => {
                    let u = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
                    u.connect(target).await.unwrap();
                    ups.insert(from, u.clone());
                    let (front, open, u2) = (front.clone(), open.clone(), u.clone());
                    tokio::spawn(async move {
                        let mut b = vec![0u8; 65536];
                        loop {
                            let Ok(n) = u2.recv(&mut b).await else {
                                continue;
                            };
                            if open.load(Ordering::SeqCst) {
                                let _ = front.send_to(&b[..n], from).await;
                            }
                        }
                    });
                    u
                }
            };
            let _ = up.send(&buf[..n]).await;
        }
    });
}
