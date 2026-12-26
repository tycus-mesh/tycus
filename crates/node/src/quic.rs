//! QUIC links between nodes (spec/net.md, Connection): mutual TLS that
//! proves each side's key (identity crate), credentials on the first stream
//! that admit it to the network, keep-alive for liveness, and the hop
//! protocol on one bidirectional stream per message after that.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, ensure};
use identity::{NodeIdBytes, tls};
use mesh_core::NodeId;
use mesh_core::cred::{self, CRED_LEN, Credential, MAX_CHAIN, Network};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::CertificateDer;

use crate::hop::{HopReply, HopRequest};

/// Link liveness (spec/net.md, Connection, "Liveness"): the dialing side
/// sends keep-alives every `KEEP_ALIVE`, and the other side's
/// acknowledgements keep the connection live both ways; a connection that
/// hears nothing for `IDLE_TIMEOUT` is closed (the link is down).
pub const KEEP_ALIVE: Duration = Duration::from_secs(2);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(8);
/// Mobile-friendly liveness and bulk flow-control settings for `msg-blob/1`
/// connections (spec/media.md §4).
#[cfg(feature = "blobs")]
pub const BLOB_KEEP_ALIVE: Duration = Duration::from_secs(5);
#[cfg(feature = "blobs")]
pub const BLOB_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(feature = "blobs")]
pub const BLOB_MAX_STREAMS: u32 = 16;
#[cfg(feature = "blobs")]
const BLOB_STREAM_WINDOW: u32 = 1 << 20;
#[cfg(feature = "blobs")]
const BLOB_CONN_WINDOW: u32 = 4 << 20;
/// How long a sender waits for the receiver's durable acceptance.
pub const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// How long either side waits for the other's credentials once the TLS
/// handshake is done.
pub const CRED_TIMEOUT: Duration = Duration::from_secs(5);

/// The server's one budget over an inbound connection's handshake and
/// credential exchange, holding an admission slot meanwhile.
///
/// Held slots are the resource a stranger is fighting for: with
/// `ADMIT_CONCURRENCY` slots and this budget, holding every one of them
/// steadily takes `slots * 60 / (ADMIT_PER_MIN * budget)` source addresses
/// that have passed address validation. Honest peers spend one or two round
/// trips of it, so the budget is what makes the fight expensive, not what
/// makes them fail. 5 s is the margin every other exchange of this kind
/// allows (`CRED_TIMEOUT`, `ENROLL_TIMEOUT`, `BLOB_CONNECT_TIMEOUT`,
/// `ADMIN_CONNECT_TIMEOUT`), which also keeps the budget below the listener's
/// own idle timeout whether or not `mailbox_blobs` has raised it.
pub const ADMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// What the other side proved at the credential exchange.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// The node ids of every key in its checked chain (its own, and each
    /// credential's subject and issuer): a network revocation of any of
    /// them voids the chain, and closes the link.
    pub chain: Vec<NodeId>,
    /// Its network revocation digest: when it differs from ours, each side
    /// sends the other every record it holds (spec/net.md, Connection).
    pub digest: [u8; 4],
    /// Whether the peer proved network-admin (`MAY_ADD`) or origination
    /// authority (spec/enroll.md §1, §7).
    pub may_add: bool,
}

/// Close code for a link closed because a network revocation voided the
/// neighbor's chain (spec/net.md, Network revocation).
pub const CLOSE_REVOKED: u32 = 3;
/// Close code for a `msg-blob/1` connection refused because the server's
/// global or per-identity live connection limit was reached (spec/media.md §4).
#[cfg(feature = "blobs")]
pub const CLOSE_BUSY: u32 = 4;

/// Close code for a connection refused at the credential exchange.
pub const CLOSE_CREDENTIALS: u32 = 1;

/// The credential exchange ran out of budget: the peer showed nothing in
/// time. That is a different fact from showing credentials that were then
/// refused, and a caller writing a log line about one must not say the other,
/// so the timeout carries this rather than only a sentence. Find it with
/// [`anyhow::Error::downcast_ref`], which sees through `.context(..)`.
#[derive(Debug)]
pub struct CredTimeout;

impl std::fmt::Display for CredTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "no credentials within the budget")
    }
}

impl std::error::Error for CredTimeout {}
/// Close code for a connection refused because the server dials the
/// client too: the link is configured on both sides (spec/net.md,
/// Connection).
pub const CLOSE_BOTH_SIDES: u32 = 2;

/// Why an outbound QUIC dial failed (spec/enroll.md §6, Deselecting).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialFailure {
    /// The peer answered and rejected the connection or failed identity /
    /// credential checks (TLS crypto alert, credential exchange failure or
    /// timeout, revocation, or refusal as configured on both sides).
    Refused,
    /// No protocol refusal from the peer (DNS lookup failed, no usable
    /// address, handshake timeout, or local socket/network error).
    Unreachable,
}

/// Wrapper attached to errors after the QUIC/TLS handshake completes
/// (credential exchange failure, timeout, or application close).
#[derive(Debug)]
struct AdmissionFailure(anyhow::Error);

impl std::fmt::Display for AdmissionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl std::error::Error for AdmissionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}

/// Classify a dial error for gateway retry backoff (spec/enroll.md §6).
pub fn dial_failure(e: &anyhow::Error) -> DialFailure {
    let refused = e.chain().any(|c| {
        c.is::<AdmissionFailure>()
            || matches!(
                c.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::ApplicationClosed(_))
            )
            || matches!(
                c.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::TransportError(t))
                    if (0x0100..=0x01ff).contains(&u64::from(t.code))
            )
    });
    if refused {
        DialFailure::Refused
    } else {
        DialFailure::Unreachable
    }
}

/// Whether a dial failure occurred after the peer authenticated its TLS
/// identity (credential admission failure or application close), rather than
/// a TLS alert from an unrelated host at a stale address.
pub fn is_post_tls_refusal(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.is::<AdmissionFailure>()
            || matches!(
                c.downcast_ref::<quinn::ConnectionError>(),
                Some(quinn::ConnectionError::ApplicationClosed(_))
            )
    })
}

/// Whether a [`connect`] failed because the server refused it as a link
/// configured on both sides.
pub fn refused_as_both_sides(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        matches!(
            c.downcast_ref::<quinn::ConnectionError>(),
            Some(quinn::ConnectionError::ApplicationClosed(a))
                if a.error_code == CLOSE_BOTH_SIDES.into()
        )
    })
}

/// Concurrent bidirectional streams a neighbor may open: each carries one
/// message, so this bounds the requests a connection holds in memory at
/// once (each up to [`crate::hop::MAX_REQUEST`]). A sender past it waits
/// for a slot; at link-up that queues the table's announces, one stream per
/// origin (SPEC-STATUS, Announces in flight per QUIC neighbor).
pub const MAX_STREAMS: u32 = 32;

/// Flow control: a stream may have one whole request in flight, and a
/// connection four. Before admission only the first stream is read, so this
/// bounds what an unadmitted client can make the node buffer.
const STREAM_WINDOW: u32 = crate::hop::MAX_REQUEST as u32;
const CONN_WINDOW: u32 = 4 * STREAM_WINDOW;

/// Links use bidirectional streams only, no datagrams, and small receive
/// windows; `idle` is the idle timeout.
fn limits(idle: Duration) -> Result<quinn::TransportConfig> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(idle.try_into()?));
    t.max_concurrent_bidi_streams(MAX_STREAMS.into());
    t.max_concurrent_uni_streams(0u32.into());
    t.stream_receive_window(STREAM_WINDOW.into());
    t.receive_window(CONN_WINDOW.into());
    t.datagram_receive_buffer_size(None);
    Ok(t)
}

/// The listener's transport: no keep-alives of its own.
fn server_transport() -> Result<Arc<quinn::TransportConfig>> {
    Ok(Arc::new(limits(IDLE_TIMEOUT)?))
}

/// The listener's transport when `mailbox_blobs` is enabled (spec/media.md §4):
/// larger flow-control windows for bulk blob transfers and a 30 s idle timeout
/// (RFC 9000 negotiates `min(client, server)` idle timeout, so `msg-node/1`
/// dialers with an 8 s timeout retain their 8 s liveness bound).
#[cfg(feature = "blobs")]
fn blob_server_transport() -> Result<Arc<quinn::TransportConfig>> {
    let mut t = limits(BLOB_IDLE_TIMEOUT)?;
    t.stream_receive_window(BLOB_STREAM_WINDOW.into());
    t.receive_window(BLOB_CONN_WINDOW.into());
    Ok(Arc::new(t))
}

/// The dialer's transport: it alone sends keep-alives.
fn client_transport() -> Result<Arc<quinn::TransportConfig>> {
    let mut t = limits(IDLE_TIMEOUT)?;
    t.keep_alive_interval(Some(KEEP_ALIVE));
    Ok(Arc::new(t))
}

/// The `msg-blob/1` dialer's transport (spec/media.md §4).
#[cfg(feature = "blobs")]
fn blob_client_transport() -> Result<Arc<quinn::TransportConfig>> {
    let mut t = limits(BLOB_IDLE_TIMEOUT)?;
    t.max_concurrent_bidi_streams(BLOB_MAX_STREAMS.into());
    t.stream_receive_window(BLOB_STREAM_WINDOW.into());
    t.receive_window(BLOB_CONN_WINDOW.into());
    t.keep_alive_interval(Some(BLOB_KEEP_ALIVE));
    Ok(Arc::new(t))
}

/// The main port: any client key (its handshake proves it), admitted only
/// by its credentials ([`admit`]); also dials out ([`connect`]).
pub fn endpoint(id: &tls::Identity, listen: SocketAddr) -> Result<quinn::Endpoint> {
    let crypto = QuicServerConfig::try_from(tls::server_config(id)?)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.transport_config(server_transport()?);
    Ok(quinn::Endpoint::server(server, listen)?)
}

/// Outbound-only IPv4 client endpoint (`0.0.0.0:0`), paired with a `[::]`
/// listener so dials to IPv4 destinations use a native IPv4 socket rather
/// than IPv4-mapped IPv6 (`::ffff:a.b.c.d`).
pub fn client_endpoint_v4() -> Result<quinn::Endpoint> {
    Ok(quinn::Endpoint::client(SocketAddr::from((
        [0, 0, 0, 0],
        0,
    )))?)
}

/// Main port endpoint, optionally advertising `msg-blob/1` (`blobs`,
/// spec/media.md §4), `msg-admin/1` (`admin`, spec/enroll.md §7), and/or
/// `msg-push/1` (`push`) alongside `msg-node/1`.
pub fn endpoint_with(
    id: &tls::Identity,
    listen: SocketAddr,
    blobs: bool,
    admin: bool,
    push: bool,
) -> Result<quinn::Endpoint> {
    #[cfg(not(feature = "blobs"))]
    let blobs = {
        let _ = blobs;
        false
    };
    #[cfg(not(feature = "push"))]
    let push = {
        let _ = push;
        false
    };
    let crypto =
        QuicServerConfig::try_from(tls::server_config_with_alpns(id, blobs, admin, push)?)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    #[cfg(feature = "blobs")]
    let transport = if blobs {
        blob_server_transport()?
    } else {
        server_transport()?
    };
    #[cfg(not(feature = "blobs"))]
    let transport = server_transport()?;
    server.transport_config(transport);
    Ok(quinn::Endpoint::server(server, listen)?)
}

/// Main port endpoint, optionally advertising `msg-blob/1` alongside
/// `msg-node/1` (spec/media.md §4).
#[cfg(feature = "blobs")]
pub fn endpoint_with_blobs(
    id: &tls::Identity,
    listen: SocketAddr,
    blobs: bool,
) -> Result<quinn::Endpoint> {
    endpoint_with(id, listen, blobs, false, false)
}

/// The ALPN protocol negotiated on `conn`, if any.
pub fn negotiated_alpn(conn: &quinn::Connection) -> Option<Vec<u8>> {
    conn.handshake_data()?
        .downcast::<quinn::crypto::rustls::HandshakeData>()
        .ok()?
        .protocol
}

/// Bound on an enrollment connection: handshake, one request, the reply.
pub const ENROLL_TIMEOUT: Duration = Duration::from_secs(5);

/// The enrollment listener: any client key (handshake verified), a short
/// idle timeout, one stream. Only the enrollment exchange runs on it.
pub fn enroll_endpoint(id: &tls::Identity, listen: SocketAddr) -> Result<quinn::Endpoint> {
    let crypto = QuicServerConfig::try_from(tls::enroll_server_config(id)?)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let mut t = limits(ENROLL_TIMEOUT)?;
    t.max_concurrent_bidi_streams(1u32.into());
    let window = u32::try_from(crate::invite::MAX_REQUEST)?;
    t.stream_receive_window(window.into());
    t.receive_window(window.into());
    server.transport_config(Arc::new(t));
    Ok(quinn::Endpoint::server(server, listen)?)
}

/// Connect to an issuer's enrollment listener, accepting only the public
/// key `issuer` named in the token (the whole key, spec/enroll.md §4).
pub async fn connect_enroll(
    ep: &quinn::Endpoint,
    id: &tls::Identity,
    addr: SocketAddr,
    issuer: [u8; 32],
) -> Result<quinn::Connection> {
    let crypto = QuicClientConfig::try_from(tls::enroll_client_config(id, issuer)?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(client_transport()?);
    let conn = tokio::time::timeout(ENROLL_TIMEOUT, ep.connect_with(cfg, addr, "node")?)
        .await
        .map_err(|_| anyhow!("enrollment connection timed out"))?
        .with_context(|| format!("connecting to enrollment at {addr}"))?;
    anyhow::ensure!(
        peer_public(&conn)? == issuer,
        "enrollment server's key is not the token's issuer key"
    );
    Ok(conn)
}

/// Connect to `addr`, accepting only a server whose key hashes to
/// `expected`, and exchange credentials as the client: ours first, with
/// the digest of `revoked` (the node ids of the network revocations this
/// node holds), then the server's, which must check in `net` with none of
/// its keys in `revoked`. The connection is returned only once both sides
/// are admitted; on any failure it is closed.
pub async fn connect(
    ep: &quinn::Endpoint,
    id: &tls::Identity,
    addr: SocketAddr,
    expected: NodeIdBytes,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
) -> Result<(quinn::Connection, Admitted)> {
    let crypto = QuicClientConfig::try_from(tls::client_config(id, expected)?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(client_transport()?);
    connect_with_config(ep, cfg, addr, net, revoked).await
}

/// Connect to a mailbox over `msg-blob/1` (spec/media.md §4), pinning
/// `expected`'s `NodeId` and running the same stream-0 network credential
/// exchange as [`connect`] (without triggering a revocation record sync).
#[cfg(feature = "blobs")]
pub async fn connect_blob(
    ep: &quinn::Endpoint,
    id: &tls::Identity,
    addr: SocketAddr,
    expected: NodeIdBytes,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
) -> Result<(quinn::Connection, Admitted)> {
    let crypto = QuicClientConfig::try_from(tls::blob_client_config(id, expected)?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(blob_client_transport()?);
    connect_with_config(ep, cfg, addr, net, revoked).await
}

/// The `msg-admin/1` dialer's transport: short-lived single-request connection
/// with no keep-alives so a stalled server cannot hold the connection open.
fn admin_client_transport() -> Result<Arc<quinn::TransportConfig>> {
    let mut t = limits(IDLE_TIMEOUT)?;
    t.max_concurrent_bidi_streams(4u32.into());
    Ok(Arc::new(t))
}

/// Connect to an issuer over `msg-admin/1` (spec/enroll.md §7), pinning
/// `expected`'s `NodeId` and running the same stream-0 network credential
/// exchange as [`connect`].
pub async fn connect_admin(
    ep: &quinn::Endpoint,
    id: &tls::Identity,
    addr: SocketAddr,
    expected: NodeIdBytes,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
) -> Result<(quinn::Connection, Admitted)> {
    let crypto = QuicClientConfig::try_from(tls::admin_client_config(id, expected)?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(admin_client_transport()?);
    connect_with_config(ep, cfg, addr, net, revoked).await
}

/// Connect to a home server over `msg-push/1`, pinning `expected`'s `NodeId`
/// and running the same stream-0 network credential exchange as [`connect`].
#[cfg(feature = "push")]
pub async fn connect_push(
    ep: &quinn::Endpoint,
    id: &tls::Identity,
    addr: SocketAddr,
    expected: NodeIdBytes,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
) -> Result<(quinn::Connection, Admitted)> {
    let crypto = QuicClientConfig::try_from(tls::push_client_config(id, expected)?)?;
    let mut cfg = quinn::ClientConfig::new(Arc::new(crypto));
    cfg.transport_config(admin_client_transport()?);
    connect_with_config(ep, cfg, addr, net, revoked).await
}

async fn connect_with_config(
    ep: &quinn::Endpoint,
    cfg: quinn::ClientConfig,
    addr: SocketAddr,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
) -> Result<(quinn::Connection, Admitted)> {
    let conn = ep
        .connect_with(cfg, addr, "node")?
        .await
        .with_context(|| format!("connecting to {addr}"))?;
    let exchange = async {
        // The verifier took only a key with the `expected` id.
        let server = peer_public(&conn)?;
        let (mut tx, mut rx) = conn.open_bi().await?;
        tx.write_all(&encode_credentials(&net.chain, digest(revoked)))
            .await?;
        tx.finish()?;
        let (chain, digest) = read_credentials(&mut rx).await?;
        check(net, &server, &chain, digest, revoked).context("the server's credentials")
    };
    let r = tokio::time::timeout(CRED_TIMEOUT, exchange)
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::Error::new(CredTimeout)
                .context(format!("no credentials within {CRED_TIMEOUT:?}")))
        });
    match r {
        Ok(a) => Ok((conn, a)),
        Err(e) => {
            // The server's own reason, when it closed the connection.
            let e = match conn.close_reason() {
                Some(reason @ quinn::ConnectionError::ApplicationClosed(_)) => {
                    anyhow::Error::new(reason)
                }
                _ => e,
            };
            conn.close(CLOSE_CREDENTIALS.into(), b"credentials");
            Err(anyhow::Error::new(AdmissionFailure(e)).context(format!("linking to {addr}")))
        }
    }
}

/// Admit an accepted connection as the server: the client's credentials
/// come first, on the first bidirectional stream; if they check in `net`,
/// none of their keys in `revoked`, ours go back with the digest of
/// `revoked`, and that stream is finished. Nothing else on the connection
/// is read before this succeeds; on any failure it is closed.
///
/// `budget` bounds the wait for the client's credentials, clamped to
/// [`CRED_TIMEOUT`]. The server spends one budget over the handshake and this
/// exchange (`ADMIT_TIMEOUT`) and hands over what the handshake left it, so
/// that running out closes the connection in the open: the peer is told
/// [`CLOSE_CREDENTIALS`] and the caller logs the refusal. A deadline of the
/// caller's, firing over both phases, drops it with code 0 and no word
/// instead. A caller with a whole budget to spare passes [`CRED_TIMEOUT`].
pub async fn admit(
    conn: &quinn::Connection,
    net: &Network,
    revoked: &BTreeSet<NodeId>,
    budget: Duration,
) -> Result<Admitted> {
    let budget = budget.min(CRED_TIMEOUT);
    // `tokio::time::timeout` polls the future before its timer, so a budget
    // already spent would still let credentials that arrived in the same poll
    // be admitted. Spent is spent: refuse the way the exchange would, rather
    // than granting on a technicality the peer cannot tell about.
    if budget.is_zero() {
        conn.close(CLOSE_CREDENTIALS.into(), b"credentials");
        return Err(anyhow::Error::new(CredTimeout)
            .context("the admission budget ran out before the credentials"));
    }
    let exchange = async {
        let client = peer_public(conn)?;
        let (mut tx, mut rx) = conn.accept_bi().await?;
        let (chain, their_digest) = read_credentials(&mut rx).await?;
        let a = check(net, &client, &chain, their_digest, revoked)
            .context("the client's credentials")?;
        tx.write_all(&encode_credentials(&net.chain, digest(revoked)))
            .await?;
        tx.finish()?;
        anyhow::Ok(a)
    };
    let r = tokio::time::timeout(budget, exchange)
        .await
        .unwrap_or_else(|_| {
            Err(anyhow::Error::new(CredTimeout)
                .context(format!("no credentials within {budget:?}")))
        });
    if r.is_err() {
        conn.close(CLOSE_CREDENTIALS.into(), b"credentials");
    }
    r
}

/// The network revocation digest of a node holding the records of the
/// node ids in `revoked`.
fn digest(revoked: &BTreeSet<NodeId>) -> [u8; 4] {
    mesh_core::net_revocation_digest(revoked)
}

/// Check the other side's `chain` for the key `subject` it proved in TLS
/// (spec/enroll.md §2, rule 5 against `revoked`), and say what it proved.
fn check(
    net: &Network,
    subject: &[u8; 32],
    chain: &[Credential],
    digest: [u8; 4],
    revoked: &BTreeSet<NodeId>,
) -> Result<Admitted> {
    let crypto = crate::crypto::Ed25519;
    net.admits(&crypto, subject, chain, &|n| revoked.contains(&n))?;
    let may_add = (chain.is_empty() && *subject == net.origination)
        || matches!(chain, [c] if c.flags & cred::MAY_ADD != 0);
    Ok(Admitted {
        chain: cred::chain_ids(&crypto, subject, chain),
        digest,
        may_add,
    })
}

/// The credentials one side sends (spec/net.md, Connection): a count (1
/// byte), the chain (134 bytes each, its own first), then the network
/// revocation digest (4 bytes).
pub fn encode_credentials(chain: &[Credential], digest: [u8; 4]) -> Vec<u8> {
    let mut b = vec![u8::try_from(chain.len()).expect("a chain is at most 2")];
    b.extend_from_slice(&cred::encode_chain(chain));
    b.extend_from_slice(&digest);
    b
}

/// Read the other side's credentials: exactly as many bytes as the count
/// says, so neither side depends on the other finishing the stream. A
/// count above the longest chain is refused before anything more is read.
async fn read_credentials(rx: &mut quinn::RecvStream) -> Result<(Vec<Credential>, [u8; 4])> {
    let mut count = [0u8; 1];
    rx.read_exact(&mut count).await?;
    let n = usize::from(count[0]);
    ensure!(
        n <= MAX_CHAIN,
        "a chain of {n} credentials (at most {MAX_CHAIN})"
    );
    let mut rest = vec![0u8; n * CRED_LEN + 4];
    rx.read_exact(&mut rest).await?;
    let chain = cred::decode_chain(&rest[..n * CRED_LEN])?;
    let digest = rest[n * CRED_LEN..].try_into().expect("4 bytes");
    Ok((chain, digest))
}

/// The authenticated node id of the other end (from its certificate).
pub fn peer_id(conn: &quinn::Connection) -> Result<NodeIdBytes> {
    Ok(identity::node_id_of(&peer_public(conn)?))
}

/// The other end's public key, from the certificate its handshake proved.
pub fn peer_public(conn: &quinn::Connection) -> Result<[u8; 32]> {
    let any = conn
        .peer_identity()
        .ok_or_else(|| anyhow!("peer presented no certificate"))?;
    let certs = any
        .downcast::<Vec<CertificateDer<'static>>>()
        .map_err(|_| anyhow!("unexpected peer identity type"))?;
    let cert = certs
        .first()
        .ok_or_else(|| anyhow!("empty certificate chain"))?;
    tls::public_key(cert)
}

/// Send one message and wait for the receiver's verdict.
pub async fn send(conn: &quinn::Connection, req: &HopRequest) -> Result<HopReply> {
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(&req.encode()).await?;
    tx.finish()?;
    let bytes = tokio::time::timeout(REPLY_TIMEOUT, rx.read_to_end(crate::hop::MAX_REPLY))
        .await
        .map_err(|_| anyhow!("no hop reply within {REPLY_TIMEOUT:?}"))??;
    let reply = HopReply::decode(&bytes)?;
    anyhow::ensure!(reply.msg_id() == req.msg_id, "reply for another message");
    Ok(reply)
}

/// Read one incoming hop request from a stream.
pub async fn read_request(rx: &mut quinn::RecvStream) -> Result<crate::hop::Incoming> {
    let bytes = rx.read_to_end(crate::hop::MAX_REQUEST).await?;
    HopRequest::decode(&bytes)
}

/// Answer a hop request (only after the message is durably committed, if
/// `Accepted`).
pub async fn reply(mut tx: quinn::SendStream, rep: &HopReply) -> Result<()> {
    tx.write_all(&rep.encode()).await?;
    tx.finish()?;
    // Wait until the peer has the reply (or the stream is gone).
    let _ = tx.stopped().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dial_failure_classifies_refusals_vs_unreachable() {
        let admission = anyhow::Error::new(AdmissionFailure(anyhow!("bad creds")))
            .context("linking to 127.0.0.1:4433");
        assert_eq!(dial_failure(&admission), DialFailure::Refused);

        let app_closed = anyhow::Error::new(AdmissionFailure(anyhow::Error::new(
            quinn::ConnectionError::ApplicationClosed(quinn::ApplicationClose {
                error_code: CLOSE_BOTH_SIDES.into(),
                reason: b"both sides".as_slice().into(),
            }),
        )))
        .context("linking to 127.0.0.1:4433");
        assert!(refused_as_both_sides(&app_closed));
        assert_eq!(dial_failure(&app_closed), DialFailure::Refused);

        let tls_bad_cert = anyhow::Error::new(quinn::ConnectionError::TransportError(
            quinn::TransportErrorCode::crypto(0x2e).into(),
        ))
        .context("connecting to 127.0.0.1:4433");
        assert_eq!(dial_failure(&tls_bad_cert), DialFailure::Refused);

        let timed_out = anyhow::Error::new(quinn::ConnectionError::TimedOut)
            .context("connecting to 127.0.0.1:4433");
        assert_eq!(dial_failure(&timed_out), DialFailure::Unreachable);

        let dns_err = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "failed to lookup address",
        ))
        .context("looking up nowhere.invalid:7");
        assert_eq!(dial_failure(&dns_err), DialFailure::Unreachable);
    }

    #[test]
    fn credential_timeout_survives_context() {
        // The accept task words its log line from this downcast, so it has to
        // find the marker under the `.context(..)` that names the budget.
        let e = anyhow::Error::new(CredTimeout).context("no credentials within 5s");
        assert!(e.downcast_ref::<CredTimeout>().is_some(), "{e:#}");
        assert!(
            format!("{e:#}").contains("no credentials within 5s"),
            "{e:#}"
        );
    }
}
