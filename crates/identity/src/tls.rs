//! Mutual TLS for QUIC links (spec/net.md, Connection).
//!
//! Both sides present a self-signed Ed25519 certificate generated from the
//! node key. Verification ignores certificate chains and names: the
//! handshake signature is checked against the certificate's public key,
//! which proves the peer holds that key. Server and client each verify the
//! other (the server *requires* a client certificate). Whether the peer
//! belongs to the network is decided afterwards, by its credentials on the
//! first stream (`node::quic`).

use std::sync::Arc;

use anyhow::{Result, anyhow, ensure};
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DistinguishedName, Error as TlsError};

use crate::{NodeIdBytes, NodeKey, node_id_of};

/// ALPN protocol id for node-to-node links.
pub const ALPN: &[u8] = b"msg-node/1";
/// ALPN protocol id for direct QUIC media blob transfers (spec/media.md §4).
pub const BLOB_ALPN: &[u8] = b"msg-blob/1";
/// ALPN protocol id for delegated admin operations (spec/enroll.md §7).
pub const ADMIN_ALPN: &[u8] = b"msg-admin/1";
/// ALPN protocol id for push notification endpoint registration.
pub const PUSH_ALPN: &[u8] = b"msg-push/1";

/// DER prefix of an Ed25519 SubjectPublicKeyInfo (RFC 8410).
const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

/// Self-signed certificate and private key for `key`.
pub fn certificate(key: &NodeKey) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>)> {
    let mut pkcs8 = key.pkcs8_der()?;
    let kp = rcgen::KeyPair::try_from(pkcs8.as_slice())?;
    let name = hex(&key.node_id());
    let cert = rcgen::CertificateParams::new(vec![name])?.self_signed(&kp)?;
    Ok((
        cert.der().clone(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(std::mem::take(&mut *pkcs8))),
    ))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Ed25519 public key carried by a certificate.
pub fn public_key(cert: &CertificateDer<'_>) -> Result<[u8; 32]> {
    let ee =
        webpki::EndEntityCert::try_from(cert).map_err(|e| anyhow!("bad certificate: {e:?}"))?;
    let spki = ee.subject_public_key_info();
    let spki = spki.as_ref();
    ensure!(
        spki.len() == ED25519_SPKI_PREFIX.len() + 32 && spki[..12] == ED25519_SPKI_PREFIX,
        "certificate key is not Ed25519"
    );
    Ok(spki[12..].try_into().expect("32 bytes"))
}

/// `NodeId` of the key in a certificate.
pub fn peer_node_id(cert: &CertificateDer<'_>) -> Result<NodeIdBytes> {
    Ok(node_id_of(&public_key(cert)?))
}

#[cfg(test)]
fn algorithms() -> WebPkiSupportedAlgorithms {
    rustls::crypto::ring::default_provider().signature_verification_algorithms
}

/// What this node presents in every handshake, built once from its key
/// and shared by every configuration made from it: its certificate and
/// private key, and the crypto provider.
pub struct Identity {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

/// `ring` with the post-quantum hybrid as the only key exchange, so no link
/// can be decrypted later by breaking X25519 (spec/net.md, Connection).
fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::CryptoProvider {
        kx_groups: vec![&crate::pq_kx::X25519MlKem768],
        ..rustls::crypto::ring::default_provider()
    }
}

impl Identity {
    pub fn new(key: &NodeKey) -> Result<Self> {
        let (cert, key) = certificate(key)?;
        Ok(Self {
            cert,
            key,
            provider: Arc::new(crypto_provider()),
        })
    }
}

/// ALPN of the enrollment listener (a separate port).
pub const ENROLL_ALPN: &[u8] = b"msg-enroll/1";

#[derive(Debug)]
enum Allowed {
    /// Any well-formed Ed25519 certificate. The handshake signature is
    /// still verified, so the peer proves it holds the key; whether it is
    /// let in is decided afterwards (its credentials on the main port, the
    /// invitation on the enrollment port).
    AnyKey,
    /// Exactly this public key (the enrollment client, which compares the
    /// whole key named in the token, not just its node id).
    Key([u8; 32]),
    /// A key with this node id (a dialer reaching the node it meant to,
    /// which refuses any other before sending its own certificate).
    Id(NodeIdBytes),
}

/// Accepts an Ed25519 certificate (any key, exactly one, or one with a
/// given node id), and always verifies the TLS 1.3 handshake signature
/// against that key.
#[derive(Debug)]
struct Verifier {
    allowed: Allowed,
    algs: WebPkiSupportedAlgorithms,
}

impl Verifier {
    fn check(&self, cert: &CertificateDer<'_>) -> Result<(), TlsError> {
        let key =
            public_key(cert).map_err(|e| TlsError::General(format!("peer certificate: {e}")))?;
        match &self.allowed {
            Allowed::AnyKey => Ok(()),
            Allowed::Key(want) if key == *want => Ok(()),
            Allowed::Id(want) if node_id_of(&key) == *want => Ok(()),
            Allowed::Key(_) | Allowed::Id(_) => Err(TlsError::General(format!(
                "peer {} is not the expected key",
                hex(&node_id_of(&key))
            ))),
        }
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

impl ClientCertVerifier for Verifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }

    fn client_auth_mandatory(&self) -> bool {
        true
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(TlsError::General("TLS 1.2 is not used".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

fn server(id: &Identity, allowed: Allowed, alpns: &[&[u8]]) -> Result<rustls::ServerConfig> {
    let verifier = Arc::new(Verifier {
        allowed,
        algs: id.provider.signature_verification_algorithms,
    });
    let mut cfg = rustls::ServerConfig::builder_with_provider(id.provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![id.cert.clone()], id.key.clone_key())?;
    cfg.alpn_protocols = alpns.iter().map(|a| a.to_vec()).collect();
    Ok(cfg)
}

fn client(id: &Identity, allowed: Allowed, alpn: &[u8]) -> Result<rustls::ClientConfig> {
    let verifier = Arc::new(Verifier {
        allowed,
        algs: id.provider.signature_verification_algorithms,
    });
    let mut cfg = rustls::ClientConfig::builder_with_provider(id.provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(vec![id.cert.clone()], id.key.clone_key())?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    Ok(cfg)
}

/// Main port, server side: any client key, handshake verified. The client
/// is admitted by its credentials afterwards. Advertises `msg-node/1` only.
pub fn server_config(id: &Identity) -> Result<rustls::ServerConfig> {
    server_config_with_alpns(id, false, false, false)
}

/// Main port, server side with mailbox blob support enabled (spec/media.md §4):
/// advertises both `msg-node/1` and `msg-blob/1`.
pub fn server_config_with_blobs(id: &Identity) -> Result<rustls::ServerConfig> {
    server_config_with_alpns(id, true, false, false)
}

/// Main port, server side advertising `msg-node/1` plus optionally
/// `msg-blob/1` (`blobs`), `msg-admin/1` (`admin`), and `msg-push/1` (`push`).
pub fn server_config_with_alpns(
    id: &Identity,
    blobs: bool,
    admin: bool,
    push: bool,
) -> Result<rustls::ServerConfig> {
    let mut alpns: Vec<&[u8]> = vec![ALPN];
    if blobs {
        alpns.push(BLOB_ALPN);
    }
    if admin {
        alpns.push(ADMIN_ALPN);
    }
    if push {
        alpns.push(PUSH_ALPN);
    }
    server(id, Allowed::AnyKey, &alpns)
}

/// Main port, client side: only a server whose key hashes to `expected`
/// (the node this dial means to reach), handshake verified, presenting our
/// own certificate. The server's credentials are checked afterwards. Made
/// for each dial, since the server it accepts is the dial's: cheap, from
/// the [`Identity`] built once.
pub fn client_config(id: &Identity, expected: NodeIdBytes) -> Result<rustls::ClientConfig> {
    client(id, Allowed::Id(expected), ALPN)
}

/// Direct media blob transfer client (`msg-blob/1`, spec/media.md §4):
/// pins the mailbox's expected `NodeId` and presents our own certificate.
pub fn blob_client_config(id: &Identity, expected: NodeIdBytes) -> Result<rustls::ClientConfig> {
    client(id, Allowed::Id(expected), BLOB_ALPN)
}

/// Delegated admin client (`msg-admin/1`, spec/enroll.md §7):
/// pins the issuer's expected `NodeId` and presents our own certificate.
pub fn admin_client_config(id: &Identity, expected: NodeIdBytes) -> Result<rustls::ClientConfig> {
    client(id, Allowed::Id(expected), ADMIN_ALPN)
}

/// Push registration client (`msg-push/1`):
/// pins the home server's expected `NodeId` and presents our own certificate.
pub fn push_client_config(id: &Identity, expected: NodeIdBytes) -> Result<rustls::ClientConfig> {
    client(id, Allowed::Id(expected), PUSH_ALPN)
}

/// Enrollment port, server side: any client key, handshake still verified.
pub fn enroll_server_config(id: &Identity) -> Result<rustls::ServerConfig> {
    server(id, Allowed::AnyKey, &[ENROLL_ALPN])
}

/// Enrollment port, client side: only the issuer's public key from the
/// token (spec/enroll.md §4).
pub fn enroll_client_config(id: &Identity, issuer: [u8; 32]) -> Result<rustls::ClientConfig> {
    client(id, Allowed::Key(issuer), ENROLL_ALPN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_carries_the_node_key() {
        let k = NodeKey::generate();
        let (cert, _) = certificate(&k).unwrap();
        assert_eq!(public_key(&cert).unwrap(), k.public());
        assert_eq!(peer_node_id(&cert).unwrap(), k.node_id());
    }

    #[test]
    fn any_key_accepts_every_ed25519_certificate() {
        let (ca, _) = certificate(&NodeKey::generate()).unwrap();
        let p = Verifier {
            allowed: Allowed::AnyKey,
            algs: algorithms(),
        };
        assert!(p.check(&ca).is_ok());
    }

    #[test]
    fn a_dialer_accepts_only_the_expected_node() {
        let (a, b) = (NodeKey::generate(), NodeKey::generate());
        let (ca, _) = certificate(&a).unwrap();
        let (cb, _) = certificate(&b).unwrap();
        let p = Verifier {
            allowed: Allowed::Id(a.node_id()),
            algs: algorithms(),
        };
        assert!(p.check(&ca).is_ok());
        assert!(p.check(&cb).is_err());
    }

    #[test]
    fn enrollment_client_accepts_only_the_token_key() {
        let a = NodeKey::generate();
        let b = NodeKey::generate();
        let (ca, _) = certificate(&a).unwrap();
        let (cb, _) = certificate(&b).unwrap();
        let p = Verifier {
            allowed: Allowed::Key(a.public()),
            algs: algorithms(),
        };
        assert!(p.check(&ca).is_ok());
        assert!(p.check(&cb).is_err());
    }

    /// The key exchange a handshake from `client` to `server` ends with.
    fn handshake(client: &Identity, server: &Identity) -> Result<rustls::NamedGroup> {
        let server_id = peer_node_id(&server.cert)?;
        let mut client = rustls::ClientConnection::new(
            Arc::new(client_config(client, server_id)?),
            "node".try_into()?,
        )?;
        let mut server = rustls::ServerConnection::new(Arc::new(server_config(server)?))?;
        while client.is_handshaking() || server.is_handshaking() {
            let mut sent = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut sent)?;
            }
            server.read_tls(&mut &sent[..])?;
            server.process_new_packets()?;
            let mut sent = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut sent)?;
            }
            client.read_tls(&mut &sent[..])?;
            client.process_new_packets()?;
        }
        Ok(client.negotiated_key_exchange_group().unwrap().name())
    }

    #[test]
    fn only_the_post_quantum_key_exchange_is_accepted() {
        let identity = || Identity::new(&NodeKey::generate()).unwrap();
        let classical = || Identity {
            provider: Arc::new(rustls::crypto::ring::default_provider()),
            ..identity()
        };
        assert_eq!(
            handshake(&identity(), &identity()).unwrap(),
            rustls::NamedGroup::X25519MLKEM768
        );
        assert!(handshake(&identity(), &classical()).is_err());
        assert!(handshake(&classical(), &identity()).is_err());
        // Two classical peers do connect, so the refusals are about the group.
        assert_eq!(
            handshake(&classical(), &classical()).unwrap(),
            rustls::NamedGroup::X25519
        );
    }
}
