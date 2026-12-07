//! The hybrid post-quantum TLS 1.3 key exchange `X25519MLKEM768` (RFC 10024),
//! from `ring`'s X25519 and the `ml-kem` crate. rustls has its own only with
//! aws-lc, which the router build can't carry.
//!
//! ML-KEM comes first in both key shares and in the secret:
//! - client share: ML-KEM-768 encapsulation key (1184 bytes), X25519 key (32)
//! - server share: ML-KEM-768 ciphertext (1088 bytes), X25519 key (32)
//! - secret: ML-KEM shared secret (32 bytes), X25519 shared secret (32)

use ml_kem::{
    Ciphertext, Decapsulate as _, DecapsulationKey, Encapsulate as _, EncapsulationKey, Kem as _,
    Key, KeyExport as _, MlKem768,
};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::ffdhe_groups::FfdheGroup;
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroize as _;

const ENCAPSULATION_KEY_LEN: usize = 1184;
const CIPHERTEXT_LEN: usize = 1088;

#[derive(Debug)]
pub(crate) struct X25519MlKem768;

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = X25519.start()?;
        let (ml_kem, encapsulation_key) = MlKem768::generate_keypair();
        let share = [encapsulation_key.to_bytes().as_slice(), x25519.pub_key()].concat();
        Ok(Box::new(Started {
            x25519,
            ml_kem,
            share,
        }))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (ml_kem, x25519) = split(client_share, ENCAPSULATION_KEY_LEN)?;
        let key: Key<EncapsulationKey<MlKem768>> = ml_kem.try_into().map_err(|_| invalid())?;
        // Refuses a key that isn't reduced, as RFC 10024 requires.
        let key = EncapsulationKey::<MlKem768>::new(&key).map_err(|_| invalid())?;
        let x25519 = X25519.start_and_complete(x25519)?;
        let (ciphertext, mut ml_kem_secret) = key.encapsulate();
        let secret = join(&ml_kem_secret, &x25519.secret);
        ml_kem_secret.zeroize();
        Ok(CompletedKeyExchange {
            group: self.name(),
            pub_key: [ciphertext.as_slice(), &x25519.pub_key].concat(),
            secret,
        })
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }

    // The default links rustls's whole table of finite-field groups.
    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

struct Started {
    x25519: Box<dyn ActiveKeyExchange>,
    ml_kem: DecapsulationKey<MlKem768>,
    share: Vec<u8>,
}

impl ActiveKeyExchange for Started {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ml_kem, x25519) = split(server_share, CIPHERTEXT_LEN)?;
        let ciphertext: Ciphertext<MlKem768> = ml_kem.try_into().map_err(|_| invalid())?;
        let x25519_secret = self.x25519.complete(x25519)?;
        let mut ml_kem_secret = self.ml_kem.decapsulate(&ciphertext);
        let secret = join(&ml_kem_secret, &x25519_secret);
        ml_kem_secret.zeroize();
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn ffdhe_group(&self) -> Option<FfdheGroup<'static>> {
        None
    }
}

fn invalid() -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

/// A peer's share as its ML-KEM part and its X25519 key, whose length `X25519`
/// checks.
fn split(share: &[u8], ml_kem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    share.split_at_checked(ml_kem_len).ok_or_else(invalid)
}

fn join(ml_kem: &[u8], x25519: &SharedSecret) -> SharedSecret {
    SharedSecret::from([ml_kem, x25519.secret_bytes()].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The server's side against the two algorithms used directly, so that
    /// swapped halves can't pass by both sides agreeing on them.
    #[test]
    fn ml_kem_comes_first_in_the_shares_and_the_secret() {
        let x25519 = X25519.start().unwrap();
        let (ml_kem, encapsulation_key) = MlKem768::generate_keypair();
        let share = [encapsulation_key.to_bytes().as_slice(), x25519.pub_key()].concat();

        let server = X25519MlKem768.start_and_complete(&share).unwrap();

        assert_eq!(server.pub_key.len(), 1088 + 32);
        let (ciphertext, x25519_key) = server.pub_key.split_at(1088);
        let ml_kem = ml_kem.decapsulate(&ciphertext.try_into().unwrap());
        let x25519 = x25519.complete(x25519_key).unwrap();
        assert_eq!(
            server.secret.secret_bytes(),
            [ml_kem.as_slice(), x25519.secret_bytes()].concat()
        );
    }

    #[test]
    fn both_sides_get_the_same_secret() {
        let client = X25519MlKem768.start().unwrap();
        assert_eq!(client.pub_key().len(), 1184 + 32);
        let server = X25519MlKem768.start_and_complete(client.pub_key()).unwrap();
        let secret = client.complete(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn invalid_shares_are_refused() {
        let good = X25519MlKem768.start().unwrap().pub_key().to_vec();
        for len in [0, 1183, 1184, 1215] {
            assert!(X25519MlKem768.start_and_complete(&good[..len]).is_err());
        }
        assert!(
            X25519MlKem768
                .start_and_complete(&[&good[..], &[0]].concat())
                .is_err()
        );
        // An ML-KEM key with coefficients over the modulus.
        let mut unreduced = good.clone();
        unreduced[..1184].fill(0xff);
        assert!(X25519MlKem768.start_and_complete(&unreduced).is_err());

        let server = X25519MlKem768.start_and_complete(&good).unwrap().pub_key;
        for len in [0, 1087, 1088, 1119] {
            let client = X25519MlKem768.start().unwrap();
            assert!(client.complete(&server[..len]).is_err());
        }
        let client = X25519MlKem768.start().unwrap();
        assert!(client.complete(&[&server[..], &[0]].concat()).is_err());
    }
}
