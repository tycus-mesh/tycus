//! OpenMLS provider whose storage is our own SQLite connection, so MLS
//! state changes are part of the app's transactions.

use openmls_rust_crypto::RustCrypto;
use openmls_sqlite_storage::{Codec, SqliteStorageProvider};
use openmls_traits::OpenMlsProvider;
use rusqlite::Connection;

#[derive(Default)]
pub struct JsonCodec;

impl Codec for JsonCodec {
    type Error = serde_json::Error;

    fn to_vec<T: serde::Serialize>(value: &T) -> Result<Vec<u8>, Self::Error> {
        serde_json::to_vec(value)
    }

    fn from_slice<T: serde::de::DeserializeOwned>(slice: &[u8]) -> Result<T, Self::Error> {
        serde_json::from_slice(slice)
    }
}

/// Create OpenMLS's tables (idempotent).
pub fn migrate(conn: &mut Connection) -> anyhow::Result<()> {
    SqliteStorageProvider::<JsonCodec, &mut Connection>::new(conn).run_migrations()?;
    Ok(())
}

/// An OpenMLS provider over a borrowed connection: pass the open
/// transaction (`&*tx`) and every MLS write joins it.
pub struct Provider<'c> {
    crypto: RustCrypto,
    storage: SqliteStorageProvider<JsonCodec, &'c Connection>,
}

impl<'c> Provider<'c> {
    pub fn new(conn: &'c Connection) -> Self {
        Self {
            crypto: RustCrypto::default(),
            storage: SqliteStorageProvider::new(conn),
        }
    }
}

impl<'c> OpenMlsProvider for Provider<'c> {
    type CryptoProvider = RustCrypto;
    type RandProvider = RustCrypto;
    type StorageProvider = SqliteStorageProvider<JsonCodec, &'c Connection>;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }
    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }
    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

#[cfg(test)]
mod tests {
    //! The chat layer's atomicity rests on this: MLS writes made through
    //! the provider must belong to the app's own transaction.

    use super::*;
    use openmls::prelude::*;
    use openmls_basic_credential::SignatureKeyPair;

    const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

    fn open(path: &std::path::Path) -> Connection {
        let mut c = Connection::open(path).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        migrate(&mut c).unwrap();
        c.execute_batch("CREATE TABLE IF NOT EXISTS app (k TEXT PRIMARY KEY, v TEXT)")
            .unwrap();
        c
    }

    fn group_exists(conn: &Connection, gid: &GroupId) -> bool {
        MlsGroup::load(Provider::new(conn).storage(), gid)
            .unwrap()
            .is_some()
    }

    fn app_rows(conn: &Connection) -> i64 {
        conn.query_row("SELECT count(*) FROM app", [], |r| r.get(0))
            .unwrap()
    }

    /// Advance MLS state (store a signer, build a KeyPackage, create a
    /// group) and write an app row, inside `tx`.
    fn step(tx: &rusqlite::Transaction<'_>, gid: &GroupId) {
        let provider = Provider::new(tx);
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let cred = CredentialWithKey {
            credential: BasicCredential::new(b"me".to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        KeyPackage::builder()
            .build(SUITE, &provider, &signer, cred.clone())
            .unwrap();
        MlsGroup::builder()
            .with_group_id(gid.clone())
            .ciphersuite(SUITE)
            .build(&provider, &signer, cred)
            .unwrap();
        tx.execute("INSERT INTO app (k, v) VALUES ('conv', 'x')", [])
            .unwrap();
    }

    #[test]
    fn mls_writes_join_the_app_transaction() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chat.db");
        let gid = GroupId::from_slice(b"conversation");
        {
            let mut conn = open(&path);
            let tx = conn.transaction().unwrap();
            step(&tx, &gid);
            assert!(group_exists(&tx, &gid), "visible inside the transaction");
            tx.rollback().unwrap();
        }
        {
            let conn = open(&path);
            assert!(!group_exists(&conn, &gid), "MLS write rolled back");
            assert_eq!(app_rows(&conn), 0, "app write rolled back");
        }
        {
            let mut conn = open(&path);
            let tx = conn.transaction().unwrap();
            step(&tx, &gid);
            tx.commit().unwrap();
        }
        let conn = open(&path);
        assert!(group_exists(&conn, &gid), "MLS write committed");
        assert_eq!(app_rows(&conn), 1, "app write committed");
    }
}
