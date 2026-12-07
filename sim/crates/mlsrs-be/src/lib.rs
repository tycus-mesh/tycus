//! mls-rs implementation of [`bench_core::MlsMember`].

use bench_core::{
    CommitOut, GroupCfg, MlsBackend, MlsMember, Processed, Result, Suite, anyhow, bail,
};
use mls_rs::client_builder::{
    BaseConfig, PaddingMode, WithCryptoProvider, WithIdentityProvider, WithMlsRules,
};
use mls_rs::external_client::ExternalClient;
use mls_rs::group::{CommitEffect, ExportedTree, ReceivedMessage};
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules, EncryptionOptions};
use mls_rs::storage_provider::in_memory::InMemoryGroupStateStorage;
use mls_rs::{
    CipherSuite, CipherSuiteProvider, Client, CryptoProvider, ExtensionList, Group, MlsMessage,
};
use mls_rs_crypto_rustcrypto::RustCryptoProvider;

const CIPHERSUITE: CipherSuite = CipherSuite::CURVE25519_AES128;

type Config = mls_rs::client_builder::WithGroupStateStorage<
    InMemoryGroupStateStorage,
    WithMlsRules<
        DefaultMlsRules,
        WithIdentityProvider<
            BasicIdentityProvider,
            WithCryptoProvider<RustCryptoProvider, BaseConfig>,
        >,
    >,
>;

pub struct MlsRs;

impl MlsBackend for MlsRs {
    type Member = Member;
    const NAME: &'static str = "mls-rs";
    /// `InMemoryGroupStateStorage` rejects a retention of zero prior epochs.
    const MIN_PAST_EPOCHS: usize = 1;

    /// mls-rs-crypto-rustcrypto 0.23 implements no PQ KEM.
    fn supports(suite: Suite) -> bool {
        suite == Suite::Classic
    }

    fn new_member(name: &str, cfg: &GroupCfg) -> Result<Member> {
        if !Self::supports(cfg.suite) {
            bail!("mls-rs: ciphersuite {} unsupported", cfg.suite.as_str());
        }
        let crypto = RustCryptoProvider::default();
        let cs = crypto
            .cipher_suite_provider(CIPHERSUITE)
            .ok_or_else(|| anyhow!("ciphersuite unsupported"))?;
        let (secret, public) = cs
            .signature_key_generate()
            .map_err(|e| anyhow!("keygen: {e:?}"))?;
        let identity = SigningIdentity::new(
            BasicCredential::new(name.as_bytes().to_vec()).into_credential(),
            public,
        );
        let rules = DefaultMlsRules::new()
            .with_commit_options(
                CommitOptions::new().with_ratchet_tree_extension(cfg.ratchet_tree_in_welcome),
            )
            .with_encryption_options(EncryptionOptions::new(
                cfg.encrypt_handshake,
                PaddingMode::None,
            ));
        if cfg.max_past_epochs < Self::MIN_PAST_EPOCHS {
            bail!(
                "mls-rs cannot keep fewer than {} past epochs",
                Self::MIN_PAST_EPOCHS
            );
        }
        // Retention counts prior epochs and is only enforced when the group is
        // written to storage, so every state change below calls `persist`.
        let storage =
            InMemoryGroupStateStorage::new().with_max_epoch_retention(cfg.max_past_epochs)?;
        let client = Client::builder()
            .crypto_provider(crypto)
            .identity_provider(BasicIdentityProvider)
            .mls_rules(rules)
            .group_state_storage(storage)
            .signing_identity(identity, secret, CIPHERSUITE)
            .build();
        Ok(Member {
            name: name.to_owned(),
            ratchet_tree_in_welcome: cfg.ratchet_tree_in_welcome,
            client,
            group: None,
        })
    }
}

pub struct Member {
    name: String,
    ratchet_tree_in_welcome: bool,
    client: Client<Config>,
    group: Option<Group<Config>>,
}

impl Member {
    fn group(&self) -> Result<&Group<Config>> {
        self.group
            .as_ref()
            .ok_or_else(|| anyhow!("{} is not in a group", self.name))
    }

    fn group_mut(&mut self) -> Result<&mut Group<Config>> {
        self.group
            .as_mut()
            .ok_or_else(|| anyhow!("{} is not in a group", self.name))
    }

    fn persist(&mut self) -> Result<()> {
        self.group_mut()?.write_to_storage()?;
        Ok(())
    }

    fn commit_out(out: mls_rs::group::CommitOutput) -> Result<CommitOut> {
        let welcome = match out.welcome_messages() {
            [] => None,
            [w] => Some(w.to_bytes()?),
            many => bail!("expected one welcome, got {}", many.len()),
        };
        Ok(CommitOut {
            commit: out.commit_message().to_bytes()?,
            welcome,
        })
    }

    fn drop_group(&mut self) {
        if let Some(group) = self.group.take() {
            self.client
                .group_state_storage()
                .delete_group(group.group_id());
        }
    }

    /// Our leaf index in the group `group_info` describes, if a leaf with our
    /// signature key is still there.
    fn own_leaf_in(&self, group_info: &MlsMessage, tree: Option<&[u8]>) -> Result<Option<u32>> {
        let observer = ExternalClient::builder()
            .crypto_provider(RustCryptoProvider::default())
            .identity_provider(BasicIdentityProvider)
            .build();
        let tree = tree.map(ExportedTree::from_bytes).transpose()?;
        let group = observer.observe_group(group_info.clone(), tree, None)?;
        let ours = &self.client.signing_identity()?.0.signature_key;
        Ok(group
            .roster()
            .members()
            .iter()
            .find(|m| &m.signing_identity.signature_key == ours)
            .map(|m| m.index))
    }

    fn identity(identity: &SigningIdentity) -> Option<String> {
        identity
            .credential
            .as_basic()
            .map(|b| String::from_utf8_lossy(&b.identifier).into_owned())
    }
}

impl MlsMember for Member {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_package(&mut self) -> Result<Vec<u8>> {
        Ok(self
            .client
            .generate_key_package_message(ExtensionList::default(), ExtensionList::default(), None)?
            .to_bytes()?)
    }

    fn create_group(&mut self, group_id: &[u8]) -> Result<()> {
        if self.group.is_some() {
            bail!("{} already in a group", self.name);
        }
        let group = self
            .client
            .group_builder()?
            .with_group_id(group_id.to_vec())
            .build()?;
        self.group = Some(group);
        self.persist()
    }

    fn add(&mut self, key_packages: &[Vec<u8>]) -> Result<CommitOut> {
        let group = self.group_mut()?;
        let mut b = group.commit_builder();
        for kp in key_packages {
            b = b.add_member(MlsMessage::from_bytes(kp)?)?;
        }
        Self::commit_out(b.build()?)
    }

    fn remove(&mut self, names: &[&str]) -> Result<CommitOut> {
        let members = self.group()?.roster().members();
        let mut indexes = Vec::new();
        for name in names {
            let m = members
                .iter()
                .find(|m| Self::identity(&m.signing_identity).as_deref() == Some(*name))
                .ok_or_else(|| anyhow!("{name} is not a member"))?;
            indexes.push(m.index);
        }
        let group = self.group_mut()?;
        let mut b = group.commit_builder();
        for i in indexes {
            b = b.remove_member(i)?;
        }
        Self::commit_out(b.build()?)
    }

    fn self_update(&mut self) -> Result<CommitOut> {
        // An empty commit carries no proposals, so mls-rs always includes an
        // UpdatePath (RFC 9420 §12.4: path is required for an empty commit).
        let out = self.group_mut()?.commit(Vec::new())?;
        Self::commit_out(out)
    }

    fn has_pending(&self) -> bool {
        self.group.as_ref().is_some_and(|g| g.has_pending_commit())
    }

    fn merge_pending(&mut self) -> Result<()> {
        self.group_mut()?.apply_pending_commit()?;
        self.persist()
    }

    fn discard_pending(&mut self) -> Result<()> {
        self.group_mut()?.clear_pending_commit();
        Ok(())
    }

    fn join(&mut self, welcome: &[u8], ratchet_tree: Option<&[u8]>) -> Result<()> {
        if self.group.is_some() {
            bail!("{} already in a group", self.name);
        }
        let welcome = MlsMessage::from_bytes(welcome)?;
        let tree = ratchet_tree.map(ExportedTree::from_bytes).transpose()?;
        let (group, _info) = self.client.join_group(tree, &welcome, None)?;
        self.group = Some(group);
        self.persist()
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        Ok(self
            .group_mut()?
            .encrypt_application_message(plaintext, Vec::new())?
            .to_bytes()?)
    }

    fn process(&mut self, msg: &[u8]) -> Result<Processed> {
        let msg = MlsMessage::from_bytes(msg)?;
        let group = self.group_mut()?;
        match group.process_incoming_message(msg)? {
            ReceivedMessage::ApplicationMessage(m) => Ok(Processed::Application(m.data().to_vec())),
            ReceivedMessage::Commit(c) => match c.effect {
                CommitEffect::NewEpoch(_) => {
                    let epoch = group.current_epoch();
                    self.persist()?;
                    Ok(Processed::CommitMerged { epoch })
                }
                CommitEffect::Removed { .. } => {
                    // Drop stored epochs so a later Welcome to the same group
                    // id starts clean (mls-rs requires consecutive epochs).
                    self.drop_group();
                    Ok(Processed::CommitMerged { epoch: u64::MAX })
                }
                CommitEffect::ReInit(_) => bail!("reinit not supported"),
            },
            other => bail!("unexpected message: {other:?}"),
        }
    }

    fn in_group(&self) -> bool {
        self.group.is_some()
    }

    fn epoch(&self) -> u64 {
        self.group.as_ref().map_or(0, |g| g.current_epoch())
    }

    fn epoch_authenticator(&self) -> Vec<u8> {
        self.group
            .as_ref()
            .and_then(|g| g.epoch_authenticator().ok())
            .map(|s| s.to_vec())
            .unwrap_or_default()
    }

    fn roster(&self) -> Vec<String> {
        let Some(g) = &self.group else {
            return Vec::new();
        };
        let mut r: Vec<String> = g
            .roster()
            .members()
            .iter()
            .filter_map(|m| Self::identity(&m.signing_identity))
            .collect();
        r.sort();
        r
    }

    fn export_tree(&self) -> Result<Vec<u8>> {
        Ok(self.group()?.export_tree().to_bytes()?)
    }

    fn group_info(&self) -> Result<Vec<u8>> {
        Ok(self
            .group()?
            .group_info_message_allowing_ext_commit(self.ratchet_tree_in_welcome)?
            .to_bytes()?)
    }

    fn join_external(&mut self, group_info: &[u8], ratchet_tree: Option<&[u8]>) -> Result<Vec<u8>> {
        let gi = MlsMessage::from_bytes(group_info)?;
        let prior = self.own_leaf_in(&gi, ratchet_tree)?;
        self.drop_group();
        let mut b = self.client.external_commit_builder()?;
        if let Some(tree) = ratchet_tree {
            b = b.with_tree_data(ExportedTree::from_bytes(tree)?.into_owned());
        }
        if let Some(leaf) = prior {
            b = b.with_removal(leaf);
        }
        let (group, commit) = b.build(gi)?;
        self.group = Some(group);
        self.persist()?;
        Ok(commit.to_bytes()?)
    }
}
