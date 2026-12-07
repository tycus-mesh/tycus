//! OpenMLS implementation of [`bench_core::MlsMember`].

use bench_core::{
    CommitOut, GroupCfg, MlsBackend, MlsMember, Processed, Result, Suite, anyhow, bail,
};
use openmls::prelude::tls_codec::{Deserialize as _, Serialize as _};
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use openmls_traits::storage::StorageProvider as _;

fn ciphersuite(suite: Suite) -> Ciphersuite {
    match suite {
        Suite::Classic => Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519,
        Suite::HybridPq => Ciphersuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519,
    }
}

pub struct OpenMls;

impl MlsBackend for OpenMls {
    type Member = Member;
    const NAME: &'static str = "openmls";

    fn supports(_suite: Suite) -> bool {
        true
    }

    fn new_member(name: &str, cfg: &GroupCfg) -> Result<Member> {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(ciphersuite(cfg.suite).signature_algorithm())?;
        signer.store(provider.storage())?;
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Ok(Member {
            name: name.to_owned(),
            cfg: cfg.clone(),
            provider,
            signer,
            credential,
            group: None,
        })
    }
}

pub struct Member {
    name: String,
    cfg: GroupCfg,
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl Member {
    fn group(&self) -> Result<&MlsGroup> {
        self.group
            .as_ref()
            .ok_or_else(|| anyhow!("{} is not in a group", self.name))
    }

    fn wire_format_policy(&self) -> WireFormatPolicy {
        if self.cfg.encrypt_handshake {
            PURE_CIPHERTEXT_WIRE_FORMAT_POLICY
        } else {
            MIXED_PLAINTEXT_WIRE_FORMAT_POLICY
        }
    }

    /// Advertise only the suite in use. By default OpenMLS lists every
    /// compiled-in suite (2 bytes each) in every leaf node and KeyPackage.
    fn capabilities(&self) -> Capabilities {
        Capabilities::new(None, Some(&[ciphersuite(self.cfg.suite)]), None, None, None)
    }

    fn join_config(&self) -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .max_past_epochs(self.cfg.max_past_epochs)
            .use_ratchet_tree_extension(self.cfg.ratchet_tree_in_welcome)
            .wire_format_policy(self.wire_format_policy())
            .build()
    }

    fn commit_out(
        &self,
        commit: MlsMessageOut,
        welcome: Option<MlsMessageOut>,
    ) -> Result<CommitOut> {
        Ok(CommitOut {
            commit: commit.to_bytes()?,
            welcome: welcome.map(|w| w.to_bytes()).transpose()?,
        })
    }

    /// Delete the group and its HPKE keys from storage. `extra` names an
    /// additional (epoch, own leaf) whose encryption keys `delete` does not
    /// cover (the epoch before a self-removal).
    fn drop_group(&mut self, extra: Option<(GroupEpoch, u32)>) -> Result<()> {
        let Some(mut group) = self.group.take() else {
            return Ok(());
        };
        let storage = self.provider.storage();
        let gid = group.group_id().clone();
        if group.is_active() {
            let (epoch, leaf) = (group.epoch(), group.own_leaf_index().u32());
            storage.delete_encryption_epoch_key_pairs(&gid, &epoch, leaf)?;
        }
        group.delete(storage)?;
        if let Some((epoch, leaf)) = extra {
            storage.delete_encryption_epoch_key_pairs(&gid, &epoch, leaf)?;
        }
        Ok(())
    }

    fn identity(credential: &Credential) -> Result<String> {
        let basic = BasicCredential::try_from(credential.clone())?;
        Ok(String::from_utf8_lossy(basic.identity()).into_owned())
    }
}

impl MlsMember for Member {
    fn name(&self) -> &str {
        &self.name
    }

    fn key_package(&mut self) -> Result<Vec<u8>> {
        let bundle = KeyPackage::builder()
            .leaf_node_capabilities(self.capabilities())
            .build(
                ciphersuite(self.cfg.suite),
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )?;
        Ok(MlsMessageOut::from(bundle.key_package().clone()).to_bytes()?)
    }

    fn create_group(&mut self, group_id: &[u8]) -> Result<()> {
        if self.group.is_some() {
            bail!("{} already in a group", self.name);
        }
        let group = MlsGroup::builder()
            .with_group_id(GroupId::from_slice(group_id))
            .ciphersuite(ciphersuite(self.cfg.suite))
            .max_past_epochs(self.cfg.max_past_epochs)
            .use_ratchet_tree_extension(self.cfg.ratchet_tree_in_welcome)
            .with_wire_format_policy(self.wire_format_policy())
            .with_capabilities(self.capabilities())
            .build(&self.provider, &self.signer, self.credential.clone())?;
        self.group = Some(group);
        Ok(())
    }

    fn add(&mut self, key_packages: &[Vec<u8>]) -> Result<CommitOut> {
        let kps = key_packages
            .iter()
            .map(
                |bytes| match MlsMessageIn::tls_deserialize_exact(bytes.as_slice())?.extract() {
                    MlsMessageBodyIn::KeyPackage(kp) => {
                        Ok(kp.validate(self.provider.crypto(), ProtocolVersion::Mls10)?)
                    }
                    _ => bail!("not a key package"),
                },
            )
            .collect::<Result<Vec<_>>>()?;
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        // Add-only commits don't need an UpdatePath (RFC 9420 §12.4); this
        // matches mls-rs's default. The cost of a path is measured by
        // `self_update`.
        let (commit, welcome, _gi) = group.add_members_without_update(provider, signer, &kps)?;
        self.commit_out(commit, Some(welcome))
    }

    fn remove(&mut self, names: &[&str]) -> Result<CommitOut> {
        let group = self.group()?;
        let mut leaves = Vec::new();
        for name in names {
            let m = group
                .members()
                .find(|m| Self::identity(&m.credential).is_ok_and(|id| id == *name))
                .ok_or_else(|| anyhow!("{name} is not a member"))?;
            leaves.push(m.index);
        }
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        let (commit, welcome, _gi) = group.remove_members(provider, signer, &leaves)?;
        self.commit_out(commit, welcome)
    }

    fn self_update(&mut self) -> Result<CommitOut> {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        let bundle = group.self_update(provider, signer, LeafNodeParameters::default())?;
        let (commit, welcome, _gi) = bundle.into_messages();
        self.commit_out(commit, welcome)
    }

    fn has_pending(&self) -> bool {
        self.group
            .as_ref()
            .is_some_and(|g| g.pending_commit().is_some())
    }

    fn merge_pending(&mut self) -> Result<()> {
        let provider = &self.provider;
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        group.merge_pending_commit(provider)?;
        Ok(())
    }

    fn discard_pending(&mut self) -> Result<()> {
        let provider = &self.provider;
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        group.clear_pending_commit(provider.storage())?;
        Ok(())
    }

    fn join(&mut self, welcome: &[u8], ratchet_tree: Option<&[u8]>) -> Result<()> {
        if self.group.is_some() {
            bail!("{} already in a group", self.name);
        }
        let welcome = match MlsMessageIn::tls_deserialize_exact(welcome)?.extract() {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => bail!("not a welcome"),
        };
        let tree = ratchet_tree
            .map(RatchetTreeIn::tls_deserialize_exact)
            .transpose()?;
        let group =
            StagedWelcome::new_from_welcome(&self.provider, &self.join_config(), welcome, tree)?
                .into_group(&self.provider)?;
        self.group = Some(group);
        Ok(())
    }

    fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        Ok(group
            .create_message(provider, signer, plaintext)?
            .to_bytes()?)
    }

    fn process(&mut self, msg: &[u8]) -> Result<Processed> {
        let protocol = MlsMessageIn::tls_deserialize_exact(msg)?.try_into_protocol_message()?;
        let provider = &self.provider;
        let group = self
            .group
            .as_mut()
            .ok_or_else(|| anyhow!("not in a group"))?;
        let processed = group.process_message(provider, protocol)?;
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(m) => {
                Ok(Processed::Application(m.into_bytes()))
            }
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                // If this commit removes us, the merge advances the epoch
                // without touching our current HPKE keys, and `delete` only
                // clears the new epoch's. Remember the old one to clean it up.
                let prev = staged
                    .self_removed()
                    .then(|| (group.epoch(), group.own_leaf_index().u32()));
                group.merge_staged_commit(provider, *staged)?;
                if !group.is_active() {
                    // We were removed by this commit. Drop the stored state so
                    // a later Welcome to the same group id can be joined.
                    self.drop_group(prev)?;
                    return Ok(Processed::CommitMerged { epoch: u64::MAX });
                }
                Ok(Processed::CommitMerged {
                    epoch: group.epoch().as_u64(),
                })
            }
            other => bail!("unexpected message content: {other:?}"),
        }
    }

    fn in_group(&self) -> bool {
        self.group.is_some()
    }

    fn epoch(&self) -> u64 {
        self.group.as_ref().map_or(0, |g| g.epoch().as_u64())
    }

    fn epoch_authenticator(&self) -> Vec<u8> {
        self.group
            .as_ref()
            .map(|g| g.epoch_authenticator().as_slice().to_vec())
            .unwrap_or_default()
    }

    fn roster(&self) -> Vec<String> {
        let Some(g) = &self.group else {
            return Vec::new();
        };
        let mut r: Vec<String> = g
            .members()
            .filter_map(|m| Self::identity(&m.credential).ok())
            .collect();
        r.sort();
        r
    }

    fn export_tree(&self) -> Result<Vec<u8>> {
        Ok(self
            .group()?
            .export_ratchet_tree()
            .tls_serialize_detached()?)
    }

    fn group_info(&self) -> Result<Vec<u8>> {
        Ok(self
            .group()?
            .export_group_info(
                self.provider.crypto(),
                &self.signer,
                self.cfg.ratchet_tree_in_welcome,
            )?
            .to_bytes()?)
    }

    fn join_external(&mut self, group_info: &[u8], ratchet_tree: Option<&[u8]>) -> Result<Vec<u8>> {
        let vgi = match MlsMessageIn::tls_deserialize_exact(group_info)?.extract() {
            MlsMessageBodyIn::GroupInfo(gi) => gi,
            _ => bail!("not a group info"),
        };
        self.drop_group(None)?;
        let mut builder = MlsGroup::external_commit_builder().with_config(self.join_config());
        if let Some(tree) = ratchet_tree {
            builder = builder.with_ratchet_tree(RatchetTreeIn::tls_deserialize_exact(tree)?);
        }
        // The builder removes any existing leaf with our signature key.
        let (mut group, bundle) = builder
            .build_group(&self.provider, vgi, self.credential.clone())?
            .leaf_node_parameters(
                LeafNodeParameters::builder()
                    .with_capabilities(self.capabilities())
                    .build(),
            )
            .load_psks(self.provider.storage())?
            .build(
                self.provider.rand(),
                self.provider.crypto(),
                &self.signer,
                |_| true,
            )?
            .finalize(&self.provider)?;
        if group.pending_commit().is_some() {
            group.merge_pending_commit(&self.provider)?;
        }
        let commit = bundle.into_commit().to_bytes()?;
        self.group = Some(group);
        Ok(commit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_with_prefix(m: &Member, prefix: &[u8]) -> usize {
        m.provider
            .storage()
            .values
            .read()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(prefix))
            .count()
    }

    /// A removed member must not keep HPKE private keys for the group, and
    /// must be able to rejoin the same group id.
    #[test]
    fn removal_deletes_group_keys_and_allows_rejoin() {
        let cfg = GroupCfg::default();
        let mut a = OpenMls::new_member("a", &cfg).unwrap();
        let mut b = OpenMls::new_member("b", &cfg).unwrap();
        a.create_group(b"g0000000").unwrap();
        let kp = b.key_package().unwrap();
        let out = a.add(&[kp]).unwrap();
        a.merge_pending().unwrap();
        b.join(&out.welcome.unwrap(), None).unwrap();
        let up = b.self_update().unwrap();
        b.merge_pending().unwrap();
        a.process(&up.commit).unwrap();

        let rm = a.remove(&["b"]).unwrap();
        a.merge_pending().unwrap();
        assert_eq!(
            b.process(&rm.commit).unwrap(),
            Processed::CommitMerged { epoch: u64::MAX }
        );
        assert!(!b.in_group());
        assert_eq!(
            keys_with_prefix(&b, b"EpochKeyPairs"),
            0,
            "stale HPKE keys left behind"
        );
        assert_eq!(
            keys_with_prefix(&b, b"SignatureKeyPair"),
            1,
            "signature key must survive"
        );

        let kp = b.key_package().unwrap();
        let out = a.add(&[kp]).unwrap();
        a.merge_pending().unwrap();
        b.join(&out.welcome.unwrap(), None).unwrap();
        assert_eq!(a.epoch_authenticator(), b.epoch_authenticator());
    }
}
