//! R1: real MLS group traffic across real node processes over QUIC.
//!
//! The group is plain OpenMLS (a dev-dependency, so this also runs without
//! the `chat` feature), with nothing from the simulator workspace.

mod common;

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use common::Cluster;
use mesh_core::msg::Right;
use openmls::prelude::tls_codec::Deserialize as _;
use openmls::prelude::*;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// One MLS member with in-memory storage.
struct Member {
    provider: OpenMlsRustCrypto,
    signer: SignatureKeyPair,
    credential: CredentialWithKey,
    group: Option<MlsGroup>,
}

impl Member {
    fn new(name: &str) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).unwrap();
        signer.store(provider.storage()).unwrap();
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider,
            signer,
            credential,
            group: None,
        }
    }

    fn encrypt(&mut self, pt: &[u8]) -> Vec<u8> {
        let (provider, signer) = (&self.provider, &self.signer);
        let group = self.group.as_mut().expect("in a group");
        group
            .create_message(provider, signer, pt)
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    /// Process `msg`: the plaintext of an application message, or `None`
    /// after merging a commit.
    fn process(&mut self, msg: &[u8]) -> Option<Vec<u8>> {
        let protocol = MlsMessageIn::tls_deserialize_exact(msg)
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        let provider = &self.provider;
        let group = self.group.as_mut().expect("in a group");
        match group
            .process_message(provider, protocol)
            .unwrap()
            .into_content()
        {
            ProcessedMessageContent::ApplicationMessage(m) => Some(m.into_bytes()),
            ProcessedMessageContent::StagedCommitMessage(staged) => {
                group.merge_staged_commit(provider, *staged).unwrap();
                None
            }
            other => panic!("unexpected message content: {other:?}"),
        }
    }
}

/// A group of `names`, created by the first, every other member added one
/// commit at a time (welcome carries the ratchet tree, handshakes encrypted).
fn mls_group(names: &[&str]) -> Vec<Member> {
    let mut ms: Vec<Member> = names.iter().map(|n| Member::new(n)).collect();
    let config = MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let m0 = &ms[0];
    let group = MlsGroup::new_with_group_id(
        &m0.provider,
        &m0.signer,
        &config,
        GroupId::from_slice(b"r1-group"),
        m0.credential.clone(),
    )
    .unwrap();
    ms[0].group = Some(group);
    let join = MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    for i in 1..ms.len() {
        let kp = KeyPackage::builder()
            .build(
                SUITE,
                &ms[i].provider,
                &ms[i].signer,
                ms[i].credential.clone(),
            )
            .unwrap()
            .key_package()
            .clone();
        let (admin, rest) = ms.split_first_mut().unwrap();
        let (provider, signer) = (&admin.provider, &admin.signer);
        let group = admin.group.as_mut().unwrap();
        let (commit, welcome, _gi) = group
            .add_members_without_update(provider, signer, &[kp])
            .unwrap();
        group.merge_pending_commit(provider).unwrap();
        let commit = commit.to_bytes().unwrap();
        for m in &mut rest[..i - 1] {
            assert!(m.process(&commit).is_none(), "a commit");
        }
        let welcome = match MlsMessageIn::tls_deserialize_exact(welcome.to_bytes().unwrap())
            .unwrap()
            .extract()
        {
            MlsMessageBodyIn::Welcome(w) => w,
            _ => panic!("not a welcome"),
        };
        let joiner = &mut rest[i - 1];
        let group = StagedWelcome::new_from_welcome(&joiner.provider, &join, welcome, None)
            .unwrap()
            .into_group(&joiner.provider)
            .unwrap();
        joiner.group = Some(group);
    }
    ms
}

#[test]
fn mls_group_over_real_nodes() {
    let mut c = Cluster::new(
        common::NODE_BIN,
        &["alice", "ra", "rb", "bob", "carol"],
        &[
            ("alice", "ra"),
            ("ra", "rb"),
            ("rb", "bob"),
            ("rb", "carol"),
        ],
        "cachedref",
    );
    c.start_all();
    c.wait_links(Duration::from_secs(20));
    let tag = c.tag();
    let roots = vec![c.nodes[c.idx("ra")].id];
    for m in ["alice", "bob", "carol"] {
        c.client(m)
            .subscribe(
                tag,
                roots.clone(),
                Some(c.cap(m, Right::Subscribe, 1)),
                vec![],
            )
            .unwrap();
    }
    c.client("alice")
        .grant_publish(c.cap("alice", Right::Publish, 1))
        .unwrap();
    std::thread::sleep(Duration::from_secs(2));

    let mut members = mls_group(&["alice", "bob", "carol"]);
    let mut alice = c.client("alice");
    let mut sent = BTreeMap::new();
    for k in 0..10u32 {
        let pt = format!("message {k}").into_bytes();
        let ct = members[0].encrypt(&pt);
        let id = alice.send(tag, ct).unwrap().msg_id;
        sent.insert(id, pt);
    }
    for (mi, name) in [(1, "bob"), (2, "carol")] {
        let mut cl = c.client(name);
        let mut got = BTreeMap::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        while got.len() < sent.len() {
            assert!(
                Instant::now() < deadline,
                "{name}: {}/{}",
                got.len(),
                sent.len()
            );
            let Some(d) = cl.next(Duration::from_secs(5)).unwrap() else {
                continue;
            };
            assert!(sent.contains_key(&d.msg_id), "{name}: unknown message");
            assert!(
                !got.contains_key(&d.msg_id),
                "{name}: duplicate application delivery"
            );
            let Some(pt) = members[mi].process(&d.payload) else {
                panic!("{name}: not an application message");
            };
            got.insert(d.msg_id, pt);
            cl.ack(d.src, d.msg_id).unwrap();
        }
        assert_eq!(got, sent, "{name} decrypted every message");
        assert!(
            cl.next(Duration::from_millis(500)).unwrap().is_none(),
            "nothing extra"
        );
    }
}
