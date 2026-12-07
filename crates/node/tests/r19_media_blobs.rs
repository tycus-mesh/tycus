//! R19: mailbox media blobs over `msg-blob/1` on the main QUIC port
//! (spec/media.md §2, §4, §5).
//!
//! Verifies:
//! - ALPN rejection on a node without `mailbox_blobs`;
//! - `msg-blob/1` served on the same UDP port as `msg-node/1`, isolated from
//!   mesh link state and "configured on both sides" refusal;
//! - end-to-end chunked AEAD encrypt -> Put -> Get -> resumable Get -> decrypt;
//! - per-group capability auth, member revocation refusal, and mailbox
//!   revocation deleting `<data>/blobs/<tag_hex>`;
//! - startup refusal when `mailbox_blobs` is removed while stored blobs exist,
//!   and persistence across restart when restored.

mod common;

use std::collections::BTreeSet;
use std::process::Command;
use std::time::{Duration, Instant};

use common::{Cluster, listen_of, status};
use identity::{NodeKey, tls};
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, NodeId};
use node::blob::{
    BlobClientError, BlobErrorCode, CHUNK_CIPHER_LEN, decrypt_bytes, encrypt_bytes, generate_key,
    get_bytes, put_bytes,
};

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn rows(c: &Cluster, name: &str, table: &str) -> u64 {
    c.client(name)
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get(table)
        .copied()
        .unwrap_or(0)
}

fn join_payload(tag: GroupTag, roots: &[NodeId], cap: &Capability) -> Vec<u8> {
    let mut p = vec![0x10];
    p.extend_from_slice(&tag.0);
    p.push(roots.len() as u8);
    for r in roots {
        p.extend_from_slice(&r.0);
    }
    p.extend_from_slice(&cap.encode());
    p
}

struct BlobPeer {
    key: NodeKey,
    id: NodeId,
    tls: tls::Identity,
    net: mesh_core::cred::Network,
    rt: tokio::runtime::Runtime,
    ep: quinn::Endpoint,
}

impl BlobPeer {
    fn new(c: &Cluster, name: &str) -> Self {
        let key = NodeKey::load_or_create(&c.nodes[c.idx(name)].dir.join("node.key")).unwrap();
        let id = NodeId(key.node_id());
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        let tls = tls::Identity::new(&key).unwrap();
        let ep = rt
            .block_on(async { node::quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()) })
            .unwrap();
        Self {
            net: c.network(name),
            key,
            id,
            tls,
            rt,
            ep,
        }
    }

    fn connect(&self, c: &Cluster, target: &str) -> anyhow::Result<quinn::Connection> {
        let addr = listen_of(c, target);
        let peer_id = c.nodes[c.idx(target)].id.0;
        let (conn, _) = self.rt.block_on(node::quic::connect_blob(
            &self.ep,
            &self.tls,
            addr,
            peer_id,
            &self.net,
            &BTreeSet::new(),
        ))?;
        Ok(conn)
    }
}

#[test]
fn mailbox_blobs_end_to_end_revocation_isolation_and_restart() {
    // Edge `(a, b)` puts a `peer a` line on `b` (so `b` dials `a`).
    // Here `mb` dials both `alice` and `bob` (verifying `msg-blob/1` from `bob`
    // does NOT trigger `CLOSE_BOTH_SIDES`), and `carol` has no configured link
    // to `mb` (verifying `msg-blob/1` from `carol` creates no mesh link on `mb`).
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["alice", "mb", "bob", "carol"],
        &[("alice", "mb"), ("bob", "mb")],
        "cachedref",
        "refresh 5\n",
    );
    // Enable mailbox + mailbox_blobs ONLY on mb (not alice).
    let mb_conf = c.nodes[c.idx("mb")].dir.join("node.conf");
    let mut conf_text = std::fs::read_to_string(&mb_conf).unwrap();
    conf_text.push_str("mailbox 67108864\nmailbox_blobs 524288\n");
    conf_text.push_str(&format!(
        "mailbox_allow {}\n",
        node::config::hex(&c.tag().0)
    ));
    std::fs::write(&mb_conf, &conf_text).unwrap();

    c.start("alice");
    c.start("mb");
    wait_until("mb <-> alice link up", || status(&c, "mb").is_up("alice"));
    c.wait_routes(Duration::from_secs(10));

    let bob = BlobPeer::new(&c, "bob");
    let carol = BlobPeer::new(&c, "carol");
    let _ = &bob.key;
    let _ = &carol.key;

    // 1. Node without `mailbox_blobs` (alice) rejects `msg-blob/1` at ALPN.
    assert!(
        bob.connect(&c, "alice").is_err(),
        "alice must reject msg-blob/1 when mailbox_blobs is off"
    );

    // 2. Ask mb to serve the group via `Join`.
    let tag = c.tag();
    let alice = c.nodes[c.idx("alice")].id;
    let mb = c.nodes[c.idx("mb")].id;
    let mut a = c.client("alice");
    a.subscribe(
        tag,
        vec![alice],
        Some(c.cap("alice", Right::Subscribe, 1)),
        vec![mb],
    )
    .unwrap();
    a.grant_publish(c.cap("alice", Right::Publish, 1)).unwrap();
    a.send_to(
        mb,
        join_payload(tag, &[alice], &c.cap("mb", Right::Subscribe, 1)),
        None,
    )
    .unwrap();
    wait_until("mb serving group", || {
        rows(&c, "mb", "mailbox_groups") == 1 && status(&c, "alice").trees == 1
    });

    // 3. Connect from bob (whom mb dials!) and carol (unlinked peer):
    // neither triggers CLOSE_BOTH_SIDES nor creates a mesh link on mb.
    let mb_links_before = status(&c, "mb").links_up.len();
    let bob_conn = bob.connect(&c, "mb").expect("bob connects over msg-blob/1");
    let carol_conn = carol
        .connect(&c, "mb")
        .expect("carol connects over msg-blob/1");
    assert_eq!(
        status(&c, "mb").links_up.len(),
        mb_links_before,
        "msg-blob/1 connections must not create mesh links"
    );

    // 4. Encrypt a 2-chunk photo (~90 KiB), Put from bob, Get & resume Get from carol.
    let plain: Vec<u8> = (0..90_000usize).map(|i| ((i * 29) & 0xff) as u8).collect();
    let key = generate_key();
    let (ct, meta) = encrypt_bytes(&plain, &key, tag).unwrap();
    let blob_id = meta.blob_id;
    let ciphertext_size = meta.ciphertext_size;
    let bob_pub = c.cap("bob", Right::Publish, 1);
    let carol_sub = c.cap("carol", Right::Subscribe, 1);

    bob.rt
        .block_on(put_bytes(&bob_conn, tag, blob_id, &ct, &bob_pub))
        .unwrap();

    // Carol downloads full blob and decrypts.
    let (total, got) = carol
        .rt
        .block_on(get_bytes(&carol_conn, tag, blob_id, 0, &carol_sub))
        .unwrap();
    assert_eq!(total, ciphertext_size);
    assert_eq!(got, ct);
    assert_eq!(
        decrypt_bytes(
            &got,
            &key,
            tag,
            &blob_id,
            meta.plaintext_size,
            ciphertext_size
        )
        .unwrap(),
        plain
    );

    // Carol resumes from chunk 1 boundary (65,552 bytes).
    let (total2, tail) = carol
        .rt
        .block_on(get_bytes(
            &carol_conn,
            tag,
            blob_id,
            CHUNK_CIPHER_LEN as u32,
            &carol_sub,
        ))
        .unwrap();
    assert_eq!(total2, ciphertext_size);
    assert_eq!(tail, &ct[CHUNK_CIPHER_LEN..]);

    // Verify blob file is stored on disk under `<data>/blobs/<tag_hex>/<blob_id_hex>`.
    let tag_dir = c.nodes[c.idx("mb")]
        .dir
        .join("blobs")
        .join(node::config::hex(&tag.0));
    let blob_file = tag_dir.join(node::config::hex(&blob_id));
    assert!(blob_file.is_file(), "blob file must exist on disk");

    // 5. Startup guard: stopping mb and removing `mailbox_blobs` refuses to start.
    drop(bob_conn);
    drop(carol_conn);
    c.kill("mb");
    let without_blobs = conf_text.replace("mailbox_blobs 524288\n", "");
    std::fs::write(&mb_conf, &without_blobs).unwrap();
    let out = Command::new(common::NODE_BIN)
        .arg("run")
        .arg(&c.nodes[c.idx("mb")].dir)
        .arg(&mb_conf)
        .output()
        .unwrap();
    assert!(
        !out.status.success(),
        "node must refuse to start when mailbox_blobs is omitted while blobs exist"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("mailbox_blobs"),
        "expected mailbox_blobs error, got: {stderr}"
    );

    // Restoring `mailbox_blobs` brings mb back with the persisted blob intact.
    std::fs::write(&mb_conf, &conf_text).unwrap();
    c.start("mb");
    wait_until("mb <-> alice link back up", || {
        status(&c, "mb").is_up("alice")
    });
    c.wait_routes(Duration::from_secs(10));
    let carol_conn = carol.connect(&c, "mb").unwrap();
    let (_, after_restart) = carol
        .rt
        .block_on(get_bytes(&carol_conn, tag, blob_id, 0, &carol_sub))
        .unwrap();
    assert_eq!(after_restart, ct, "blob must persist across restart");

    // 6. Revoking carol's Subscribe capability causes mb to refuse Get with NotAuthorized.
    a.revoke(tag, carol.id, vec![Right::Subscribe], 1).unwrap();
    wait_until("mb applied carol revocation", || {
        status(&c, "mb").metrics.revocations_applied >= 1
    });
    let err = carol
        .rt
        .block_on(get_bytes(&carol_conn, tag, blob_id, 0, &carol_sub))
        .unwrap_err();
    assert!(
        matches!(
            err,
            BlobClientError::Remote(BlobErrorCode::NotAuthorized, _)
        ),
        "expected NotAuthorized after revocation, got: {err}"
    );

    // 7. Revoking mb's Subscribe capability drops the group and deletes its blob dir.
    a.revoke(tag, mb, vec![Right::Subscribe], 1).unwrap();
    wait_until("mb dropped group and blobs", || {
        rows(&c, "mb", "mailbox_groups") == 0 && !tag_dir.exists()
    });
    let bob_conn = bob.connect(&c, "mb").unwrap();
    let bob_sub = c.cap("bob", Right::Subscribe, 1);
    let err = bob
        .rt
        .block_on(get_bytes(&bob_conn, tag, blob_id, 0, &bob_sub))
        .unwrap_err();
    assert!(
        matches!(err, BlobClientError::Remote(BlobErrorCode::NotServed, _)),
        "expected NotServed after mailbox revocation, got: {err}"
    );
}

fn wait_blob_done(
    client: &mut node::app::Client,
    tag: GroupTag,
    blob_id: [u8; 32],
) -> node::app::BlobState {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let st = client.blob_status(tag, blob_id).unwrap();
        match st.state {
            node::app::BlobTransferState::Done => return st,
            node::app::BlobTransferState::Failed => panic!("blob transfer failed: {:?}", st.error),
            node::app::BlobTransferState::Cancelled => {
                panic!("blob transfer unexpectedly cancelled")
            }
            node::app::BlobTransferState::Running | node::app::BlobTransferState::Unknown => {
                assert!(
                    Instant::now() < deadline,
                    "timed out waiting for blob transfer: {st:?}"
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// PR 2 end-to-end test: `app.sock` `BlobPut`/`BlobGet`/`BlobStatus`/`BlobCancel`,
/// chunk-boundary resume, multi-mailbox failover in Welcome order, concurrency
/// cap, immediate refusals, and full `Chat::send_attachment` -> MLS -> `BlobGet`
/// -> AEAD decrypt flow (spec/media.md §3, §6).
#[test]
fn app_blob_rpcs_put_get_resume_failover_cancel_and_chat_attachment() {
    use std::path::Path;

    use node::app::BlobTransferState;
    use node::chat::{AttachmentDescriptor, Chat, MediaKind};

    // Edge `(a, b)` puts a `peer a` line on `b` (so `b` dials `a`).
    // Both `alice` and `bob` dial both `mb1` and `mb2`, and `alice` dials `bob`.
    let mut c = Cluster::new_with(
        common::NODE_BIN,
        &["mb1", "mb2", "alice", "bob"],
        &[
            ("mb1", "alice"),
            ("mb2", "alice"),
            ("mb1", "bob"),
            ("mb2", "bob"),
            ("bob", "alice"),
        ],
        "cachedref",
        "refresh 5\n",
    );
    for mb in ["mb1", "mb2"] {
        let conf = c.nodes[c.idx(mb)].dir.join("node.conf");
        let mut text = std::fs::read_to_string(&conf).unwrap();
        text.push_str("mailbox 67108864\nmailbox_blobs 524288\n");
        std::fs::write(&conf, &text).unwrap();
    }
    for name in ["mb1", "mb2", "alice", "bob"] {
        c.start(name);
    }
    wait_until("all links up", || {
        status(&c, "alice").is_up("mb1")
            && status(&c, "alice").is_up("mb2")
            && status(&c, "alice").is_up("bob")
            && status(&c, "bob").is_up("mb1")
            && status(&c, "bob").is_up("mb2")
    });
    c.wait_routes(Duration::from_secs(10));

    let tmp = tempfile::tempdir().unwrap();
    let alice_key = NodeKey::load_or_create(&c.nodes[c.idx("alice")].dir.join("node.key")).unwrap();
    let bob_key = NodeKey::load_or_create(&c.nodes[c.idx("bob")].dir.join("node.key")).unwrap();
    let mut alice_chat = Chat::open(&c.nodes[c.idx("alice")].dir, alice_key).unwrap();
    let mut bob_chat = Chat::open(&c.nodes[c.idx("bob")].dir, bob_key).unwrap();
    let mut a = c.client("alice");
    let mut b = c.client("bob");

    let mb1_id = c.nodes[c.idx("mb1")].id;
    let mb2_id = c.nodes[c.idx("mb2")].id;

    // 1. Immediate refusals and Unknown status.
    let bogus_tag = GroupTag([0xEE; 16]);
    let bogus_blob = [0xAA; 32];
    let missing = Path::new("/nonexistent");
    assert_eq!(
        a.blob_status(bogus_tag, bogus_blob).unwrap().state,
        BlobTransferState::Unknown
    );
    assert!(
        a.blob_put(bogus_tag, bogus_blob, missing).is_err(),
        "unsubscribed group must be refused immediately"
    );
    assert!(
        a.blob_get(bogus_tag, bogus_blob, missing).is_err(),
        "unsubscribed group must be refused immediately"
    );
    let no_mb_tag = alice_chat.create("no-mb", vec![], &mut a).unwrap();
    assert!(
        a.blob_put(no_mb_tag, bogus_blob, missing).is_err(),
        "mailbox-less group must refuse BlobPut immediately"
    );

    // 2. Create a chat group listing `[mb1, mb2]` in Welcome order; Bob joins.
    let tag = alice_chat
        .create("photos", vec![mb1_id, mb2_id], &mut a)
        .unwrap();
    for mb in ["mb1", "mb2"] {
        c.kill(mb);
        c.configure(
            mb,
            &format!("mailbox_allow {}\n", node::config::hex(&tag.0)),
        );
        c.start(mb);
    }
    c.wait_links(Duration::from_secs(15));
    let offer = alice_chat.offer(tag, 600).unwrap();
    bob_chat.accept(&offer, &mut b).unwrap();
    wait_until("bob joined and both mailboxes serve group", || {
        alice_chat.sync(&mut a).unwrap();
        bob_chat.sync(&mut b).unwrap();
        let joined = bob_chat
            .status()
            .unwrap()
            .iter()
            .any(|s| s.tag == tag && s.roster.len() == 2);
        joined && rows(&c, "mb1", "mailbox_groups") == 1 && rows(&c, "mb2", "mailbox_groups") == 1
    });

    // 3. Encrypt a 2-chunk photo (~90 KiB), upload via `BlobPut`, verify 1x upload on mb1 only.
    let plain1: Vec<u8> = (0..90_000usize)
        .map(|i| ((i * 31 + 7) & 0xff) as u8)
        .collect();
    let enc1_path = tmp.path().join("photo1.enc");
    let key1 = generate_key();
    let (ct1, meta1) = encrypt_bytes(&plain1, &key1, tag).unwrap();
    std::fs::write(&enc1_path, &ct1).unwrap();

    a.blob_put(tag, meta1.blob_id, &enc1_path).unwrap();
    // Idempotent repeat of the same upload is accepted.
    a.blob_put(tag, meta1.blob_id, &enc1_path).unwrap();
    let put_st = wait_blob_done(&mut a, tag, meta1.blob_id);
    assert_eq!(put_st.bytes_done, meta1.ciphertext_size);
    assert_eq!(put_st.bytes_total, meta1.ciphertext_size);

    let mb1_blob1 = c.nodes[c.idx("mb1")]
        .dir
        .join("blobs")
        .join(node::config::hex(&tag.0))
        .join(node::config::hex(&meta1.blob_id));
    let mb2_blob1 = c.nodes[c.idx("mb2")]
        .dir
        .join("blobs")
        .join(node::config::hex(&tag.0))
        .join(node::config::hex(&meta1.blob_id));
    assert!(
        mb1_blob1.is_file(),
        "blob1 must be on mb1 (first in Welcome order)"
    );
    assert!(!mb2_blob1.exists(), "1x upload must stop after mb1 accepts");

    // 4. Alice publishes `Plain::Attachment`; Bob receives it, fetches via `BlobGet`, decrypts.
    let desc1 = AttachmentDescriptor {
        media_kind: MediaKind::Photo,
        mime: "image/webp".into(),
        blob_id: meta1.blob_id,
        key: key1,
        plaintext_size: meta1.plaintext_size,
        ciphertext_size: meta1.ciphertext_size,
        width: 1600,
        height: 1200,
        duration_ms: 0,
        preview: vec![0x55; 26],
        caption: "first photo".into(),
    };
    let msg_id1 = alice_chat.send_attachment(tag, &desc1, &mut a).unwrap();
    wait_until("bob received attachment descriptor", || {
        bob_chat.sync(&mut b).unwrap();
        bob_chat
            .history(tag)
            .unwrap()
            .iter()
            .any(|l| l.id == msg_id1)
    });
    let received = bob_chat
        .history(tag)
        .unwrap()
        .into_iter()
        .find(|l| l.id == msg_id1)
        .unwrap();
    assert_eq!(received.text, "first photo");
    assert_eq!(received.attachment, Some(desc1.clone()));

    let bob_enc1 = tmp.path().join("bob_photo1.enc");
    b.blob_get(tag, desc1.blob_id, &bob_enc1).unwrap();
    let get_st = wait_blob_done(&mut b, tag, desc1.blob_id);
    assert_eq!(get_st.bytes_done, meta1.ciphertext_size);
    assert_eq!(get_st.bytes_total, meta1.ciphertext_size);
    let got1 = decrypt_bytes(
        &std::fs::read(&bob_enc1).unwrap(),
        &desc1.key,
        tag,
        &desc1.blob_id,
        desc1.plaintext_size,
        desc1.ciphertext_size,
    )
    .unwrap();
    assert_eq!(got1, plain1);

    // 5. Resumable `BlobGet`: seed 1 full chunk + 123 ragged bytes; node resumes at 65,552.
    let bob_resume_enc = tmp.path().join("bob_resume.enc");
    let mut partial = ct1[..CHUNK_CIPHER_LEN].to_vec();
    partial.extend_from_slice(&[0xFF; 123]); // ragged tail overwritten from chunk 1
    std::fs::write(&bob_resume_enc, &partial).unwrap();
    b.blob_get(tag, desc1.blob_id, &bob_resume_enc).unwrap();
    let res_st = wait_blob_done(&mut b, tag, desc1.blob_id);
    assert_eq!(res_st.bytes_done, meta1.ciphertext_size);
    let got_resumed = decrypt_bytes(
        &std::fs::read(&bob_resume_enc).unwrap(),
        &desc1.key,
        tag,
        &desc1.blob_id,
        desc1.plaintext_size,
        desc1.ciphertext_size,
    )
    .unwrap();
    assert_eq!(got_resumed, plain1);

    // 6. Multi-mailbox failover: kill mb1 -> Alice uploads blob2 to mb2; restart mb1
    //    (which lacks blob2) -> Bob probes mb1 (NotFound), fails over to mb2, succeeds.
    c.kill("mb1");
    let plain2: Vec<u8> = (0..20_000usize)
        .map(|i| ((i * 13 + 3) & 0xff) as u8)
        .collect();
    let enc2_path = tmp.path().join("photo2.enc");
    let key2 = generate_key();
    let (ct2, meta2) = encrypt_bytes(&plain2, &key2, tag).unwrap();
    std::fs::write(&enc2_path, &ct2).unwrap();
    a.blob_put(tag, meta2.blob_id, &enc2_path).unwrap();
    wait_blob_done(&mut a, tag, meta2.blob_id);
    let mb2_blob2 = c.nodes[c.idx("mb2")]
        .dir
        .join("blobs")
        .join(node::config::hex(&tag.0))
        .join(node::config::hex(&meta2.blob_id));
    assert!(mb2_blob2.is_file(), "failover upload must land on mb2");

    c.start("mb1");
    wait_until("mb1 back up", || status(&c, "bob").is_up("mb1"));
    let bob_enc2 = tmp.path().join("bob_photo2.enc");
    b.blob_get(tag, meta2.blob_id, &bob_enc2).unwrap();
    wait_blob_done(&mut b, tag, meta2.blob_id);
    let got2 = decrypt_bytes(
        &std::fs::read(&bob_enc2).unwrap(),
        &key2,
        tag,
        &meta2.blob_id,
        meta2.plaintext_size,
        meta2.ciphertext_size,
    )
    .unwrap();
    assert_eq!(got2, plain2);

    // 7. Concurrency cap (4 per app) and `BlobCancel`.
    // Kill both mailboxes so QUIC handshakes stay in-flight long enough to fill all 4 slots.
    c.kill("mb1");
    c.kill("mb2");
    let mut ids = Vec::new();
    for i in 0..4u8 {
        let id = [0xC0 + i; 32];
        let p = tmp.path().join(format!("slot_{i}.enc"));
        b.blob_get(tag, id, &p).unwrap();
        ids.push(id);
    }
    let fifth = [0xCF; 32];
    let p5 = tmp.path().join("slot_5.enc");
    let err = b.blob_get(tag, fifth, &p5).unwrap_err();
    assert!(
        format!("{err:#}").contains("too many concurrent blob transfers"),
        "expected concurrency cap error, got: {err:#}"
    );

    // Cancel slot 0 -> state becomes Cancelled and frees a slot for `fifth`.
    b.blob_cancel(tag, ids[0]).unwrap();
    assert_eq!(
        b.blob_status(tag, ids[0]).unwrap().state,
        BlobTransferState::Cancelled
    );
    b.blob_get(tag, fifth, &p5).unwrap();
    for id in ids.into_iter().skip(1).chain([fifth]) {
        b.blob_cancel(tag, id).unwrap();
    }
}
