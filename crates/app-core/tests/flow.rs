//! The facade end to end: this process's node joins a network whose
//! origination node (a real `node` process, driven through its CLI) runs a
//! mailbox, accepts the conversation its invitation offers, and exchanges
//! messages with delivery acks; then it creates a conversation of its own,
//! kept by its issuer's mailbox.
//!
//! Needs the `node` binary: `NODE_BIN=<path>` (scripts/test-all.sh,
//! integration, builds and passes it). One test per binary: one node per
//! process.

use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use app_core::ErrorKind;
use node::app::Client;

fn node_bin() -> String {
    std::env::var("NODE_BIN")
        .expect("NODE_BIN must name the node binary (see scripts/test-all.sh, integration)")
}

fn cli(args: &[&str]) -> String {
    cli_with_stdin(args, "")
}

fn cli_with_stdin(args: &[&str], input: &str) -> String {
    let mut child = Command::new(node_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let o = child.wait_with_output().unwrap();
    assert!(
        o.status.success(),
        "node {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

/// Wait up to 30 s for `f`, running `between` on each round.
fn until(what: &str, mut between: impl FnMut(), mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        between();
        std::thread::sleep(Duration::from_millis(100));
    }
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn join_chat_and_create_through_the_facade() {
    let tmp = tempfile::tempdir().unwrap();
    let alice = tmp.path().join("alice");
    let a = alice.to_str().unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let listen = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let enroll = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let alice_id = cli(&[
        "init",
        a,
        "--listen",
        &listen,
        "--enroll",
        &enroll,
        "--name",
        "alice",
        "--origination",
    ]);
    let conf = alice.join("node.conf");
    let mut text = std::fs::read_to_string(&conf).unwrap();
    // Refreshes often: a revoked mailbox learns of it from the refusal of its
    // next join (see r13_mailbox).
    text += "mailbox 67108864\nmailbox_blobs 16777216\nrefresh 5\n";
    std::fs::write(&conf, text).unwrap();
    let start_alice = || {
        let process = Kill(
            Command::new(node_bin())
                .args(["run", a])
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
        Client::wait(&alice.join("app.sock"), "node", Duration::from_secs(20)).unwrap();
        process
    };
    let running_alice = start_alice();
    let room = cli(&["chat", "create", a, "room"]);
    let token = cli(&["invite", a, "--chat", &room]);
    let alice_sync = || {
        cli(&["chat", "sync", a]);
    };

    // This process's node: a phone-shaped node, enrolled by the token.
    let bob = tmp.path().join("bob");
    let e = app_core::me().unwrap_err();
    assert_eq!(app_core::error_kind(&e), ErrorKind::NotStarted, "{e}");
    let me = app_core::start(bob.to_str().unwrap(), "bob").unwrap();
    assert_eq!(
        app_core::start(bob.to_str().unwrap(), "ignored").unwrap(),
        me,
        "start is idempotent"
    );
    assert!(app_core::start(tmp.path().join("x").to_str().unwrap(), "x").is_err());
    let changes = Arc::new(AtomicUsize::new(0));
    let c = changes.clone();
    app_core::on_change(move || {
        c.fetch_add(1, Ordering::Relaxed);
    })
    .unwrap();
    // A mangled invitation says so plainly.
    let bad = app_core::join(&format!("{token}!")).unwrap_err();
    assert!(
        format!("{bad}").starts_with("not a valid invitation"),
        "{bad}"
    );
    assert_eq!(app_core::error_kind(&bad), ErrorKind::InvalidInvitation);
    let e = app_core::create("too soon").unwrap_err();
    assert_eq!(app_core::error_kind(&e), ErrorKind::NotJoined, "{e}");
    app_core::join(&token).unwrap();
    assert_eq!(app_core::status().unwrap().issuer, Some(alice_id.clone()));

    // Alice admits bob (her sync answers his Knock with a Welcome).
    until("bob to be welcomed", alice_sync, || {
        app_core::conversations()
            .unwrap()
            .iter()
            .any(|c| c.id == room && c.members.len() == 2)
    });
    let conv = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == room)
        .unwrap();
    assert!(!conv.is_admin);
    assert_eq!(conv.admin, alice_id);
    assert_eq!(conv.last, None);

    // A message, acked: delivered.
    app_core::send(&room, "hi alice").unwrap();
    until("alice to read it", alice_sync, || {
        cli(&["chat", "history", a, &room]).contains("hi alice")
    });
    until("the ack", alice_sync, || {
        app_core::history(&room)
            .unwrap()
            .iter()
            .any(|m| m.mine && m.text == "hi alice" && m.delivery.as_deref() == Some("delivered"))
    });
    // And one from alice arrives without a call: the chat thread syncs.
    let body = "hi bob\nsecond line\n";
    cli_with_stdin(&["chat", "send", a, &room], body);
    until("alice's message", alice_sync, || {
        app_core::history(&room)
            .unwrap()
            .iter()
            .any(|m| !m.mine && m.text == body && m.from == alice_id)
    });
    // Each message has its time here; the list previews the latest.
    let h = app_core::history(&room).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(
        h.iter().all(|m| (now - 120..=now).contains(&m.at_s)),
        "{h:?}"
    );
    let latest = h.last().unwrap();
    // End-to-end delivery metadata: Bob's own send tracks attempts; Alice's
    // direct QUIC delivery carries live hop metadata.
    assert_eq!(h[0].attempts, Some(1));
    assert_eq!(h[0].meta, None);
    assert!(
        matches!(
            &latest.meta,
            Some(app_core::MessageMeta::Live {
                hops: 0,
                via,
                transport: app_core::DeliveryTransport::Quic,
                rssi_dbm: None,
                snr_qdb: None,
                ..
            }) if *via == alice_id
        ),
        "expected direct QUIC live delivery meta from alice, got {:?}",
        latest.meta
    );
    let conv = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == room)
        .unwrap();
    assert_eq!(
        conv.last,
        Some(app_core::LastMessage {
            from: latest.from.clone(),
            mine: latest.mine,
            text: latest.text.clone(),
            at_s: latest.at_s,
        })
    );
    // Alice's message is unread, bob's own isn't; reading it clears it.
    assert_eq!(conv.unread, 1);
    let before = changes.load(Ordering::Relaxed);
    app_core::mark_read(&room).unwrap();
    until(
        "the mark announced",
        || {},
        || changes.load(Ordering::Relaxed) > before,
    );
    let unread = |id: &str| {
        app_core::conversations()
            .unwrap()
            .into_iter()
            .find(|c| c.id == id)
            .unwrap()
            .unread
    };
    assert_eq!(unread(&room), 0);

    // Deleting a message removes it locally, announces a change, and updates the preview.
    let before = changes.load(Ordering::Relaxed);
    app_core::delete_message(&room, &latest.from, &latest.id).unwrap();
    until(
        "the delete announced",
        || {},
        || changes.load(Ordering::Relaxed) > before,
    );
    let after_del = app_core::history(&room).unwrap();
    assert_eq!(after_del.len(), 1);
    assert_eq!(after_del[0].text, "hi alice");
    let conv_after = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == room)
        .unwrap();
    assert_eq!(
        conv_after.last.as_ref().map(|l| l.text.as_str()),
        Some("hi alice")
    );

    // Alice renames the room via CLI; Bob receives the updated shared name.
    assert_eq!(cli(&["chat", "rename", a, &room, "field ops"]), "field ops");
    until("bob to receive renamed title", alice_sync, || {
        app_core::conversations()
            .unwrap()
            .into_iter()
            .any(|c| c.id == room && c.name == "field ops")
    });

    // Foreground resume / network change rebinds ephemeral QUIC sockets and
    // keeps messaging working cleanly.
    app_core::network_changed().unwrap();
    app_core::send(&room, "after resume").unwrap();
    until("after-resume ack", alice_sync, || {
        app_core::history(&room).unwrap().iter().any(|m| {
            m.mine && m.text == "after resume" && m.delivery.as_deref() == Some("delivered")
        })
    });

    // Mailbox-less conversation refuses voice notes and videos cleanly.
    let wav_in = tmp.path().join("voice_in.wav");
    write_sine_wav(&wav_in, 48_000, 1);
    let err = app_core::send_voice_note(&room, wav_in.to_str().unwrap(), "").unwrap_err();
    assert!(
        err.to_string().contains("home server"),
        "unexpected error: {err:#}"
    );
    let mp4_in = tmp.path().join("clip.mp4");
    let mp4_bytes = minimal_mp4(140_000); // > 2 AEAD chunks to exercise streaming encryption
    std::fs::write(&mp4_in, &mp4_bytes).unwrap();
    let err = app_core::send_video(&room, mp4_in.to_str().unwrap(), None, 1280, 720, 4_500, "")
        .unwrap_err();
    assert!(
        err.to_string().contains("home server"),
        "unexpected error: {err:#}"
    );

    // Bob's own conversation, with alice (his issuer) as its mailbox.
    let own = app_core::create("bob's room").unwrap();
    let mine = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == own)
        .unwrap();
    assert!(mine.is_admin);
    until(
        "alice to receive the initial unapproved Join",
        || {},
        || {
            Client::connect(&alice.join("app.sock"), "node")
                .unwrap()
                .status()
                .unwrap()
                .dropped
                .contains_key("mailbox_join_unapproved")
        },
    );
    drop(running_alice);
    let mut config = std::fs::OpenOptions::new()
        .append(true)
        .open(&conf)
        .unwrap();
    writeln!(config, "mailbox_allow {own}").unwrap();
    let _alice = start_alice();
    app_core::network_changed().unwrap();
    until(
        "bob to reconnect to alice",
        || {},
        || {
            !Client::connect(&alice.join("app.sock"), "node")
                .unwrap()
                .status()
                .unwrap()
                .links_up
                .is_empty()
        },
    );
    let offer = app_core::offer(&own).unwrap();
    assert!(offer.starts_with("chat2:"), "{offer}");
    until(
        "alice to serve bob's room as its mailbox",
        || {},
        || {
            Client::connect(&alice.join("app.sock"), "node")
                .unwrap()
                .status_with_rows()
                .unwrap()
                .storage
                .table_rows
                .unwrap()
                .get("mailbox_groups")
                .copied()
                == Some(1)
        },
    );

    // End-to-end Opus voice note on bob's mailbox-backed room: encode WAV ->
    // encrypt -> upload via msg-blob/1 -> publish Plain::Attachment -> wait for
    // mailbox Stored ack -> clear cache -> re-download from alice -> decode WAV.
    app_core::send_voice_note(&own, wav_in.to_str().unwrap(), "").unwrap();
    until(
        "voice note stored on mailbox",
        || {},
        || {
            app_core::history(&own).unwrap().iter().any(|m| {
                m.attachment
                    .as_ref()
                    .is_some_and(|a| a.media_kind == app_core::MediaKind::Audio)
                    && m.delivery.as_deref() == Some("stored")
            })
        },
    );
    let voice_msg = app_core::history(&own)
        .unwrap()
        .into_iter()
        .rev()
        .find(|m| {
            m.attachment
                .as_ref()
                .is_some_and(|a| a.media_kind == app_core::MediaKind::Audio)
        })
        .expect("voice note in history");
    let voice_att = voice_msg.attachment.as_ref().unwrap();
    assert_eq!(voice_att.mime, "audio/ogg");
    assert!((900..=1100).contains(&voice_att.duration_ms));
    assert_eq!(voice_att.preview.len(), 32);
    assert!(voice_att.local_path.as_deref().unwrap().ends_with(".ogg"));
    let conv_voice = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == own)
        .unwrap();
    assert_eq!(
        conv_voice.last.as_ref().map(|l| l.text.as_str()),
        Some("[Voice note]")
    );
    let status = app_core::attachment_status(&own, &voice_msg.from, &voice_msg.id).unwrap();
    assert_eq!(status.local_path, voice_att.local_path);
    for (conv, sender, id) in [
        (&room, &voice_msg.from, &voice_msg.id),
        (&own, &alice_id, &voice_msg.id),
        (&room, &latest.from, &latest.id), // deleted message
    ] {
        assert!(app_core::attachment_status(conv, sender, id).is_err());
        assert!(app_core::download_attachment(conv, sender, id).is_err());
        assert!(app_core::cancel_attachment(conv, sender, id).is_err());
    }

    app_core::media_cache_clear().unwrap();
    let status = app_core::attachment_status(&own, &voice_msg.from, &voice_msg.id).unwrap();
    assert_eq!(status.state, app_core::MediaTransferState::Idle);
    assert!(status.local_path.is_none());
    let redownloaded = app_core::download_attachment(&own, &voice_msg.from, &voice_msg.id).unwrap();
    assert!(redownloaded.ends_with(".ogg"));
    let decoded_wav = app_core::decode_audio_wav(&redownloaded).unwrap();
    assert!(decoded_wav.ends_with(".wav"));
    assert!(std::fs::read(&decoded_wav).unwrap().starts_with(b"RIFF"));

    // End-to-end video clip on bob's mailbox-backed room: validate MP4 + poster
    // ThumbHash -> stream-encrypt -> upload via msg-blob/1 -> publish
    // Plain::Attachment -> wait for mailbox Stored ack -> clear cache ->
    // re-download from alice and verify exact bytes.
    let poster_in = tmp.path().join("poster.bmp");
    write_solid_bmp(&poster_in, 64, 36);
    app_core::send_video(
        &own,
        mp4_in.to_str().unwrap(),
        Some(poster_in.to_str().unwrap()),
        1280,
        720,
        4_500,
        "",
    )
    .unwrap();
    until(
        "video stored on mailbox",
        || {},
        || {
            app_core::history(&own).unwrap().iter().any(|m| {
                m.attachment
                    .as_ref()
                    .is_some_and(|a| a.media_kind == app_core::MediaKind::Video)
                    && m.delivery.as_deref() == Some("stored")
            })
        },
    );
    let vid_msg = app_core::history(&own)
        .unwrap()
        .into_iter()
        .rev()
        .find(|m| {
            m.attachment
                .as_ref()
                .is_some_and(|a| a.media_kind == app_core::MediaKind::Video)
        })
        .expect("video in history");
    let vid_att = vid_msg.attachment.as_ref().unwrap();
    assert_eq!(vid_att.mime, "video/mp4");
    assert_eq!((vid_att.width, vid_att.height), (1280, 720));
    assert_eq!(vid_att.duration_ms, 4_500);
    assert!(!vid_att.preview.is_empty() && vid_att.preview.len() <= 64);
    assert!(vid_att.local_path.as_deref().unwrap().ends_with(".mp4"));
    let conv_vid = app_core::conversations()
        .unwrap()
        .into_iter()
        .find(|c| c.id == own)
        .unwrap();
    assert_eq!(
        conv_vid.last.as_ref().map(|l| l.text.as_str()),
        Some("[Video]")
    );
    app_core::media_cache_clear().unwrap();
    let redownloaded_vid = app_core::download_attachment(&own, &vid_msg.from, &vid_msg.id).unwrap();
    assert!(redownloaded_vid.ends_with(".mp4"));
    assert_eq!(std::fs::read(&redownloaded_vid).unwrap(), mp4_bytes);

    // Deleting bob's own conversation revokes alice's mailbox capability and
    // drops it locally.
    app_core::delete_conversation(&own).unwrap();
    assert!(
        !app_core::conversations()
            .unwrap()
            .iter()
            .any(|c| c.id == own)
    );
    until(
        "alice's mailbox to drop bob's deleted room",
        || {},
        || {
            Client::connect(&alice.join("app.sock"), "node")
                .unwrap()
                .status_with_rows()
                .unwrap()
                .storage
                .table_rows
                .unwrap()
                .get("mailbox_groups")
                .copied()
                == Some(0)
        },
    );

    // Reads, and marking read with nothing new, announce no change: a UI
    // that asks again on each change would otherwise never settle. (Inbox
    // activity or the heartbeat may still add one or two.)
    let before = changes.load(Ordering::Relaxed);
    let t = Instant::now();
    for _ in 0..20 {
        app_core::conversations().unwrap();
        app_core::status().unwrap();
        app_core::history(&room).unwrap();
        app_core::peers().unwrap();
        app_core::mark_read(&room).unwrap();
    }
    std::thread::sleep(Duration::from_millis(300));
    // And they run at once, not behind an idle wait.
    assert!(
        t.elapsed() < Duration::from_secs(2),
        "100 calls took {:?}",
        t.elapsed()
    );
    let d = changes.load(Ordering::Relaxed) - before;
    assert!(d <= 2, "reads announced {d} changes");

    let st = app_core::status().unwrap();
    assert!(st.held.is_empty(), "{:?}", st.held);
    assert_eq!(st.sync_error, None);
    assert!(st.dropped.is_empty(), "{:?}", st.dropped);
    assert!(changes.load(Ordering::Relaxed) > 0);
    assert!(app_core::peers().unwrap().iter().any(|p| p.up));
    // Alice is a neighbor with a link up: a route to herself.
    assert_eq!(st.issuer_route, Some(alice_id.clone()));
}

fn write_sine_wav(path: &std::path::Path, sample_rate: u32, seconds: usize) {
    let total = (sample_rate as usize) * seconds;
    let data_bytes = (total * 2) as u32;
    let mut out = Vec::with_capacity(44 + data_bytes as usize);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_bytes).to_le_bytes());
    out.extend_from_slice(b"WAVE");
    out.extend_from_slice(b"fmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&sample_rate.to_le_bytes());
    out.extend_from_slice(&(sample_rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_bytes.to_le_bytes());
    for i in 0..total {
        let t = i as f32 / sample_rate as f32;
        let s = 0.4 * (2.0 * std::f32::consts::PI * 440.0 * t).sin();
        let pcm = (s * 32767.0).round() as i16;
        out.extend_from_slice(&pcm.to_le_bytes());
    }
    std::fs::write(path, out).unwrap();
}

fn minimal_mp4(mdat_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(28 + mdat_len);
    out.extend_from_slice(&20u32.to_be_bytes());
    out.extend_from_slice(b"ftyp");
    out.extend_from_slice(b"isom");
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"isom");
    out.extend_from_slice(&((8 + mdat_len) as u32).to_be_bytes());
    out.extend_from_slice(b"mdat");
    for i in 0..mdat_len {
        out.push((i % 251) as u8);
    }
    out
}

fn write_solid_bmp(path: &std::path::Path, w: u32, h: u32) {
    let pixel_bytes = w * h * 4;
    let file_size = 54 + pixel_bytes;
    let mut out = Vec::with_capacity(file_size as usize);
    out.extend_from_slice(b"BM");
    out.extend_from_slice(&file_size.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&54u32.to_le_bytes());
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(w as i32).to_le_bytes());
    out.extend_from_slice(&(-(h as i32)).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&pixel_bytes.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&2835u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    for _ in 0..(w * h) {
        out.extend_from_slice(&[200, 120, 40, 255]); // BGRA
    }
    std::fs::write(path, out).unwrap();
}
