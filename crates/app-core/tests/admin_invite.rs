//! End-to-end `app_core::network_invite` flow: an embedded phone node enrolled
//! as a `MAY_ADD` network admin requests a single-use `msg1:` invitation with
//! an embedded `chat2:` offer from a headless origination home node, and a new
//! device enrolls with that token.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use node::app::Client;
use node::invite::Token;

fn node_bin() -> String {
    std::env::var("NODE_BIN")
        .expect("NODE_BIN must name the node binary (see scripts/test-all.sh, integration)")
}

fn cli(args: &[&str]) -> String {
    let o = Command::new(node_bin()).args(args).output().unwrap();
    assert!(
        o.status.success(),
        "node {args:?}: {}",
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap().trim().to_owned()
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn admin_phone_requests_network_invite_with_embedded_chat_offer() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let h = home.to_str().unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let listen = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let enroll = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let home_id = cli(&[
        "init",
        h,
        "--listen",
        &listen,
        "--enroll",
        &enroll,
        "--name",
        "home",
        "--origination",
    ]);
    let mut conf = std::fs::read_to_string(home.join("node.conf")).unwrap();
    conf += "mailbox 8388608\n";
    std::fs::write(home.join("node.conf"), conf).unwrap();

    let _home = Kill(
        Command::new(node_bin())
            .args(["run", h])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    Client::wait(&home.join("app.sock"), "node", Duration::from_secs(20)).unwrap();

    // Start embedded phone node and join as a MAY_ADD network admin.
    let phone = tmp.path().join("phone");
    app_core::start(phone.to_str().unwrap(), "admin-phone").unwrap();
    assert!(!app_core::status().unwrap().can_invite);

    let admin_tok = cli(&["invite", h, "--may-add"]);
    app_core::join(&admin_tok).unwrap();
    let st = app_core::status().unwrap();
    assert_eq!(st.issuer.as_deref(), Some(home_id.as_str()));
    assert!(st.can_invite);

    // Create a conversation on the admin phone and mint a combined msg1: + chat2: invite.
    let conv_id = app_core::create("Family").unwrap();
    let invite = app_core::network_invite(3600, Some(&conv_id)).unwrap();
    let decoded = Token::decode(&invite).unwrap();
    assert_eq!(decoded.flags, 0);
    let offer_str = decoded.offer.expect("embedded chat2: offer");
    assert!(
        offer_str.starts_with("chat2:"),
        "unexpected offer: {offer_str}"
    );

    // Inspect invite without enrolling.
    let info = app_core::inspect_invite(&invite).unwrap();
    assert_eq!(info.issuer, home_id);
    assert!(!info.is_admin);
    assert!(info.has_offer);

    // Passing a network-only msg1: token to accept() must NOT re-enroll or
    // downgrade MAY_ADD; it must fail cleanly pointing to Re-enroll.
    let net_only = app_core::network_invite(600, None).unwrap();
    assert_eq!(Token::decode(&net_only).unwrap().offer, None);
    let err = app_core::accept(&net_only).unwrap_err();
    assert!(
        format!("{err:#}").contains("Re-enroll"),
        "expected Re-enroll hint, got: {err:#}"
    );
    assert!(
        app_core::status().unwrap().can_invite,
        "accept() must never downgrade MAY_ADD"
    );

    // Re-enrolling with a fresh --may-add token succeeds and keeps MAY_ADD.
    let refresh_tok = cli(&["invite", h, "--may-add"]);
    let refresh_info = app_core::inspect_invite(&refresh_tok).unwrap();
    assert!(refresh_info.is_admin);
    app_core::reenroll(&refresh_tok).unwrap();
    assert!(app_core::status().unwrap().can_invite);

    // Maximum 7-day TTL is accepted (including with an embedded chat2: offer);
    // out-of-range TTL is rejected before dialing.
    let before_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let week = app_core::network_invite(604_800, Some(&conv_id)).unwrap();
    let week_decoded = Token::decode(&week).unwrap();
    assert_eq!(week_decoded.flags, 0);
    assert!(
        week_decoded
            .offer
            .as_deref()
            .is_some_and(|o| o.starts_with("chat2:"))
    );
    assert!(
        u64::from(week_decoded.expires) >= before_s + 604_800 - 5,
        "7-day invite expiry {} was clamped (before_s={before_s})",
        week_decoded.expires
    );
    assert!(app_core::network_invite(30, None).is_err());
    assert!(app_core::network_invite(604_801, None).is_err());
}
