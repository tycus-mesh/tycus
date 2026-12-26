//! R20: delegated standard-node invitations over `msg-admin/1` (spec/enroll.md §7).

#[path = "common/cli.rs"]
mod cli;

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use cli::Net;
use identity::NodeKey;
use mesh_core::NodeId;
use mesh_core::cred::{self, Network};
use node::admin::{MAX_OPEN_INVITES, MAX_OPEN_INVITES_PER_ADMIN, MAX_TTL_S, request_invite};
use node::config::{NodeConfig, unhex16};
use node::invite::Token;
use node::quic;

fn strip_enroll(dir: &std::path::Path) {
    let conf = dir.join("node.conf");
    let text = std::fs::read_to_string(&conf).unwrap();
    let kept: String = text
        .lines()
        .filter(|l| !l.trim_start().starts_with("enroll "))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&conf, kept).unwrap();
}

fn node_key(dir: &std::path::Path) -> NodeKey {
    let b = std::fs::read(dir.join("node.key")).unwrap();
    NodeKey::from_secret(b.try_into().unwrap())
}

#[test]
fn admin_delegated_invite_enrolls_new_device_and_embeds_offer() {
    let mut n = Net::new();
    n.init("home", true);
    n.init("admin", false);
    strip_enroll(&n.nodes["admin"].dir);
    n.init("carol", false);
    n.init("dave", false);

    n.start("home");
    n.start("admin");
    n.start("carol");
    n.start("dave");

    assert!(n.client("home").status().unwrap().can_invite);
    assert!(!n.client("admin").status().unwrap().can_invite);

    // Enroll admin with MAY_ADD (--may-add) on home.
    let admin_tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
    n.join(&n.dir("admin"), &admin_tok).line();
    n.wait_up("admin", "home");
    n.wait_up("home", "admin");
    assert!(n.client("admin").status().unwrap().can_invite);

    // Origination node with enroll listener mints locally via RemoteInvite too.
    let local_tok = n.client("home").remote_invite(600, None).unwrap();
    let decoded_local = Token::decode(&local_tok).unwrap();
    assert_eq!(decoded_local.flags, 0);
    assert_eq!(
        decoded_local.issuer,
        node_key(&n.nodes["home"].dir).public()
    );

    // Admin (no enroll listener of its own) requests a network-only invite
    // from home over msg-admin/1.
    let delegated = n.client("admin").remote_invite(3600, None).unwrap();
    let decoded = Token::decode(&delegated).unwrap();
    assert_eq!(decoded.issuer, node_key(&n.nodes["home"].dir).public());
    assert_eq!(decoded.flags, 0, "delegated invites are always flags = 0");
    assert_eq!(decoded.offer, None);

    // Carol enrolls directly with home using the delegated token.
    assert_eq!(n.join(&n.dir("carol"), &delegated).line(), n.id("home"));
    n.wait_up("carol", "home");
    n.wait_up("home", "carol");
    assert!(
        !n.client("carol").status().unwrap().can_invite,
        "standard invitee must not get MAY_ADD"
    );

    // Admin requests a delegated invite with an embedded opaque offer.
    let offer = "chat2:opaque-offer-payload".to_owned();
    let with_offer = n
        .client("admin")
        .remote_invite(600, Some(offer.clone()))
        .unwrap();
    let decoded = Token::decode(&with_offer).unwrap();
    assert_eq!(decoded.offer.as_deref(), Some(offer.as_str()));
    assert_eq!(decoded.flags, 0);

    // Dave enrolls with the second delegated token (using client.enroll directly
    // since the CLI `join` would also attempt a chat Knock for the offer).
    n.client("dave").enroll(&with_offer).unwrap();
    n.wait_up("dave", "home");
    n.wait_up("home", "dave");

    // Sponsor revocation retires the outstanding token immediately.
    let outstanding = n.client("admin").remote_invite(600, None).unwrap();
    n.init("eve", false);
    n.start("eve");
    n.client("home")
        .revoke_node(NodeId(unhex16(&n.id("admin")).unwrap()))
        .unwrap();
    let refused = n.join(&n.dir("eve"), &outstanding);
    assert!(
        !refused.ok && refused.stderr.contains("no matching invitation"),
        "{}",
        refused.stderr
    );

    // The already-issued credential reconnects, but a redemption retry using
    // the same key must still be refused after the issuer restarts.
    n.kill("home");
    n.start("home");
    n.wait_up("home", "carol");
    let retry = n.join(&n.dir("carol"), &delegated);
    assert!(
        !retry.ok && retry.stderr.contains("no matching invitation"),
        "{}",
        retry.stderr
    );
    assert_eq!(n.join(&n.dir("eve"), &local_tok).line(), n.id("home"));
}

#[test]
fn standard_and_revoked_callers_are_refused() {
    let mut n = Net::new();
    n.init("home", true);
    n.init("admin", false);
    strip_enroll(&n.nodes["admin"].dir);
    n.init("member", false);
    strip_enroll(&n.nodes["member"].dir);

    n.start("home");
    n.start("admin");
    n.start("member");

    let admin_tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
    n.join(&n.dir("admin"), &admin_tok).line();
    n.wait_up("admin", "home");

    let member_tok = n.cli(&["invite", &n.dir("home")]).line();
    n.join(&n.dir("member"), &member_tok).line();
    n.wait_up("member", "home");

    // 1. Standard node is refused via app.sock RemoteInvite.
    assert!(!n.client("member").status().unwrap().can_invite);
    let err = n.client("member").remote_invite(600, None).unwrap_err();
    assert!(
        format!("{err:#}").contains("network admin"),
        "expected admin refusal, got: {err:#}"
    );

    // 2. Standard node dialing home directly over msg-admin/1 is refused by server.
    let home_cfg = NodeConfig::load(&n.nodes["home"].dir.join("node.conf")).unwrap();
    let home_addr = home_cfg.primary().listen;
    let home_id = unhex16(&n.id("home")).unwrap();
    let member_key = node_key(&n.nodes["member"].dir);
    // Stop member briefly to read its committed network chain from SQLite.
    n.kill("member");
    let member_store = node::store::Store::open(&n.nodes["member"].dir.join("node.db")).unwrap();
    let (orig, chain_bytes) = member_store.network().unwrap().unwrap();
    let member_net = Network {
        origination: orig,
        chain: cred::decode_chain(&chain_bytes).unwrap(),
    };
    drop(member_store);

    let rt = tokio::runtime::Runtime::new().unwrap();
    let wire_err = rt.block_on(async {
        let tls = identity::tls::Identity::new(&member_key).unwrap();
        let ep = quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        let (conn, _) =
            quic::connect_admin(&ep, &tls, home_addr, home_id, &member_net, &BTreeSet::new())
                .await
                .unwrap();
        request_invite(&conn, NodeId(home_id), 600, None)
            .await
            .unwrap_err()
    });
    assert!(
        format!("{wire_err:#}").contains("network admin"),
        "expected server NotAuthorized, got: {wire_err:#}"
    );

    // 3. Revoking admin prevents further msg-admin/1 requests.
    let admin_id = NodeId(unhex16(&n.id("admin")).unwrap());
    n.client("home").revoke_node(admin_id).unwrap();
    // Wait until home closes admin's link (revocation committed).
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while n.client("home").status().unwrap().is_up("admin") {
        assert!(
            std::time::Instant::now() < deadline,
            "revocation took too long"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let revoked_err = n.client("admin").remote_invite(600, None).unwrap_err();
    assert!(
        !format!("{revoked_err:#}").is_empty(),
        "revoked admin must be refused"
    );
}

#[test]
fn bounds_open_invite_cap_and_missing_enroll_listener() {
    let mut n = Net::new();
    n.init("home", true);
    n.init("admin", false);
    strip_enroll(&n.nodes["admin"].dir);

    n.start("home");
    n.start("admin");

    let admin_tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
    n.join(&n.dir("admin"), &admin_tok).line();
    n.wait_up("admin", "home");

    // TTL bounds enforced.
    assert!(n.client("admin").remote_invite(59, None).is_err());
    assert!(n.client("admin").remote_invite(604_801, None).is_err());

    // Per-admin open-invite cap (MAX_OPEN_INVITES_PER_ADMIN = 64), including
    // maximum TTL (7 days = 604_800 s). Fits cleanly within ADMIT_PER_MIN (120).
    let before_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let max_ttl_tok = n.client("admin").remote_invite(MAX_TTL_S, None).unwrap();
    let max_ttl_decoded = Token::decode(&max_ttl_tok).unwrap();
    assert!(
        u64::from(max_ttl_decoded.expires) >= before_s + u64::from(MAX_TTL_S) - 5,
        "7-day invite expiry {} was clamped (before_s={before_s})",
        max_ttl_decoded.expires
    );
    for _ in 1..MAX_OPEN_INVITES_PER_ADMIN {
        n.client("admin").remote_invite(600, None).unwrap();
    }
    // All 64 reservations survive an issuer restart.
    n.kill("home");
    n.start("home");
    n.wait_up("home", "admin");
    let per_admin_err = n.client("admin").remote_invite(600, None).unwrap_err();
    assert!(
        format!("{per_admin_err:#}").contains("too many open invitations for this admin"),
        "expected per-admin rate limit error, got: {per_admin_err:#}"
    );

    // Second admin can still mint (not starved by first admin's cap), up to
    // the global MAX_OPEN_INVITES = 256 cap.
    n.init("admin2", false);
    strip_enroll(&n.nodes["admin2"].dir);
    n.start("admin2");
    let admin2_tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
    n.join(&n.dir("admin2"), &admin2_tok).line();
    n.wait_up("admin2", "home");

    // Pre-fill remaining global slots locally on home:
    // usable so far = 1 (admin_tok) + MAX_OPEN_INVITES_PER_ADMIN + 1 (admin2_tok).
    let prefill = MAX_OPEN_INVITES - (MAX_OPEN_INVITES_PER_ADMIN + 2) - 1;
    for _ in 0..prefill {
        n.client("home").invite(0, 600, None).unwrap();
    }
    // Final usable invite via admin2 succeeds:
    n.client("admin2").remote_invite(600, None).unwrap();
    // Next hits global MAX_OPEN_INVITES and returns RateLimited:
    let err = n.client("admin2").remote_invite(600, None).unwrap_err();
    assert!(
        format!("{err:#}").contains("too many open invitations"),
        "expected global rate limit error, got: {err:#}"
    );

    // A non-origination MAY_ADD node with `enroll` configured does NOT serve
    // msg-admin/1 in v1 (prevents lateral peer-admin delegation).
    n.init("relay_admin", false);
    n.start("relay_admin");
    let relay_tok = n.cli(&["invite", &n.dir("home"), "--may-add"]).line();
    n.join(&n.dir("relay_admin"), &relay_tok).line();
    n.wait_up("relay_admin", "home");
    let relay_cfg = NodeConfig::load(&n.nodes["relay_admin"].dir.join("node.conf")).unwrap();
    let relay_addr = relay_cfg.primary().listen;
    let relay_id = unhex16(&n.id("relay_admin")).unwrap();
    let admin_key = node_key(&n.nodes["admin"].dir);
    n.kill("admin");
    let admin_store = node::store::Store::open(&n.nodes["admin"].dir.join("node.db")).unwrap();
    let (orig, chain_bytes) = admin_store.network().unwrap().unwrap();
    let admin_net = Network {
        origination: orig,
        chain: cred::decode_chain(&chain_bytes).unwrap(),
    };
    drop(admin_store);
    let rt = tokio::runtime::Runtime::new().unwrap();
    let lateral = rt.block_on(async {
        let tls = identity::tls::Identity::new(&admin_key).unwrap();
        let ep = quic::endpoint(&tls, "127.0.0.1:0".parse().unwrap()).unwrap();
        quic::connect_admin(
            &ep,
            &tls,
            relay_addr,
            relay_id,
            &admin_net,
            &BTreeSet::new(),
        )
        .await
    });
    assert!(
        lateral.is_err(),
        "non-origination MAY_ADD node must not serve msg-admin/1 in v1"
    );
    n.start("admin");
    n.wait_up("admin", "home");

    // If home restarts without an enroll listener, msg-admin/1 is not advertised.
    n.kill("home");
    strip_enroll(&n.nodes["home"].dir);
    n.start("home");
    n.wait_up("admin", "home");
    assert!(
        n.client("admin").remote_invite(600, None).is_err(),
        "node without enroll listener must refuse msg-admin/1"
    );
}
