//! End-to-end `app_core::set_push_registration` / `clear_push_registration`
//! flow against a real home server: validation, pre-join registration +
//! automatic sync on join, automatic tag re-sync on conversation creation,
//! explicit unregister, and Cold Lock (`stop`) unregister.

use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use node::app::Client;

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

fn wait_until(what: &str, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn table_rows(client: &mut Client, table: &str) -> u64 {
    client
        .status_with_rows()
        .unwrap()
        .storage
        .table_rows
        .unwrap()
        .get(table)
        .copied()
        .unwrap_or(0)
}

struct Kill(Child);
impl Drop for Kill {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn push_registration_syncs_on_join_conversation_change_clear_and_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let h = home.to_str().unwrap();
    let ip = "127.0.0.1".parse().unwrap();
    let listen = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    let enroll = format!("127.0.0.1:{}", node_testkit::reserve_port(ip));
    cli(&[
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
    let mut home_client =
        Client::wait(&home.join("app.sock"), "node", Duration::from_secs(20)).unwrap();

    let phone = tmp.path().join("phone");
    app_core::start(phone.to_str().unwrap(), "phone").unwrap();

    // Invalid URL / token rejected before storing.
    assert!(
        app_core::set_push_registration(
            "http://push.example.com/p".into(),
            "valid_secret_token_0123456789".into(),
        )
        .is_err()
    );
    assert!(
        app_core::set_push_registration(
            "https://127.0.0.1/p".into(),
            "valid_secret_token_0123456789".into(),
        )
        .is_err()
    );
    assert!(
        app_core::set_push_registration("https://push.example.com/p".into(), "short".into())
            .is_err()
    );

    // Pre-join registration is accepted in memory and syncs automatically once enrolled.
    let url = "https://push.example.com/v1/push/phone-1".to_owned();
    let tok = "phone_secret_token_0123456789".to_owned();
    app_core::set_push_registration(url.clone(), tok.clone()).unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 0);

    let invite = cli(&["invite", h]);
    app_core::join(&invite).unwrap();

    wait_until("home records push_endpoints after join", || {
        table_rows(&mut home_client, "push_endpoints") == 1
    });
    assert_eq!(table_rows(&mut home_client, "push_tags"), 0);

    // Creating a conversation triggers automatic tag re-sync.
    let _conv = app_core::create("Alerts").unwrap();
    wait_until("home records push_tags for new conversation", || {
        table_rows(&mut home_client, "push_tags") == 1
    });

    // Explicit clear unregisters immediately on the home server.
    app_core::clear_push_registration().unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 0);
    assert_eq!(table_rows(&mut home_client, "push_tags"), 0);

    // Re-registering registers endpoint + current open conversation tag immediately.
    app_core::set_push_registration(url, tok).unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 1);
    assert_eq!(table_rows(&mut home_client, "push_tags"), 1);

    // Cold Lock (`stop`) best-effort unregisters before tearing down the node.
    app_core::stop().unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 0);
    assert_eq!(table_rows(&mut home_client, "push_tags"), 0);

    // Cold Lock under an encrypted local vault also unregisters cleanly after
    // zeroizing vault secrets.
    let vault_phone = tmp.path().join("vault-phone");
    let kek = [0x42u8; 32];
    let unlocked = app_core::vault_init_or_migrate_device(
        vault_phone.to_str().unwrap(),
        "vault-phone",
        "0123456789abcdef0123456789abcdef",
        "tycus.vault.0123456789abcdef0123456789abcdef.device.0123456789abcdef",
        vec![0x11; 32],
        &kek,
    )
    .unwrap();
    assert!(!unlocked.me.id.is_empty());
    let invite2 = cli(&["invite", h]);
    app_core::join(&invite2).unwrap();
    app_core::set_push_registration(
        "https://push.example.com/v1/push/vault-phone".into(),
        "vault_secret_token_0123456789".into(),
    )
    .unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 1);
    app_core::stop().unwrap();
    assert_eq!(table_rows(&mut home_client, "push_endpoints"), 0);
}
