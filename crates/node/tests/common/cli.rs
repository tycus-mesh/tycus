//! Harness for the E-series: nodes provisioned and driven only through the
//! `node` CLI (and its control socket). Nothing here writes peers, keys,
//! capabilities or database rows.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use node::app::Client;

pub struct Node {
    pub dir: PathBuf,
    pub id: String,
    pub child: Option<Child>,
}

pub struct Net {
    _tmp: tempfile::TempDir,
    pub nodes: BTreeMap<String, Node>,
    /// Address the nodes listen on (loopback unless a remote node, such as
    /// a router, must reach them).
    pub bind: String,
}

/// A port for a node to listen on at `bind` (see
/// [`node_testkit::reserve_port`]).
fn free_port(bind: &str) -> u16 {
    node_testkit::reserve_port(bind.parse().expect("bind address is an IP"))
}

/// Output of a CLI run.
pub struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn line(&self) -> String {
        assert!(self.ok, "command failed: {}", self.stderr);
        self.stdout.trim().to_owned()
    }
}

impl Default for Net {
    fn default() -> Self {
        Self::new()
    }
}

impl Net {
    pub fn new() -> Self {
        Self::on("127.0.0.1")
    }

    /// Nodes listening on `ip` (an address of this machine).
    pub fn on(ip: &str) -> Self {
        Self {
            _tmp: tempfile::tempdir().unwrap(),
            nodes: BTreeMap::new(),
            bind: ip.to_owned(),
        }
    }

    pub fn dir(&self, name: &str) -> String {
        self.nodes[name].dir.to_str().unwrap().to_owned()
    }

    pub fn id(&self, name: &str) -> String {
        self.nodes[name].id.clone()
    }

    /// `node <args…>` with optional extra environment.
    pub fn cli_env(&self, args: &[&str], env: &[(&str, &str)]) -> Out {
        self.cli_stdin(args, "", env)
    }

    /// `node <args…>` with `stdin` as its standard input.
    pub fn cli_stdin(&self, args: &[&str], stdin: &str, env: &[(&str, &str)]) -> Out {
        use std::io::Write as _;
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_node"));
        cmd.args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let o = child.wait_with_output().unwrap();
        Out {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    pub fn cli(&self, args: &[&str]) -> Out {
        self.cli_env(args, &[])
    }

    pub fn send(&self, dir: &str, tag: &str, text: &str) -> Out {
        self.cli_stdin(&["chat", "send", dir, tag], text, &[])
    }

    pub fn accept(&self, dir: &str, offer: &str) -> Out {
        self.cli_stdin(&["chat", "accept", dir], &format!("{offer}\n"), &[])
    }

    /// `node join <dir>` with `token` on stdin, and optional extra
    /// environment.
    pub fn join_env(&self, dir: &str, token: &str, env: &[(&str, &str)]) -> Out {
        self.cli_stdin(&["join", dir], &format!("{token}\n"), env)
    }

    pub fn join(&self, dir: &str, token: &str) -> Out {
        self.join_env(dir, token, &[])
    }

    /// `node init` on an empty directory; `origination`: the node anchors
    /// a new network.
    pub fn init(&mut self, name: &str, origination: bool) {
        let bind = self.bind.clone();
        self.init_listen(name, origination, &bind);
    }

    /// `init`, with the QUIC interface bound to `listen_ip` (the enrollment
    /// listener stays on the network's address).
    pub fn init_listen(&mut self, name: &str, origination: bool, listen_ip: &str) {
        let dir = self._tmp.path().join(name);
        let listen = format!("{listen_ip}:{}", free_port(&self.bind));
        let enroll = format!("{}:{}", self.bind, free_port(&self.bind));
        let d = dir.to_str().unwrap();
        let mut args = vec![
            "init", d, "--listen", &listen, "--enroll", &enroll, "--name", name,
        ];
        if origination {
            args.push("--origination");
        }
        let id = self.cli(&args).line();
        self.nodes.insert(
            name.to_owned(),
            Node {
                dir,
                id,
                child: None,
            },
        );
    }

    /// Append node.conf lines before starting the daemon.
    pub fn configure(&self, name: &str, lines: &str) {
        let conf = self.nodes[name].dir.join("node.conf");
        let text = std::fs::read_to_string(&conf).unwrap() + lines;
        std::fs::write(&conf, text).unwrap();
    }

    pub fn approve_mailbox_group(&mut self, mailbox: &str, tag: &str, admin: &str) {
        self.kill(mailbox);
        self.configure(mailbox, &format!("mailbox_allow {tag}\n"));
        self.start(mailbox);
        self.wait_up(admin, mailbox);
    }

    pub fn start(&mut self, name: &str) {
        self.start_env(name, &[]);
    }

    pub fn start_env(&mut self, name: &str, env: &[(&str, &str)]) {
        let dir = self.dir(name);
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_node"));
        cmd.args(["run", &dir])
            .stdout(Stdio::null())
            .stderr(node_testkit::node_stderr(std::path::Path::new(&dir)))
            .env("NODE_NAME", name);
        for (k, v) in env {
            cmd.env(k, v);
        }
        let n = self.nodes.get_mut(name).unwrap();
        assert!(n.child.is_none(), "{name} already running");
        let mut child = cmd.spawn().unwrap();
        node_testkit::wait_ready(&mut child, &n.dir, name);
        n.child = Some(child);
    }

    pub fn kill(&mut self, name: &str) {
        if let Some(mut c) = self.nodes.get_mut(name).unwrap().child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Wait for a daemon to exit by itself (a failpoint abort).
    pub fn wait_exit(&mut self, name: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let n = self.nodes.get_mut(name).unwrap();
        while Instant::now() < deadline {
            if let Some(c) = n.child.as_mut()
                && let Ok(Some(_)) = c.try_wait()
            {
                n.child = None;
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    /// A client of `name`'s node as the chat app (`node init` made it the
    /// unicast receiver, and it subscribes to the conversations).
    pub fn client(&self, name: &str) -> Client {
        Client::wait(
            &self.nodes[name].dir.join("app.sock"),
            "chat",
            Duration::from_secs(20),
        )
        .unwrap()
    }

    /// Wait until `name` lists `peer` as up.
    pub fn wait_up(&self, name: &str, peer: &str) {
        let id = self.id(peer);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let out = self.cli(&["peers", &self.dir(name)]).line();
            if out.lines().any(|l| l.contains(&id) && l.ends_with(" up")) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{name}: {peer} never came up:\n{out}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// `node chat sync`, repeated until `f` holds for `name` (or timeout).
    pub fn sync_until(&self, name: &str, what: &str, mut f: impl FnMut(&Net) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let o = self.cli(&["chat", "sync", &self.dir(name)]);
            assert!(o.ok, "{name} sync failed: {}", o.stderr);
            if f(self) {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "{name}: timed out waiting for {what}"
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// `name`'s history of `tag`: (source, text) per message, in order.
    pub fn history(&self, name: &str, tag: &str) -> Vec<(String, String)> {
        self.history_lines(name, tag)
            .into_iter()
            .map(|[src, _, _, text]| (src, text))
            .collect()
    }

    /// `name`'s history of `tag`, each line's state: where `name`'s own
    /// messages stand, "received" for the others'.
    pub fn delivery(&self, name: &str, tag: &str) -> Vec<String> {
        self.history_lines(name, tag)
            .into_iter()
            .map(|[_, _, state, _]| state)
            .collect()
    }

    /// `chat history` lines: source, message id, state, text.
    fn history_lines(&self, name: &str, tag: &str) -> Vec<[String; 4]> {
        self.cli(&["chat", "history", &self.dir(name), tag])
            .line()
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| {
                let mut f = l.splitn(4, ' ').map(str::to_owned);
                std::array::from_fn(|_| f.next().unwrap_or_default())
            })
            .collect()
    }

    /// The `chat status` line for `tag` on `name`.
    pub fn chat_status(&self, name: &str, tag: &str) -> Option<String> {
        self.cli(&["chat", "status", &self.dir(name)])
            .line()
            .lines()
            .find(|l| l.starts_with(tag))
            .map(str::to_owned)
    }

    /// Every delivery `name`'s app has refused so far, with reasons.
    pub fn dropped(&self, name: &str) -> Vec<String> {
        self.cli(&["chat", "dropped", &self.dir(name)])
            .line()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    pub fn roster(&self, name: &str, tag: &str) -> Vec<String> {
        let Some(s) = self.chat_status(name, tag) else {
            return Vec::new();
        };
        let r = s
            .split(' ')
            .find_map(|f| f.strip_prefix("roster="))
            .unwrap_or("");
        let mut v: Vec<String> = r
            .split(',')
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        v.sort();
        v
    }

    /// alice (the origination node) creates a conversation and bob joins with one
    /// invitation; both synced.
    pub fn pair(&mut self) -> String {
        self.init("alice", true);
        self.init("bob", false);
        self.start("alice");
        self.start("bob");
        let tag = self
            .cli(&["chat", "create", &self.dir("alice"), "room"])
            .line();
        let token = self
            .cli(&["invite", &self.dir("alice"), "--chat", &tag])
            .line();
        self.join(&self.dir("bob"), &token).line();
        let want = {
            let mut v = vec![self.id("alice"), self.id("bob")];
            v.sort();
            v
        };
        self.sync_until("alice", "bob added", |n| n.roster("alice", &tag) == want);
        self.sync_until("bob", "bob joined", |n| n.roster("bob", &tag) == want);
        tag
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        for n in self.nodes.values_mut() {
            if let Some(mut c) = n.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}
