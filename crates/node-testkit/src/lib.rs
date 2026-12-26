//! Harness: real `node` processes on loopback, one temp data dir each,
//! and optionally on one test radio medium ([`Air`]).
//!
//! The caller names the `node` binary: `node`'s own integration tests pass
//! `env!("CARGO_BIN_EXE_node")`; the simulator workspace's equivalence tests
//! pass the production binary that `scripts/equivalence.sh` builds.

use std::collections::{BTreeMap, VecDeque};
use std::io::Read as _;
use std::net::{IpAddr, SocketAddr, TcpListener, UdpSocket};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use identity::NodeKey;
use mesh_core::cred::{self, Credential, Network};
use mesh_core::msg::{Capability, Right};
use mesh_core::{GroupTag, NodeId};
use node::app::Client;
use node::config::{InterfaceId, NodeConfig, Peer};
use node::crypto::KeySigner;

/// The QUIC interface name every cluster node is configured with.
pub const IFACE: &str = "lan";

/// The LoRa interface radio nodes are configured with
/// ([`Cluster::radio`]), and the medium it is on.
pub const RADIO: &str = "radio";
pub const MEDIUM: &str = "air";
/// The shortest interval of a radio node's LinkHello timer, s: short, so
/// that the suites bind and rebind in seconds.
pub const HELLO_S: u32 = 4;

/// The radio settings [`Cluster::radio`] gives the test medium's nodes:
/// fast ones (SF7 at 500 kHz) with no duty limit.
pub const MEM_LORA: &str = "freq 869525000 bw 500000 sf 7 cr 5 txp 14 duty 1";

/// The medium's link key, in every radio node's store.
const MEDIUM_KEY: [u8; 32] = [0x6d; 32];

/// The cluster's radio medium, and a fake RNode on it for each radio node
/// (`node`'s `test-support`: a LoRa interface whose serial path is a Unix
/// socket runs the RNode protocol over it). Each node's RNode listens on a
/// socket of its own ([`Air::path`]); it answers detection and echoes the
/// settings as an RNode does, puts every data frame the node sends on the
/// medium, and hands the node every frame another node sends, except
/// where the medium is cut ([`Cluster::cut_radio`]).
///
/// A node's RNode can be unplugged ([`Air::unplug`]): its connection
/// closes, which the node sees as a lost device, and nothing answers at
/// its path until it is plugged in again ([`Air::plug`]).
pub struct Air {
    pub medium: radio_link::medium::Medium,
    dir: PathBuf,
    /// Each plugged RNode, by address.
    rnodes: Mutex<BTreeMap<u16, Plugged>>,
}

/// The node's connection to a fake RNode, and the queue of bytes to write
/// to it.
type Conn = Arc<Mutex<Option<(UnixStream, Sender<Vec<u8>>)>>>;

/// A plugged fake RNode: its accept loop stops at `stop`.
struct Plugged {
    stop: Arc<AtomicBool>,
    conn: Conn,
}

impl Air {
    fn new(dir: PathBuf) -> Self {
        Self {
            medium: radio_link::medium::Medium::default(),
            dir,
            rnodes: Mutex::new(BTreeMap::new()),
        }
    }

    /// The serial path of the RNode at address `addr`.
    pub fn path(&self, addr: u16) -> PathBuf {
        self.dir.join(format!("rnode-{addr}.sock"))
    }

    /// Plug in the RNode at `addr`: it answers at its path.
    pub fn plug(&self, addr: u16) {
        let mut rnodes = self.rnodes.lock().unwrap();
        if rnodes.contains_key(&addr) {
            return;
        }
        let path = self.path(addr);
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let p = Plugged {
            stop: Arc::new(AtomicBool::new(false)),
            conn: Arc::new(Mutex::new(None)),
        };
        let (stop, slot, medium) = (p.stop.clone(), p.conn.clone(), self.medium.clone());
        std::thread::spawn(move || {
            for conn in listener.incoming() {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(conn) = conn else { continue };
                serve_rnode(addr, conn, &medium, &slot);
            }
        });
        rnodes.insert(addr, p);
    }

    /// Unplug the RNode at `addr`: the node's connection closes, and
    /// nothing answers at its path.
    pub fn unplug(&self, addr: u16) {
        let Some(p) = self.rnodes.lock().unwrap().remove(&addr) else {
            return;
        };
        p.stop.store(true, Ordering::Relaxed);
        // Wake the accept loop, which sees `stop`.
        let path = self.path(addr);
        let _ = UnixStream::connect(&path);
        let _ = std::fs::remove_file(&path);
        if let Some((c, _)) = p.conn.lock().unwrap().take() {
            let _ = c.shutdown(std::net::Shutdown::Both);
        }
    }

    /// Have the RNode at `addr` report device error `code` to its node
    /// (`CMD_ERROR`: 0x02 a failed transmission, 0x01 a radio that failed
    /// to start).
    pub fn device_error(&self, addr: u16, code: u8) {
        let rnodes = self.rnodes.lock().unwrap();
        let p = rnodes.get(&addr).expect("a plugged RNode");
        if let Some((_, tx)) = &*p.conn.lock().unwrap() {
            let _ = tx.send(rnode::kiss::encode(rnode::protocol::cmd::ERROR, &[code]));
        }
    }
}

/// Play an RNode at `addr` for the node on `conn`, on threads of its own,
/// the connection in `slot` (in place of an earlier one, which closes).
fn serve_rnode(addr: u16, conn: UnixStream, medium: &radio_link::medium::Medium, slot: &Conn) {
    use rnode::protocol::cmd;
    use std::io::Write as _;
    // Written on a thread of its own, so a node that stops reading never
    // holds up the medium.
    let mut out = conn.try_clone().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        for b in rx {
            if out.write_all(&b).is_err() {
                return;
            }
        }
    });
    let old = slot
        .lock()
        .unwrap()
        .replace((conn.try_clone().unwrap(), tx.clone()));
    if let Some((old, _)) = old {
        let _ = old.shutdown(std::net::Shutdown::Both);
    }
    let ear = tx.clone();
    medium.join(addr, move |f| {
        let _ = ear.send(rnode::kiss::encode(cmd::DATA, &f));
    });
    let medium = medium.clone();
    let mut conn = conn;
    std::thread::spawn(move || {
        let mut decoder = rnode::kiss::Decoder::default();
        let mut buf = [0; 1024];
        let mut frames = Vec::new();
        loop {
            let n = match conn.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            decoder.push(&buf[..n], &mut frames);
            for f in frames.drain(..).flatten() {
                let reply = match f.cmd {
                    cmd::DATA => {
                        medium.send(addr, &f.payload);
                        None
                    }
                    cmd::DETECT => Some(vec![cmd::DETECT_RESP]),
                    cmd::FW_VERSION => Some(vec![1, 86]),
                    cmd::PLATFORM => Some(vec![0x80]),
                    cmd::MCU => Some(vec![0x81]),
                    // Settings are echoed as applied.
                    cmd::FREQUENCY
                    | cmd::BANDWIDTH
                    | cmd::TX_POWER
                    | cmd::SF
                    | cmd::CR
                    | cmd::RADIO_STATE => Some(f.payload.clone()),
                    _ => None,
                };
                if let Some(p) = reply {
                    let _ = tx.send(rnode::kiss::encode(f.cmd, &p));
                }
            }
        }
    });
}

/// Node `name`'s address on the radio medium: its index, plus one.
fn radio_addr_of(nodes: &[NodeProc], name: &str) -> u16 {
    nodes.iter().position(|n| n.name == name).unwrap() as u16 + 1
}

/// The application every cluster client connects as, and every cluster
/// node's unicast receiver.
pub const APP: &str = "test";

/// Where `name`'s QUIC interface listens.
pub fn listen_of(c: &Cluster, name: &str) -> SocketAddr {
    NodeConfig::load(&c.nodes[c.idx(name)].cfg_path)
        .unwrap()
        .primary()
        .listen
}

pub struct NodeProc {
    pub name: String,
    pub dir: PathBuf,
    pub id: NodeId,
    pub cfg_path: PathBuf,
    pub child: Option<Child>,
    cred_flags: u8,
}

pub struct Cluster {
    _tmp: tempfile::TempDir,
    /// The `node` executable every process runs.
    bin: PathBuf,
    pub nodes: Vec<NodeProc>,
    pub admin: usize,
    /// The radio medium, once a node is on it ([`Cluster::radio`]).
    pub air: Option<Air>,
}

/// A port for a node to listen on at `ip`, taken from below the kernel's
/// ephemeral range (32768 and up on Linux).
///
/// Asking the kernel for port 0 and releasing it hands out an ephemeral
/// port, the range every node's outgoing QUIC socket draws from: another
/// node could take it before the node it was meant for starts, which
/// showed up as nodes that never came up. Nothing else on the machine
/// allocates from this range automatically.
///
/// Test processes run side by side (nextest runs each test in its own
/// process), and a port being free now doesn't stop another process
/// handing out the same one before either node binds it. So each port is
/// claimed with an exclusive lock on a file named after it, in a directory
/// every test process shares, and then checked free (UDP and TCP). The
/// lock is held until the process exits; the kernel drops it then, however
/// the process ends, so nothing goes stale.
pub fn reserve_port(ip: IpAddr) -> u16 {
    const LOW: u32 = 20_000;
    const RANGE: u32 = 12_000;
    static NEXT: AtomicU32 = AtomicU32::new(0);
    static HELD: Mutex<Vec<std::fs::File>> = Mutex::new(Vec::new());
    let dir = std::env::temp_dir().join("tycus-test-ports");
    std::fs::create_dir_all(&dir).unwrap();
    // Spread each process's starting point by pid; processes started
    // together still overlap, and the locks are what keep them apart.
    let base = std::process::id() % RANGE;
    for _ in 0..RANGE {
        let off = NEXT.fetch_add(1, Ordering::Relaxed) % RANGE;
        let port = (LOW + (base + off) % RANGE) as u16;
        let lock = std::fs::File::create(dir.join(port.to_string())).unwrap();
        if lock.try_lock().is_err() {
            continue;
        }
        let free = UdpSocket::bind((ip, port)).is_ok() && TcpListener::bind((ip, port)).is_ok();
        if free {
            HELD.lock().unwrap().push(lock);
            return port;
        }
    }
    panic!("no free port in {LOW}..{} on {ip}", LOW + RANGE);
}

/// Wait for a node started in `dir` to open its app socket. If it exits
/// first, or doesn't open it in time, fail with its exit status and the
/// end of its log (`dir/node.log`).
pub fn wait_ready(child: &mut Child, dir: &Path, name: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Ok(c) = Client::connect(&dir.join("app.sock"), APP) {
            drop(c);
            return;
        }
        let exited = child.try_wait().unwrap();
        if exited.is_some() || Instant::now() >= deadline {
            let mut log = String::new();
            if let Ok(mut f) = std::fs::File::open(dir.join("node.log")) {
                let _ = f.read_to_string(&mut log);
            }
            let tail: Vec<&str> = log.lines().rev().take(30).collect();
            let tail: Vec<&str> = tail.into_iter().rev().collect();
            panic!(
                "node {name} never opened its app socket ({}); last log lines:\n{}",
                match exited {
                    Some(s) => format!("exited: {s}"),
                    None => "still running after 20 s".to_owned(),
                },
                tail.join("\n")
            );
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Where a node's stderr goes: the terminal with `NODE_TEST_LOG`, else
/// `dir/node.log` (appended across restarts), read back by
/// [`wait_ready`] when a node fails to start.
pub fn node_stderr(dir: &Path) -> Stdio {
    if std::env::var_os("NODE_TEST_LOG").is_some() {
        Stdio::inherit()
    } else {
        std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join("node.log"))
            .map(Stdio::from)
            .unwrap()
    }
}

impl Cluster {
    /// Nodes `names`, links `edges`, each running the executable `bin`; the
    /// first node is the group admin.
    pub fn new(
        bin: impl Into<PathBuf>,
        names: &[&str],
        edges: &[(&str, &str)],
        caps: &str,
    ) -> Self {
        Self::new_with(bin, names, edges, caps, "")
    }

    /// As [`Cluster::new`], with extra config lines for every node.
    pub fn new_with(
        bin: impl Into<PathBuf>,
        names: &[&str],
        edges: &[(&str, &str)],
        caps: &str,
        extra: &str,
    ) -> Self {
        let bin = bin.into();
        assert!(bin.is_file(), "no node executable at {}", bin.display());
        let tmp = tempfile::tempdir().unwrap();
        let idx = |n: &str| names.iter().position(|x| *x == n).unwrap();
        let mut ids = Vec::new();
        let mut addrs = Vec::new();
        for n in names {
            let dir = tmp.path().join(n);
            node::daemon::create_data_dir(&dir).unwrap();
            let k = NodeKey::load_or_create(&dir.join("node.key")).unwrap();
            ids.push(k.node_id());
            let lo = IpAddr::from([127, 0, 0, 1]);
            addrs.push(SocketAddr::new(lo, reserve_port(lo)));
        }
        // A link is configured on one side (spec/net.md, Connection): edge
        // (a, b) is a peer line on b, which dials a. Neighbors the test
        // process plays (`Fake`, `Mallory`) come second, so they dial. No
        // route is configured: the nodes announce themselves (spec/net.md,
        // Routing), and `wait_routes` waits for that.
        let mut dials: Vec<Vec<usize>> = vec![Vec::new(); names.len()];
        for (a, b) in edges {
            dials[idx(b)].push(idx(a));
        }
        let mut nodes = Vec::new();
        for (i, n) in names.iter().enumerate() {
            let peers: Vec<Peer> = dials[i]
                .iter()
                .map(|&j| Peer {
                    name: names[j].to_owned(),
                    id: ids[j],
                    iface: InterfaceId::new(IFACE).unwrap(),
                    addr: addrs[j].into(),
                })
                .collect();
            let mut text = format!("name {n}\ninterface {IFACE} quic {}\n", addrs[i]);
            for p in &peers {
                text += &format!(
                    "peer {} {} {} {}\n",
                    p.name,
                    node::config::hex(&p.id),
                    p.iface,
                    p.addr
                );
            }
            text += &format!("caps {caps}\nttl 3600\nrefresh 30\nunicast_receiver {APP}\n{extra}");
            NodeConfig::parse(&text).unwrap();
            let dir = tmp.path().join(n);
            let cfg_path = dir.join("node.conf");
            std::fs::write(&cfg_path, text).unwrap();
            nodes.push(NodeProc {
                name: (*n).to_owned(),
                dir,
                id: NodeId(ids[i]),
                cfg_path,
                child: None,
                cred_flags: 0,
            });
        }
        let c = Self {
            _tmp: tmp,
            bin,
            nodes,
            admin: 0,
            air: None,
        };
        // Every node belongs to one network before it first starts.
        for n in &c.nodes {
            let net = c.network(&n.name);
            let mut store = node::store::Store::open(&n.dir.join("node.db")).unwrap();
            store
                .step(|t| t.put_network(&net.origination, &cred::encode_chain(&net.chain)))
                .unwrap();
        }
        c
    }

    /// The network `name` belongs to: the first node is its origination
    /// node, and issued every other node's credential (serial = the node's
    /// index). For neighbors played by the test process.
    pub fn network(&self, name: &str) -> Network {
        let origin = NodeKey::load_or_create(&self.nodes[0].dir.join("node.key")).unwrap();
        let i = self.idx(name);
        let chain = if i == 0 {
            Vec::new()
        } else {
            let key = NodeKey::load_or_create(&self.nodes[i].dir.join("node.key")).unwrap();
            vec![Credential::issue(
                &KeySigner(&origin),
                key.public(),
                self.nodes[i].cred_flags,
                i as u32,
            )]
        };
        Network {
            origination: origin.public(),
            chain,
        }
    }

    /// Re-issue `name`'s credential in its store with `flags` (e.g.
    /// `mesh_core::cred::MAY_GATEWAY`). No-op for the origination node (index 0).
    /// Must be called before `name` starts.
    pub fn set_cred_flags(&mut self, name: &str, flags: u8) {
        let i = self.idx(name);
        if i == 0 {
            return;
        }
        assert!(
            self.nodes[i].child.is_none(),
            "set_cred_flags({name}) called while running"
        );
        self.nodes[i].cred_flags = flags;
        let net = self.network(name);
        let mut store = node::store::Store::open(&self.nodes[i].dir.join("node.db")).unwrap();
        store
            .step(|t| t.put_network(&net.origination, &cred::encode_chain(&net.chain)))
            .unwrap();
    }

    /// Put nodes `names` on the cluster's radio medium, before they start:
    /// a LoRa interface [`RADIO`] each, at address [`Cluster::radio_addr`],
    /// on its fake RNode, plugged in, and the medium's key in its store.
    /// Radio settings are fast ones (SF7 at 500 kHz) with no duty limit.
    pub fn radio(&mut self, names: &[&str]) {
        let dir = self._tmp.path().to_owned();
        let air = self.air.get_or_insert_with(|| Air::new(dir));
        let paths: Vec<PathBuf> = names
            .iter()
            .map(|n| {
                let addr = radio_addr_of(&self.nodes, n);
                air.plug(addr);
                air.path(addr)
            })
            .collect();
        for (n, path) in names.iter().zip(paths) {
            self.lora(
                n,
                &path.display().to_string(),
                MEM_LORA,
                &format!(" hello {HELLO_S}"),
            );
        }
    }

    /// Plug radio node `name`'s RNode in, or unplug it ([`Air::unplug`]).
    pub fn plug_radio(&self, name: &str, plugged: bool) {
        let air = self.air.as_ref().expect("a radio medium");
        let addr = self.radio_addr(name);
        if plugged {
            air.plug(addr);
        } else {
            air.unplug(addr);
        }
    }

    /// Put each `(name, serial path)` on a real RNode at that path, before
    /// it starts, with `settings` (`freq <hz> bw <hz> sf <n> cr <n> txp
    /// <dbm> duty <fraction>`: `txp` goes on the interface line, the rest
    /// to the medium) and the default LinkHello timing.
    pub fn radio_hw(&mut self, nodes: &[(&str, &str)], settings: &str) {
        for (n, serial) in nodes {
            self.lora(n, serial, settings, "");
        }
    }

    fn lora(&mut self, name: &str, serial: &str, settings: &str, extra: &str) {
        let addr = self.radio_addr(name);
        let node = &self.nodes[self.idx(name)];
        // `txp <dbm>` is the interface's; the rest are the medium's.
        let mut words: Vec<&str> = settings.split_whitespace().collect();
        let k = words
            .iter()
            .position(|w| *w == "txp")
            .expect("txp in the radio settings");
        let txp = words[k + 1];
        words.drain(k..k + 2);
        let radio = node::config::parse_radio_params(&words).unwrap();
        let mut text = std::fs::read_to_string(&node.cfg_path).unwrap();
        text += &format!(
            "interface {RADIO} lora {serial} txp {txp} addr {addr} medium {MEDIUM}{extra}\n"
        );
        NodeConfig::parse(&text).unwrap();
        std::fs::write(&node.cfg_path, text).unwrap();
        let mut store = node::store::Store::open(&node.dir.join("node.db")).unwrap();
        store
            .step(|t| {
                t.put_medium(&node::invite::Medium {
                    name: MEDIUM.to_owned(),
                    key: MEDIUM_KEY,
                    radio,
                })
            })
            .unwrap();
    }

    /// `name`'s address on the radio medium: its index, plus one.
    pub fn radio_addr(&self, name: &str) -> u16 {
        radio_addr_of(&self.nodes, name)
    }

    /// Whether radio nodes `a` and `b` hear each other (`cut`: not).
    pub fn cut_radio(&self, a: &str, b: &str, cut: bool) {
        let air = self.air.as_ref().expect("a radio medium");
        air.medium.cut(self.radio_addr(a), self.radio_addr(b), cut);
    }

    /// What `on` calls its radio link to `peer` (in status keys).
    pub fn radio_link_name(&self, peer: &str) -> String {
        format!(
            "{RADIO}-{}",
            node::config::hex(&self.nodes[self.idx(peer)].id.0)
        )
    }

    /// Wait until `on` has `peer` bound on the radio (`up`), or not.
    pub fn wait_radio(&self, on: &str, peer: &str, up: bool, timeout: Duration) {
        let name = self.radio_link_name(peer);
        let deadline = Instant::now() + timeout;
        let mut c = self.client(on);
        while c.status().unwrap().is_up(&name) != up {
            assert!(
                Instant::now() < deadline,
                "{on}: radio link to {peer} never {}",
                if up { "came up" } else { "went down" }
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// Add config `lines` to `name`'s configuration, before it starts.
    pub fn configure(&self, name: &str, lines: &str) {
        let path = &self.nodes[self.idx(name)].cfg_path;
        let text = std::fs::read_to_string(path).unwrap() + lines;
        NodeConfig::parse(&text).unwrap();
        std::fs::write(path, text).unwrap();
    }

    pub fn idx(&self, name: &str) -> usize {
        self.nodes.iter().position(|n| n.name == name).unwrap()
    }

    pub fn start(&mut self, name: &str) {
        self.start_with(name, None);
    }

    /// Start `name`, optionally armed to abort at a failpoint.
    pub fn start_with(&mut self, name: &str, crash_at: Option<&str>) {
        let env: Vec<(&str, &str)> = crash_at.map(|p| ("NODE_CRASH_AT", p)).into_iter().collect();
        self.start_with_env(name, &env);
    }

    /// Start `name` with extra environment variables (failpoints:
    /// `NODE_CRASH_AT`, `NODE_FAIL_AT`).
    pub fn start_with_env(&mut self, name: &str, env: &[(&str, &str)]) {
        let i = self.idx(name);
        let n = &mut self.nodes[i];
        assert!(n.child.is_none(), "{name} already running");
        let mut cmd = Command::new(&self.bin);
        cmd.args(["run", n.dir.to_str().unwrap(), n.cfg_path.to_str().unwrap()])
            .stdout(Stdio::null())
            .stderr(node_stderr(&n.dir))
            .env("NODE_NAME", n.name.as_str());
        cmd.envs(env.iter().copied());
        let mut child = cmd.spawn().unwrap();
        let _ = std::fs::remove_file(n.dir.join("app.sock.ready"));
        wait_ready(&mut child, &n.dir, name);
        n.child = Some(child);
    }

    pub fn start_all(&mut self) {
        let names: Vec<String> = self.nodes.iter().map(|n| n.name.clone()).collect();
        for n in names {
            self.start(&n);
        }
    }

    /// SIGKILL: no shutdown path runs.
    pub fn kill(&mut self, name: &str) {
        let i = self.idx(name);
        if let Some(mut c) = self.nodes[i].child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    /// Send a signal (`STOP`, `CONT`, ...) to `name`'s process.
    pub fn signal(&self, name: &str, sig: &str) {
        let pid = self.nodes[self.idx(name)]
            .child
            .as_ref()
            .expect("running")
            .id();
        let ok = Command::new("kill")
            .args([&format!("-{sig}"), &pid.to_string()])
            .status()
            .unwrap()
            .success();
        assert!(ok, "kill -{sig} {pid}");
    }

    /// Wait for a process to exit on its own (e.g. a failpoint abort).
    pub fn wait_exit(&mut self, name: &str, timeout: Duration) -> bool {
        let i = self.idx(name);
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            if let Some(c) = self.nodes[i].child.as_mut()
                && let Ok(Some(_)) = c.try_wait()
            {
                self.nodes[i].child = None;
                return true;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    }

    pub fn client(&self, name: &str) -> Client {
        Client::wait(
            &self.nodes[self.idx(name)].dir.join("app.sock"),
            APP,
            Duration::from_secs(20),
        )
        .unwrap()
    }

    pub fn admin_key(&self) -> NodeKey {
        NodeKey::load_or_create(&self.nodes[self.admin].dir.join("node.key")).unwrap()
    }

    pub fn tag(&self) -> GroupTag {
        GroupTag::derive(&self.admin_key().public(), 1)
    }

    pub fn cap(&self, holder: &str, right: Right, version: u32) -> Capability {
        let k = self.admin_key();
        let id = self.nodes[self.idx(holder)].id;
        Capability::issue_with(&KeySigner(&k), 1, id, right, version)
    }

    /// What node `on` calls its link to `peer` (in status keys): the peer
    /// line's name if `on` dials it, else the peer's node id in hex (a
    /// neighbor recorded when it dialed in).
    pub fn link_name(&self, on: &str, peer: &str) -> String {
        let id = self.nodes[self.idx(peer)].id.0;
        NodeConfig::load(&self.nodes[self.idx(on)].cfg_path)
            .unwrap()
            .peers
            .into_iter()
            .find(|p| p.id == id)
            .map_or_else(|| node::config::hex(&id), |p| p.name)
    }

    /// Wait until every running node has a route to every other running
    /// node it reaches over QUIC links between running nodes (the
    /// cluster's edges): their announces have spread (spec/net.md,
    /// Routing).
    pub fn wait_routes(&self, timeout: Duration) {
        let running: Vec<usize> = (0..self.nodes.len())
            .filter(|i| self.nodes[*i].child.is_some())
            .collect();
        let mut adj: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for &m in &running {
            for p in NodeConfig::load(&self.nodes[m].cfg_path).unwrap().peers {
                let Some(j) = self.nodes.iter().position(|n| n.id.0 == p.id) else {
                    continue;
                };
                if running.contains(&j) {
                    adj.entry(m).or_default().push(j);
                    adj.entry(j).or_default().push(m);
                }
            }
        }
        let deadline = Instant::now() + timeout;
        for &m in &running {
            // Everything m reaches over running nodes' links.
            let mut seen = std::collections::BTreeSet::from([m]);
            let mut q = VecDeque::from([m]);
            while let Some(u) = q.pop_front() {
                for &v in adj.get(&u).into_iter().flatten() {
                    if seen.insert(v) {
                        q.push_back(v);
                    }
                }
            }
            seen.remove(&m);
            let want: Vec<NodeId> = seen.iter().map(|j| self.nodes[*j].id).collect();
            let mut c = self.client(&self.nodes[m].name);
            loop {
                let routes = c.status().unwrap().routes;
                let missing: Vec<&NodeId> = want
                    .iter()
                    .filter(|d| !routes.iter().any(|(r, _)| r == *d))
                    .collect();
                if missing.is_empty() {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{}: no route to {missing:?}",
                    self.nodes[m].name
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Wait until every node reports a live link to each of its peers,
    /// then until their routes have spread ([`Cluster::wait_routes`]).
    pub fn wait_links(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        for n in &self.nodes {
            if n.child.is_none() {
                continue;
            }
            // Its links: its own peer lines, and the others' that name it
            // (a link is configured on the side that dials).
            let want: usize = self
                .nodes
                .iter()
                .map(|m| {
                    let peers = NodeConfig::load(&m.cfg_path).unwrap().peers;
                    if m.id == n.id {
                        peers.len()
                    } else {
                        peers.iter().filter(|p| p.id == n.id.0).count()
                    }
                })
                .sum();
            let mut c = self.client(&n.name);
            loop {
                // QUIC links only: radio neighbors are found, not
                // configured (`wait_radio`).
                let up = c
                    .status()
                    .unwrap()
                    .links_up
                    .iter()
                    .filter(|l| l.iface != RADIO)
                    .count();
                if up == want {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "{}: {up}/{want} links up",
                    n.name
                );
                std::thread::sleep(Duration::from_millis(100));
            }
        }
        self.wait_routes(deadline.saturating_duration_since(Instant::now()));
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for n in &mut self.nodes {
            if let Some(mut c) = n.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
}

pub fn data_dir<'a>(c: &'a Cluster, name: &str) -> &'a Path {
    &c.nodes[c.idx(name)].dir
}

/// Drain `name`'s inbox for `wait`, acknowledging everything; returns the
/// payloads in arrival order and fails on a duplicate message id.
pub fn drain(c: &Cluster, name: &str, wait: Duration) -> Vec<Vec<u8>> {
    let mut cl = c.client(name);
    let mut ids = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let deadline = Instant::now() + wait;
    while Instant::now() < deadline {
        if let Some(d) = cl.next(Duration::from_millis(300)).unwrap() {
            assert!(
                ids.insert(d.msg_id),
                "{name}: duplicate application delivery"
            );
            cl.ack(d.src, d.msg_id).unwrap();
            out.push(d.payload);
        }
    }
    out
}

/// Wait until `name` has received payloads `want` (any order).
pub fn expect(c: &Cluster, name: &str, want: &[&[u8]], timeout: Duration) {
    let mut cl = c.client(name);
    let mut got = std::collections::BTreeSet::new();
    let want: std::collections::BTreeSet<Vec<u8>> = want.iter().map(|w| w.to_vec()).collect();
    let deadline = Instant::now() + timeout;
    while !want.is_subset(&got) {
        assert!(
            Instant::now() < deadline,
            "{name}: got {got:?}, want {want:?}"
        );
        if let Some(d) = cl.next(Duration::from_millis(300)).unwrap() {
            assert!(
                got.insert(d.payload.clone()),
                "{name}: duplicate application delivery"
            );
            assert!(
                want.contains(&d.payload),
                "{name}: unexpected {:?}",
                d.payload
            );
            cl.ack(d.src, d.msg_id).unwrap();
        }
    }
}

pub fn status(c: &Cluster, name: &str) -> node::app::Status {
    c.client(name).status().unwrap()
}

/// Wait until `f` holds, checking every 100 ms; fail naming `what` after
/// `timeout`.
pub fn wait_until(what: &str, timeout: Duration, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !f() {
        assert!(Instant::now() < deadline, "timed out waiting: {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}
