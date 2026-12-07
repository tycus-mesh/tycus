//! Harness for R3: a real OpenWrt router running the deployed `msg-node`
//! under procd, driven over ssh with the same CLI as the laptop nodes.
//!
//! `R3_ROUTER` names the router (`root@192.168.8.1`); `R3_LAN_IP` is this
//! machine's address on the router's LAN (laptop nodes listen there);
//! `R3_STORAGE` picks where the router keeps `node.db`: `flash` (default,
//! jffs2 in `/etc/msg-node`), `tmpfs` (`/tmp/msg-node`) or `usb`
//! (`/mnt/msgdata/msg-node`, an ext4 USB disk mounted by the operator).
#![allow(dead_code)]

use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use node::app::Status;
use serde::Serialize;

pub const DIR: &str = "/etc/msg-node";
pub const PORT: u16 = 4433;
pub const ENROLL_PORT: u16 = 4434;
/// Free space that must remain on the router's flash overlay, always.
pub const RESERVE_KB: u64 = 2048;
/// Traffic stops once this much is left (reserve plus a margin for what's
/// in flight), so the reserve itself is never touched.
pub const STOP_KB: u64 = RESERVE_KB + 512;
/// RAM to leave free when the database is on tmpfs.
pub const TMPFS_RESERVE_KB: u64 = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Storage {
    Flash,
    Tmpfs,
    Usb,
}

impl Storage {
    pub fn from_env() -> Self {
        match std::env::var("R3_STORAGE").as_deref() {
            Err(_) | Ok("flash") => Storage::Flash,
            Ok("tmpfs") => Storage::Tmpfs,
            Ok("usb") => Storage::Usb,
            Ok(o) => panic!("R3_STORAGE must be flash, tmpfs or usb, not {o}"),
        }
    }

    /// Directory holding `node.db`.
    pub fn db_dir(self) -> &'static str {
        match self {
            Storage::Flash => DIR,
            Storage::Tmpfs => "/tmp/msg-node",
            Storage::Usb => "/mnt/msgdata/msg-node",
        }
    }

    /// Mount point whose free space bounds the database.
    pub fn mount(self) -> &'static str {
        match self {
            Storage::Flash => "/overlay",
            Storage::Tmpfs => "/tmp",
            Storage::Usb => "/mnt/msgdata",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Storage::Flash => "flash",
            Storage::Tmpfs => "tmpfs",
            Storage::Usb => "usb",
        }
    }
}

pub struct Out {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

impl Out {
    pub fn line(&self) -> String {
        assert!(self.ok, "router command failed: {}", self.stderr);
        self.stdout.trim().to_owned()
    }
}

/// Process counters from `/proc/<pid>`.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Proc {
    pub pid: u32,
    pub rss_kb: u64,
    pub hwm_kb: u64,
    /// utime + stime, in clock ticks (100 Hz).
    pub cpu_ticks: u64,
}

/// Storage use on the router.
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct Disk {
    pub overlay_avail_kb: u64,
    pub db_mount_avail_kb: u64,
    pub data_dir_kb: u64,
    pub db_dir_kb: u64,
}

pub struct Router {
    pub host: String,
    pub ip: String,
    pub id: String,
    pub storage: Storage,
    ctl: String,
}

pub fn host() -> Option<String> {
    std::env::var("R3_ROUTER").ok()
}

impl Router {
    pub fn new(host: &str, storage: Storage) -> Self {
        let ip = host.rsplit('@').next().unwrap().to_owned();
        let ctl = format!("{}/r3-ssh-%r@%h", std::env::temp_dir().display());
        Self {
            host: host.to_owned(),
            ip,
            id: String::new(),
            storage,
            ctl,
        }
    }

    fn run_ssh(&self, cmd: &str, mux: bool) -> Out {
        let ctl = format!("ControlPath={}", self.ctl);
        let mut args = vec![
            "-o",
            "BatchMode=yes",
            "-o",
            "ConnectTimeout=5",
            "-o",
            "LogLevel=ERROR",
        ];
        if mux {
            args.extend([
                "-o",
                "ControlMaster=auto",
                "-o",
                &ctl,
                "-o",
                "ControlPersist=120",
            ]);
        } else {
            args.extend(["-o", "ControlMaster=no", "-o", "ControlPath=none"]);
        }
        let o = Command::new("ssh")
            .args(&args)
            .arg(&self.host)
            .arg(cmd)
            .output()
            .unwrap();
        Out {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    /// Over a shared connection; if that connection broke (the router
    /// rebooted under it), once more on a fresh one.
    pub fn try_ssh(&self, cmd: &str) -> Out {
        let o = self.run_ssh(cmd, true);
        if !o.ok && (o.stderr.contains("mux_client") || o.stderr.contains("master")) {
            let _ = std::fs::remove_file(self.ctl.replace("%r@%h", &self.host));
            return self.run_ssh(cmd, false);
        }
        o
    }

    pub fn ssh(&self, cmd: &str) -> String {
        let o = self.try_ssh(cmd);
        assert!(o.ok, "ssh {cmd:?} failed: {}", o.stderr);
        o.stdout
    }

    /// `msg-node <args>` on the router.
    pub fn cli(&self, args: &str) -> Out {
        self.try_ssh(&format!("msg-node {args}"))
    }

    /// Remove every trace of a previous run (service, identity, data).
    pub fn reset(&self) {
        self.ssh(&format!(
            "/etc/init.d/msg-node stop 2>/dev/null; /etc/init.d/msg-node disable 2>/dev/null; \
             rm -rf {DIR} /tmp/msg-node /mnt/msgdata/msg-node; true"
        ));
        if self.storage == Storage::Usb {
            let m = self.try_ssh("grep -q ' /mnt/msgdata ext4 ' /proc/mounts");
            assert!(
                m.ok,
                "USB storage selected but /mnt/msgdata isn't an ext4 mount"
            );
        }
    }

    /// `msg-node init`, with `profile` config lines and the storage's `db`
    /// line appended; then the service is enabled and started.
    pub fn init(&mut self, profile: &str) {
        self.reset();
        self.id = self
            .cli(&format!(
                "init {DIR} --listen {ip}:{PORT} --enroll {ip}:{ENROLL_PORT} --name r",
                ip = self.ip
            ))
            .line();
        let mut extra = profile.to_owned();
        if self.storage != Storage::Flash {
            extra += &format!("db {}/node.db\n", self.storage.db_dir());
        }
        self.prepare_db_dir();
        self.ssh(&format!("cat >> {DIR}/node.conf <<'EOF'\n{extra}EOF"));
        self.ssh("/etc/init.d/msg-node enable && /etc/init.d/msg-node start");
        self.wait_ready(Duration::from_secs(60));
    }

    /// Create the database directory where the storage needs one. On tmpfs
    /// this is gone after a reboot: an explicit operator step, measured.
    pub fn prepare_db_dir(&self) {
        if self.storage != Storage::Flash {
            self.ssh(&format!("mkdir -p {}", self.storage.db_dir()));
        }
    }

    /// After a reboot: tmpfs lost the database directory, and the USB disk
    /// isn't in fstab, so both need an operator step before the daemon
    /// can start (it refuses a missing directory: no fallback). Returns
    /// whether a step was needed.
    pub fn after_reboot(&self) -> bool {
        match self.storage {
            Storage::Flash => return false,
            Storage::Usb => {
                self.ssh("mkdir -p /mnt/msgdata && mount -t ext4 -o noatime /dev/sda /mnt/msgdata");
            }
            Storage::Tmpfs => {}
        }
        self.prepare_db_dir();
        self.restart();
        true
    }

    /// Wait until the daemon answers on its control socket.
    pub fn wait_ready(&self, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        loop {
            if self.cli(&format!("status {DIR} --json")).ok {
                return;
            }
            assert!(Instant::now() < deadline, "router daemon never answered");
            std::thread::sleep(Duration::from_millis(500));
        }
    }

    pub fn status(&self) -> Status {
        let out = self.cli(&format!("status {DIR} --json")).line();
        serde_json::from_str(&out).unwrap()
    }

    /// [`Router::status`] with every table's row count (a scan per table
    /// on the router: only where a report includes them).
    pub fn status_with_rows(&self) -> Status {
        let out = self.cli(&format!("status {DIR} --json --rows")).line();
        serde_json::from_str(&out).unwrap()
    }

    pub fn try_status(&self) -> Option<Status> {
        let o = self.cli(&format!("status {DIR} --json"));
        o.ok.then(|| serde_json::from_str(o.stdout.trim()).ok())
            .flatten()
    }

    pub fn pid(&self) -> Option<u32> {
        // `pidof` matches the executable, not ssh's own command line.
        self.try_ssh("pidof msg-node")
            .stdout
            .split_whitespace()
            .next()
            .and_then(|p| p.parse().ok())
    }

    pub fn proc(&self) -> Proc {
        let Some(pid) = self.pid() else {
            return Proc::default();
        };
        let out = self.ssh(&format!(
            "grep -E '^Vm(RSS|HWM)' /proc/{pid}/status; cat /proc/{pid}/stat"
        ));
        let mut p = Proc {
            pid,
            ..Proc::default()
        };
        for l in out.lines() {
            let kb = || l.split_whitespace().nth(1).unwrap().parse().unwrap();
            if l.starts_with("VmRSS") {
                p.rss_kb = kb();
            } else if l.starts_with("VmHWM") {
                p.hwm_kb = kb();
            } else if let Some(rest) = l.rsplit_once(") ").map(|x| x.1) {
                // Fields after the command: state is field 3, utime 14, stime 15.
                let f: Vec<&str> = rest.split_whitespace().collect();
                p.cpu_ticks = f[11].parse::<u64>().unwrap() + f[12].parse::<u64>().unwrap();
            }
        }
        p
    }

    pub fn disk(&self) -> Disk {
        self.try_disk().expect("router unreachable")
    }

    /// `None` while the router can't be reached (rebooting).
    pub fn try_disk(&self) -> Option<Disk> {
        let o = self.try_ssh(&format!(
            "df -k /overlay {m} | awk 'NR>1 {{print $4}}'; du -sk {DIR} | cut -f1; \
             du -sk {db} 2>/dev/null | cut -f1 || echo 0",
            m = self.storage.mount(),
            db = self.storage.db_dir()
        ));
        if !o.ok {
            return None;
        }
        let v: Vec<u64> = o
            .stdout
            .lines()
            .map(|l| l.trim().parse().unwrap_or(0))
            .collect();
        (v.len() >= 3).then(|| Disk {
            overlay_avail_kb: v[0],
            db_mount_avail_kb: v[1],
            data_dir_kb: v[2],
            db_dir_kb: *v.get(3).unwrap_or(&0),
        })
    }

    /// procd's view of the service: running, and its instance's start
    /// count (respawns).
    pub fn service(&self) -> serde_json::Value {
        let out = self.ssh("ubus call service list '{\"name\":\"msg-node\"}'");
        serde_json::from_str(&out).unwrap_or(serde_json::Value::Null)
    }

    /// Daemon and procd log lines since boot.
    pub fn log(&self) -> String {
        self.ssh("logread -e msg-node | tail -200")
    }

    pub fn restart(&self) {
        self.ssh("/etc/init.d/msg-node restart");
    }

    /// SIGKILL the daemon; procd respawns it.
    pub fn kill9(&self) {
        let pid = self.pid().expect("daemon not running");
        self.ssh(&format!("kill -9 {pid}"));
    }

    /// Full reboot; returns once ssh answers again.
    pub fn reboot(&self, timeout: Duration) {
        let _ = self.try_ssh("reboot");
        // Wait for it to go away, then come back.
        let deadline = Instant::now() + timeout;
        std::thread::sleep(Duration::from_secs(10));
        loop {
            if self.try_ssh("true").ok {
                return;
            }
            assert!(Instant::now() < deadline, "router didn't come back");
            std::thread::sleep(Duration::from_secs(2));
        }
    }

    /// Router's clock (unix ms), to relate logread lines to readiness.
    pub fn now_ms(&self) -> u64 {
        // BusyBox `date` has no %N.
        self.ssh("date +%s").trim().parse::<u64>().unwrap() * 1000
    }
}

/// Polls free space while a workload runs. Generators check `stop()`
/// before each unit of work; the run records the lowest point seen.
pub struct Guard {
    stop: Arc<AtomicBool>,
    min_overlay: Arc<AtomicU64>,
    min_db: Arc<AtomicU64>,
    done: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
    pub tripped_at: Arc<Mutex<Option<String>>>,
}

#[derive(Debug, Serialize)]
pub struct GuardReport {
    pub tripped: Option<String>,
    pub reserve_crossed: bool,
    pub min_overlay_kb: u64,
    pub min_db_mount_kb: u64,
}

impl Guard {
    pub fn start(r: &Router) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicBool::new(false));
        let min_overlay = Arc::new(AtomicU64::new(u64::MAX));
        let min_db = Arc::new(AtomicU64::new(u64::MAX));
        let tripped_at = Arc::new(Mutex::new(None));
        let rr = Router::new(&r.host, r.storage);
        let (s, d, mo, md, t) = (
            stop.clone(),
            done.clone(),
            min_overlay.clone(),
            min_db.clone(),
            tripped_at.clone(),
        );
        let storage = r.storage;
        let handle = std::thread::spawn(move || {
            while !d.load(Ordering::Relaxed) {
                let Some(disk) = rr.try_disk() else {
                    std::thread::sleep(Duration::from_secs(2));
                    continue;
                };
                mo.fetch_min(disk.overlay_avail_kb, Ordering::Relaxed);
                md.fetch_min(disk.db_mount_avail_kb, Ordering::Relaxed);
                let db_reserve = match storage {
                    Storage::Flash | Storage::Usb => STOP_KB,
                    Storage::Tmpfs => TMPFS_RESERVE_KB,
                };
                let why = if disk.overlay_avail_kb <= STOP_KB {
                    Some(format!("overlay {} KiB free", disk.overlay_avail_kb))
                } else if disk.db_mount_avail_kb <= db_reserve {
                    Some(format!(
                        "{} {} KiB free",
                        storage.mount(),
                        disk.db_mount_avail_kb
                    ))
                } else {
                    None
                };
                if let Some(w) = why {
                    t.lock().unwrap().get_or_insert(w);
                    s.store(true, Ordering::Relaxed);
                }
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        Self {
            stop,
            min_overlay,
            min_db,
            done,
            handle: Some(handle),
            tripped_at,
        }
    }

    pub fn stop(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    pub fn finish(mut self) -> GuardReport {
        self.done.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            h.join().unwrap();
        }
        let min_overlay = self.min_overlay.load(Ordering::Relaxed);
        let r = GuardReport {
            reserve_crossed: min_overlay < RESERVE_KB,
            tripped: self.tripped_at.lock().unwrap().clone(),
            min_overlay_kb: self.min_overlay.load(Ordering::Relaxed),
            min_db_mount_kb: self.min_db.load(Ordering::Relaxed),
        };
        // Checked by `save`, after the results are written.
        r
    }
}

/// Write `value` to `results/r3/<name>-<storage>.json` (repo root).
/// Writes `results/<R3_RESULTS or "r3">/<name>-<storage>.json`, so a later
/// round (e.g. `R3_RESULTS=r3_1/router`) doesn't overwrite R3's baseline.
pub fn save(name: &str, storage: Storage, value: &serde_json::Value) {
    let sub = std::env::var("R3_RESULTS").unwrap_or_else(|_| "r3".to_owned());
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../results")
        .join(sub);
    std::fs::create_dir_all(&root).unwrap();
    let path = root.join(format!("{name}-{}.json", storage.name()));
    std::fs::write(&path, serde_json::to_string_pretty(value).unwrap()).unwrap();
    eprintln!("wrote {}", path.display());
    assert!(
        value["guard"]["reserve_crossed"] != serde_json::Value::Bool(true),
        "flash reserve crossed: {}",
        value["guard"]
    );
}
