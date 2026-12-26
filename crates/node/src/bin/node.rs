//! `node`: provision and run a node, and talk through it.
//!
//! ```text
//! node init <dir> --listen <addr> [--enroll <addr>] [--name <n>] [--origination]
//!           [--interface <name>]          # the QUIC interface's name (default quic0)
//!                                         # --origination: this node's key anchors a
//!                                         # new network
//! node run <dir> [<config>]               # until SIGTERM (config: <dir>/node.conf)
//! node rename-interface <dir> <old> <new> [<config>]
//!                                         # move the peers enrolled over an interface
//!                                         # to its new name (node stopped; then edit
//!                                         # the config)
//! node medium <dir> <name> freq <hz> bw <hz> sf <n> cr <n> duty <fraction> [<config>]
//!                                         # create a radio medium: a link key and these
//!                                         # radio parameters (origination node, stopped;
//!                                         # duty: 0.01 is 1%, at most four decimals).
//!                                         # Enrollment hands it on, and a `lora`
//!                                         # interface line names it
//! node reset-state <dir> [<config>]       # discard custody and routing state, keep
//!                                         # enrollment and group membership (node
//!                                         # stopped; a manual tool, which no
//!                                         # migration runs)
//! node export <dir> -o <file> [--passphrase-stdin] [--low-mem] [<config>]
//!                                         # export encrypted `.tycus` identity backup
//!                                         # (spec/backup.md); prints generated 30-digit
//!                                         # recovery code unless --passphrase-stdin
//! node import <new-dir> <file> [--listen <addr>] [--enroll <addr>] [--interface <name>]
//!                                         # restore into a path that does not exist, reading
//!                                         # recovery code/passphrase from stdin
//! node invite <dir> [--may-add] [--gateway] [--ttl <s>] [--chat <tag> | --offer-stdin]
//!                                         # --may-add makes a network admin;
//!                                         # --gateway authorizes gateway announces
//!                                         # (origination node only); --offer-stdin
//!                                         # reads an external `chat2:…` offer from stdin
//! node enroll resume <dir>                # re-enable delegated enrollment
//!                                         # (`msg-admin/1`) on a restored
//!                                         # origination node after reconciling
//!                                         # administrators and revocations
//! node join <dir>                         # enroll with the token read from stdin (+ ask
//!                                         # to join the chat it offers); never an
//!                                         # argument, which other users see
//! node revoke-node <dir> <node-id>        # revoke a node from the network, for good
//!                                         # (origination node only)
//! node peers <dir>
//! node resolve <dir> <service>          # the nearest node offering it, or none
//! node status <dir> [--json [--rows]]     # --rows: also count every table's rows
//! node tail <dir> <app>                   # print and acknowledge an application's
//!                                         # raw deliveries
//! node unsubscribe <dir> <app> <tag>      # as <app>, drop its local subscription to
//!                                         # a group; its undelivered messages are
//!                                         # discarded
//!
//! node chat create <dir> <name> [--mailboxes <id,…>] [--pq]
//!                                         # prints the tag; --pq: a post-quantum
//!                                         # group, at most 8 members, for good
//! node chat rename <dir> <tag> <name>     # admin: rename (or "" to clear)
//! node chat mailboxes <dir> <tag> [--set <id,…> | --clear | --sync]  # list or update group mailboxes
//! node chat offer <dir> <tag> [--ttl <s>] # prints a chat offer
//! node chat accept <dir>                  # reads the offer from the first line of stdin
//! node chat rejoin <dir> <tag>            # knock again (out of sync)
//! node chat rotate <dir> <tag>            # rotate leaf encryption key (PCS)
//! node chat rehome <dir> <tag> [--mailboxes <id,…>] [--members <id,…>] [--ttl <s>] [--pq]
//!                                         # move to a new group this node administers;
//!                                         # --pq makes the new one post-quantum
//! node chat leave <dir> <tag>             # propose own removal; again: close now
//! node chat sync <dir>                     # also sends again what got no ack in time
//! node chat run <dir>                      # `sync` on each delivery or due retry, until killed
//! node chat send <dir> <tag>              # reads UTF-8 text through EOF, including newlines
//! node chat react <dir> <tag> <src> <id> <emoji|--remove> # react to a message
//! node chat retry <dir> <tag> <id>         # send again a message not delivered
//! node chat remove <dir> <tag> <node-id>
//! node chat history <dir> <tag>           # "<src> <id> <state> <text>" per line, controls escaped
//! node chat status <dir>                   # also joins still waiting for the admin
//! node chat dropped <dir>                 # deliveries refused, with reasons
//! ```
//! Network enrollment (`invite`/`join`) and conversation membership
//! (`chat …`) are separate layers: a relay enrolls without ever running
//! `chat`. `invite --chat` and `join` combine them for one user step: the
//! token carries the chat offer as opaque text.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{Result, anyhow, bail, ensure};
use identity::NodeKey;
use mesh_core::NodeId;
use node::app::Client;
#[cfg(feature = "chat")]
use node::chat::envelope::Offer;
#[cfg(feature = "chat")]
use node::chat::{Chat, GroupAvatar, GroupType};
use node::config::{NodeConfig, hex};
use node::daemon::{self, Paths};
use node::invite::Token;

fn paths(dir: &str) -> Paths {
    Paths {
        data: PathBuf::from(dir),
    }
}

/// The application name of the chat verbs (and of `join`, which may accept
/// a chat offer): `node init` makes it the unicast receiver.
const CHAT: &str = "chat";
/// The application name of the node's own verbs (status, peers, invite).
const NODE: &str = "node";

/// The node's socket, as application `app`.
fn client(dir: &str, app: &str) -> Result<Client> {
    Client::connect(&paths(dir).socket(), app)
}

fn key(dir: &str) -> Result<NodeKey> {
    NodeKey::load_or_create(&paths(dir).key())
}

#[cfg(feature = "chat")]
fn chat(dir: &str) -> Result<Chat<NodeKey>> {
    Chat::open(Path::new(dir), key(dir)?)
}

/// `--flag value` lookup.
fn opt<'a>(args: &'a [&'a str], flag: &str) -> Option<&'a str> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1])
}

fn has(args: &[&str], flag: &str) -> bool {
    args.contains(&flag)
}

/// Refuses anything in `args` but `values`, which take one, and `flags`.
#[cfg(feature = "chat")]
fn check_args(args: &[&str], values: &[&str], flags: &[&str]) -> Result<()> {
    let mut args = args.iter();
    while let Some(a) = args.next() {
        if values.contains(a) {
            ensure!(args.next().is_some(), "{a} needs a value");
        } else {
            ensure!(flags.contains(a), "unknown argument {a:?}");
        }
    }
    Ok(())
}

fn tag(s: &str) -> Result<mesh_core::GroupTag> {
    use anyhow::Context as _;
    Ok(mesh_core::GroupTag(
        node::config::unhex16(s).context("group tag")?,
    ))
}

/// A chat message id: 16 hex chars, as `chat history` prints it.
#[cfg(feature = "chat")]
fn msg_id(s: &str) -> Result<[u8; 8]> {
    anyhow::ensure!(
        s.is_ascii() && s.len() == 16,
        "message id must be 16 hex chars"
    );
    let mut out = [0u8; 8];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16)?;
    }
    Ok(out)
}

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    match a.as_slice() {
        ["init", dir, rest @ ..] => init(dir, rest),
        ["run", dir] => {
            let p = paths(dir);
            let cfg = NodeConfig::load(&p.data.join("node.conf"))?;
            daemon::run(cfg, p)
        }
        ["run", dir, config] => daemon::run(NodeConfig::load(Path::new(config))?, paths(dir)),
        ["rename-interface", dir, old, new, config @ ..] if config.len() <= 1 => {
            let p = paths(dir);
            let config = match config {
                [c] => PathBuf::from(c),
                _ => p.data.join("node.conf"),
            };
            let peers = daemon::rename_interface(&NodeConfig::load(&config)?, &p, old, new)?;
            println!("renamed interface {old} to {new}: {peers} enrolled peers");
            Ok(())
        }
        ["medium", dir, name, rest @ ..] if (10..=11).contains(&rest.len()) => {
            let p = paths(dir);
            let (params, config) = rest.split_at(10);
            let radio = node::config::parse_radio_params(params)?;
            let config = match config {
                [c] => PathBuf::from(c),
                _ => p.data.join("node.conf"),
            };
            daemon::create_medium(&NodeConfig::load(&config)?, &p, name, radio)?;
            println!("created medium {name}");
            Ok(())
        }
        ["medium", ..] => bail!(
            "usage: node medium <dir> <name> freq <hz> bw <hz> sf <n> cr <n> duty <fraction> \
             [<config>]"
        ),
        ["reset-state", dir, config @ ..] if config.len() <= 1 => {
            let p = paths(dir);
            let config = match config {
                [c] => PathBuf::from(c),
                _ => p.data.join("node.conf"),
            };
            let db = NodeConfig::load(&config)?.db.unwrap_or_else(|| p.db());
            // The daemon holds the database exclusively: this fails while
            // the node runs.
            let dropped = node::store::Store::reset_state(&db).map_err(|e| {
                e.context(format!("resetting {} (is the node stopped?)", db.display()))
            })?;
            let n: u64 = dropped.iter().map(|(_, n)| n).sum();
            println!("discarded {n} state rows (enrollment and group membership kept):");
            for (t, n) in dropped.iter().filter(|(_, n)| *n > 0) {
                println!("  {t}: {n}");
            }
            Ok(())
        }
        ["keygen", dir] => {
            daemon::create_data_dir(Path::new(dir))?;
            println!("{}", hex(&key(dir)?.node_id()));
            Ok(())
        }
        #[cfg(feature = "backup")]
        ["export", dir, rest @ ..] => export_cmd(dir, rest),
        #[cfg(not(feature = "backup"))]
        ["export", ..] => bail!("this build has no backup feature (relay-only)"),
        #[cfg(feature = "backup")]
        ["import", args @ ..] if has(args, "--force") => bail!(
            "--force has been removed. Import into a new directory and switch to it after a successful restore"
        ),
        #[cfg(feature = "backup")]
        ["import", dir, file, rest @ ..] => import_cmd(dir, file, rest),
        #[cfg(not(feature = "backup"))]
        ["import", ..] => bail!("this build has no backup feature (relay-only)"),
        ["invite", dir, rest @ ..] => {
            use mesh_core::cred::{MAY_ADD, MAY_GATEWAY};
            let ttl = opt(rest, "--ttl")
                .map(str::parse)
                .transpose()?
                .unwrap_or(600);
            let mut flags = 0;
            if has(rest, "--may-add") {
                flags |= MAY_ADD;
            }
            if has(rest, "--gateway") {
                flags |= MAY_GATEWAY;
            }
            let chat_tag = opt(rest, "--chat");
            let offer_stdin = has(rest, "--offer-stdin");
            ensure!(
                !(chat_tag.is_some() && offer_stdin),
                "cannot use both --chat and --offer-stdin"
            );
            let offer = if let Some(t) = chat_tag {
                #[cfg(feature = "chat")]
                {
                    Some(chat(dir)?.offer(tag(t)?, ttl)?.encode())
                }
                #[cfg(not(feature = "chat"))]
                {
                    let _ = t;
                    bail!("--chat needs a build with the chat feature");
                }
            } else if offer_stdin {
                Some(read_offer_stdin()?)
            } else {
                None
            };
            println!("{}", client(dir, NODE)?.invite(flags, ttl, offer)?);
            Ok(())
        }
        ["enroll", "resume", dir] => client(dir, NODE)?.resume_delegated_enroll(),
        ["enroll", ..] => bail!("usage: node enroll resume <dir>"),
        ["join", dir] => join(dir),
        ["revoke-node", dir, node] => {
            client(dir, NODE)?.revoke_node(NodeId(node::config::unhex16(node)?))
        }
        ["peers", dir] => {
            for p in client(dir, NODE)?.peers()? {
                let up = if p.up { "up" } else { "down" };
                println!("{} {} {up}", p.name, hex(&p.node_id.0));
            }
            Ok(())
        }
        ["resolve", dir, service] => {
            match client(dir, NODE)?.resolve(service)? {
                Some(n) => println!("{}", hex(&n.0)),
                None => println!("none"),
            }
            Ok(())
        }
        ["status", dir] => {
            println!("{:#?}", client(dir, NODE)?.status()?);
            Ok(())
        }
        ["status", dir, "--json"] => {
            println!("{}", serde_json::to_string(&client(dir, NODE)?.status()?)?);
            Ok(())
        }
        ["status", dir, "--json", "--rows"] => {
            println!(
                "{}",
                serde_json::to_string(&client(dir, NODE)?.status_with_rows()?)?
            );
            Ok(())
        }
        ["tail", dir, app] => {
            let mut c = client(dir, app)?;
            loop {
                if let Some(d) = c.next(Duration::from_secs(30))? {
                    println!(
                        "{} from {:?}: {} bytes",
                        hex(&d.msg_id.0),
                        d.src,
                        d.payload.len()
                    );
                    c.ack(d.src, d.msg_id)?;
                }
            }
        }
        ["unsubscribe", dir, app, t] => client(dir, app)?.unsubscribe(tag(t)?),
        #[cfg(feature = "chat")]
        ["chat", cmd, dir, rest @ ..] => chat_cmd(cmd, dir, rest),
        #[cfg(not(feature = "chat"))]
        ["chat", ..] => bail!("this build has no chat app (relay-only)"),
        _ => bail!(
            "usage: see `node` source header (init | run | rename-interface | medium | reset-state | invite | enroll resume | join | revoke-node | peers | resolve | status | tail | unsubscribe | chat …)"
        ),
    }
}

fn init(dir: &str, rest: &[&str]) -> Result<()> {
    let listen = opt(rest, "--listen").ok_or_else(|| anyhow!("--listen <addr> is required"))?;
    let listen: std::net::SocketAddr = listen.parse()?;
    let enroll = match opt(rest, "--enroll") {
        Some(e) => e.parse()?,
        None => std::net::SocketAddr::new(listen.ip(), listen.port() + 1),
    };
    daemon::create_data_dir(Path::new(dir))?;
    let conf = Path::new(dir).join("node.conf");
    ensure!(!conf.exists(), "{} already exists", conf.display());
    let k = key(dir)?;
    let name = opt(rest, "--name")
        .map(str::to_owned)
        .unwrap_or_else(|| hex(&k.node_id()[..4]));
    let iface = opt(rest, "--interface").unwrap_or("quic0");
    let mut text = format!(
        "version {}\nname {name}\ninterface {iface} quic {listen}\nenroll {enroll}\n",
        node::config::CONFIG_VERSION
    );
    // Unicast (Knock and Welcome envelopes) is the chat app's.
    if cfg!(feature = "chat") {
        text += &format!("unicast_receiver {CHAT}\n");
    }
    let cfg = NodeConfig::parse(&text)?;
    std::fs::write(&conf, text)?;
    if has(rest, "--origination") {
        daemon::originate(&cfg, &paths(dir))?;
    }
    println!("{}", hex(&k.node_id()));
    Ok(())
}

/// Enroll with the issuer; when the token carries a chat offer, wait for
/// the link and ask to join the conversation.
/// Enroll with the invite token on stdin's first line: an argument would
/// show in the process list and shell history.
fn join(dir: &str) -> Result<()> {
    let mut token = String::new();
    std::io::stdin().read_line(&mut token)?;
    let token = token.trim();
    let t = Token::decode(token)?;
    let mut c = client(dir, CHAT)?;
    c.enroll(token)?;
    let issuer = NodeId(t.issuer_id());
    let deadline = Instant::now() + Duration::from_secs(30);
    while !c.peers()?.iter().any(|p| p.node_id == issuer && p.up) {
        ensure!(
            Instant::now() < deadline,
            "link to the issuer didn't come up"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    #[cfg(feature = "chat")]
    if let Some(offer) = &t.offer {
        chat(dir)?.accept(&Offer::decode(offer)?, &mut c)?;
    }
    #[cfg(not(feature = "chat"))]
    if t.offer.is_some() {
        bail!("enrolled, but the token's chat offer needs a build with the chat feature");
    }
    println!("{}", hex(&issuer.0));
    Ok(())
}

#[cfg(feature = "backup")]
fn read_passphrase_stdin() -> Result<String> {
    #[cfg(unix)]
    struct EchoGuard {
        fd: libc::c_int,
        orig: libc::termios,
    }
    #[cfg(unix)]
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: restores the saved termios flags on stdin.
            unsafe {
                libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
            }
        }
    }

    #[cfg(unix)]
    let _echo_guard = unsafe {
        let fd = libc::STDIN_FILENO;
        if libc::isatty(fd) == 1 {
            let mut term: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut term) == 0 {
                let orig = term;
                term.c_lflag &= !libc::ECHO;
                if libc::tcsetattr(fd, libc::TCSANOW, &term) == 0 {
                    eprint!("Passphrase: ");
                    Some(EchoGuard { fd, orig })
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    #[cfg(unix)]
    if _echo_guard.is_some() {
        eprintln!();
    }
    let trimmed = line.trim_end_matches(['\r', '\n']);
    ensure!(!trimmed.is_empty(), "empty passphrase on stdin");
    Ok(trimmed.to_owned())
}

#[cfg(feature = "backup")]
fn export_cmd(dir: &str, rest: &[&str]) -> Result<()> {
    let out = opt(rest, "-o")
        .or_else(|| opt(rest, "--out"))
        .ok_or_else(|| anyhow!("usage: node export <dir> -o <file> [--passphrase-stdin] [--low-mem] [--config <path>]"))?;
    let config = opt(rest, "--config").map(Path::new);
    let kdf = if has(rest, "--low-mem") {
        node::backup::KdfParams::low_mem()
    } else {
        node::backup::KdfParams::default()
    };
    let generated = !has(rest, "--passphrase-stdin");
    let passphrase = if generated {
        node::backup::generate_recovery_code()
    } else {
        read_passphrase_stdin()?
    };
    let summary =
        node::backup::export_dir(Path::new(dir), config, Path::new(out), &passphrase, kdf)?;
    eprintln!(
        "exported {} ({} bytes, network={}, media={}, chat={}) to {out}",
        hex(&summary.node_id.0),
        summary.bytes,
        summary.has_network,
        summary.media_count,
        summary.has_chat,
    );
    if summary.is_origination {
        eprintln!("warning: this backup contains the network's origination key; store securely");
    }
    if generated {
        eprintln!("save this 30-digit recovery code (it is not stored in the backup file):");
        println!("{passphrase}");
    }
    Ok(())
}

#[cfg(feature = "backup")]
fn import_cmd(dir: &str, file: &str, rest: &[&str]) -> Result<()> {
    let mut opts = node::backup::ImportOptions::default();
    if let Some(listen) = opt(rest, "--listen") {
        opts.listen = listen.parse()?;
    }
    if let Some(enroll) = opt(rest, "--enroll") {
        opts.enroll = Some(enroll.parse()?);
    }
    if let Some(iface) = opt(rest, "--interface") {
        opts.primary_iface = iface.to_owned();
    }
    let passphrase = read_passphrase_stdin()?;
    let summary = node::backup::import_dir(Path::new(dir), Path::new(file), &passphrase, opts)?;
    eprintln!(
        "restored {} ({}, network={}, media={}, admin_archived={}, member_rejoins={})",
        hex(&summary.node_id.0),
        summary.node_name,
        summary.has_network,
        summary.media_count,
        summary.admin_archived,
        summary.member_rejoins,
    );
    if summary.is_origination {
        eprintln!(
            "Delegated enrollment (`msg-admin/1`) is paused after restoring an origination node. \
             Sync revocations from peers or revoke stale administrators with `node revoke-node`, \
             then run `node enroll resume {dir}`."
        );
    }
    if summary.admin_archived > 0 {
        eprintln!(
            "Your restored admin conversations are read-only. Use `node chat create` to start a new conversation and invite the intended members."
        );
    }
    println!("{}", hex(&summary.node_id.0));
    Ok(())
}

/// How often `chat run` passes while the node refuses held actions
/// (they are offered again each pass).
#[cfg(feature = "chat")]
const RUN_TICK: Duration = Duration::from_secs(1);
/// The longest `chat run` waits for a delivery between passes. It bounds
/// how late it notices timed work that no delivery announces: old
/// buffered messages, and an action or deadline another `chat` verb left
/// while `run` was waiting (a refused send is offered again within this,
/// not within [`RUN_TICK`]).
#[cfg(feature = "chat")]
const RUN_WAIT_MAX: Duration = Duration::from_secs(60);
/// Backoff bounds after a failed `chat run` pass (the daemon down, a
/// delivery that can't be handled now): doubling, reset by a good pass.
#[cfg(feature = "chat")]
const RUN_BACKOFF_MIN: Duration = Duration::from_secs(1);
#[cfg(feature = "chat")]
const RUN_BACKOFF_MAX: Duration = Duration::from_secs(30);

#[cfg(feature = "chat")]
fn print_sync(s: &node::chat::SyncStats) {
    println!(
        "processed {} duplicates {} dropped {}",
        s.processed, s.duplicates, s.dropped
    );
}

/// `chat sync` passes until killed. Between passes it waits on the node
/// for a delivery (spec/app.md §5, `Next`), at most until the next unacked
/// message's deadline and at most [`RUN_WAIT_MAX`], and passes again once
/// one arrives. While the node refuses held actions it passes every
/// [`RUN_TICK`] instead. Each pass opens
/// the chat state and drops it before waiting, so other `chat` verbs
/// (which take the same lock) wait at most one pass. A failed pass is
/// reported and retried after a backoff, since the daemon may come back; a
/// directory with no node key, or a key or chat state that won't open,
/// fails at once.
#[cfg(feature = "chat")]
fn run_chat(dir: &str) -> Result<()> {
    // `chat` would create a key (and the directory) that no node uses.
    let key = paths(dir).key();
    ensure!(
        key.exists(),
        "no node key at {} (node init first)",
        key.display()
    );
    drop(chat(dir)?);
    let mut backoff = Duration::ZERO;
    let mut conn: Option<Client> = None;
    loop {
        let pass = (|| {
            let c = match &mut conn {
                Some(c) => c,
                None => conn.insert(client(dir, CHAT)?),
            };
            let mut ch = chat(dir)?;
            let s = ch.sync(c)?;
            Ok::<_, anyhow::Error>((s, ch.due_in()?))
        })();
        match pass {
            Ok((s, due)) => {
                backoff = Duration::ZERO;
                if s.processed + s.duplicates + s.dropped > 0 {
                    print_sync(&s);
                }
                let wait = due.map_or(RUN_WAIT_MAX, |d| {
                    Duration::from_secs(d.into()).min(RUN_WAIT_MAX)
                });
                if wait.is_zero() {
                    std::thread::sleep(RUN_TICK);
                } else if let Err(e) = conn.as_mut().expect("connected").next(wait) {
                    // The pass after it reconnects, or reports the failure.
                    eprintln!("chat run: waiting: {e:#}");
                    conn = None;
                }
            }
            Err(e) => {
                conn = None;
                backoff = (backoff * 2).clamp(RUN_BACKOFF_MIN, RUN_BACKOFF_MAX);
                eprintln!("chat run: {e:#} (next pass in {}s)", backoff.as_secs());
                std::thread::sleep(backoff);
            }
        }
    }
}

/// Read a single external `chat2:…` offer from stdin for `node invite --offer-stdin`,
/// bounding input size and validating the offer text before embedding it.
fn read_offer_stdin() -> Result<String> {
    use std::io::{BufRead as _, Read as _};

    const MAX_OFFER_LINE: u64 = 1024;
    let mut line = String::new();
    let n = std::io::stdin()
        .lock()
        .take(MAX_OFFER_LINE + 1)
        .read_line(&mut line)?;
    ensure!(n as u64 <= MAX_OFFER_LINE, "chat offer line too long");
    parse_external_offer(&line)
}

fn parse_external_offer(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "empty chat offer on stdin");
    #[cfg(feature = "chat")]
    {
        let offer = Offer::decode(trimmed)?;
        Ok(offer.encode())
    }
    #[cfg(not(feature = "chat"))]
    {
        ensure!(
            trimmed.starts_with("chat2:") && !trimmed.chars().any(char::is_whitespace),
            "expected a chat2: offer"
        );
        Ok(trimmed.to_owned())
    }
}

/// Keep one displayed message per line and keep directional formatting from
/// reordering the surrounding history fields.
#[cfg(feature = "chat")]
fn history_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control()
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// The group type `args` asks for: `--pq`, or the command's own default.
#[cfg(feature = "chat")]
fn group_type(args: &[&str]) -> Option<GroupType> {
    has(args, "--pq").then_some(GroupType::PostQuantum)
}

#[cfg(feature = "chat")]
fn chat_cmd(cmd: &str, dir: &str, rest: &[&str]) -> Result<()> {
    use std::io::{BufRead as _, Read as _};

    match (cmd, rest) {
        ("create", [name, more @ ..]) => {
            // A mistyped `--pq` would make a classic group, for good.
            ensure!(!name.starts_with("--"), "the name comes before {name:?}");
            check_args(more, &["--mailboxes"], &["--pq"])?;
            let mailboxes = opt(more, "--mailboxes")
                .map(|l| {
                    l.split(',')
                        .map(|n| Ok(NodeId(node::config::unhex16(n)?)))
                        .collect::<Result<Vec<_>>>()
                })
                .transpose()?
                .unwrap_or_default();
            let t = chat(dir)?.create_with_avatar(
                name,
                GroupAvatar::None,
                group_type(more).unwrap_or_default(),
                mailboxes,
                &mut client(dir, CHAT)?,
            )?;
            println!("{}", hex(&t.0));
        }
        ("offer", [t, more @ ..]) => {
            let ttl = opt(more, "--ttl")
                .map(str::parse)
                .transpose()?
                .unwrap_or(600);
            println!("{}", chat(dir)?.offer(tag(t)?, ttl)?.encode());
        }
        ("accept", []) => {
            // An encoded offer is 91 bytes. Allow room for surrounding whitespace.
            const MAX_OFFER_LINE: u64 = 1024;
            let mut line = String::new();
            let n = std::io::stdin()
                .lock()
                .take(MAX_OFFER_LINE + 1)
                .read_line(&mut line)?;
            ensure!(n as u64 <= MAX_OFFER_LINE, "chat offer line too long");
            let offer = Offer::decode(&line)?;
            chat(dir)?.accept(&offer, &mut client(dir, CHAT)?)?
        }
        ("accept", _) => bail!("usage: node chat accept <dir> (read offer from stdin)"),
        ("rejoin", [t]) => chat(dir)?.rejoin(tag(t)?, &mut client(dir, CHAT)?)?,
        ("rotate", [t]) => chat(dir)?.rotate_key(tag(t)?, &mut client(dir, CHAT)?)?,
        ("rotate", _) => bail!("usage: node chat rotate <dir> <tag>"),
        ("rehome", [t, more @ ..]) => {
            check_args(more, &["--mailboxes", "--members", "--ttl"], &["--pq"])?;
            let mailboxes = opt(more, "--mailboxes")
                .map(|l| {
                    if l.is_empty() {
                        Ok(Vec::new())
                    } else {
                        l.split(',')
                            .map(|n| Ok(NodeId(node::config::unhex16(n)?)))
                            .collect::<Result<Vec<_>>>()
                    }
                })
                .transpose()?;
            let recipients = opt(more, "--members")
                .map(|l| {
                    if l.is_empty() {
                        Ok(Vec::new())
                    } else {
                        l.split(',')
                            .map(|n| Ok(NodeId(node::config::unhex16(n)?)))
                            .collect::<Result<Vec<_>>>()
                    }
                })
                .transpose()?;
            let ttl = opt(more, "--ttl").map(str::parse).transpose()?;
            let new_tag = chat(dir)?.rehome_conversation_as(
                group_type(more),
                tag(t)?,
                mailboxes,
                recipients.as_deref(),
                ttl,
                &mut client(dir, CHAT)?,
            )?;
            println!("{}", hex(&new_tag.0));
        }
        ("migrate-accept", [old_t, new_t]) => {
            chat(dir)?.accept_migration(tag(old_t)?, tag(new_t)?, &mut client(dir, CHAT)?)?
        }
        ("migrate-dismiss", [old_t, new_t]) => {
            chat(dir)?.dismiss_migration(tag(old_t)?, tag(new_t)?)?;
        }
        ("migrate-resend", [new_t]) => {
            let n = chat(dir)?.resend_migration_offers(tag(new_t)?, &mut client(dir, CHAT)?)?;
            println!("{n}");
        }
        ("leave", [t]) => chat(dir)?.leave(tag(t)?, &mut client(dir, CHAT)?)?,
        ("delete", [t]) => chat(dir)?.delete_conversation(tag(t)?, &mut client(dir, CHAT)?)?,
        ("sync", []) => print_sync(&chat(dir)?.sync(&mut client(dir, CHAT)?)?),
        ("run", []) => run_chat(dir)?,
        ("send", [t]) => {
            let tag = tag(t)?;
            let mut bytes = Vec::new();
            let limit = node::chat::MAX_TEXT_BYTES;
            std::io::stdin()
                .lock()
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() <= limit,
                "message too long (maximum is {limit} bytes)"
            );
            let text = std::str::from_utf8(&bytes)?;
            chat(dir)?.send(tag, text, &mut client(dir, CHAT)?)?
        }
        ("send", _) => {
            bail!("usage: node chat send <dir> <tag> (read message from stdin through EOF)")
        }
        ("react", [t, src, id, emoji]) => {
            let emoji = if *emoji == "--remove" { "" } else { *emoji };
            chat(dir)?.react(
                tag(t)?,
                NodeId(node::config::unhex16(src)?),
                msg_id(id)?,
                emoji,
                &mut client(dir, CHAT)?,
            )?;
        }
        ("react", _) => {
            bail!("usage: node chat react <dir> <tag> <src> <id> <emoji|--remove>")
        }
        ("rename", [t, name]) => {
            let tag = tag(t)?;
            let mut ch = chat(dir)?;
            let avatar = ch
                .status()?
                .into_iter()
                .find(|c| c.tag == tag)
                .map(|c| c.avatar)
                .unwrap_or_default();
            let clean = ch.set_group_meta(tag, name, avatar, &mut client(dir, CHAT)?)?;
            if clean.is_empty() {
                println!("(unnamed)");
            } else {
                println!("{clean}");
            }
        }
        ("mailboxes", [t]) => {
            let tag = tag(t)?;
            let conv = chat(dir)?
                .status()?
                .into_iter()
                .find(|c| c.tag == tag)
                .ok_or_else(|| anyhow!("no such conversation"))?;
            println!("version {}", conv.mailboxes_version);
            if conv.mailboxes.is_empty() {
                println!("(none)");
            } else {
                for mb in &conv.mailboxes {
                    println!("{}", hex(&mb.0));
                }
            }
        }
        ("mailboxes", [t, "--set", list]) => {
            let tag = tag(t)?;
            ensure!(
                !list.is_empty(),
                "pass one or more comma-separated node ids to --set, or use --clear"
            );
            let mailboxes = list
                .split(',')
                .map(|n| Ok(NodeId(node::config::unhex16(n)?)))
                .collect::<Result<Vec<_>>>()?;
            chat(dir)?.set_group_mailboxes(tag, mailboxes, &mut client(dir, CHAT)?)?;
        }
        ("mailboxes", [t, "--clear"]) => {
            chat(dir)?.set_group_mailboxes(tag(t)?, Vec::new(), &mut client(dir, CHAT)?)?;
        }
        ("mailboxes", [t, "--sync"]) => {
            chat(dir)?.refresh_group_mailboxes(tag(t)?, &mut client(dir, CHAT)?)?;
        }
        ("mailboxes", _) => {
            bail!("usage: node chat mailboxes <dir> <tag> [--set <id,…> | --clear | --sync]")
        }
        ("name", []) => match chat(dir)?.own_name()? {
            Some(n) => println!("{n}"),
            None => println!("(unset)"),
        },
        ("name", [name]) => {
            let n = chat(dir)?.set_name(name, &mut client(dir, CHAT)?)?;
            println!("{n}");
        }
        ("remove", [t, node]) => chat(dir)?.remove(
            tag(t)?,
            NodeId(node::config::unhex16(node)?),
            &mut client(dir, CHAT)?,
        )?,
        ("retry", [t, id]) => chat(dir)?.retry(tag(t)?, msg_id(id)?, &mut client(dir, CHAT)?)?,
        ("history", [t]) => {
            for l in chat(dir)?.history(tag(t)?)? {
                // Own messages show where they stand; others' "received".
                let state = l.delivery.map_or("received", |d| d.as_str());
                println!(
                    "{} {} {state} {}",
                    hex(&l.src.0),
                    hex(&l.id),
                    history_text(&l.text)
                );
            }
        }
        ("history", [t, flag]) if *flag == "--stitched" => {
            for entry in chat(dir)?.stitched_history(tag(t)?)? {
                match entry {
                    node::chat::StitchedLine::Message { line: l, .. } => {
                        let state = l.delivery.map_or("received", |d| d.as_str());
                        println!(
                            "{} {} {state} {}",
                            hex(&l.src.0),
                            hex(&l.id),
                            history_text(&l.text)
                        );
                    }
                    node::chat::StitchedLine::Moved {
                        old_tag,
                        new_tag,
                        new_admin,
                        at,
                    } => {
                        println!(
                            "--- moved old={} new={} admin={} at={at} ---",
                            hex(&old_tag.0),
                            hex(&new_tag.0),
                            hex(&new_admin.0),
                        );
                    }
                }
            }
        }
        ("dropped", []) => {
            for reason in chat(dir)?.dropped()? {
                println!("{reason}");
            }
        }
        ("status", []) => {
            let chat = chat(dir)?;
            let mut waiting: std::collections::BTreeMap<_, _> = chat
                .waiting_joins()?
                .into_iter()
                .map(|j| (j.tag, j))
                .collect();
            for c in chat.status()? {
                let roster: Vec<String> = c.roster.iter().map(|n| hex(&n.0)).collect();
                let tag = hex(&c.tag.0);
                let mut extra = String::new();
                if c.out_of_sync {
                    extra.push_str(&format!(
                        " out_of_sync=true (rejoin: node chat rejoin {dir} {tag})"
                    ));
                }
                if let Some(prev) = c.replaces_tag {
                    extra.push_str(&format!(" replaces={}", hex(&prev.0)));
                }
                if let Some(next) = c.superseded_by {
                    extra.push_str(&format!(" superseded_by={}", hex(&next.0)));
                }
                if !c.pending_migrations.is_empty() {
                    let tags: Vec<String> = c
                        .pending_migrations
                        .iter()
                        .map(|m| hex(&m.new_tag.0))
                        .collect();
                    extra.push_str(&format!(" migrations={}", tags.join(",")));
                }
                if !c.pending_rehome_members.is_empty() {
                    let nodes: Vec<String> =
                        c.pending_rehome_members.iter().map(|n| hex(&n.0)).collect();
                    extra.push_str(&format!(" pending_rehome={}", nodes.join(",")));
                }
                if c.group_type != GroupType::Classic {
                    extra.push_str(&format!(" type={}", c.group_type.as_str()));
                }
                if c.pcs_pending {
                    extra.push_str(" pcs_pending=true");
                }
                if waiting.remove(&c.tag).is_some_and(|j| j.group_full) {
                    extra.push_str(" group_full=true");
                }
                println!(
                    "{tag} epoch={} roster={} closed={} leaving={} pending={} unacked={} not_delivered={} admin={}{extra}",
                    c.epoch,
                    roster.join(","),
                    c.closed,
                    c.leaving,
                    c.pending,
                    c.unacked,
                    c.not_delivered,
                    hex(&c.admin.0)
                );
            }
            for j in waiting.values() {
                println!(
                    "waiting {} admin={} group_full={}",
                    hex(&j.tag.0),
                    hex(&j.admin.0),
                    j.group_full
                );
            }
        }
        _ => bail!(
            "usage: node chat create|rename|mailboxes|offer|accept|rejoin|rehome|migrate-accept|migrate-dismiss|migrate-resend|leave|delete|sync|run|send|react|name|retry|remove|history|status|dropped <dir> …"
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "chat")]
    use super::check_args;
    use super::parse_external_offer;

    #[cfg(feature = "chat")]
    #[test]
    fn check_args_refuses_what_a_command_does_not_take() {
        let check = |args: &[&str]| check_args(args, &["--ttl"], &["--pq"]);
        for ok in [&[][..], &["--pq"], &["--ttl", "5", "--pq"]] {
            check(ok).unwrap();
        }
        for bad in [&["--pqq"][..], &["family"], &["--ttl"], &["--pq", "5"]] {
            assert!(check(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn parse_external_offer_rejects_empty_and_garbage() {
        assert!(parse_external_offer("").is_err());
        assert!(parse_external_offer("   \n").is_err());
        assert!(parse_external_offer("not-an-offer").is_err());
        assert!(parse_external_offer("chat2:foo bar").is_err());
        #[cfg(feature = "chat")]
        assert!(parse_external_offer("chat2:invalid").is_err());
    }

    #[cfg(feature = "chat")]
    #[test]
    fn parse_external_offer_accepts_valid_chat_offer() {
        use mesh_core::{GroupTag, NodeId};
        use node::chat::envelope::Offer;

        let encoded = Offer {
            tag: GroupTag([0x11; 16]),
            admin: NodeId([0x22; 16]),
            secret: [0x33; 16],
            expires: 999_999,
            group_type: node::chat::GroupType::Classic,
        }
        .encode();
        let parsed = parse_external_offer(&format!("  {encoded}\n")).unwrap();
        assert_eq!(parsed, encoded);
    }
}
