//! A radio interface's clocked task: the [`Link`] on its own thread and
//! its own clock, so its timing never waits for the caller's commits.
//!
//! The task owns the link and the radio. It feeds the link what comes off
//! the radio, runs its timers, and hands the radio every frame the link
//! wants sent: receiver feedback in its slot, a started transfer's frames
//! and repair rounds, give-ups. None of that needs a commit:
//!
//! - **Feedback and reassembly** commit nobody to anything: reassembled is
//!   not accepted; custody moves only by the hop reply, which the
//!   receiving node sends once its step is durable ([`Input::Reply`]).
//! - **Reply waits** end an attempt [`Reply::Lost`]: nothing is lost by a
//!   wait that is too short, only repeated.
//! - **Repair rounds and retransmissions** resend the bytes of an attempt
//!   the caller started, which it only does from durable rows
//!   ([`Scheduler::commit_pending`]); a receiver that already has them
//!   answers from its dedup.
//! - **Giving up** on a receiver is the link's own decision
//!   ([`Event::GaveUp`]); the attempt stays in flight in the caller's
//!   scheduler until the caller applies it, which is harmless (one attempt
//!   per neighbor).
//!
//! What only the caller does, in its steps: choosing what to send. The
//! task reports [`Report::Free`] when the interface can take a transfer;
//! the caller expires due entries in a step, polls
//! [`Scheduler::poll_one_with_peers`] for the neighbors whose path is on
//! this interface (and durable entries only) outside any step at the same
//! time, and hands the attempts over ([`Input::Start`]); with nothing due
//! it starts one later, when its scheduler's wakeup for this interface
//! comes ([`Scheduler::next_wakeup`] with the same path choice). The task reports `Free` again only
//! after a start, so a start always finds the interface free. Likewise
//! [`Input::Reply`] once the step deciding a delivery is durable,
//! [`Input::Bind`] and [`Input::Revoked`] once the step that took a
//! LinkHello or a network revocation is, [`Input::Hello`] in answer to
//! [`Event::HelloWanted`] (promptly: attempts started meanwhile wait for
//! it), and [`Input::Broadcast`] for a broadcast a step decided.
//!
//! On `std` this is a thread at whatever priority the host gives it; a
//! `no_std` node runs the same loop as a higher-priority task than its
//! store's.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender, SyncSender, TryRecvError, TrySendError};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use mesh_core::SEC;

use super::*;

/// Maximum incoming radio frames buffered between the receive thread and the
/// radio task before excess air frames are dropped (bounds RAM under floods).
pub const MAX_INCOMING_FRAMES: usize = 128;

/// Bounded sender for incoming radio frames (`MAX_INCOMING_FRAMES`), keeping
/// radio bursts separate from the task's control channel so shutdown, replies,
/// and revocations are never blocked or starved.
#[derive(Clone)]
pub struct FrameSender {
    frames: SyncSender<(Vec<u8>, Signal)>,
    wake: Sender<Input>,
    woken: Arc<AtomicBool>,
}

impl FrameSender {
    /// Enqueue one frame off the radio, dropping it if the bounded buffer is
    /// full. Returns `false` if the radio task has already stopped.
    pub fn send_frame(&self, bytes: Vec<u8>, signal: Signal) -> bool {
        match self.frames.try_send((bytes, signal)) {
            Ok(()) => {
                if !self.woken.swap(true, Ordering::AcqRel) {
                    return self.wake.send(Input::FramesReady).is_ok();
                }
                true
            }
            Err(TrySendError::Full(_)) => true,
            Err(TrySendError::Disconnected(_)) => false,
        }
    }

    /// Dispatch a task input. Frames use the bounded queue through either
    /// public entry point, while control inputs go straight to the task.
    pub fn send(&self, input: Input) -> Result<()> {
        let sent = match input {
            Input::Frame(bytes, signal) => self.send_frame(bytes, signal),
            control => self.wake.send(control).is_ok(),
        };
        anyhow::ensure!(sent, "the radio task has stopped");
        Ok(())
    }

    /// Report device loss on the control channel (never dropped by frame cap).
    pub fn send_lost(&self, why: String) {
        let _ = self.wake.send(Input::Lost(why));
    }
}

/// Where the task's frames go: the radio. Frames from the radio come in
/// through [`Task::frames`].
pub trait Radio: Send + 'static {
    fn send(&mut self, frame: &[u8]) -> Result<()>;
}

/// Last-hop radio signal readings reported by the modem for a received frame.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Signal {
    /// Received signal strength in dBm, if reported.
    pub rssi: Option<i16>,
    /// Signal-to-noise ratio in quarter-dB (`snr_db = snr_qdb / 4.0`), if reported.
    pub snr_qdb: Option<i8>,
}

/// What the task is told.
pub enum Input {
    /// Start a transfer: attempts the caller's scheduler started for this
    /// interface's neighbors, from a poll that will not be undone.
    Start {
        first: Attempt,
        others: Vec<Attempt>,
    },
    /// A LinkHello the core took ([`Link::bind`]). `allow_hasten` is false
    /// when the bound node is currently a group tree upstream.
    Bind { bound: Bound, allow_hasten: bool },
    /// A node revoked from the network ([`Link::net_revoked`]).
    Revoked(NodeId),
    /// The core's decision on a delivery, durable ([`Link::reply_with_verify`]).
    /// `verify` is true only when the core confirmed a cryptographically fresh
    /// acceptance (`Accepted` and, for `Announce`, fresh from the bound peer).
    Reply {
        reply_to: ReplyTo,
        outcome: IngressOutcome,
        verify: bool,
    },
    /// A broadcast delivery whose source signature the core verified
    /// (`Accepted` or `Duplicate`): its sequence is recorded, and with `live`
    /// it also refreshes neighbor liveness ([`Link::verified_delivery`]).
    VerifiedBroadcast {
        transfer: TransferId,
        peer: PeerId,
        live: bool,
    },
    /// This node's LinkHello and its expiry ([`Link::hello`]).
    Hello { bytes: Vec<u8>, expires: Time },
    /// This node's credential chain changed ([`Link::announce`]).
    Announce,
    /// A message nobody acknowledges (an Announce) and its expiry, once
    /// the step that decided it is durable ([`Link::broadcast`]).
    Broadcast { bytes: Vec<u8>, expires: Time },
    /// Peers currently owed custody work with no live link up
    /// ([`Link::set_owed`]).
    Owed(BTreeSet<PeerId>),
    /// A frame from the modem, delivered through the bounded frame queue.
    Frame(Vec<u8>, Signal),
    /// Internal wakeup posted when the bounded incoming frame queue becomes
    /// non-empty.
    FramesReady,
    /// The radio's receive side lost the device: the task reports
    /// [`Report::RadioLost`] after everything it reported before, and
    /// stops.
    Lost(String),
    /// Stop, handing back the link.
    Stop,
}

/// What the task reports.
#[derive(Debug)]
pub enum Report {
    /// The interface can take a transfer ([`Link::free`]).
    Free,
    /// A reassembled message arrived off the radio, with the signal readings
    /// of the frame that completed it.
    Delivered {
        transfer: TransferId,
        from: Option<PeerId>,
        reply_to: Option<ReplyTo>,
        msg: Vec<u8>,
        signal: Signal,
    },
    /// A hello accepted by the link. Its digest is current when applying
    /// the binding changes in `events`, including a newly reachable peer.
    HelloAccepted {
        peer: PeerId,
        digest: [u8; 4],
        events: Vec<Event>,
    },
    /// Other link events, in order ([`Link::take_events`]).
    Event(Event),
    /// The task stopped on an error that is a caller bug (a refused start,
    /// hello or broadcast).
    Failed(String),
    /// The task stopped because the radio is lost: sending through it
    /// failed, or its receive side said so ([`Input::Lost`]). Its last
    /// report. The link it hands back ([`Task::stop`]) still holds the
    /// attempts in flight ([`Link::give_up_all`]).
    RadioLost(String),
    /// The link's counters ([`Link::stats`]), whenever they changed.
    Stats(Stats),
}

/// The running task.
pub struct Task {
    input: Sender<Input>,
    frames: FrameSender,
    thread: Option<JoinHandle<(Link, mpsc::Receiver<Input>)>>,
}

impl Task {
    /// Run `link` over `radio` on its own thread, its time from `clock`
    /// (µs, the caller's clock), the receivers' answer jitter from
    /// `jitter` (as [`Link::on_frame`] takes it), reporting to `report`.
    /// The interface starts here, so its LinkHello is asked for at once
    /// ([`Link::announce`]).
    pub fn spawn(
        mut link: Link,
        mut radio: impl Radio,
        clock: impl Fn() -> Time + Send + 'static,
        mut jitter: impl FnMut(Time) -> Time + Send + 'static,
        mut report: impl FnMut(Report) + Send + 'static,
    ) -> Result<Self> {
        let (tx, rx) = mpsc::channel();
        let (frame_tx, frame_rx) = mpsc::sync_channel(MAX_INCOMING_FRAMES);
        let woken = Arc::new(AtomicBool::new(false));
        let task_woken = Arc::clone(&woken);
        let frames = FrameSender {
            frames: frame_tx,
            wake: tx.clone(),
            woken,
        };
        let name = format!("radio-{}", link.iface());
        let thread = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                let handle_frame =
                    |link: &mut Link,
                     b: Vec<u8>,
                     signal: Signal,
                     jitter: &mut dyn FnMut(Time) -> Time,
                     report: &mut dyn FnMut(Report)| {
                        link.on_frame(clock(), &b, jitter);
                        for e in link.take_events() {
                            match e {
                                Event::Delivered {
                                    transfer,
                                    from,
                                    reply_to,
                                    msg,
                                } => report(Report::Delivered {
                                    transfer,
                                    from,
                                    reply_to,
                                    msg,
                                    signal,
                                }),
                                other => report(Report::Event(other)),
                            }
                        }
                    };
                // The interface starts, and so does its LinkHello timer.
                link.announce(clock());
                let mut asked = false;
                let mut stats = link.stats();
                let link = 'run: loop {
                    let now = clock();
                    link.advance(now);
                    for e in link.take_events() {
                        report(Report::Event(e));
                    }
                    while let Some(f) = link.poll(now) {
                        if let Err(e) = radio.send(&f) {
                            report(Report::RadioLost(format!("{e:#}")));
                            break 'run link;
                        }
                    }
                    if link.free() && !asked {
                        asked = true;
                        report(Report::Free);
                    }
                    if link.stats() != stats {
                        stats = link.stats();
                        report(Report::Stats(stats));
                    }
                    // Control inputs take priority over queued incoming frames;
                    // sleep only when both control and bounded frame queues are empty.
                    let next = match rx.try_recv() {
                        Ok(i) => Ok(i),
                        Err(TryRecvError::Disconnected) => Err(RecvTimeoutError::Disconnected),
                        Err(TryRecvError::Empty) => {
                            task_woken.store(false, Ordering::Release);
                            if let Ok((b, signal)) = frame_rx.try_recv() {
                                handle_frame(&mut link, b, signal, &mut jitter, &mut report);
                                continue 'run;
                            }
                            let wait = link
                                .next_wake()
                                .map_or(SEC, |w| w.saturating_sub(now))
                                .min(SEC);
                            rx.recv_timeout(Duration::from_micros(wait))
                        }
                    };
                    let r = match next {
                        Ok(Input::FramesReady) => Ok(()),
                        Ok(Input::Frame(b, signal)) => {
                            handle_frame(&mut link, b, signal, &mut jitter, &mut report);
                            Ok(())
                        }
                        Ok(Input::Start { first, others }) => {
                            asked = false;
                            link.start(clock(), first, others).context("start")
                        }
                        Ok(Input::Bind {
                            bound,
                            allow_hasten,
                        }) => {
                            if link.bind(clock(), &bound, allow_hasten) {
                                report(Report::HelloAccepted {
                                    peer: PeerId(bound.node.0),
                                    digest: bound.digest,
                                    events: link.take_events(),
                                });
                            }
                            Ok(())
                        }
                        Ok(Input::Revoked(n)) => {
                            link.net_revoked(n);
                            Ok(())
                        }
                        Ok(Input::Reply {
                            reply_to,
                            outcome,
                            verify,
                        }) => {
                            link.reply_with_verify(clock(), reply_to, outcome, verify);
                            Ok(())
                        }
                        Ok(Input::VerifiedBroadcast {
                            transfer,
                            peer,
                            live,
                        }) => {
                            link.verified_delivery(clock(), transfer, peer, false, live);
                            Ok(())
                        }
                        Ok(Input::Hello { bytes, expires }) => {
                            link.hello(clock(), bytes, expires).context("hello")
                        }
                        Ok(Input::Announce) => {
                            link.announce(clock());
                            Ok(())
                        }
                        Ok(Input::Broadcast { bytes, expires }) => {
                            link.broadcast(clock(), bytes, expires).context("broadcast")
                        }
                        Ok(Input::Owed(peers)) => {
                            link.set_owed(clock(), peers);
                            Ok(())
                        }
                        Ok(Input::Lost(why)) => {
                            report(Report::RadioLost(why));
                            break 'run link;
                        }
                        Ok(Input::Stop) | Err(RecvTimeoutError::Disconnected) => break 'run link,
                        Err(RecvTimeoutError::Timeout) => Ok(()),
                    };
                    if let Err(e) = r {
                        report(Report::Failed(format!("{e:#}")));
                        break 'run link;
                    }
                };
                // Inputs sent before the task ended and never read stay
                // with the caller's `Task::stop`.
                (link, rx)
            })
            .context("starting the radio task")?;
        Ok(Self {
            input: tx,
            frames,
            thread: Some(thread),
        })
    }

    /// Tell the task `i`.
    pub fn send(&self, i: Input) -> Result<()> {
        self.frames.send(i)
    }

    /// Bounded frame ingress handle for the radio's receive side (`MAX_INCOMING_FRAMES`).
    pub fn frames(&self) -> FrameSender {
        self.frames.clone()
    }

    /// Cloneable input handle for the modem or a control producer.
    pub fn input(&self) -> FrameSender {
        self.frames.clone()
    }

    /// Stop the task and take the link back, with the attempts of every
    /// [`Input::Start`] it was sent and never read (it ended first, on
    /// [`Report::RadioLost`] say): the caller ends those itself, as the
    /// link never had them. A network revocation it never read is applied
    /// to the link here: the link may resume ([`Link::resume`]), and must
    /// not with a binding the revocation names.
    pub fn stop(mut self) -> Result<(Link, Vec<Attempt>)> {
        let _ = self.input.send(Input::Stop);
        let (mut link, rx) = self
            .thread
            .take()
            .expect("running")
            .join()
            .map_err(|_| anyhow!("the radio task panicked"))?;
        let mut unread = Vec::new();
        for i in rx.try_iter() {
            match i {
                Input::Start { first, others } => {
                    unread.push(first);
                    unread.extend(others);
                }
                Input::Revoked(n) => link.net_revoked(n),
                _ => {}
            }
        }
        Ok((link, unread))
    }
}

#[cfg(test)]
mod tests {
    //! Two tasks over an in-memory medium, each driven by a "loop" (the
    //! test thread) that follows the caller's contract, and that stalls
    //! as a loop waiting on a slow commit would.

    use std::time::Instant;

    use mesh_core::{GroupTag, MsgId, NodeId};
    use mesh_link::LORA_CAPS;

    use super::*;
    use crate::medium::Medium;
    use crate::tests::{bind_quietly, peer, seed};

    const KEY: LinkKey = LinkKey([9; 32]);

    /// A stand-in for this node's LinkHello: a network message's fixed
    /// fields with kind 9, age 0 and a lifetime of 60 s.
    fn hello_bytes() -> Vec<u8> {
        let mut m = vec![0; 40];
        m[0] = 0x59;
        m[8..12].copy_from_slice(&60u32.to_be_bytes());
        m
    }

    fn sched_cfg() -> link_sched::Config {
        link_sched::Config {
            concurrency: 1,
            max_data_bytes: 1 << 20,
            max_control_groups: 64,
            keep_accepted: 60 * SEC,
        }
    }

    fn config(me: Addr) -> Config {
        Config {
            iface: InterfaceId::new("lora0").unwrap(),
            me,
            boot: 1,
            node: peer(me),
            secret: mesh_link::pairkey::secret(&seed(me)),
            key: KEY,
            tag: TagLen::RADIO,
            caps: LORA_CAPS,
            radio: RadioTiming {
                profile: lora::RNODE_SF7,
                lead: 20 * MS,
                access: 30 * MS,
            },
            floor: 50 * MS,
            absent_rounds: 3,
            round_cap: 6,
            reassembly_cap: mesh_link::REASSEMBLY_CAP,
            remember: 600_000 * MS,
            reply_wait: 30 * SEC,
            // Short, so the test's real-time wait for the first hello is.
            hello_imin: 2 * SEC,
            hello_imax: 2 * SEC,
            silence: 27_000 * SEC,
        }
    }

    type Reports = mpsc::Receiver<(Instant, Report)>;

    /// Node `me` on `medium`, a neighbor of `other`.
    fn node(me: Addr, other: Addr, medium: &Medium, t0: Instant) -> (Task, Reports) {
        let mut link = Link::new(config(me), &sched_cfg()).unwrap();
        bind_quietly(&mut link, &[other]);
        let (rtx, rrx) = mpsc::channel();
        let task = Task::spawn(
            link,
            medium.radio(me),
            move || t0.elapsed().as_micros() as Time,
            move |floor| floor / 2,
            move |r| {
                let _ = rtx.send((Instant::now(), r));
            },
        )
        .unwrap();
        let input = task.input();
        medium.join(me, move |f| {
            let _ = input.send(Input::Frame(f, Signal::default()));
        });
        (task, rrx)
    }

    fn next(r: &Reports) -> (Instant, Report) {
        r.recv_timeout(Duration::from_secs(20))
            .expect("a report in time")
    }

    /// The caller's side, while the interface is free: expire in a step,
    /// then poll outside it at the same time, this interface's neighbor
    /// (peer 2 from node 1) and durable entries only.
    fn poll(s: &mut Scheduler<PeerId>, now: Time) -> Option<(Attempt, Vec<Attempt>)> {
        s.begin();
        s.expire(now);
        s.commit();
        let iface = InterfaceId::new("lora0").unwrap();
        let out = s.poll_one_with_peers(now, |p, _| {
            (*p == peer(2)).then(|| LinkId::new(iface.clone(), *p))
        });
        assert!(
            s.take_events()
                .iter()
                .all(|e| !matches!(e, link_sched::Event::Outcome(_)))
        );
        out
    }

    /// A message of three frames, the second lost once at the receiver:
    /// the sender's task repairs it and the receiver's answers in its
    /// slots, all while both loops are stalled (a commit taking 5 s), so
    /// X. The start waited
    /// for its step to be durable.
    #[test]
    fn feedback_and_repair_run_while_the_loops_are_stalled() {
        let t0 = Instant::now();
        let now = move || t0.elapsed().as_micros() as Time;
        let medium = Medium::default();
        let (a, ra) = node(1, 2, &medium, t0);
        let (b, rb) = node(2, 1, &medium, t0);
        medium.drop_nth(2, 2);
        let mut sched = Scheduler::new(sched_cfg()).unwrap();
        let msg = Message {
            peer: peer(2),
            key: MsgKey {
                src: NodeId([7; 16]),
                id: MsgId([1; 8]),
            },
            bytes: {
                // A network message's fixed fields (version, age 0, a
                // lifetime of 600 s), then the body.
                let mut m = vec![0x5a; 500];
                m[0] = 0x51;
                m[4..8].fill(0);
                m[8..12].copy_from_slice(&600u32.to_be_bytes());
                m
            },
            kind: Kind::Data,
            stream: Stream::Group(GroupTag([3; 16])),
            expires: now() + 600 * SEC,
        };
        // The admission's step is committed in memory, not durable yet.
        sched.begin();
        let req = Link::new(config(1), &sched_cfg())
            .and_then(|mut l| {
                bind_quietly(&mut l, &[2]);
                l.request(msg.clone())
            })
            .unwrap();
        sched.admit(req, now()).unwrap();
        sched.commit_pending(1);
        sched.take_events();

        // Each task asks for its LinkHello as it starts, and is free.
        for (t, r) in [(&a, &ra), (&b, &rb)] {
            let mut free = false;
            let mut hello = false;
            while !(free && hello) {
                match next(r).1 {
                    Report::Free => free = true,
                    Report::Event(Event::HelloWanted { boot: 1 }) => {
                        hello = true;
                        t.send(Input::Hello {
                            bytes: hello_bytes(),
                            expires: now() + 60 * SEC,
                        })
                        .unwrap();
                    }
                    Report::Failed(e) => panic!("{e}"),
                    _ => {}
                }
            }
        }
        assert!(poll(&mut sched, now()).is_none(), "started before durable");
        sched.durable(1);
        let (first, others) = poll(&mut sched, now()).expect("due once durable");
        let attempt = first.attempt;
        a.send(Input::Start { first, others }).unwrap();

        // Both loops stall, as on a slow commit.
        let stalled = Instant::now();
        std::thread::sleep(Duration::from_secs(5));
        let woke = Instant::now();

        let mut delivered = None;
        while delivered.is_none() {
            match next(&rb) {
                (
                    at,
                    Report::Delivered {
                        msg: m,
                        reply_to,
                        transfer,
                        ..
                    },
                ) if m[0] == 0x51 => {
                    let reply_to = reply_to.expect("acknowledged transfer");
                    assert_eq!(m[12..], msg.bytes[12..]);
                    delivered = Some((at, transfer, reply_to))
                }
                (_, Report::Failed(e)) => panic!("{e}"),
                _ => {}
            }
        }
        let (delivered, transfer, reply_to) = delivered.unwrap();
        assert!(
            delivered > stalled && delivered < woke,
            "the transfer waited for the loop: {:?} after the stall began",
            delivered - stalled
        );

        // The receiver's step is durable: its Reply goes back, and the
        // sender's task reports the outcome, which the sender applies.
        b.send(Input::Reply {
            reply_to,
            outcome: IngressOutcome::Accepted,
            verify: true,
        })
        .unwrap();
        loop {
            match next(&ra).1 {
                Report::Event(Event::Outcome {
                    attempt: x,
                    reply,
                    transfer: t,
                    ..
                }) if x == attempt => {
                    assert_eq!((reply, t), (Reply::Accepted, transfer));
                    break;
                }
                Report::Event(Event::GaveUp { .. }) => panic!("gave up while stalled"),
                Report::Failed(e) => panic!("{e}"),
                _ => {}
            }
        }
        sched.begin();
        sched
            .complete(attempt, &peer(2), Reply::Accepted, now())
            .unwrap();
        sched.commit_pending(2);
        sched.durable(2);
        let (link_a, _) = a.stop().unwrap();
        let _ = b.stop().unwrap();
        let st = link_a.stats();
        assert!(st.repair_rounds >= 1, "{st:?}");
        assert_eq!(st.gave_up, 0);
    }

    /// A start sent after the radio was lost, which the task never reads,
    /// comes back from `stop` for the caller to end: no attempt is left in
    /// flight unseen.
    #[test]
    fn a_start_the_task_never_read_comes_back_from_stop() {
        let t0 = Instant::now();
        let medium = Medium::default();
        let (a, ra) = node(1, 2, &medium, t0);
        a.send(Input::Lost("unplugged".into())).unwrap();
        let attempt = Attempt {
            attempt: AttemptId(7),
            entry: EntryId(7),
            link: LinkId::new(InterfaceId::new("lora0").unwrap(), peer(2)),
            peer: peer(2),
            key: MsgKey {
                src: NodeId([7; 16]),
                id: MsgId([7; 8]),
            },
            bytes: vec![0; 40].into(),
            expires: 0,
        };
        a.send(Input::Start {
            first: attempt,
            others: Vec::new(),
        })
        .unwrap();
        loop {
            if let Report::RadioLost(why) = next(&ra).1 {
                assert_eq!(why, "unplugged");
                break;
            }
        }
        let (_, unread) = a.stop().unwrap();
        let ids: Vec<_> = unread.iter().map(|t| t.attempt).collect();
        assert_eq!(ids, [AttemptId(7)]);
    }

    /// A network revocation sent after the radio was lost, which the task
    /// never reads, still drops the binding it names from the link `stop`
    /// hands back: a link that resumes doesn't bring it up again.
    #[test]
    fn a_revocation_the_task_never_read_is_applied_at_stop() {
        let t0 = Instant::now();
        let medium = Medium::default();
        let (a, ra) = node(1, 2, &medium, t0);
        a.send(Input::Lost("unplugged".into())).unwrap();
        while !matches!(next(&ra).1, Report::RadioLost(_)) {}
        a.send(Input::Revoked(NodeId(peer(2).0))).unwrap();
        let (mut link, _) = a.stop().unwrap();
        assert!(link.neighbors().get(2).is_none());
        assert_eq!(
            link.take_events(),
            [Event::Unbound {
                addr: 2,
                peer: peer(2)
            }]
        );
    }

    /// `FrameSender` bounds queued air frames and returns `false` once the
    /// radio task exits, even if frames were already queued or the queue was
    /// full (`I3`, `M4`).
    #[test]
    fn frame_sender_bounds_queue_and_detects_task_exit() {
        let t0 = Instant::now();
        let medium = Medium::default();
        let (a, ra) = node(1, 2, &medium, t0);
        let sender = a.frames();
        // Saturate the queue directly while the task is running, then stop it.
        a.send(Input::Lost("unplugged".into())).unwrap();
        while !matches!(next(&ra).1, Report::RadioLost(_)) {}
        let _ = a.stop().unwrap();
        // After exit, send_frame must immediately return false rather than
        // claiming success on a non-empty or full queue.
        assert!(!sender.send_frame(vec![0u8; 8], Signal::default()));

        // Verify queue cap independently on a sync_channel whose consumer is
        // not draining it, and disconnect detection once the receiver drops.
        let (wake, wake_rx) = mpsc::channel();
        let (ftx, frx) = mpsc::sync_channel(MAX_INCOMING_FRAMES);
        let fs = FrameSender {
            frames: ftx,
            wake,
            woken: Arc::new(AtomicBool::new(false)),
        };
        for _ in 0..MAX_INCOMING_FRAMES + 10 {
            fs.send(Input::Frame(vec![1, 2, 3], Signal::default()))
                .unwrap();
        }
        fs.send(Input::Stop).unwrap();
        assert!(matches!(wake_rx.try_recv(), Ok(Input::FramesReady)));
        assert!(matches!(wake_rx.try_recv(), Ok(Input::Stop)));
        let mut drained = 0;
        while frx.try_recv().is_ok() {
            drained += 1;
        }
        assert_eq!(drained, MAX_INCOMING_FRAMES);
        drop(frx);
        assert!(!fs.send_frame(vec![1, 2, 3], Signal::default()));
    }
}
