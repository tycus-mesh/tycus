//! An in-memory radio medium for tests (`test-support`): every listener
//! hears every other one's frames at once, except those a rule takes.
//!
//! A listener is a callback, so a test can hand frames to a task in its
//! own process ([`task::Input::Frame`](crate::task::Input::Frame)) or
//! relay them to another process (the node testkit's medium hub).

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use anyhow::Result;
use mesh_link::Addr;

use crate::task::Radio;

/// Where a listener's frames go.
type Ear = Box<dyn FnMut(Vec<u8>) + Send>;

#[derive(Default)]
struct Rules {
    /// (listener, its n-th frame heard): not delivered.
    drop: Vec<(Addr, usize)>,
    /// (sender, listener) pairs: the listener doesn't hear the sender.
    cut: BTreeSet<(Addr, Addr)>,
}

/// The medium. Clones share it.
#[derive(Clone, Default)]
pub struct Medium {
    /// Each listener: its address, where its frames go, frames it heard.
    ears: Arc<Mutex<Vec<(Addr, Ear, usize)>>>,
    rules: Arc<Mutex<Rules>>,
}

impl Medium {
    /// Listen at `addr`: every frame another address sends goes to `ear`.
    /// Replaces an earlier listener at `addr`.
    pub fn join(&self, addr: Addr, ear: impl FnMut(Vec<u8>) + Send + 'static) {
        let mut ears = self.ears.lock().expect("medium");
        ears.retain(|(a, ..)| *a != addr);
        ears.push((addr, Box::new(ear), 0));
    }

    /// A radio sending from `addr`.
    pub fn radio(&self, addr: Addr) -> MemRadio {
        MemRadio {
            me: addr,
            medium: self.clone(),
        }
    }

    /// Don't deliver the `n`-th frame `listener` hears (counted from 1).
    pub fn drop_nth(&self, listener: Addr, n: usize) {
        self.rules.lock().expect("medium").drop.push((listener, n));
    }

    /// Whether `a` and `b` hear each other (`cut`: not).
    pub fn cut(&self, a: Addr, b: Addr, cut: bool) {
        let mut r = self.rules.lock().expect("medium");
        for p in [(a, b), (b, a)] {
            if cut {
                r.cut.insert(p);
            } else {
                r.cut.remove(&p);
            }
        }
    }

    /// Whether `to` hears `from` (`cut`: not), in that direction only: a
    /// link heard one way.
    pub fn cut_one_way(&self, from: Addr, to: Addr, cut: bool) {
        let mut r = self.rules.lock().expect("medium");
        if cut {
            r.cut.insert((from, to));
        } else {
            r.cut.remove(&(from, to));
        }
    }

    /// `frame` sent from `from`: every other listener hears it.
    pub fn send(&self, from: Addr, frame: &[u8]) {
        let rules = self.rules.lock().expect("medium");
        for (addr, ear, heard) in self.ears.lock().expect("medium").iter_mut() {
            if *addr == from || rules.cut.contains(&(from, *addr)) {
                continue;
            }
            *heard += 1;
            if rules.drop.contains(&(*addr, *heard)) {
                continue;
            }
            ear(frame.to_vec());
        }
    }
}

/// A radio on a [`Medium`].
pub struct MemRadio {
    me: Addr,
    medium: Medium,
}

impl Radio for MemRadio {
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        self.medium.send(self.me, frame);
        Ok(())
    }
}
