//! Embedded migrations: one runner for every version track
//! (results/migrations.md §3).
//!
//! A database holds one or more **tracks**, each with its own version row
//! and its own chain of steps: in `node.db` the state tables
//! (`store::SCHEMA`), enrollment and membership; `chat.db` on its own.
//! Enrollment and membership keep versions of their own so that
//! `node reset-state` can drop the state tables without reading them and
//! still migrate what it keeps.
//!
//! On open, inside one transaction and before anything is written, every
//! track's version is checked: above the build's latest, below the floor
//! (the oldest version this build upgrades from) or on a skipped
//! development layout, the open is refused. Then every pending step runs
//! in order. A step converts every row it touches; one it can't convert
//! fails the open, naming the row, and nothing is written. Stored data is
//! never deleted. The caller then creates what is missing, checks foreign
//! keys, records the latest versions and commits, so a crash or a failure
//! leaves every track at its old version. There are no down-migrations.

use anyhow::{Context as _, Result, bail};
use rusqlite::Transaction;

/// What every refusal of the runner is wrapped in: the stored data is
/// there, and this build can't take it (a version it doesn't upgrade
/// from, or a row a step can't convert). The message underneath names the
/// track, the version and the row. A front end can tell it from other
/// failures to start (`anyhow::Error::downcast_ref`) and say what to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Refused(pub &'static str);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} can't be upgraded by this build", self.0)
    }
}

/// One step of a track: converts the track's rows from `from` to `to`.
pub struct Step {
    pub from: u32,
    pub to: u32,
    pub run: fn(&Transaction<'_>) -> Result<()>,
}

/// A version track: where its version lives, which versions this build
/// takes, and the steps from its floor to its latest version.
pub struct Track {
    /// For messages: "state", "enrollment", "membership", "chat.db".
    pub name: &'static str,
    /// The version this build writes.
    pub latest: u32,
    /// The oldest version this build upgrades from.
    pub floor: u32,
    /// The chain from `floor` to `latest`, in order.
    pub steps: &'static [Step],
    /// The version recorded, `None` if the track has none yet (its tables
    /// don't exist).
    pub read: fn(&Transaction<'_>) -> Result<Option<String>>,
}

impl Track {
    /// Refuse `v` unless this build can upgrade from it (or it is the
    /// latest): checked for every track before any is written.
    fn check(&self, v: &str) -> Result<u32> {
        let name = self.name;
        let Ok(n) = v.parse::<u32>() else {
            bail!("{name} version {v:?} is not a version this build knows");
        };
        let latest = self.latest;
        if n > latest {
            bail!(
                "{name} version {n} was written by a newer build (v{n} > {latest}): run that \
                 build or newer"
            );
        }
        if n < self.floor {
            bail!(
                "{name} version {n} was written by a build this one doesn't upgrade (it reads \
                 version {} and later)",
                self.floor
            );
        }
        Ok(n)
    }

    /// The steps from `from` to the latest version.
    fn pending(&self, from: u32) -> Result<Vec<&Step>> {
        let mut v = Vec::new();
        let mut at = from;
        while at != self.latest {
            let Some(s) = self.steps.iter().find(|s| s.from == at) else {
                bail!("{} has no step from version {at}", self.name);
            };
            v.push(s);
            at = s.to;
        }
        Ok(v)
    }
}

/// Check every track's version of database `store` (for messages), then
/// run every pending step, in `tx`, and if one ran, check that foreign
/// keys still hold. Nothing is written before every check passed. A
/// refusal is wrapped in [`Refused`].
pub fn run(tx: &Transaction<'_>, store: &'static str, tracks: &[&Track]) -> Result<()> {
    let mut at = Vec::with_capacity(tracks.len());
    for t in tracks {
        at.push(match (t.read)(tx)? {
            Some(v) => Some(t.check(&v).context(Refused(store))?),
            None => None,
        });
    }
    let mut plans = Vec::new();
    for (t, v) in tracks.iter().zip(&at) {
        if let Some(v) = v {
            plans.push(t.pending(*v).context(Refused(store))?);
        }
    }
    let steps: Vec<&Step> = plans.into_iter().flatten().collect();
    for s in &steps {
        (s.run)(tx).context(Refused(store))?;
    }
    // Only a step can break a reference: an open that ran none scans
    // nothing.
    if !steps.is_empty() {
        foreign_keys_hold(tx).context(Refused(store))?;
    }
    Ok(())
}

/// Whether `tx`'s database has a table `name`.
pub fn table_exists(tx: &Transaction<'_>, name: &str) -> Result<bool> {
    Ok(tx.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |r| r.get::<_, i64>(0),
    )? > 0)
}

/// `PRAGMA foreign_key_check` must find nothing: a step must leave every
/// reference whole.
fn foreign_keys_hold(tx: &Transaction<'_>) -> Result<()> {
    let mut st = tx.prepare("PRAGMA foreign_key_check")?;
    let mut rows = st.query([])?;
    if let Some(r) = rows.next()? {
        let table: String = r.get(0)?;
        let parent: String = r.get(2)?;
        bail!("a row of {table} refers to no row of {parent}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::{Connection, OptionalExtension as _};

    fn read(tx: &Transaction<'_>) -> Result<Option<String>> {
        Ok(tx
            .query_row("SELECT v FROM t WHERE k = 'schema'", [], |r| r.get(0))
            .optional()?)
    }

    fn up(tx: &Transaction<'_>) -> Result<()> {
        tx.execute("UPDATE t SET n = n + 1 WHERE k = 'row'", [])?;
        Ok(())
    }

    fn fail(_: &Transaction<'_>) -> Result<()> {
        bail!("a row it can't convert")
    }

    const STEPS: &[Step] = &[
        Step {
            from: 1,
            to: 3,
            run: up,
        },
        Step {
            from: 3,
            to: 4,
            run: up,
        },
    ];

    const TRACK: Track = Track {
        name: "test",
        latest: 4,
        floor: 1,
        steps: STEPS,
        read,
    };

    fn db(v: &str) -> Connection {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE t (k TEXT PRIMARY KEY, v TEXT, n INTEGER);
             INSERT INTO t VALUES ('row', NULL, 0);",
        )
        .unwrap();
        c.execute("INSERT INTO t VALUES ('schema', ?1, NULL)", [v])
            .unwrap();
        c
    }

    fn n(c: &Connection) -> i64 {
        c.query_row("SELECT n FROM t WHERE k = 'row'", [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn every_chain_is_unbroken_from_its_floor() {
        for t in [&TRACK]
            .into_iter()
            .chain(crate::store::TRACKS)
            .chain(chat_tracks())
        {
            let mut at = t.floor;
            for s in t.steps {
                assert_eq!(s.from, at, "{}: a gap before {}", t.name, s.from);
                assert!(s.to > s.from);
                at = s.to;
            }
            assert_eq!(at, t.latest, "{}: the chain ends at the latest", t.name);
            assert!(t.pending(t.floor).is_ok());
        }
    }

    #[cfg(feature = "chat")]
    fn chat_tracks() -> [&'static Track; 1] {
        [&crate::chat::store::TRACK]
    }

    #[cfg(not(feature = "chat"))]
    fn chat_tracks() -> [&'static Track; 0] {
        []
    }

    #[test]
    fn steps_run_in_order_from_the_version_held() {
        for (v, steps) in [("1", 2), ("3", 1), ("4", 0)] {
            let mut c = db(v);
            let tx = c.transaction().unwrap();
            run(&tx, "test.db", &[&TRACK]).unwrap();
            tx.commit().unwrap();
            assert_eq!(n(&c), steps, "from {v}");
        }
    }

    #[test]
    fn newer_older_and_skipped_versions_are_refused_before_any_write() {
        for (v, why) in [
            ("5", "newer build"),
            ("0", "written by a build this one doesn't upgrade"),
            ("2", "no step from version 2"),
            ("x", "not a version"),
        ] {
            // The first track is at 1, with steps to run; the second holds
            // the refused version. Every track is checked before any step
            // runs, so the first track's steps write nothing.
            let mut c = db("1");
            c.execute_batch("CREATE TABLE u (k TEXT PRIMARY KEY, v TEXT);")
                .unwrap();
            c.execute("INSERT INTO u VALUES ('schema', ?1)", [v])
                .unwrap();
            let second = Track {
                read: |tx| {
                    Ok(tx
                        .query_row("SELECT v FROM u WHERE k = 'schema'", [], |r| r.get(0))
                        .optional()?)
                },
                ..TRACK
            };
            let tx = c.transaction().unwrap();
            let e = run(&tx, "test.db", &[&TRACK, &second]).unwrap_err();
            assert_eq!(e.downcast_ref::<Refused>(), Some(&Refused("test.db")));
            let e = format!("{e:#}");
            assert!(e.contains(why), "{v}: {e}");
            drop(tx);
            assert_eq!(n(&c), 0);
        }
    }

    /// Foreign keys are checked after a step ran, and only then: an
    /// orphan row stops an upgrade (a step must leave references whole),
    /// not an open at the current version, which scans nothing.
    #[test]
    fn foreign_keys_are_checked_only_when_a_step_ran() {
        for (v, refused) in [("4", false), ("3", true)] {
            let mut c = db(v);
            c.execute_batch(
                "PRAGMA foreign_keys = OFF;
                 CREATE TABLE parent (id INTEGER PRIMARY KEY);
                 CREATE TABLE child (p INTEGER REFERENCES parent (id));
                 INSERT INTO child VALUES (7);",
            )
            .unwrap();
            let tx = c.transaction().unwrap();
            let r = run(&tx, "test.db", &[&TRACK]);
            assert_eq!(r.is_err(), refused, "from {v}");
            if let Err(e) = r {
                assert!(format!("{e:#}").contains("a row of child refers to no row of parent"));
            }
        }
    }

    #[test]
    fn a_failing_step_leaves_every_row_as_it_was() {
        const FAILING: &[Step] = &[
            Step {
                from: 1,
                to: 3,
                run: up,
            },
            Step {
                from: 3,
                to: 4,
                run: fail,
            },
        ];
        let t = Track {
            steps: FAILING,
            ..TRACK
        };
        let mut c = db("1");
        let tx = c.transaction().unwrap();
        let e = run(&tx, "test.db", &[&t]).unwrap_err();
        assert!(e.downcast_ref::<Refused>().is_some());
        drop(tx);
        assert_eq!(n(&c), 0, "rolled back");
        let v: String = c
            .query_row("SELECT v FROM t WHERE k = 'schema'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, "1");
    }
}
