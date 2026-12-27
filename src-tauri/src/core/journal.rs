// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Incidents and the `journal.jsonl` log. Each line is a typed event that a future
//! Nexus bus can carry as is.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::classify::{Change, TrapHit};
use super::kill::BlockResult;
use super::suspect::{Ranking, Suspect, Verdict};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Block,
    Pass,
    None,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Incident {
    pub id: u64,
    /// Unix time, milliseconds.
    pub ts: i64,
    pub hits: Vec<TrapHit>,
    pub ranking: Ranking,
    /// Found by the integrity check at startup: it happened while Canary was closed.
    pub while_closed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalTrap {
    pub path: PathBuf,
    pub change: Change,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEvent {
    /// `canary.tripped`, `canary.synced` or `canary.paused_resync`.
    #[serde(rename = "type")]
    pub kind: String,
    pub ts: i64,
    pub traps: Vec<JournalTrap>,
    pub suspect: Option<Suspect>,
    pub verdict: Verdict,
    pub action: Action,
    pub block_result: Option<BlockResult>,
}

pub const TRIPPED: &str = "canary.tripped";
pub const SYNCED: &str = "canary.synced";
pub const PAUSED_RESYNC: &str = "canary.paused_resync";
pub const JOURNAL_FILE: &str = "journal.jsonl";

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

impl JournalEvent {
    pub fn new(
        kind: &str,
        hits: &[TrapHit],
        ranking: &Ranking,
        action: Action,
        block_result: Option<BlockResult>,
    ) -> Self {
        JournalEvent {
            kind: kind.into(),
            ts: now_ms(),
            traps: hits
                .iter()
                .map(|h| JournalTrap {
                    path: h.path.clone(),
                    change: h.change.clone(),
                })
                .collect(),
            suspect: ranking.top.clone(),
            verdict: ranking.verdict,
            action,
            block_result,
        }
    }
}

pub fn append(dir: &Path, ev: &JournalEvent) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(JOURNAL_FILE))?;
    let mut line = serde_json::to_vec(ev)?;
    line.push(b'\n');
    f.write_all(&line)
}

/// The last `n` readable events, oldest first.
pub fn read_last(dir: &Path, n: usize) -> Vec<JournalEvent> {
    let text = fs::read_to_string(dir.join(JOURNAL_FILE)).unwrap_or_default();
    let all: Vec<JournalEvent> = text
        .lines()
        .filter_map(|l| serde_json::from_str(l).ok())
        .collect();
    let skip = all.len().saturating_sub(n);
    all.into_iter().skip(skip).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(kind: &str) -> JournalEvent {
        let hits = vec![TrapHit {
            trap_id: "a".into(),
            path: PathBuf::from(r"C:\x\!p.txt"),
            change: Change::Modified,
        }];
        let ranking = Ranking {
            verdict: Verdict::Process,
            top: Some(Suspect {
                pid: 9,
                name: "evil.exe".into(),
                exe: None,
                publisher: None,
                start_time: 1,
                written_delta: 5,
            }),
            others: vec![],
        };
        JournalEvent::new(kind, &hits, &ranking, Action::Block, Some(BlockResult::Ok))
    }

    #[test]
    fn journal_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        for k in [TRIPPED, SYNCED, PAUSED_RESYNC] {
            append(d.path(), &ev(k)).unwrap();
        }
        let r = read_last(d.path(), 2);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].kind, SYNCED);
        assert_eq!(
            r[1],
            JournalEvent {
                ts: r[1].ts,
                ..ev(PAUSED_RESYNC)
            }
        );
    }

    #[test]
    fn journal_skips_bad_line() {
        let d = tempfile::tempdir().unwrap();
        append(d.path(), &ev(TRIPPED)).unwrap();
        OpenOptions::new()
            .append(true)
            .open(d.path().join(JOURNAL_FILE))
            .unwrap()
            .write_all(b"{broken\n")
            .unwrap();
        append(d.path(), &ev(TRIPPED)).unwrap();
        assert_eq!(read_last(d.path(), 10).len(), 2);
    }

    #[test]
    fn journal_event_shape() {
        let v: serde_json::Value = serde_json::to_value(ev(TRIPPED)).unwrap();
        assert_eq!(v["type"], "canary.tripped");
        assert_eq!(v["action"], "block");
        assert_eq!(v["block_result"], "ok");
        assert_eq!(v["verdict"], "process");
        assert_eq!(v["suspect"]["name"], "evil.exe");
        assert_eq!(v["traps"][0]["change"]["kind"], "modified");
        assert!(v["ts"].is_i64());
    }
}
