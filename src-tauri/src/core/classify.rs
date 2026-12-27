// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Did a trap really change? And grouping of trap hits into one incident.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use super::store::{hash_file, TrapRecord, TrapStore};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", tag = "kind")]
pub enum Change {
    Modified,
    Renamed { to: Option<PathBuf> },
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrapHit {
    pub trap_id: String,
    pub path: PathBuf,
    pub change: Change,
}

/// `None` when the trap is still there with the same content (a date or attribute
/// change from a preview or an antivirus does not count).
pub fn classify(rec: &TrapRecord, renamed_to: Option<PathBuf>) -> Option<Change> {
    if !rec.path.exists() {
        return Some(match renamed_to {
            Some(to) => Change::Renamed { to: Some(to) },
            None => Change::Deleted,
        });
    }
    for attempt in 0..3 {
        match hash_file(&rec.path) {
            Ok((h, _)) => {
                return if h == rec.sha256 {
                    None
                } else {
                    Some(Change::Modified)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Some(Change::Deleted),
            Err(_) if attempt < 2 => std::thread::sleep(Duration::from_millis(100)),
            Err(_) => {}
        }
    }
    // Still locked after 3 tries: something holds it open for writing.
    Some(Change::Modified)
}

/// The trap at exactly this path (case-insensitive), if any.
pub fn is_trap_path<'a>(store: &'a TrapStore, p: &Path) -> Option<&'a TrapRecord> {
    let want = p.to_string_lossy().to_lowercase();
    store
        .traps
        .iter()
        .find(|t| t.path.to_string_lossy().to_lowercase() == want)
}

pub const GROUP_WINDOW: Duration = Duration::from_secs(3);

/// Collects hits; a group closes `GROUP_WINDOW` after its first hit.
#[derive(Default)]
pub struct Grouper {
    started: Option<Instant>,
    hits: Vec<TrapHit>,
}

impl Grouper {
    pub fn push(&mut self, hit: TrapHit, now: Instant) {
        if self.started.is_none() {
            self.started = Some(now);
        }
        match self.hits.iter_mut().find(|h| h.trap_id == hit.trap_id) {
            // Keep the strongest news: a later delete/rename beats an earlier modify.
            Some(h) => {
                if hit.change != Change::Modified {
                    *h = hit;
                }
            }
            None => self.hits.push(hit),
        }
    }

    pub fn take_ready(&mut self, now: Instant) -> Option<Vec<TrapHit>> {
        match self.started {
            Some(s) if now.duration_since(s) >= GROUP_WINDOW => {
                self.started = None;
                Some(std::mem::take(&mut self.hits))
            }
            _ => None,
        }
    }

    pub fn is_open(&self) -> bool {
        self.started.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bait::Lang;
    use crate::core::planter::plant;
    use std::fs;

    fn setup() -> (tempfile::TempDir, tempfile::TempDir, TrapStore) {
        let f = tempfile::tempdir().unwrap();
        let d = tempfile::tempdir().unwrap();
        let traps = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        (
            f,
            d,
            TrapStore {
                traps,
                ..Default::default()
            },
        )
    }

    fn hit(id: &str, change: Change) -> TrapHit {
        TrapHit {
            trap_id: id.into(),
            path: PathBuf::from(id),
            change,
        }
    }

    #[test]
    fn classify_same_hash_is_none() {
        let (_f, _d, s) = setup();
        assert_eq!(classify(&s.traps[0], None), None);
    }

    #[test]
    fn classify_touch_only_is_none() {
        let (_f, _d, s) = setup();
        let file = fs::OpenOptions::new()
            .write(true)
            .open(&s.traps[0].path)
            .unwrap();
        file.set_modified(std::time::SystemTime::now() + Duration::from_secs(3600))
            .unwrap();
        drop(file);
        assert_eq!(classify(&s.traps[0], None), None);
    }

    #[test]
    fn classify_new_content_is_modified() {
        let (_f, _d, s) = setup();
        fs::write(&s.traps[1].path, b"\x00locked").unwrap();
        assert_eq!(classify(&s.traps[1], None), Some(Change::Modified));
    }

    #[test]
    fn classify_missing_is_deleted() {
        let (_f, _d, s) = setup();
        fs::remove_file(&s.traps[2].path).unwrap();
        assert_eq!(classify(&s.traps[2], None), Some(Change::Deleted));
    }

    #[test]
    fn classify_rename_reported() {
        let (f, _d, s) = setup();
        let to = f.path().join("x.locked");
        fs::rename(&s.traps[0].path, &to).unwrap();
        assert_eq!(
            classify(&s.traps[0], Some(to.clone())),
            Some(Change::Renamed { to: Some(to) })
        );
    }

    #[test]
    fn classify_ignores_office_lock_file() {
        let (f, _d, s) = setup();
        let lock = f.path().join("~$_Comptes_2026.xlsx");
        fs::write(&lock, b"lock").unwrap();
        assert!(is_trap_path(&s, &lock).is_none());
        let upper = PathBuf::from(s.traps[1].path.to_string_lossy().to_uppercase());
        assert!(is_trap_path(&s, &upper).is_some());
    }

    #[test]
    fn grouper_merges_within_3s() {
        let t0 = Instant::now();
        let mut g = Grouper::default();
        g.push(hit("a", Change::Modified), t0);
        g.push(hit("b", Change::Deleted), t0 + Duration::from_secs(2));
        assert!(g.take_ready(t0 + Duration::from_millis(2900)).is_none());
        assert_eq!(g.take_ready(t0 + GROUP_WINDOW).unwrap().len(), 2);
        assert!(!g.is_open());
    }

    #[test]
    fn grouper_splits_after_3s() {
        let t0 = Instant::now();
        let mut g = Grouper::default();
        g.push(hit("a", Change::Modified), t0);
        assert_eq!(g.take_ready(t0 + GROUP_WINDOW).unwrap().len(), 1);
        g.push(hit("b", Change::Modified), t0 + Duration::from_secs(4));
        assert!(g.take_ready(t0 + Duration::from_secs(5)).is_none());
        assert_eq!(
            g.take_ready(t0 + Duration::from_secs(7)).unwrap()[0].trap_id,
            "b"
        );
    }

    #[test]
    fn grouper_dedups_same_trap() {
        let t0 = Instant::now();
        let mut g = Grouper::default();
        g.push(hit("a", Change::Modified), t0);
        g.push(hit("a", Change::Deleted), t0);
        g.push(hit("a", Change::Modified), t0);
        let out = g.take_ready(t0 + GROUP_WINDOW).unwrap();
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].change, Change::Deleted);
    }
}
