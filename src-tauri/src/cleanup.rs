// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Uninstall cleanup (`canary.exe --cleanup`, run by the NSIS uninstaller):
//! removes the traps Canary planted, but never a file the user changed since.

use std::fs;
use std::path::Path;

use crate::core::planter;
use crate::core::store::{hash_file, TrapStore, TRAPS_FILE};
use crate::settings::{machine_seed, Settings};

#[derive(Debug, Default, PartialEq, Eq)]
pub struct CleanupReport {
    pub removed: usize,
    pub kept: usize,
}

pub fn cleanup(data_dir: &Path) -> CleanupReport {
    let mut store = TrapStore::load(data_dir);
    if store.traps.is_empty() && store.removed.is_empty() {
        // The list was lost: find the traps again, or they would stay under unknown names.
        let seed = machine_seed();
        for f in Settings::load(data_dir).folders {
            store
                .traps
                .extend(planter::recover_all(&f, &seed, data_dir));
        }
    }
    let mut rep = CleanupReport::default();
    for rec in &store.traps {
        let same = matches!(hash_file(&rec.path), Ok((h, _)) if h == rec.sha256);
        if same {
            let _ = planter::set_hidden(&rec.path, false);
            if fs::remove_file(&rec.path).is_ok() {
                rep.removed += 1;
            }
        } else if rec.path.exists() {
            rep.kept += 1;
        }
    }
    let _ = fs::remove_dir_all(data_dir.join("backup"));
    let _ = fs::remove_file(data_dir.join(TRAPS_FILE));
    rep
}

pub fn run_cli() -> i32 {
    // A running Canary would plant the traps again: stop it first (same user, same exe name).
    stop_other_instances();
    cleanup(&crate::settings::data_dir());
    0
}

fn stop_other_instances() {
    use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, System};
    let me = std::process::id();
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let mut sys = System::new();
    sys.refresh_processes_specifics(
        ProcessesToUpdate::All,
        true,
        ProcessRefreshKind::nothing().with_exe(sysinfo::UpdateKind::Always),
    );
    for (pid, p) in sys.processes() {
        if pid.as_u32() != me && p.exe().is_some_and(|e| e.eq(exe.as_path())) {
            p.kill();
            p.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bait::Lang;

    #[test]
    fn cleanup_removes_planted_traps() {
        let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let recs = planter::plant(f.path(), Lang::Fr, d.path(), true).unwrap();
        TrapStore {
            traps: recs.clone(),
            removed: vec![],
        }
        .save(d.path())
        .unwrap();
        let rep = cleanup(d.path());
        assert_eq!(
            rep,
            CleanupReport {
                removed: recs.len(),
                kept: 0
            }
        );
        assert!(recs.iter().all(|r| !r.path.exists()));
        assert!(!d.path().join(TRAPS_FILE).exists());
    }

    #[test]
    fn cleanup_keeps_user_modified_file() {
        let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let recs = planter::plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        TrapStore {
            traps: recs.clone(),
            removed: vec![],
        }
        .save(d.path())
        .unwrap();
        fs::write(&recs[0].path, b"my own notes").unwrap();
        let rep = cleanup(d.path());
        assert_eq!(rep.kept, 1);
        assert!(recs[0].path.exists());
        assert_eq!(rep.removed, recs.len() - 1);
    }

    #[test]
    fn cleanup_finds_the_traps_of_a_lost_list() {
        let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        Settings {
            folders: vec![f.path().into()],
            ..Settings::default()
        }
        .save(d.path())
        .unwrap();
        let seed = machine_seed();
        let (recs, _) = planter::plant_some(f.path(), Lang::Fr, &seed, d.path(), false, &|_| false);
        fs::write(&recs[0].path, b"my own notes").unwrap();
        fs::write(d.path().join(TRAPS_FILE), b"{broken").unwrap();
        let rep = cleanup(d.path());
        assert_eq!((rep.removed, rep.kept), (2, 1));
        assert!(recs[0].path.exists());
    }
}
