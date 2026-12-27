// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! End-to-end checks of the Canary engine on temporary folders.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use canary_lib::core::bait::Lang;
use canary_lib::core::engine::{Engine, EngineConfig, FolderState, TrapState};
use canary_lib::core::journal::{self, Action, Incident};
use canary_lib::core::suspect::Verdict;

struct Rig {
    folder: tempfile::TempDir,
    data: tempfile::TempDir,
}

impl Rig {
    fn new() -> Rig {
        Rig {
            folder: tempfile::tempdir().unwrap(),
            data: tempfile::tempdir().unwrap(),
        }
    }
    fn cfg(&self, folders: Vec<PathBuf>) -> EngineConfig {
        EngineConfig {
            data_dir: self.data.path().into(),
            folders,
            lang: Lang::Fr,
            hidden: false,
        }
    }
    fn start(&self) -> (Engine, Receiver<Incident>) {
        self.start_with(vec![self.folder.path().into()])
    }
    fn start_with(&self, folders: Vec<PathBuf>) -> (Engine, Receiver<Incident>) {
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let e = Engine::start(
            self.cfg(folders),
            Box::new(move |i| {
                let _ = tx.lock().unwrap().send(i);
            }),
            Box::new(|| {}),
        );
        (e, rx)
    }
    fn trap(&self, name: &str) -> PathBuf {
        self.folder.path().join(name)
    }
}

const PWD: &str = "!Mots de passe.txt";
const XLSX: &str = "_Comptes_2026.xlsx";
const DOCX: &str = "0_Contrat_bail.docx";

fn no_more(rx: &Receiver<Incident>, secs: u64) {
    if let Ok(i) = rx.recv_timeout(Duration::from_secs(secs)) {
        panic!("unexpected incident: {i:?}");
    }
}

#[test]
fn engine_detects_fake_ransomware() {
    let rig = Rig::new();
    let (e, rx) = rig.start();
    std::thread::sleep(Duration::from_millis(2500)); // let the sampler collect a baseline
    let big = rig.data.path().join("big.bin");
    let script = format!(
        // Like real ransomware: hits the trap, then keeps encrypting other files for a while.
        "$b = New-Object byte[] 32MB; [IO.File]::WriteAllBytes('{0}', $b); Set-Content -LiteralPath '{1}' -Value 'ENCRYPTED'; 1..10 | % {{ [IO.File]::WriteAllBytes('{0}', $b); Start-Sleep -Milliseconds 400 }}",
        big.display(),
        rig.trap(PWD).display()
    );
    let st = std::process::Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .status()
        .unwrap();
    assert!(st.success());
    let inc = rx.recv_timeout(Duration::from_secs(8)).expect("incident");
    assert_eq!(inc.hits.len(), 1);
    assert!(!inc.while_closed);
    assert_eq!(inc.ranking.verdict, Verdict::Process, "{:?}", inc.ranking);
    assert!(
        inc.ranking
            .top
            .as_ref()
            .unwrap()
            .name
            .eq_ignore_ascii_case("powershell.exe"),
        "{:?}",
        inc.ranking
    );
    e.stop();
}

#[test]
fn engine_ignores_own_restore() {
    let rig = Rig::new();
    let (e, rx) = rig.start();
    fs::write(rig.trap(XLSX), b"locked").unwrap();
    let inc = rx.recv_timeout(Duration::from_secs(6)).expect("incident");
    assert_eq!(e.resolve(inc.id, Action::Pass), None);
    no_more(&rx, 5);
    let st = e.status();
    assert!(
        st.traps.iter().all(|t| t.state == TrapState::Intact),
        "{:?}",
        st.traps
    );
    let j = journal::read_last(rig.data.path(), 10);
    assert_eq!(j.last().unwrap().kind, journal::TRIPPED);
    assert_eq!(j.last().unwrap().action, Action::Pass);
    assert_eq!(
        e.resolve(inc.id, Action::Pass),
        None,
        "second resolve is a no-op"
    );
    e.stop();
}

#[test]
fn engine_full_check_flags_offline_change() {
    let rig = Rig::new();
    let (e, _rx) = rig.start();
    e.stop();
    fs::write(rig.trap(DOCX), b"encrypted while closed").unwrap();
    let (e, rx) = rig.start();
    let inc = rx.recv_timeout(Duration::from_secs(3)).expect("incident");
    assert!(inc.while_closed);
    assert_eq!(inc.ranking.verdict, Verdict::Unknown);
    assert_eq!(inc.hits[0].path, rig.trap(DOCX));
    e.stop();
}

#[test]
fn engine_burst_yields_single_incident() {
    let rig = Rig::new();
    let (e, rx) = rig.start();
    for n in [PWD, XLSX, DOCX] {
        fs::rename(rig.trap(n), rig.trap(&format!("{n}.locked"))).unwrap();
    }
    for i in 0..500 {
        fs::write(rig.folder.path().join(format!("doc{i}.txt")), b"x").unwrap();
    }
    let inc = rx.recv_timeout(Duration::from_secs(8)).expect("incident");
    assert_eq!(inc.hits.len(), 3, "{:?}", inc.hits);
    no_more(&rx, 5);
    e.stop();
}

#[test]
fn engine_folder_removed_marks_unavailable() {
    let rig = Rig::new();
    let sub = rig.folder.path().join("backup-disk");
    fs::create_dir(&sub).unwrap();
    let (e, rx) = rig.start_with(vec![sub.clone()]);
    remove_dir_retry(&sub);
    no_more(&rx, 5);
    e.check_now();
    std::thread::sleep(Duration::from_secs(2));
    let st = e.status();
    assert_eq!(st.folders[0].state, FolderState::Unavailable);
    // The folder comes back: traps are planted again.
    fs::create_dir(&sub).unwrap();
    e.check_now();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(e.status().folders[0].state, FolderState::Ok);
    assert!(sub.join(PWD).exists());
    no_more(&rx, 4);
    e.stop();
}

fn remove_dir_retry(p: &Path) {
    for _ in 0..20 {
        if fs::remove_dir_all(p).is_ok() || !p.exists() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("could not delete {}", p.display());
}

#[test]
fn engine_pause_suppresses_and_resyncs() {
    let rig = Rig::new();
    let (e, rx) = rig.start();
    e.pause_until(Some(SystemTime::now() + Duration::from_secs(3600)));
    assert!(e.status().paused);
    fs::write(rig.trap(PWD), b"user edit during pause").unwrap();
    no_more(&rx, 5);
    e.pause_until(None);
    assert!(!e.status().paused);
    assert!(e
        .status()
        .traps
        .iter()
        .all(|t| t.state == TrapState::Intact));
    assert_eq!(
        journal::read_last(rig.data.path(), 1)[0].kind,
        journal::PAUSED_RESYNC
    );
    no_more(&rx, 4);
    e.stop();
}

#[test]
fn engine_remove_trap_is_not_replanted() {
    let rig = Rig::new();
    let (e, rx) = rig.start();
    let id = e
        .status()
        .traps
        .iter()
        .find(|t| t.record.path == rig.trap(PWD))
        .unwrap()
        .record
        .id
        .clone();
    e.remove_trap(&id);
    assert!(!rig.trap(PWD).exists());
    no_more(&rx, 4);
    e.stop();
    let (e, rx) = rig.start();
    assert!(!rig.trap(PWD).exists());
    assert_eq!(e.status().traps.len(), 2);
    no_more(&rx, 2);
    e.stop();
}

fn rename_retry(a: &Path, b: &Path) {
    for _ in 0..30 {
        if fs::rename(a, b).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("could not rename {}", a.display());
}

#[test]
fn engine_disk_back_with_encrypted_trap_alerts_and_keeps_file() {
    let rig = Rig::new();
    let sub = rig.folder.path().join("usb");
    let away = rig.folder.path().join("usb-elsewhere");
    fs::create_dir(&sub).unwrap();
    let (e, rx) = rig.start_with(vec![sub.clone()]);
    // Unplugged: the folder vanishes; meanwhile the trap is encrypted on another PC.
    rename_retry(&sub, &away);
    std::thread::sleep(Duration::from_secs(2));
    e.check_now();
    std::thread::sleep(Duration::from_secs(2));
    assert_eq!(e.status().folders[0].state, FolderState::Unavailable);
    fs::write(away.join(PWD), b"ENCRYPTED").unwrap();
    // Plugged back: no "check now" needed, and the changed trap is reported, not deleted.
    rename_retry(&away, &sub);
    let inc = rx
        .recv_timeout(Duration::from_secs(8))
        .expect("incident after the disk came back");
    assert!(inc.hits.iter().any(|h| h.path == sub.join(PWD)));
    e.stop();
}
