// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! End-to-end checks of the Canary engine on temporary folders.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Mutex;
use std::time::{Duration, SystemTime};

use canary_lib::core::bait::{bait_name, BaitKind, Lang, LEGACY_NAMES};
use canary_lib::core::engine::{Engine, EngineConfig, FolderState, TrapState};
use canary_lib::core::journal::{self, Action, Incident};
use canary_lib::core::store::{trap_id, TrapStore};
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
            seed: SEED.into(),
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
    fn trap(&self, kind: BaitKind) -> PathBuf {
        trap_in(self.folder.path(), kind)
    }
}

/// Tests that check who wrote the most: one at a time, or each sees the writer of the other.
static BIG_WRITER: Mutex<()> = Mutex::new(());

const SEED: &str = "test-pc";
const PWD: BaitKind = BaitKind::Txt;
const XLSX: BaitKind = BaitKind::Xlsx;
const DOCX: BaitKind = BaitKind::Docx;

fn trap_in(folder: &Path, kind: BaitKind) -> PathBuf {
    folder.join(bait_name(kind, Lang::Fr, SEED, folder, 0))
}

fn no_more(rx: &Receiver<Incident>, secs: u64) {
    if let Ok(i) = rx.recv_timeout(Duration::from_secs(secs)) {
        panic!("unexpected incident: {i:?}");
    }
}

#[test]
fn engine_detects_fake_ransomware() {
    let _alone = BIG_WRITER.lock().unwrap_or_else(|e| e.into_inner());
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
        fs::rename(rig.trap(n), rig.trap(n).with_extension("locked")).unwrap();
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
    assert!(trap_in(&sub, PWD).exists());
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
    assert_eq!(kept_copies(rig.folder.path()), ["user edit during pause"]);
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
    fs::write(
        away.join(trap_in(&sub, PWD).file_name().unwrap()),
        b"ENCRYPTED",
    )
    .unwrap();
    // Plugged back: no "check now" needed, and the changed trap is reported, not deleted.
    rename_retry(&away, &sub);
    let inc = rx
        .recv_timeout(Duration::from_secs(8))
        .expect("incident after the disk came back");
    assert!(inc.hits.iter().any(|h| h.path == trap_in(&sub, PWD)));
    e.stop();
}

/// Contents of the "(modifié N)" files kept in a folder.
fn kept_copies(folder: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_string_lossy().contains("(modifié "))
        .map(|p| fs::read_to_string(p).unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn engine_lost_traps_file_is_rebuilt_and_changes_are_reported() {
    for corrupt in [false, true] {
        let rig = Rig::new();
        let (e, _rx) = rig.start();
        e.stop();
        let list = rig.data.path().join("traps.json");
        if corrupt {
            fs::write(&list, "{oops").unwrap();
        } else {
            fs::remove_file(&list).unwrap();
        }
        fs::write(rig.trap(PWD), b"ENCRYPTED").unwrap();
        fs::remove_file(rig.trap(XLSX)).unwrap();
        let (e, rx) = rig.start();
        let inc = rx.recv_timeout(Duration::from_secs(3)).expect("incident");
        assert!(inc.while_closed);
        assert_eq!(inc.hits.len(), 2, "{:?}", inc.hits);
        e.resolve(inc.id, Action::Pass);
        let st = e.status();
        assert_eq!(st.traps.len(), 3);
        assert!(st.traps.iter().all(|t| t.state == TrapState::Intact));
        assert_eq!(st.folders[0].state, FolderState::Ok);
        assert_eq!(kept_copies(rig.folder.path()), ["ENCRYPTED"]);
        e.stop();
    }
}

#[test]
fn engine_lost_data_folder_still_plants_three_traps() {
    let rig = Rig::new();
    let (e, _rx) = rig.start();
    e.stop();
    fs::remove_dir_all(rig.data.path()).unwrap();
    fs::write(rig.trap(PWD), b"maybe the user's").unwrap();
    let (e, rx) = rig.start();
    let st = e.status();
    assert_eq!(st.traps.len(), 3);
    assert!(st.traps.iter().all(|t| t.state == TrapState::Intact));
    assert_eq!(st.folders[0].state, FolderState::Ok);
    assert!(st.watching);
    assert_eq!(fs::read(rig.trap(PWD)).unwrap(), b"maybe the user's");
    no_more(&rx, 4);
    e.stop();
}

#[test]
fn engine_replaces_old_names_only_while_intact() {
    let rig = Rig::new();
    let (e, _rx) = rig.start();
    e.stop();
    // Turn the traps into those of an older Canary: same content, the old public names.
    let mut store = TrapStore::load(rig.data.path());
    for t in &mut store.traps {
        let (old, _) = LEGACY_NAMES.iter().find(|(_, k)| *k == t.kind).unwrap();
        let path = rig.folder.path().join(old);
        fs::rename(&t.path, &path).unwrap();
        t.id = trap_id(&path);
        t.path = path;
    }
    store.save(rig.data.path()).unwrap();
    let old = |i: usize| rig.folder.path().join(LEGACY_NAMES[i].0);
    fs::write(old(0), b"my notes").unwrap();
    let (e, rx) = rig.start();
    let inc = rx.recv_timeout(Duration::from_secs(3)).expect("incident");
    assert_eq!(inc.hits.len(), 1);
    assert_eq!(fs::read(old(0)).unwrap(), b"my notes");
    assert!(!old(1).exists() && !old(2).exists());
    assert!(rig.trap(XLSX).exists() && rig.trap(DOCX).exists());
    assert_eq!(e.status().traps.len(), 3);
    no_more(&rx, 4);
    e.stop();
}

#[test]
fn engine_remove_keeps_a_trap_the_user_edited() {
    let rig = Rig::new();
    let (e, _rx) = rig.start();
    e.pause_until(Some(SystemTime::now() + Duration::from_secs(3600)));
    fs::write(rig.trap(PWD), b"my notes").unwrap();
    e.remove_trap(&trap_id(&rig.trap(PWD)));
    assert_eq!(fs::read(rig.trap(PWD)).unwrap(), b"my notes");
    assert_eq!(e.status().traps.len(), 2);
    e.stop();
}

#[test]
fn engine_fake_sync_tool_is_named_as_the_suspect() {
    let _alone = BIG_WRITER.lock().unwrap_or_else(|e| e.into_inner());
    let rig = Rig::new();
    let (e, rx) = rig.start();
    std::thread::sleep(Duration::from_millis(2500)); // let the sampler collect a baseline
    let fake = rig.data.path().join("OneDrive.exe");
    fs::copy(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        &fake,
    )
    .unwrap();
    let script = format!(
        "$b = New-Object byte[] 32MB; [IO.File]::WriteAllBytes('{0}', $b); [IO.File]::WriteAllText('{1}', 'ENCRYPTED'); 1..10 | % {{ [IO.File]::WriteAllBytes('{0}', $b); Start-Sleep -Milliseconds 400 }}",
        rig.data.path().join("big.bin").display(),
        rig.trap(PWD).display()
    );
    let st = std::process::Command::new(&fake)
        .args(["-NoProfile", "-Command", &script])
        .status()
        .unwrap();
    assert!(st.success());
    let inc = rx.recv_timeout(Duration::from_secs(8)).expect("incident");
    assert_eq!(inc.ranking.verdict, Verdict::Process, "{:?}", inc.ranking);
    let top = inc.ranking.top.as_ref().unwrap();
    assert!(top.name.eq_ignore_ascii_case("OneDrive.exe"), "{top:?}");
    e.stop();
}

#[test]
fn engine_lost_list_with_an_unplugged_disk_still_reports() {
    let rig = Rig::new();
    let disk = rig.folder.path().join("disk");
    let away = rig.folder.path().join("away");
    fs::create_dir(&disk).unwrap();
    let (e, _rx) = rig.start_with(vec![disk.clone()]);
    e.stop();
    fs::remove_file(rig.data.path().join("traps.json")).unwrap();
    let trap = trap_in(&disk, PWD);
    fs::write(&trap, b"ENCRYPTED").unwrap();
    fs::rename(&disk, &away).unwrap();
    let (e, rx) = rig.start_with(vec![disk.clone()]);
    no_more(&rx, 2);
    fs::rename(&away, &disk).unwrap();
    let inc = rx.recv_timeout(Duration::from_secs(8)).expect("incident");
    assert_eq!(inc.hits.len(), 1);
    assert_eq!(inc.hits[0].path, trap);
    assert_eq!(e.status().traps.len(), 3);
    assert_eq!(e.status().folders[0].state, FolderState::Ok);
    e.stop();
}
