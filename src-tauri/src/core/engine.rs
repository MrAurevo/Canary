// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! The Canary engine: plants traps, watches their folders, groups hits into incidents,
//! names a suspect and applies the user's decision. No Tauri here.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant, SystemTime};

use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use serde::Serialize;

use super::bait::{is_legacy_name, BaitKind, Lang, BAIT_KINDS};
use super::classify::{classify, is_trap_path, Change, Grouper, TrapHit};
use super::journal::{self, now_ms, Action, Incident, JournalEvent};
use super::kill::{terminate, BlockResult};
use super::planter::{self, plant_some, PlantError};
use super::store::{hash_file, TrapRecord, TrapStore};
use super::suspect::{rank, Ranking, Sampler, Verdict, HISTORY};
use super::trust::publisher_of;

pub const FULL_CHECK_EVERY: Duration = Duration::from_secs(600);
const CHANNEL_CAP: usize = 1024;

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub data_dir: PathBuf,
    pub folders: Vec<PathBuf>,
    pub lang: Lang,
    pub hidden: bool,
    /// Makes the trap names of this PC its own (see `bait_name`).
    pub seed: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum TrapState {
    Intact,
    Missing,
    Modified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FolderState {
    Ok,
    /// Watched, but some trap could not be placed.
    Partial,
    Blocked,
    Unavailable,
}

#[derive(Debug, Clone, Serialize)]
pub struct TrapStatus {
    #[serde(flatten)]
    pub record: TrapRecord,
    pub state: TrapState,
}

#[derive(Debug, Clone, Serialize)]
pub struct FolderStatus {
    pub path: PathBuf,
    pub state: FolderState,
}

#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub paused: bool,
    pub paused_until: Option<i64>,
    pub traps: Vec<TrapStatus>,
    pub folders: Vec<FolderStatus>,
    pub last_check: i64,
    /// Changes are seen at once; if false, only by the check every 10 minutes.
    pub watching: bool,
}

pub type IncidentFn = Box<dyn Fn(Incident) + Send + Sync>;
pub type ChangeFn = Box<dyn Fn() + Send + Sync>;

struct Inner {
    cfg: EngineConfig,
    store: TrapStore,
    folder_states: HashMap<PathBuf, FolderState>,
    pending: HashMap<u64, Incident>,
    paused_until: Option<SystemTime>,
    last_check: i64,
    next_id: u64,
    grouper: Grouper,
    last_rename_from: Option<(String, Instant)>,
    watched: HashSet<PathBuf>,
    watcher: Option<RecommendedWatcher>,
}

struct Shared {
    inner: Mutex<Inner>,
    sampler: Mutex<Sampler>,
    on_incident: IncidentFn,
    on_change: ChangeFn,
    stop: AtomicBool,
    /// Set when events were lost (full channel, overflow): run the full check now.
    force_check: Arc<AtomicBool>,
    /// Set when the watcher reported an error or a watched folder vanished: re-arm watches.
    rewatch: Arc<AtomicBool>,
}

pub struct Engine {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

fn key(p: &Path) -> String {
    p.to_string_lossy().to_lowercase()
}

/// Kind of a trap from the extension of its path (each kind is planted once per folder).
fn kind_of(p: &Path) -> Option<BaitKind> {
    match p.extension()?.to_string_lossy().to_lowercase().as_str() {
        "txt" => Some(BaitKind::Txt),
        "xlsx" => Some(BaitKind::Xlsx),
        "docx" => Some(BaitKind::Docx),
        _ => None,
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Inner {
    fn save(&self) {
        let _ = self.store.save(&self.cfg.data_dir);
    }

    fn paused(&self) -> bool {
        self.paused_until.is_some_and(|t| SystemTime::now() < t)
    }

    fn set_folder_err(&mut self, folder: &Path, e: &PlantError) {
        let st = match e {
            PlantError::Blocked(_) => FolderState::Blocked,
            PlantError::Unavailable(_) => FolderState::Unavailable,
            PlantError::Io(_) => FolderState::Blocked,
        };
        self.folder_states.insert(folder.to_path_buf(), st);
    }

    /// `traps.json` was lost: find our traps of this folder again from their backup copies.
    /// One that was changed or deleted meanwhile is then reported by the check.
    fn recover_folder(&mut self, folder: &Path) {
        if !folder.is_dir() {
            return;
        }
        for r in planter::recover_all(folder, &self.cfg.seed, &self.cfg.data_dir) {
            if !self.store.is_removed(&r.path) {
                self.store.upsert(r);
            }
        }
    }

    /// Plant the missing traps of a folder; record the folder's state.
    fn ensure_folder(&mut self, folder: &Path) {
        let here: Vec<TrapRecord> = self
            .store
            .traps
            .iter()
            .filter(|t| t.folder == folder)
            .cloned()
            .collect();
        // Traps with the old names, the same on every PC: replaced while they are intact.
        let (old, have): (Vec<TrapRecord>, Vec<TrapRecord>) = here.into_iter().partition(|t| {
            t.path
                .file_name()
                .is_some_and(|n| is_legacy_name(&n.to_string_lossy()))
                && t.path.exists()
                && classify(t, None).is_none()
        });
        let folder_key = PathBuf::from(key(folder));
        let removed: HashSet<BaitKind> = self
            .store
            .removed
            .iter()
            .map(Path::new)
            .filter(|p| p.parent() == Some(&folder_key))
            .filter_map(kind_of)
            .collect();
        let skip = |k: BaitKind| removed.contains(&k) || have.iter().any(|t| t.kind == k);
        let (recs, err) = plant_some(
            folder,
            self.cfg.lang,
            &self.cfg.seed,
            &self.cfg.data_dir,
            self.cfg.hidden,
            &skip,
        );
        for r in recs {
            for o in old.iter().filter(|o| o.kind == r.kind) {
                self.store.traps.retain(|t| t.id != o.id);
                planter::remove_if_unchanged(o, &self.cfg.data_dir);
            }
            self.store.upsert(r);
        }
        let complete = BAIT_KINDS.iter().all(|k| {
            removed.contains(k)
                || self
                    .store
                    .traps
                    .iter()
                    .any(|t| t.folder == folder && t.kind == *k)
        });
        match err {
            Some(e) => self.set_folder_err(folder, &e),
            None => {
                let st = if complete {
                    FolderState::Ok
                } else {
                    FolderState::Partial
                };
                self.folder_states.insert(folder.to_path_buf(), st);
            }
        }
        self.save();
        self.watch(folder);
    }

    fn watch(&mut self, folder: &Path) {
        if self.watched.contains(folder) || !folder.is_dir() {
            return;
        }
        if let Some(w) = self.watcher.as_mut() {
            if w.watch(folder, RecursiveMode::NonRecursive).is_ok() {
                self.watched.insert(folder.to_path_buf());
            }
        }
    }

    fn unwatch(&mut self, folder: &Path) {
        if self.watched.remove(folder) {
            if let Some(w) = self.watcher.as_mut() {
                let _ = w.unwatch(folder);
            }
        }
    }

    fn restore(&mut self, rec: &TrapRecord) {
        match planter::restore(rec, &self.cfg.data_dir, self.cfg.lang, self.cfg.hidden) {
            Ok(n) => self.store.upsert(n),
            Err(e) => self.set_folder_err(&rec.folder.clone(), &e),
        }
    }

    /// Changed traps of available folders. Folders that vanished are marked unavailable.
    fn changed_traps(&mut self) -> Vec<TrapHit> {
        let mut hits = vec![];
        let traps = self.store.traps.clone();
        for t in traps {
            if !t.folder.is_dir() {
                self.folder_states
                    .insert(t.folder.clone(), FolderState::Unavailable);
                self.unwatch(&t.folder.clone());
                continue;
            }
            if let Some(change) = classify(&t, None) {
                hits.push(TrapHit {
                    trap_id: t.id.clone(),
                    path: t.path.clone(),
                    change,
                });
            }
        }
        hits
    }

    fn new_incident(
        &mut self,
        hits: Vec<TrapHit>,
        ranking: Ranking,
        while_closed: bool,
    ) -> Incident {
        self.next_id += 1;
        let inc = Incident {
            id: self.next_id,
            ts: now_ms(),
            hits,
            ranking,
            while_closed,
        };
        self.pending.insert(inc.id, inc.clone());
        inc
    }
}

impl Engine {
    pub fn start(cfg: EngineConfig, on_incident: IncidentFn, on_change: ChangeFn) -> Engine {
        let store = TrapStore::load(&cfg.data_dir);
        let (tx, rx) = sync_channel::<notify::Event>(CHANNEL_CAP);
        let force_check = Arc::new(AtomicBool::new(false));
        let rewatch = Arc::new(AtomicBool::new(false));
        let watcher = make_watcher(tx, force_check.clone(), rewatch.clone());
        let shared = Arc::new(Shared {
            inner: Mutex::new(Inner {
                cfg,
                store,
                folder_states: HashMap::new(),
                pending: HashMap::new(),
                paused_until: None,
                last_check: 0,
                next_id: 0,
                grouper: Grouper::default(),
                last_rename_from: None,
                watched: HashSet::new(),
                watcher,
            }),
            sampler: Mutex::new(Sampler::new()),
            on_incident,
            on_change,
            stop: AtomicBool::new(false),
            force_check,
            rewatch,
        });
        // Startup: integrity check first (what happened while closed), then plant and watch.
        {
            let s = &shared;
            lock(&s.sampler).tick();
            let incident = {
                let mut g = lock(&s.inner);
                let folders = g.cfg.folders.clone();
                if g.store.traps.is_empty() && g.store.removed.is_empty() {
                    for f in &folders {
                        g.recover_folder(f);
                    }
                }
                let hits = g.changed_traps();
                let inc =
                    (!hits.is_empty()).then(|| g.new_incident(hits, Ranking::unknown(), true));
                for f in folders {
                    g.ensure_folder(&f);
                }
                g.last_check = now_ms();
                inc
            };
            if let Some(inc) = incident {
                (s.on_incident)(inc);
            }
        }
        let s1 = shared.clone();
        let s2 = shared.clone();
        let threads = vec![
            std::thread::Builder::new()
                .name("canary-events".into())
                .spawn(move || event_loop(s1, rx))
                .expect("thread"),
            std::thread::Builder::new()
                .name("canary-clock".into())
                .spawn(move || clock_loop(s2))
                .expect("thread"),
        ];
        Engine { shared, threads }
    }

    pub fn stop(mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        lock(&self.shared.inner).watcher = None;
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }

    pub fn status(&self) -> Status {
        let g = lock(&self.shared.inner);
        let traps = g
            .store
            .traps
            .iter()
            .map(|r| TrapStatus {
                record: r.clone(),
                state: match hash_file(&r.path) {
                    Ok((h, _)) if h == r.sha256 => TrapState::Intact,
                    Ok(_) => TrapState::Modified,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => TrapState::Missing,
                    Err(_) => TrapState::Modified,
                },
            })
            .collect();
        let folders = g
            .cfg
            .folders
            .iter()
            .map(|f| FolderStatus {
                path: f.clone(),
                state: *g.folder_states.get(f).unwrap_or(&FolderState::Unavailable),
            })
            .collect();
        Status {
            paused: g.paused(),
            paused_until: g
                .paused_until
                .filter(|_| g.paused())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_millis() as i64),
            traps,
            folders,
            last_check: g.last_check,
            watching: g.cfg.folders.iter().all(|f| {
                g.watched.contains(f) || g.folder_states.get(f) == Some(&FolderState::Unavailable)
            }),
        }
    }

    /// Pause until `t`, or resume now with `None`.
    pub fn pause_until(&self, t: Option<SystemTime>) {
        let was_paused = {
            let mut g = lock(&self.shared.inner);
            let was = g.paused();
            g.paused_until = t;
            was
        };
        if t.is_none() && was_paused {
            resume(&self.shared);
        }
        (self.shared.on_change)();
    }

    pub fn set_folders(&self, folders: Vec<PathBuf>) {
        {
            let mut g = lock(&self.shared.inner);
            let gone: Vec<PathBuf> = g
                .cfg
                .folders
                .iter()
                .filter(|f| !folders.contains(f))
                .cloned()
                .collect();
            for f in &gone {
                let recs: Vec<TrapRecord> = g
                    .store
                    .traps
                    .iter()
                    .filter(|t| &t.folder == f)
                    .cloned()
                    .collect();
                for r in recs {
                    planter::remove_if_unchanged(&r, &g.cfg.data_dir);
                }
                g.store.traps.retain(|t| &t.folder != f);
                g.folder_states.remove(f);
                g.unwatch(f);
            }
            g.cfg.folders = folders.clone();
            for f in folders {
                g.ensure_folder(&f);
            }
            g.save();
        }
        (self.shared.on_change)();
    }

    /// Put every trap back (fresh content) and plant missing ones, including removed ones.
    pub fn replant_all(&self) {
        {
            let mut g = lock(&self.shared.inner);
            g.store.removed.clear();
            let recs = g.store.traps.clone();
            for r in recs {
                g.restore(&r);
            }
            let folders = g.cfg.folders.clone();
            for f in folders {
                g.ensure_folder(&f);
            }
            g.save();
        }
        (self.shared.on_change)();
    }

    pub fn remove_trap(&self, id: &str) {
        {
            let mut g = lock(&self.shared.inner);
            if let Some(r) = g.store.find(id).cloned() {
                // A trap the user wrote in is their file now: it stays.
                planter::remove_if_unchanged(&r, &g.cfg.data_dir);
                g.store.traps.retain(|t| t.id != id);
                g.store.removed.push(key(&r.path));
                g.save();
            }
        }
        (self.shared.on_change)();
    }

    pub fn set_hidden(&self, hidden: bool) {
        let mut g = lock(&self.shared.inner);
        g.cfg.hidden = hidden;
        let paths: Vec<PathBuf> = g.store.traps.iter().map(|t| t.path.clone()).collect();
        for p in paths {
            let _ = planter::set_hidden(&p, hidden);
        }
        drop(g);
        (self.shared.on_change)();
    }

    pub fn pending(&self, id: u64) -> Option<Incident> {
        lock(&self.shared.inner).pending.get(&id).cloned()
    }

    /// Apply the user's decision. `None` for Pass, the stop result for Block.
    pub fn resolve(&self, incident_id: u64, action: Action) -> Option<BlockResult> {
        self.resolve_inner(incident_id, action, true)
    }

    /// Like `resolve`, but never stops a process: for incidents merged into an alert whose
    /// suspect on screen came from another incident.
    pub fn resolve_restore(&self, incident_id: u64, action: Action) {
        self.resolve_inner(incident_id, action, false);
    }

    fn resolve_inner(&self, incident_id: u64, action: Action, kill: bool) -> Option<BlockResult> {
        let inc = lock(&self.shared.inner).pending.remove(&incident_id)?;
        let result = match action {
            Action::Block if !kill => None,
            Action::Block => Some(match (&inc.ranking.verdict, &inc.ranking.top) {
                (Verdict::Process, Some(s)) => terminate(s.pid, s.start_time),
                _ => BlockResult::NotAllowed,
            }),
            _ => None,
        };
        {
            let mut g = lock(&self.shared.inner);
            for h in &inc.hits {
                if let Some(r) = g.store.find(&h.trap_id).cloned() {
                    g.restore(&r);
                }
            }
            g.save();
            let _ = journal::append(
                &g.cfg.data_dir,
                &JournalEvent::new(journal::TRIPPED, &inc.hits, &inc.ranking, action, result),
            );
        }
        (self.shared.on_change)();
        result
    }

    /// Run the integrity check now (used by tests and by "check now").
    pub fn check_now(&self) {
        self.shared.force_check.store(true, Ordering::SeqCst);
    }
}

fn make_watcher(
    tx: SyncSender<notify::Event>,
    force: Arc<AtomicBool>,
    rewatch: Arc<AtomicBool>,
) -> Option<RecommendedWatcher> {
    notify::recommended_watcher(move |res: notify::Result<notify::Event>| match res {
        Ok(ev) => {
            // Windows' buffer overflowed (a burst): some changes were never reported.
            if ev.need_rescan() {
                force.store(true, Ordering::SeqCst);
            }
            // Bounded: in a burst, extra events are dropped, and the full check runs at once.
            if tx.try_send(ev).is_err() {
                force.store(true, Ordering::SeqCst);
            }
        }
        Err(_) => {
            rewatch.store(true, Ordering::SeqCst);
            force.store(true, Ordering::SeqCst);
        }
    })
    .ok()
}

fn event_loop(s: Arc<Shared>, rx: Receiver<notify::Event>) {
    while !s.stop.load(Ordering::SeqCst) {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(ev) => handle_event(&s, ev),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => std::thread::sleep(Duration::from_millis(200)),
        }
        let ready = lock(&s.inner).grouper.take_ready(Instant::now());
        if let Some(hits) = ready {
            handle_group(&s, hits);
        }
    }
}

fn handle_event(s: &Shared, ev: notify::Event) {
    let opened = handle_event_inner(s, ev);
    if opened {
        // First hit of a group: take a reading now, while the writer is surely alive.
        lock(&s.sampler).tick();
    }
}

/// Returns true when this event opened a new group.
fn handle_event_inner(s: &Shared, ev: notify::Event) -> bool {
    use notify::event::{ModifyKind, RenameMode};
    let mut g = lock(&s.inner);
    let was_open = g.grouper.is_open();
    if g.paused() {
        return false;
    }
    let now = Instant::now();
    match ev.kind {
        EventKind::Modify(ModifyKind::Name(RenameMode::To)) => {
            // Second half of a rename: attach the new name to the trap that left.
            if let (Some((id, t)), Some(to)) = (g.last_rename_from.take(), ev.paths.first()) {
                if now.duration_since(t) < Duration::from_secs(1) {
                    // Already back in place: it was Canary keeping a changed file.
                    let gone = g.store.find(&id).filter(|r| !r.path.exists()).cloned();
                    if let Some(r) = gone {
                        g.grouper.push(
                            TrapHit {
                                trap_id: id,
                                path: r.path,
                                change: Change::Renamed {
                                    to: Some(to.clone()),
                                },
                            },
                            now,
                        );
                    }
                }
            }
            return !was_open && g.grouper.is_open();
        }
        EventKind::Modify(ModifyKind::Name(RenameMode::Both)) if ev.paths.len() == 2 => {
            if let Some(r) = is_trap_path(&g.store, &ev.paths[0]).cloned() {
                if let Some(change) = classify(&r, Some(ev.paths[1].clone())) {
                    g.grouper.push(
                        TrapHit {
                            trap_id: r.id,
                            path: r.path,
                            change,
                        },
                        now,
                    );
                }
            }
            return !was_open && g.grouper.is_open();
        }
        EventKind::Access(_) => return false,
        EventKind::Remove(_) if ev.paths.iter().any(|p| g.watched.contains(p)) => {
            // The watched folder itself went away: Windows drops the watch with it.
            s.rewatch.store(true, Ordering::SeqCst);
            s.force_check.store(true, Ordering::SeqCst);
        }
        _ => {}
    }
    for p in &ev.paths {
        let Some(r) = is_trap_path(&g.store, p).cloned() else {
            continue;
        };
        if matches!(
            ev.kind,
            EventKind::Modify(ModifyKind::Name(RenameMode::From))
        ) {
            g.last_rename_from = Some((r.id.clone(), now));
        }
        if let Some(change) = classify(&r, None) {
            g.grouper.push(
                TrapHit {
                    trap_id: r.id,
                    path: r.path,
                    change,
                },
                now,
            );
        }
    }
    !was_open && g.grouper.is_open()
}

fn handle_group(s: &Shared, hits: Vec<TrapHit>) {
    let (before, after) = {
        let mut sm = lock(&s.sampler);
        sm.tick();
        sm.span(HISTORY - 1)
    };
    let mut ranking = rank(&before, &after, std::process::id());
    for sus in ranking.top.iter_mut().chain(ranking.others.iter_mut()) {
        sus.publisher = sus.exe.as_deref().and_then(|e| publisher_of(Path::new(e)));
    }
    conclude(s, hits, ranking);
}

/// What a finished group of hits means: nothing, a harmless sync, or an incident.
fn conclude(s: &Shared, hits: Vec<TrapHit>, ranking: Ranking) {
    let incident = {
        let mut g = lock(&s.inner);
        if g.paused() {
            return;
        }
        // A trap whose whole folder vanished is an unplugged disk, not an attack.
        let mut kept = vec![];
        for h in hits {
            let Some(r) = g.store.find(&h.trap_id).cloned() else {
                continue;
            };
            if r.folder.is_dir() {
                kept.push(h);
            } else {
                g.folder_states
                    .insert(r.folder.clone(), FolderState::Unavailable);
                g.unwatch(&r.folder);
            }
        }
        // Only a genuine sync tool was writing. A metadata change is its normal work; anything
        // else is reported: the attack may come from another device, or hide behind the tool.
        if ranking.verdict == Verdict::SyncOnly {
            let mut synced = vec![];
            kept.retain(|h| {
                let rec = g.store.find(&h.trap_id).cloned();
                let new = rec.and_then(|r| planter::accept_synced(&r, &g.cfg.data_dir));
                let Some(n) = new else { return true };
                g.store.upsert(n);
                synced.push(h.clone());
                false
            });
            if !synced.is_empty() {
                g.save();
                let _ = journal::append(
                    &g.cfg.data_dir,
                    &JournalEvent::new(journal::SYNCED, &synced, &ranking, Action::None, None),
                );
            }
        }
        (!kept.is_empty()).then(|| g.new_incident(kept, ranking, false))
    };
    match incident {
        Some(inc) => (s.on_incident)(inc),
        None => (s.on_change)(),
    }
}

/// Silent resync after a pause: changed traps are put back and journaled.
fn resume(s: &Shared) {
    let mut g = lock(&s.inner);
    let hits = g.changed_traps();
    for h in &hits {
        if let Some(r) = g.store.find(&h.trap_id).cloned() {
            g.restore(&r);
        }
    }
    g.save();
    if !hits.is_empty() {
        let _ = journal::append(
            &g.cfg.data_dir,
            &JournalEvent::new(
                journal::PAUSED_RESYNC,
                &hits,
                &Ranking::unknown(),
                Action::None,
                None,
            ),
        );
    }
}

fn clock_loop(s: Arc<Shared>) {
    let mut last_full = Instant::now();
    let mut was_paused = false;
    while !s.stop.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(1000));
        lock(&s.sampler).tick();

        let paused = lock(&s.inner).paused();
        if was_paused && !paused {
            lock(&s.inner).paused_until = None;
            resume(&s);
            (s.on_change)();
        }
        was_paused = paused;

        if s.rewatch.swap(false, Ordering::SeqCst) {
            let mut g = lock(&s.inner);
            let folders = g.cfg.folders.clone();
            for f in &folders {
                g.unwatch(f);
                if !f.is_dir() {
                    g.folder_states.insert(f.clone(), FolderState::Unavailable);
                }
            }
        }
        // A folder that was gone is back (disk plugged in again): don't wait 10 minutes.
        {
            let g = lock(&s.inner);
            if g.folder_states
                .iter()
                .any(|(f, st)| *st == FolderState::Unavailable && f.is_dir())
            {
                s.force_check.store(true, Ordering::SeqCst);
            }
        }

        if paused
            || (last_full.elapsed() < FULL_CHECK_EVERY
                && !s.force_check.swap(false, Ordering::SeqCst))
        {
            continue;
        }
        last_full = Instant::now();
        let incident = {
            let mut g = lock(&s.inner);
            // Folders that came back (or got unblocked) are planted and watched again.
            let folders = g.cfg.folders.clone();
            for f in folders {
                let state = g.folder_states.get(&f).copied();
                if state == Some(FolderState::Unavailable) && f.is_dir() {
                    // The list may have been lost while the disk was away.
                    if !g.store.traps.iter().any(|t| t.folder == f) {
                        g.recover_folder(&f);
                    }
                    // Missing traps (another disk, an emptied folder) are planted again. Traps
                    // still there stay recorded: a changed one is reported just below.
                    g.store.traps.retain(|t| t.folder != f || t.path.exists());
                    g.folder_states.insert(f.clone(), FolderState::Ok);
                }
                if state != Some(FolderState::Ok) || !g.watched.contains(&f) {
                    g.ensure_folder(&f);
                }
            }
            let hits = g.changed_traps();
            // Traps already waiting for a decision are not reported twice.
            let open: HashSet<String> = g
                .pending
                .values()
                .flat_map(|i| i.hits.iter().map(|h| h.trap_id.clone()))
                .collect();
            let hits: Vec<TrapHit> = hits
                .into_iter()
                .filter(|h| !open.contains(&h.trap_id))
                .collect();
            g.last_check = now_ms();
            (!hits.is_empty()).then(|| g.new_incident(hits, Ranking::unknown(), false))
        };
        match incident {
            Some(inc) => (s.on_incident)(inc),
            None => (s.on_change)(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bait::with_part;
    use crate::core::planter::plant;

    struct Rig {
        engine: Engine,
        rx: std::sync::mpsc::Receiver<Incident>,
        recs: Vec<TrapRecord>,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    impl Rig {
        fn new() -> Rig {
            let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
            let recs = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
            TrapStore {
                traps: recs.clone(),
                removed: vec![],
            }
            .save(d.path())
            .unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let tx = Mutex::new(tx);
            let engine = Engine::start(
                EngineConfig {
                    data_dir: d.path().into(),
                    folders: vec![f.path().into()],
                    lang: Lang::Fr,
                    hidden: false,
                    seed: "test".into(),
                },
                Box::new(move |i| {
                    let _ = tx.lock().unwrap().send(i);
                }),
                Box::new(|| {}),
            );
            Rig {
                engine,
                rx,
                recs,
                _dirs: (f, d),
            }
        }

        /// Conclude at once, before the watcher's own 3 s group is ready.
        fn sync_only(&self, hits: &[(usize, Change)]) {
            let hits = hits
                .iter()
                .map(|(i, change)| TrapHit {
                    trap_id: self.recs[*i].id.clone(),
                    path: self.recs[*i].path.clone(),
                    change: change.clone(),
                })
                .collect();
            let ranking = Ranking {
                verdict: Verdict::SyncOnly,
                ..Ranking::unknown()
            };
            conclude(&self.engine.shared, hits, ranking);
        }
    }

    #[test]
    fn sync_tool_alone_never_hides_an_encrypted_or_deleted_trap() {
        let rig = Rig::new();
        std::fs::write(&rig.recs[0].path, b"ENCRYPTED").unwrap();
        std::fs::remove_file(&rig.recs[1].path).unwrap();
        rig.sync_only(&[(0, Change::Modified), (1, Change::Deleted)]);
        let inc = rig.rx.try_recv().expect("an alert");
        assert_eq!(inc.hits.len(), 2);
        assert_eq!(inc.ranking.verdict, Verdict::SyncOnly);
        rig.engine.stop();
    }

    #[test]
    fn sync_tool_changing_only_metadata_or_nothing_is_silent() {
        let rig = Rig::new();
        let at = |k: BaitKind| rig.recs.iter().position(|r| r.kind == k).unwrap();
        let (txt, docx) = (at(BaitKind::Txt), at(BaitKind::Docx));
        let path = &rig.recs[docx].path;
        let tagged = with_part(&std::fs::read(path).unwrap(), "docProps/custom.xml");
        std::fs::write(path, tagged).unwrap();
        rig.sync_only(&[(txt, Change::Modified), (docx, Change::Modified)]);
        assert!(rig.rx.try_recv().is_err());
        let st = rig.engine.status();
        assert!(st.traps.iter().all(|t| t.state == TrapState::Intact));
        rig.engine.stop();
    }
}
