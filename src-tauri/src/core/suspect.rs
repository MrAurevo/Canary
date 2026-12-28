// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Which program touched the trap? Windows does not say without admin rights, so
//! Canary samples the bytes each process writes and names the biggest recent writer.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::trust::{self, is_explorer, is_sync, is_trusted, is_webview};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSample {
    pub pid: u32,
    pub parent: Option<u32>,
    pub name: String,
    pub exe: Option<PathBuf>,
    pub start_time: u64,
    pub written: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Suspect {
    pub pid: u32,
    pub name: String,
    pub exe: Option<String>,
    pub publisher: Option<String>,
    pub start_time: u64,
    pub written_delta: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Verdict {
    Process,
    Explorer,
    SyncOnly,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ranking {
    pub verdict: Verdict,
    pub top: Option<Suspect>,
    pub others: Vec<Suspect>,
}

impl Ranking {
    pub fn unknown() -> Ranking {
        Ranking {
            verdict: Verdict::Unknown,
            top: None,
            others: vec![],
        }
    }
}

/// How many other writers the alert names.
const OTHERS: usize = 3;

/// Rank writers between two samples.
pub fn rank(before: &[IoSample], after: &[IoSample], self_pid: u32) -> Ranking {
    rank_with(before, after, self_pid, &|s| {
        trust::genuine(&s.name, s.exe.as_deref())
    })
}

/// `rank` with the check that a trusted name is the real program.
pub fn rank_with(
    before: &[IoSample],
    after: &[IoSample],
    self_pid: u32,
    genuine: &dyn Fn(&IoSample) -> bool,
) -> Ranking {
    let prev: HashMap<(u32, u64), u64> = before
        .iter()
        .map(|s| ((s.pid, s.start_time), s.written))
        .collect();
    let mut writers: Vec<(&IoSample, u64)> = after
        .iter()
        .filter_map(|s| {
            // A process born inside the window counts from zero (pid reuse: new start time).
            let p = prev.get(&(s.pid, s.start_time)).copied().unwrap_or(0);
            let d = s.written.saturating_sub(p);
            (d > 0 && s.pid != 0 && s.pid != 4 && s.pid != self_pid).then_some((s, d))
        })
        .collect();
    // The processes that draw Canary's own windows: started by Canary, directly or by another
    // of them. Those of other apps, or a program that only takes the name, stay in the list.
    let by_pid: HashMap<u32, &IoSample> = after.iter().map(|s| (s.pid, s)).collect();
    let own_view = |s: &IoSample| {
        let mut p = s;
        for _ in 0..8 {
            if !is_webview(&p.name) || !genuine(p) {
                return false;
            }
            match p.parent {
                Some(id) if id == self_pid => return true,
                Some(id) => match by_pid.get(&id) {
                    Some(x) => p = x,
                    None => return false,
                },
                None => return false,
            }
        }
        false
    };
    writers.retain(|(s, _)| !own_view(s));
    // A file named OneDrive.exe in a temp folder is not OneDrive.
    let trusted = |s: &IoSample| is_trusted(&s.name) && genuine(s);
    let sync_wrote = writers.iter().any(|(s, _)| is_sync(&s.name) && trusted(s));
    writers.retain(|(s, _)| !trusted(s));
    writers.sort_by_key(|w| std::cmp::Reverse(w.1));

    let to_suspect = |(s, d): &(&IoSample, u64)| Suspect {
        pid: s.pid,
        name: s.name.clone(),
        exe: s.exe.as_ref().map(|p| p.display().to_string()),
        publisher: None,
        start_time: s.start_time,
        written_delta: *d,
    };
    // Several processes of one program: named once, so they don't push another one out.
    let mut seen = HashSet::new();
    let others: Vec<Suspect> = writers
        .iter()
        .skip(1)
        .filter(|(s, _)| seen.insert((s.name.to_lowercase(), s.exe.clone())))
        .take(OTHERS)
        .map(to_suspect)
        .collect();
    match writers.first() {
        Some(top) => Ranking {
            verdict: if is_explorer(&top.0.name, top.0.exe.as_deref()) {
                Verdict::Explorer
            } else {
                Verdict::Process
            },
            top: Some(to_suspect(top)),
            others,
        },
        None if sync_wrote => Ranking {
            verdict: Verdict::SyncOnly,
            top: None,
            others: vec![],
        },
        None => Ranking::unknown(),
    }
}

/// Keeps the last few per-second samples of every process's written bytes.
pub struct Sampler {
    sys: sysinfo::System,
    history: VecDeque<Vec<IoSample>>,
}

pub const HISTORY: usize = 6;

impl Default for Sampler {
    fn default() -> Self {
        Self::new()
    }
}

impl Sampler {
    pub fn new() -> Sampler {
        Sampler {
            sys: sysinfo::System::new(),
            history: VecDeque::with_capacity(HISTORY),
        }
    }

    pub fn tick(&mut self) {
        use sysinfo::{ProcessRefreshKind, ProcessesToUpdate, UpdateKind};
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::All,
            true,
            ProcessRefreshKind::nothing()
                .with_disk_usage()
                .with_exe(UpdateKind::OnlyIfNotSet),
        );
        let snap: Vec<IoSample> = self
            .sys
            .processes()
            .values()
            .map(|p| IoSample {
                pid: p.pid().as_u32(),
                parent: p.parent().map(|x| x.as_u32()),
                name: p.name().to_string_lossy().into_owned(),
                // Windows may give no path: an empty one is not a location.
                exe: p
                    .exe()
                    .filter(|e| !e.as_os_str().is_empty())
                    .map(Path::to_path_buf),
                start_time: p.start_time(),
                written: p.disk_usage().total_written_bytes,
            })
            .collect();
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(snap);
    }

    /// (sample about `secs` seconds ago, latest sample). Empty slices before two ticks.
    pub fn window(&self, secs: usize) -> (&[IoSample], &[IoSample]) {
        let n = self.history.len();
        if n < 2 {
            return (&[], &[]);
        }
        let back = secs.min(n - 1);
        (&self.history[n - 1 - back], &self.history[n - 1])
    }
}

impl Sampler {
    /// (sample about `secs` seconds ago, latest reading of every process seen since).
    /// A process that wrote then exited inside the window is still in the second list.
    pub fn span(&self, secs: usize) -> (Vec<IoSample>, Vec<IoSample>) {
        let n = self.history.len();
        if n < 2 {
            return (vec![], vec![]);
        }
        let first = n - 1 - secs.min(n - 1);
        let mut latest: HashMap<(u32, u64), IoSample> = HashMap::new();
        for snap in self.history.iter().skip(first + 1) {
            for x in snap {
                latest.insert((x.pid, x.start_time), x.clone());
            }
        }
        (self.history[first].clone(), latest.into_values().collect())
    }

    #[cfg(test)]
    fn push_raw(&mut self, snap: Vec<IoSample>) {
        if self.history.len() == HISTORY {
            self.history.pop_front();
        }
        self.history.push_back(snap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: u32, name: &str, start: u64, written: u64) -> IoSample {
        IoSample {
            pid,
            parent: None,
            name: name.into(),
            exe: None,
            start_time: start,
            written,
        }
    }

    #[test]
    fn fake_sync_tool_is_a_suspect() {
        let s = |pid, name: &str, w| IoSample {
            pid,
            parent: None,
            name: name.into(),
            exe: None,
            start_time: 1,
            written: w,
        };
        let before = vec![s(10, "OneDrive.exe", 0)];
        let after = vec![s(10, "OneDrive.exe", 5_000_000)];
        let r = rank_with(&before, &after, 1, &|_| false);
        assert_eq!(r.verdict, Verdict::Process);
        assert_eq!(r.top.unwrap().name, "OneDrive.exe");
        let r = rank_with(&before, &after, 1, &|_| true);
        assert_eq!(r.verdict, Verdict::SyncOnly);
    }

    #[test]
    fn rank_picks_biggest_writer() {
        let b = [
            s(10, "a.exe", 1, 100),
            s(11, "evil.exe", 1, 0),
            s(12, "c.exe", 1, 0),
            s(13, "d.exe", 1, 0),
        ];
        let a = [
            s(10, "a.exe", 1, 200),
            s(11, "evil.exe", 1, 9_000_000),
            s(12, "c.exe", 1, 50),
            s(13, "d.exe", 1, 10),
        ];
        let r = rank(&b, &a, 1);
        assert_eq!(r.verdict, Verdict::Process);
        assert_eq!(r.top.as_ref().unwrap().name, "evil.exe");
        assert_eq!(r.top.unwrap().written_delta, 9_000_000);
        let others: Vec<_> = r.others.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(others, ["a.exe", "c.exe", "d.exe"]);
    }

    #[test]
    fn rank_ignores_self_system_and_trusted() {
        let b = [
            s(4, "System", 1, 0),
            s(77, "canary.exe", 1, 0),
            s(20, "msmpeng.exe", 1, 0),
            s(21, "x.exe", 1, 0),
        ];
        let a = [
            s(4, "System", 1, 9e9 as u64),
            s(77, "canary.exe", 1, 9e9 as u64),
            s(20, "msmpeng.exe", 1, 9e9 as u64),
            s(21, "x.exe", 1, 5),
        ];
        let r = rank(&b, &a, 77);
        assert_eq!(r.top.unwrap().name, "x.exe");
        assert!(r.others.is_empty());
    }

    #[test]
    fn rank_explorer_verdict() {
        let r = rank(
            &[s(30, "explorer.exe", 1, 0)],
            &[s(30, "Explorer.EXE", 1, 10)],
            1,
        );
        assert_eq!(r.verdict, Verdict::Explorer);
    }

    #[test]
    fn fake_explorer_is_a_suspect() {
        let mut fake = s(30, "explorer.exe", 1, 10);
        fake.exe = Some(PathBuf::from(r"C:\Users\x\AppData\Local\Temp\explorer.exe"));
        let r = rank(&[], &[fake], 1);
        assert_eq!(r.verdict, Verdict::Process);
    }

    #[test]
    fn rank_sync_only_verdict() {
        let r = rank_with(
            &[s(40, "OneDrive.exe", 1, 0)],
            &[s(40, "OneDrive.exe", 1, 10)],
            1,
            &|_| true,
        );
        assert_eq!(r.verdict, Verdict::SyncOnly);
        assert!(r.top.is_none());
    }

    #[test]
    fn rank_unknown_when_no_writer() {
        let r = rank(&[s(50, "a.exe", 1, 10)], &[s(50, "a.exe", 1, 10)], 1);
        assert_eq!(r, Ranking::unknown());
        // Defender alone is trusted but not a sync tool.
        let r = rank(
            &[s(20, "MsMpEng.exe", 1, 0)],
            &[s(20, "MsMpEng.exe", 1, 10)],
            1,
        );
        assert_eq!(r.verdict, Verdict::Unknown);
    }

    #[test]
    fn rank_pid_reuse_not_merged() {
        // Same pid, new start time: a new process, counted from zero, never diffed with the old one.
        let r = rank(
            &[s(60, "old.exe", 1, 50_000)],
            &[s(60, "new.exe", 2, 9_999)],
            1,
        );
        assert_eq!(r.top.unwrap().written_delta, 9_999);
    }

    #[test]
    fn rank_counts_process_born_in_window() {
        let r = rank(&[], &[s(70, "fresh.exe", 5, 4_000)], 1);
        assert_eq!(r.verdict, Verdict::Process);
        assert_eq!(r.top.unwrap().name, "fresh.exe");
    }

    #[test]
    fn sampler_sees_current_process() {
        let mut sm = Sampler::new();
        sm.tick();
        std::fs::write(
            std::env::temp_dir().join("canary-sampler-test.bin"),
            vec![1u8; 1 << 20],
        )
        .unwrap();
        sm.tick();
        let (b, a) = sm.window(4);
        let me = std::process::id();
        assert!(b.iter().any(|x| x.pid == me));
        assert!(a.iter().any(|x| x.pid == me));
    }

    #[test]
    fn span_keeps_process_that_exited() {
        let mut sm = Sampler::new();
        sm.push_raw(vec![s(1, "a.exe", 1, 0)]);
        sm.push_raw(vec![s(1, "a.exe", 1, 10), s(9, "evil.exe", 3, 5_000_000)]);
        sm.push_raw(vec![s(1, "a.exe", 1, 20)]);
        let (b, a) = sm.span(5);
        let r = rank(&b, &a, 0);
        assert_eq!(r.top.unwrap().name, "evil.exe");
    }

    /// Canary is pid 1; its window is pid 2, with a helper process, pid 3.
    fn views() -> Vec<IoSample> {
        let v = |pid, parent, w| IoSample {
            parent: Some(parent),
            ..s(pid, "msedgewebview2.exe", 1, w)
        };
        vec![
            v(2, 1, 900),
            v(3, 2, 800),
            v(12, 11, 700), // the window of another app
            v(13, 12, 600),
            s(11, "other.exe", 1, 5),
            s(20, "evil.exe", 1, 4),
        ]
    }

    #[test]
    fn rank_leaves_out_canarys_own_window_only() {
        let r = rank_with(&[], &views(), 1, &|_| true);
        assert_eq!(r.top.unwrap().pid, 12);
        let others: Vec<_> = r.others.iter().map(|o| o.pid).collect();
        assert_eq!(others, [13, 11, 20]);
    }

    #[test]
    fn a_program_that_only_takes_the_window_name_is_a_suspect() {
        let r = rank_with(&[], &views(), 1, &|_| false);
        assert_eq!(r.top.unwrap().pid, 2);
    }

    #[test]
    fn others_name_a_program_once() {
        let a = [
            s(1, "top.exe", 1, 100),
            s(2, "busy.exe", 1, 90),
            s(3, "Busy.exe", 1, 80),
            s(4, "busy.exe", 1, 70),
            s(5, "evil.exe", 1, 10),
        ];
        let r = rank(&[], &a, 0);
        let others: Vec<_> = r.others.iter().map(|o| o.pid).collect();
        assert_eq!(others, [2, 5]);
    }
}
