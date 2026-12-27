// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Which program touched the trap? Windows does not say without admin rights, so
//! Canary samples the bytes each process writes and names the biggest recent writer.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IoSample {
    pub pid: u32,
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

/// Never named as suspects (case-insensitive).
pub const TRUSTED: [&str; 8] = [
    "OneDrive.exe",
    "Dropbox.exe",
    "GoogleDriveFS.exe",
    "FileHistory.exe",
    "MsMpEng.exe",
    "MpDefenderCoreService.exe",
    "SearchIndexer.exe",
    "SearchProtocolHost.exe",
];
/// The trusted processes that sync files from other devices.
pub const SYNC_TOOLS: [&str; 3] = ["OneDrive.exe", "Dropbox.exe", "GoogleDriveFS.exe"];

pub fn is_trusted(name: &str) -> bool {
    TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(name))
}

fn is_sync(name: &str) -> bool {
    SYNC_TOOLS.iter().any(|t| t.eq_ignore_ascii_case(name))
}

/// Is this trusted-by-name process the real one? Sync tools must carry their vendor's
/// signature-free version info (CompanyName); a protected system process whose exe path
/// cannot be read is taken as genuine.
fn genuine(s: &IoSample) -> bool {
    match &s.exe {
        Some(p) => publisher_of(p).is_some_and(|c| {
            ["Microsoft", "Dropbox", "Google"]
                .iter()
                .any(|v| c.contains(v))
        }),
        None => !is_sync(&s.name),
    }
}

/// Rank writers between two samples.
pub fn rank(before: &[IoSample], after: &[IoSample], self_pid: u32) -> Ranking {
    rank_with(before, after, self_pid, &genuine)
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
    match writers.first() {
        Some(top) => Ranking {
            verdict: if top.0.name.eq_ignore_ascii_case("explorer.exe") {
                Verdict::Explorer
            } else {
                Verdict::Process
            },
            top: Some(to_suspect(top)),
            others: writers.iter().skip(1).take(2).map(to_suspect).collect(),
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
                name: p.name().to_string_lossy().into_owned(),
                exe: p.exe().map(Path::to_path_buf),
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

/// `CompanyName` from the file's version resource.
pub fn publisher_of(exe: &Path) -> Option<String> {
    #[cfg(windows)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
        };
        let wide = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
        let path: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
        let size = GetFileVersionInfoSizeW(path.as_ptr(), std::ptr::null_mut());
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(path.as_ptr(), 0, size, buf.as_mut_ptr().cast()) == 0 {
            return None;
        }
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len: u32 = 0;
        let mut langs: Vec<(u16, u16)> = vec![];
        if VerQueryValueW(
            buf.as_ptr().cast(),
            wide("\\VarFileInfo\\Translation").as_ptr(),
            &mut ptr,
            &mut len,
        ) != 0
            && len >= 4
        {
            let pairs = std::slice::from_raw_parts(ptr as *const u16, (len / 2) as usize);
            langs.extend(
                pairs
                    .chunks(2)
                    .filter(|c| c.len() == 2)
                    .map(|c| (c[0], c[1])),
            );
        }
        langs.extend([(0x0409, 0x04B0), (0x0409, 0x04E4), (0x040C, 0x04B0)]);
        for (l, cp) in langs {
            let key = wide(&format!("\\StringFileInfo\\{l:04x}{cp:04x}\\CompanyName"));
            if VerQueryValueW(buf.as_ptr().cast(), key.as_ptr(), &mut ptr, &mut len) != 0 && len > 1
            {
                let s = String::from_utf16_lossy(std::slice::from_raw_parts(
                    ptr as *const u16,
                    len as usize,
                ));
                let s = s.trim_end_matches('\0').trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = exe;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(pid: u32, name: &str, start: u64, written: u64) -> IoSample {
        IoSample {
            pid,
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
        assert_eq!(others, ["a.exe", "c.exe"]);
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

    #[test]
    fn publisher_of_explorer_is_microsoft() {
        let win = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into());
        let p = publisher_of(&Path::new(&win).join("explorer.exe")).unwrap();
        assert!(p.contains("Microsoft"), "{p}");
    }
}
