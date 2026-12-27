// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Stop the suspect, and only the suspect: the pid must still belong to the process
//! that was seen writing (same start time), never a trusted tool or Explorer.

use serde::{Deserialize, Serialize};

use super::suspect::is_trusted;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockResult {
    Ok,
    /// Windows refused (the process runs as administrator).
    Denied,
    /// The process already ended, or its pid now belongs to another process.
    Gone,
    /// Explorer, a trusted tool or Canary itself.
    NotAllowed,
}

/// Windows parts whose end means a crash or a forced restart: never stopped, even as admin.
const CRITICAL: [&str; 14] = [
    "System",
    "Registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "spoolsv.exe",
    "sihost.exe",
];

fn is_critical(name: &str) -> bool {
    CRITICAL.iter().any(|c| c.eq_ignore_ascii_case(name))
}

/// Start time (seconds since epoch, as sysinfo reports it) and name of a live pid.
pub fn process_identity(pid: u32) -> Option<(u64, String)> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};
    let mut sys = System::new();
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing(),
    );
    sys.process(p)
        .map(|pr| (pr.start_time(), pr.name().to_string_lossy().into_owned()))
}

pub fn terminate(pid: u32, start_time: u64) -> BlockResult {
    if pid == std::process::id() || pid == 0 || pid == 4 {
        return BlockResult::NotAllowed;
    }
    let Some((st, name)) = process_identity(pid) else {
        return BlockResult::Gone;
    };
    if st != start_time {
        return BlockResult::Gone;
    }
    if is_trusted(&name) || name.eq_ignore_ascii_case("explorer.exe") || is_critical(&name) {
        return BlockResult::NotAllowed;
    }
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, ERROR_ACCESS_DENIED};
        use windows_sys::Win32::System::Threading::{
            OpenProcess, TerminateProcess, PROCESS_TERMINATE,
        };
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return if GetLastError() == ERROR_ACCESS_DENIED {
                BlockResult::Denied
            } else {
                BlockResult::Gone
            };
        }
        let ok = TerminateProcess(h, 1) != 0;
        let err = GetLastError();
        CloseHandle(h);
        if ok {
            BlockResult::Ok
        } else if err == ERROR_ACCESS_DENIED {
            BlockResult::Denied
        } else {
            BlockResult::Gone
        }
    }
    #[cfg(not(windows))]
    BlockResult::Denied
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    fn spawn_ping() -> std::process::Child {
        Command::new("ping")
            .args(["-n", "30", "127.0.0.1"])
            .stdout(Stdio::null())
            .spawn()
            .unwrap()
    }

    #[test]
    fn terminate_wrong_start_time_is_gone() {
        let mut c = spawn_ping();
        let (st, _) = process_identity(c.id()).unwrap();
        assert_eq!(terminate(c.id(), st + 1000), BlockResult::Gone);
        assert!(c.try_wait().unwrap().is_none(), "must still run");
        c.kill().unwrap();
    }

    #[test]
    fn terminate_kills_child() {
        let mut c = spawn_ping();
        let (st, _) = process_identity(c.id()).unwrap();
        assert_eq!(terminate(c.id(), st), BlockResult::Ok);
        assert!(c.wait().is_ok());
    }

    #[test]
    fn terminate_refuses_critical_system_processes() {
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        let mut seen = 0;
        for name in ["csrss.exe", "lsass.exe", "svchost.exe", "winlogon.exe"] {
            if let Some(p) = sys
                .processes()
                .values()
                .find(|p| p.name().eq_ignore_ascii_case(name))
            {
                assert_eq!(
                    terminate(p.pid().as_u32(), p.start_time()),
                    BlockResult::NotAllowed,
                    "{name}"
                );
                seen += 1;
            }
        }
        assert!(seen > 0);
    }

    #[test]
    fn terminate_refuses_explorer_and_self() {
        assert_eq!(terminate(std::process::id(), 0), BlockResult::NotAllowed);
        let mut sys = sysinfo::System::new();
        sys.refresh_processes(sysinfo::ProcessesToUpdate::All, true);
        if let Some(p) = sys
            .processes()
            .values()
            .find(|p| p.name().eq_ignore_ascii_case("explorer.exe"))
        {
            assert_eq!(
                terminate(p.pid().as_u32(), p.start_time()),
                BlockResult::NotAllowed
            );
        }
    }
}
