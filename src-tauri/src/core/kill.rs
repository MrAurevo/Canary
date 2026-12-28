// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Stop the suspect, and only the suspect: the pid must still belong to the process
//! that was seen writing (same start time), never a trusted tool or Explorer.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::trust::{self, is_explorer, is_trusted};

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

fn is_critical(name: &str, exe: Option<&Path>) -> bool {
    CRITICAL.iter().any(|c| c.eq_ignore_ascii_case(name)) && exe.is_none_or(trust::in_system_dir)
}

/// Start time (seconds since epoch, as sysinfo reports it), name and exe path of a live pid.
pub fn process_identity(pid: u32) -> Option<(u64, String, Option<PathBuf>)> {
    use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System, UpdateKind};
    let mut sys = System::new();
    let p = Pid::from_u32(pid);
    sys.refresh_processes_specifics(
        ProcessesToUpdate::Some(&[p]),
        true,
        ProcessRefreshKind::nothing().with_exe(UpdateKind::Always),
    );
    sys.process(p).map(|pr| {
        (
            pr.start_time(),
            pr.name().to_string_lossy().into_owned(),
            pr.exe()
                .filter(|e| !e.as_os_str().is_empty())
                .map(Path::to_path_buf),
        )
    })
}

/// May this pid be stopped? Its image name if so. The pid must still be the process that was
/// seen writing, and neither a genuine trusted tool nor a part of Windows.
fn check(pid: u32, start_time: u64) -> Result<String, BlockResult> {
    if pid == std::process::id() || pid == 0 || pid == 4 {
        return Err(BlockResult::NotAllowed);
    }
    let Some((st, name, exe)) = process_identity(pid) else {
        return Err(BlockResult::Gone);
    };
    if st != start_time {
        return Err(BlockResult::Gone);
    }
    let exe = exe.as_deref();
    if (is_trusted(&name) && trust::genuine(&name, exe))
        || is_explorer(&name, exe)
        || is_critical(&name, exe)
    {
        return Err(BlockResult::NotAllowed);
    }
    Ok(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ElevatedResult {
    Ok,
    Gone,
    NotAllowed,
    /// The administrator prompt was refused.
    Cancelled,
    /// Still running afterwards.
    Failed,
}

/// Stop a process Windows refused to stop, through `run_as_admin(program, arguments)`.
/// The program is Windows' own taskkill in System32: Canary's folder is writable by any
/// program of the user, so Canary never elevates its own exe.
pub fn terminate_elevated(
    pid: u32,
    start_time: u64,
    run_as_admin: &dyn Fn(&str, &str) -> bool,
) -> ElevatedResult {
    // An open handle keeps Windows from giving this pid to another process while the
    // administrator prompt is on screen.
    let pin = Pin::open(pid);
    let name = match check(pid, start_time) {
        Ok(n) => n,
        Err(BlockResult::Gone) => return ElevatedResult::Gone,
        Err(_) => return ElevatedResult::NotAllowed,
    };
    let taskkill = trust::system_dir().join("taskkill.exe");
    let args = format!("/F /FI \"PID eq {pid}\" /FI \"IMAGENAME eq {name}\"");
    if !run_as_admin(&taskkill.to_string_lossy(), &args) {
        return ElevatedResult::Cancelled;
    }
    for _ in 0..50 {
        let ended = pin
            .ended()
            .unwrap_or_else(|| process_identity(pid).is_none_or(|(st, ..)| st != start_time));
        if ended {
            return ElevatedResult::Ok;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    ElevatedResult::Failed
}

#[cfg(windows)]
struct Pin(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Pin {
    fn open(pid: u32) -> Pin {
        use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SYNCHRONIZE};
        Pin(unsafe { OpenProcess(PROCESS_SYNCHRONIZE, 0, pid) })
    }
    /// `None` when Windows did not give a handle.
    fn ended(&self) -> Option<bool> {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        (!self.0.is_null()).then(|| unsafe { WaitForSingleObject(self.0, 0) } == 0)
    }
}

#[cfg(windows)]
impl Drop for Pin {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { windows_sys::Win32::Foundation::CloseHandle(self.0) };
        }
    }
}

#[cfg(not(windows))]
struct Pin;

#[cfg(not(windows))]
impl Pin {
    fn open(_: u32) -> Pin {
        Pin
    }
    fn ended(&self) -> Option<bool> {
        None
    }
}

pub fn terminate(pid: u32, start_time: u64) -> BlockResult {
    if let Err(r) = check(pid, start_time) {
        return r;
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
        let (st, ..) = process_identity(c.id()).unwrap();
        assert_eq!(terminate(c.id(), st + 1000), BlockResult::Gone);
        assert!(c.try_wait().unwrap().is_none(), "must still run");
        c.kill().unwrap();
    }

    #[test]
    fn terminate_kills_child() {
        let mut c = spawn_ping();
        let (st, ..) = process_identity(c.id()).unwrap();
        assert_eq!(terminate(c.id(), st), BlockResult::Ok);
        assert!(c.wait().is_ok());
    }

    #[test]
    fn terminate_stops_a_program_named_like_a_trusted_one() {
        let d = tempfile::tempdir().unwrap();
        for name in ["OneDrive.exe", "svchost.exe", "explorer.exe"] {
            let fake = d.path().join(name);
            std::fs::copy(trust::system_dir().join("ping.exe"), &fake).unwrap();
            let mut c = Command::new(&fake)
                .args(["-n", "30", "127.0.0.1"])
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let (st, ..) = process_identity(c.id()).unwrap();
            assert_eq!(terminate(c.id(), st), BlockResult::Ok, "{name}");
            c.wait().unwrap();
        }
    }

    #[test]
    fn elevated_stop_runs_the_windows_taskkill() {
        use std::os::windows::process::CommandExt;
        let mut c = spawn_ping();
        let (st, ..) = process_identity(c.id()).unwrap();
        // Same program and arguments as in real life, without the administrator prompt.
        let run = |exe: &str, args: &str| {
            assert!(trust::in_system_dir(Path::new(exe)), "{exe}");
            Command::new(exe).raw_arg(args).output().is_ok()
        };
        assert_eq!(terminate_elevated(c.id(), st, &run), ElevatedResult::Ok);
        assert!(c.try_wait().unwrap().is_some());
    }

    #[test]
    fn elevated_stop_checks_before_asking() {
        let mut c = spawn_ping();
        let (st, ..) = process_identity(c.id()).unwrap();
        let never = |_: &str, _: &str| -> bool { panic!("must not elevate") };
        assert_eq!(
            terminate_elevated(c.id(), st + 1000, &never),
            ElevatedResult::Gone
        );
        assert_eq!(
            terminate_elevated(std::process::id(), 0, &never),
            ElevatedResult::NotAllowed
        );
        assert_eq!(
            terminate_elevated(c.id(), st, &|_, _| false),
            ElevatedResult::Cancelled
        );
        assert!(c.try_wait().unwrap().is_none(), "must still run");
        c.kill().unwrap();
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
