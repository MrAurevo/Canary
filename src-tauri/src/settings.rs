// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Canary's own settings (`%LOCALAPPDATA%\Canary\settings.json`).

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::store::{load_json_or_default, save_json};

pub const SETTINGS_FILE: &str = "settings.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub folders: Vec<PathBuf>,
    pub sound: bool,
    pub hidden: bool,
    pub autostart: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            folders: default_folders(),
            sound: true,
            hidden: false,
            autostart: true,
        }
    }
}

/// Documents, Desktop, Pictures, Downloads (known folders, so OneDrive redirection is followed).
pub fn default_folders() -> Vec<PathBuf> {
    [
        dirs::document_dir(),
        dirs::desktop_dir(),
        dirs::picture_dir(),
        dirs::download_dir(),
    ]
    .into_iter()
    .flatten()
    .fold(Vec::new(), |mut v, p| {
        if !v.contains(&p) {
            v.push(p);
        }
        v
    })
}

/// `%LOCALAPPDATA%\Canary` (or `CANARY_DATA_DIR`, for tests: a run that never touches the real data).
pub fn data_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("CANARY_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(d);
    }
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("Canary")
}

/// What makes the trap names of this PC its own: Windows' machine id. Only hashed, never
/// shown, stored or sent.
pub fn machine_seed() -> String {
    #[cfg(windows)]
    unsafe {
        use windows_sys::w;
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
        };
        let mut buf = [0u16; 128];
        let mut len = std::mem::size_of_val(&buf) as u32;
        let r = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            w!("SOFTWARE\\Microsoft\\Cryptography"),
            w!("MachineGuid"),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            std::ptr::null_mut(),
            buf.as_mut_ptr().cast(),
            &mut len,
        );
        if r == 0 {
            let s = String::from_utf16_lossy(&buf[..len as usize / 2]);
            let s = s.trim_end_matches('\0');
            if !s.is_empty() {
                return s.to_string();
            }
        }
    }
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

impl Settings {
    pub fn load(dir: &Path) -> Settings {
        load_json_or_default(&dir.join(SETTINGS_FILE))
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save_json(&dir.join(SETTINGS_FILE), self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_defaults_four_folders_and_autostart() {
        let s = Settings::default();
        assert_eq!(s.folders.len(), 4, "{:?}", s.folders);
        assert!(s.autostart && s.sound && !s.hidden);
    }

    #[test]
    fn machine_seed_is_stable() {
        assert!(!machine_seed().is_empty());
        assert_eq!(machine_seed(), machine_seed());
    }

    #[test]
    fn settings_roundtrip_and_partial_file() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(SETTINGS_FILE), r#"{"sound":false}"#).unwrap();
        let s = Settings::load(d.path());
        assert!(!s.sound);
        assert_eq!(s.folders, default_folders());
        s.save(d.path()).unwrap();
        assert_eq!(Settings::load(d.path()), s);
    }
}
