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
