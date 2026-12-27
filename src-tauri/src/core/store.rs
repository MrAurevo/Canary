// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! What Canary remembers about each trap (`traps.json`), plus a forgiving JSON loader.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::bait::BaitKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrapRecord {
    pub id: String,
    pub folder: PathBuf,
    pub path: PathBuf,
    pub kind: BaitKind,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrapStore {
    pub traps: Vec<TrapRecord>,
    /// Lower-case paths of traps the user removed on purpose: never planted again.
    #[serde(default)]
    pub removed: Vec<String>,
}

pub const TRAPS_FILE: &str = "traps.json";

impl TrapStore {
    pub fn load(dir: &Path) -> TrapStore {
        load_json_or_default(&dir.join(TRAPS_FILE))
    }

    pub fn save(&self, dir: &Path) -> io::Result<()> {
        save_json(&dir.join(TRAPS_FILE), self)
    }

    pub fn find(&self, id: &str) -> Option<&TrapRecord> {
        self.traps.iter().find(|t| t.id == id)
    }

    pub fn is_removed(&self, p: &Path) -> bool {
        let k = p.to_string_lossy().to_lowercase();
        self.removed.contains(&k)
    }

    pub fn upsert(&mut self, rec: TrapRecord) {
        match self.traps.iter_mut().find(|t| t.id == rec.id) {
            Some(t) => *t = rec,
            None => self.traps.push(rec),
        }
    }
}

/// Load a JSON file. Missing → default. Corrupt → the file is renamed `<name>.bad` and the
/// default is returned, so a bad file never stops the app. Unreadable (held by an antivirus
/// or a backup tool) → retried, then the default, but the file is left as it is.
pub fn load_json_or_default<T: DeserializeOwned + Default>(path: &Path) -> T {
    let mut tries = 0;
    let text = loop {
        match fs::read_to_string(path) {
            Ok(t) => break t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return T::default(),
            Err(_) if tries < 3 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Err(_) => return T::default(),
        }
    };
    // Notepad or PowerShell may save with a byte-order mark.
    match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(_) => {
            let mut bad = path.as_os_str().to_owned();
            bad.push(".bad");
            let _ = fs::rename(path, PathBuf::from(bad));
            T::default()
        }
    }
}

/// Write JSON atomically (temp file then rename).
pub fn save_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&tmp, path)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// SHA-256 and size of a file.
pub fn hash_file(p: &Path) -> io::Result<(String, u64)> {
    let mut f = fs::File::open(p)?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        size += n as u64;
        h.update(&buf[..n]);
    }
    Ok((
        h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        size,
    ))
}

/// Stable id of a trap from its path (case-insensitive, as Windows paths are).
pub fn trap_id(path: &Path) -> String {
    sha256_hex(path.to_string_lossy().to_lowercase().as_bytes())[..16].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_with_bom_is_read() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.json");
        std::fs::write(&p, "\u{feff}[1,2]").unwrap();
        let v: Vec<u32> = load_json_or_default(&p);
        assert_eq!(v, vec![1, 2]);
        assert!(p.exists());
    }

    #[test]
    fn unreadable_json_is_not_renamed() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.json");
        std::fs::create_dir(&p).unwrap(); // a read error that is not "missing"
        let v: Vec<u32> = load_json_or_default(&p);
        assert!(v.is_empty());
        assert!(p.is_dir(), "kept in place");
        assert!(!d.path().join("x.json.bad").exists());
    }

    #[test]
    fn store_roundtrip_and_upsert() {
        let d = tempfile::tempdir().unwrap();
        let mut s = TrapStore::default();
        let rec = TrapRecord {
            id: "a".into(),
            folder: d.path().into(),
            path: d.path().join("x"),
            kind: BaitKind::Txt,
            sha256: "00".into(),
            size: 1,
        };
        s.upsert(rec.clone());
        s.upsert(TrapRecord { size: 2, ..rec });
        s.save(d.path()).unwrap();
        let l = TrapStore::load(d.path());
        assert_eq!(l.traps.len(), 1);
        assert_eq!(l.traps[0].size, 2);
    }

    #[test]
    fn store_corrupt_file_recovers() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join(TRAPS_FILE), "{oops").unwrap();
        let s = TrapStore::load(d.path());
        assert!(s.traps.is_empty());
        assert!(d.path().join("traps.json.bad").exists());
        assert!(!d.path().join(TRAPS_FILE).exists());
    }

    #[test]
    fn trap_id_ignores_case() {
        assert_eq!(
            trap_id(Path::new(r"C:\A\b.txt")),
            trap_id(Path::new(r"c:\a\B.TXT"))
        );
    }
}
