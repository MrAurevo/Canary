// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Plant, restore and remove trap files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::bait::{bait_set, render, Lang};
use super::store::{hash_file, sha256_hex, trap_id, TrapRecord};

#[derive(Debug)]
pub enum PlantError {
    /// Windows refused the write (Controlled folder access, permissions).
    Blocked(PathBuf),
    /// The folder does not exist (unplugged disk, deleted folder).
    Unavailable(PathBuf),
    Io(io::Error),
}

impl std::fmt::Display for PlantError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PlantError::Blocked(p) => write!(f, "blocked: {}", p.display()),
            PlantError::Unavailable(p) => write!(f, "unavailable: {}", p.display()),
            PlantError::Io(e) => write!(f, "{e}"),
        }
    }
}

fn map_err(e: io::Error, path: &Path) -> PlantError {
    match e.kind() {
        io::ErrorKind::PermissionDenied => PlantError::Blocked(path.to_path_buf()),
        io::ErrorKind::NotFound => PlantError::Unavailable(path.to_path_buf()),
        _ => PlantError::Io(e),
    }
}

fn backup_path(data_dir: &Path, id: &str) -> PathBuf {
    data_dir.join("backup").join(id)
}

fn seed_for(path: &Path) -> u64 {
    let t = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let h = sha256_hex(path.to_string_lossy().as_bytes());
    t ^ u64::from_str_radix(&h[..16], 16).unwrap_or(0)
}

/// Set or clear only the hidden attribute. Windows refuses to overwrite a hidden file
/// unless the caller asks for hidden too, so writes clear it first.
pub fn set_hidden(path: &Path, hidden: bool) -> io::Result<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::Storage::FileSystem::{
            GetFileAttributesW, SetFileAttributesW, FILE_ATTRIBUTE_HIDDEN, FILE_ATTRIBUTE_NORMAL,
            INVALID_FILE_ATTRIBUTES,
        };
        let w: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        unsafe {
            let a = GetFileAttributesW(w.as_ptr());
            if a == INVALID_FILE_ATTRIBUTES {
                return Err(io::Error::last_os_error());
            }
            let mut n = if hidden {
                a | FILE_ATTRIBUTE_HIDDEN
            } else {
                a & !FILE_ATTRIBUTE_HIDDEN
            };
            if n == 0 {
                n = FILE_ATTRIBUTE_NORMAL;
            }
            if n != a && SetFileAttributesW(w.as_ptr(), n) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
    }
    #[cfg(not(windows))]
    let _ = (path, hidden);
    Ok(())
}

pub fn is_hidden(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const HIDDEN: u32 = 0x2;
        fs::metadata(path)
            .map(|m| m.file_attributes() & HIDDEN != 0)
            .unwrap_or(false)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

fn write_trap(path: &Path, bytes: &[u8], hidden: bool) -> Result<(), PlantError> {
    if path.exists() {
        let _ = set_hidden(path, false);
    }
    fs::write(path, bytes).map_err(|e| map_err(e, path))?;
    if hidden {
        set_hidden(path, true).map_err(|e| map_err(e, path))?;
    }
    Ok(())
}

fn write_one(
    folder: &Path,
    path: PathBuf,
    kind: super::bait::BaitKind,
    lang: Lang,
    data_dir: &Path,
    hidden: bool,
) -> Result<TrapRecord, PlantError> {
    let bytes = render(kind, lang, seed_for(&path));
    write_trap(&path, &bytes, hidden)?;
    let id = trap_id(&path);
    let bk = backup_path(data_dir, &id);
    fs::create_dir_all(bk.parent().unwrap()).map_err(PlantError::Io)?;
    fs::write(&bk, &bytes).map_err(PlantError::Io)?;
    Ok(TrapRecord {
        id,
        folder: folder.to_path_buf(),
        path,
        kind,
        sha256: sha256_hex(&bytes),
        size: bytes.len() as u64,
    })
}

/// Write the 3 baits of `lang` in `folder`.
pub fn plant(
    folder: &Path,
    lang: Lang,
    data_dir: &Path,
    hidden: bool,
) -> Result<Vec<TrapRecord>, PlantError> {
    match plant_some(folder, lang, data_dir, hidden, &|_| false) {
        (recs, None) => Ok(recs),
        (_, Some(e)) => Err(e),
    }
}

/// Write the baits of `lang` in `folder` except those `skip` rejects. Returns what was
/// written even when one bait fails, so no written trap is ever forgotten.
pub fn plant_some(
    folder: &Path,
    lang: Lang,
    data_dir: &Path,
    hidden: bool,
    skip: &dyn Fn(&Path) -> bool,
) -> (Vec<TrapRecord>, Option<PlantError>) {
    if !folder.is_dir() {
        return (vec![], Some(PlantError::Unavailable(folder.to_path_buf())));
    }
    let mut out = vec![];
    let mut err = None;
    for (name, kind) in bait_set(lang) {
        let path = folder.join(name);
        // A file already there that is not one of our traps is the user's: never overwrite it.
        if skip(&path) || path.exists() {
            continue;
        }
        match write_one(folder, path, kind, lang, data_dir, hidden) {
            Ok(r) => out.push(r),
            Err(e) => err = Some(e),
        }
    }
    (out, err)
}

/// Put a trap back with fresh content; returns the updated record.
pub fn restore(
    rec: &TrapRecord,
    data_dir: &Path,
    lang: Lang,
    hidden: bool,
) -> Result<TrapRecord, PlantError> {
    if !rec.folder.is_dir() {
        return Err(PlantError::Unavailable(rec.folder.clone()));
    }
    write_one(
        &rec.folder,
        rec.path.clone(),
        rec.kind,
        lang,
        data_dir,
        hidden,
    )
}

/// Accept the file on disk as the new reference (change came from a sync tool).
pub fn accept_current(rec: &TrapRecord) -> io::Result<TrapRecord> {
    let (sha256, size) = hash_file(&rec.path)?;
    Ok(TrapRecord {
        sha256,
        size,
        ..rec.clone()
    })
}

/// Delete a trap and its backup copy. A missing file is not an error.
pub fn remove(rec: &TrapRecord, data_dir: &Path) -> io::Result<()> {
    for p in [rec.path.clone(), backup_path(data_dir, &rec.id)] {
        match fs::remove_file(&p) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Delete a trap only if it still holds the bait Canary wrote; a changed file is the
/// user's (or evidence) and stays. The backup copy always goes. Returns whether the trap
/// file is gone.
pub fn remove_if_unchanged(rec: &TrapRecord, data_dir: &Path) -> bool {
    let _ = fs::remove_file(backup_path(data_dir, &rec.id));
    if !rec.path.exists() {
        return true;
    }
    if super::store::hash_file(&rec.path)
        .ok()
        .map(|(h, _)| h)
        .as_deref()
        != Some(rec.sha256.as_str())
    {
        return false;
    }
    let _ = set_hidden(&rec.path, false);
    fs::remove_file(&rec.path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::bait::Lang;

    fn dirs() -> (tempfile::TempDir, tempfile::TempDir) {
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap())
    }

    #[test]
    fn plant_never_overwrites_existing_file() {
        let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let (name, _) = bait_set(Lang::Fr)[0];
        std::fs::write(f.path().join(name), b"my real passwords").unwrap();
        let recs = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        assert_eq!(
            std::fs::read(f.path().join(name)).unwrap(),
            b"my real passwords"
        );
        assert!(recs.iter().all(|r| r.path != f.path().join(name)));
    }

    #[test]
    fn remove_if_unchanged_keeps_edited_trap() {
        let (f, d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let recs = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        std::fs::write(&recs[0].path, b"edited").unwrap();
        assert!(!remove_if_unchanged(&recs[0], d.path()));
        assert!(recs[0].path.exists());
        assert!(remove_if_unchanged(&recs[1], d.path()));
        assert!(!recs[1].path.exists());
    }

    #[test]
    fn plant_writes_three_and_records_hash() {
        let (f, d) = dirs();
        let recs = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        assert_eq!(recs.len(), 3);
        for r in &recs {
            assert_eq!(hash_file(&r.path).unwrap().0, r.sha256);
            assert!(d.path().join("backup").join(&r.id).exists());
        }
    }

    #[test]
    fn restore_changes_content_and_hash() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::En, d.path(), false)
            .unwrap()
            .remove(0);
        fs::write(&r.path, b"encrypted").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let n = restore(&r, d.path(), Lang::En, false).unwrap();
        assert_ne!(n.sha256, r.sha256);
        assert_eq!(hash_file(&n.path).unwrap().0, n.sha256);
    }

    #[test]
    fn remove_deletes_file_and_backup() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::Fr, d.path(), false)
            .unwrap()
            .remove(0);
        remove(&r, d.path()).unwrap();
        assert!(!r.path.exists());
        assert!(!d.path().join("backup").join(&r.id).exists());
        remove(&r, d.path()).unwrap();
    }

    #[test]
    fn plant_readonly_file_is_blocked() {
        let (f, d) = dirs();
        // Windows refusing the write (read-only, Controlled folder access) reads as Blocked.
        let rec = plant(f.path(), Lang::Fr, d.path(), false)
            .unwrap()
            .remove(0);
        let p = rec.path.clone();
        let mut perm = fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&p, perm.clone()).unwrap();
        let r = restore(&rec, d.path(), Lang::Fr, false);
        assert!(matches!(r, Err(PlantError::Blocked(_))), "{r:?}");
        #[allow(clippy::permissions_set_readonly_false)]
        perm.set_readonly(false);
        fs::set_permissions(&p, perm).unwrap();
    }

    #[test]
    fn plant_missing_folder_is_unavailable() {
        let d = tempfile::tempdir().unwrap();
        let r = plant(&d.path().join("nope"), Lang::Fr, d.path(), false);
        assert!(matches!(r, Err(PlantError::Unavailable(_))));
    }

    #[test]
    fn hidden_flag_sets_attribute() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::Fr, d.path(), true).unwrap().remove(0);
        assert!(is_hidden(&r.path));
        // Restoring a hidden trap must work (Windows refuses plain overwrite of hidden files).
        let n = restore(&r, d.path(), Lang::Fr, true).unwrap();
        assert!(is_hidden(&n.path));
        let n = restore(&n, d.path(), Lang::Fr, false).unwrap();
        assert!(!is_hidden(&n.path));
    }

    #[test]
    fn plant_some_skips_and_keeps_partial() {
        let (f, d) = dirs();
        let skip_txt = |p: &Path| p.extension().is_some_and(|e| e == "txt");
        let (recs, err) = plant_some(f.path(), Lang::Fr, d.path(), false, &skip_txt);
        assert!(err.is_none());
        assert_eq!(recs.len(), 2);
        assert!(!f.path().join("!Mots de passe.txt").exists());
    }

    #[test]
    fn accept_current_rehashes() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::Fr, d.path(), false)
            .unwrap()
            .remove(0);
        fs::write(&r.path, b"synced").unwrap();
        let a = accept_current(&r).unwrap();
        assert_eq!(a.sha256, sha256_hex(b"synced"));
        assert_eq!(a.size, 6);
    }
}
