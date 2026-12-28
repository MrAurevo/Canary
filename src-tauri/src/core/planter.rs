// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Plant, restore and remove trap files.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use super::bait::{
    bait_name, known_names, render, same_document, BaitKind, Lang, BAIT_KINDS, NAME_VARIANTS,
};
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

fn write_trap(path: &Path, bytes: &[u8], hidden: bool, new: bool) -> Result<(), PlantError> {
    use std::io::Write;
    if new {
        // Fails if a file appeared there meanwhile: it is not ours to overwrite.
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| map_err(e, path))?;
        if let Err(e) = f.write_all(bytes) {
            // Full disk: leave no half-written file behind, nothing would ever remove it.
            drop(f);
            let _ = fs::remove_file(path);
            return Err(map_err(e, path));
        }
    } else {
        let _ = set_hidden(path, false);
        fs::write(path, bytes).map_err(|e| map_err(e, path))?;
    }
    // A visible trap still works: not a reason to fail.
    if hidden {
        let _ = set_hidden(path, true);
    }
    Ok(())
}

/// Write the backup copy whole or not at all.
fn write_backup(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)
        .and_then(|()| fs::rename(&tmp, path))
        .inspect_err(|_| {
            let _ = fs::remove_file(&tmp);
        })
}

fn write_one(
    folder: &Path,
    path: PathBuf,
    kind: BaitKind,
    lang: Lang,
    data_dir: &Path,
    hidden: bool,
    new: bool,
) -> Result<TrapRecord, PlantError> {
    let bytes = render(kind, lang, seed_for(&path));
    let id = trap_id(&path);
    let bk = backup_path(data_dir, &id);
    let old = fs::read(&bk).ok();
    // The backup first: a trap on disk always has its copy.
    write_backup(&bk, &bytes).map_err(PlantError::Io)?;
    if let Err(e) = write_trap(&path, &bytes, hidden, new) {
        let _ = match old {
            Some(o) => write_backup(&bk, &o),
            None => fs::remove_file(&bk),
        };
        return Err(e);
    }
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
#[cfg(test)]
pub fn plant(
    folder: &Path,
    lang: Lang,
    data_dir: &Path,
    hidden: bool,
) -> Result<Vec<TrapRecord>, PlantError> {
    match plant_some(folder, lang, "test", data_dir, hidden, &|_| false) {
        (recs, None) => Ok(recs),
        (_, Some(e)) => Err(e),
    }
}

/// Write one bait of each kind in `folder` except the kinds `skip` rejects. Returns what was
/// written even when one bait fails, so no written trap is ever forgotten.
pub fn plant_some(
    folder: &Path,
    lang: Lang,
    seed: &str,
    data_dir: &Path,
    hidden: bool,
    skip: &dyn Fn(BaitKind) -> bool,
) -> (Vec<TrapRecord>, Option<PlantError>) {
    if !folder.is_dir() {
        return (vec![], Some(PlantError::Unavailable(folder.to_path_buf())));
    }
    let mut out = vec![];
    let mut err = None;
    for kind in BAIT_KINDS.into_iter().filter(|k| !skip(*k)) {
        // A file already there is the user's: never overwrite it, take another name.
        let free = (0..NAME_VARIANTS)
            .map(|n| folder.join(bait_name(kind, lang, seed, folder, n)))
            .find(|p| !p.exists());
        let Some(path) = free else { continue };
        match write_one(folder, path, kind, lang, data_dir, hidden, true) {
            Ok(r) => out.push(r),
            Err(e) => err = Some(e),
        }
    }
    (out, err)
}

/// Records of the traps of `folder` found again from their backup copies.
pub fn recover_all(folder: &Path, seed: &str, data_dir: &Path) -> Vec<TrapRecord> {
    known_names(seed, folder)
        .into_iter()
        .filter_map(|(name, kind)| recover(folder, &name, kind, data_dir))
        .collect()
}

/// Record of a trap whose backup copy is still there although `traps.json` was lost.
fn recover(folder: &Path, name: &str, kind: BaitKind, data_dir: &Path) -> Option<TrapRecord> {
    let path = folder.join(name);
    let id = trap_id(&path);
    let (sha256, size) = hash_file(&backup_path(data_dir, &id)).ok()?;
    Some(TrapRecord {
        id,
        folder: folder.to_path_buf(),
        path,
        kind,
        sha256,
        size,
    })
}

fn unchanged(rec: &TrapRecord) -> bool {
    hash_file(&rec.path).is_ok_and(|(h, _)| h == rec.sha256)
}

/// Rename a changed trap to "<name> (modified N)" next to it, so what was in it is never lost.
/// Nothing to do when the trap is missing or unchanged.
fn keep_changed(rec: &TrapRecord, lang: Lang) -> Result<(), PlantError> {
    if !rec.path.exists() || unchanged(rec) {
        return Ok(());
    }
    let part = |p: Option<&std::ffi::OsStr>| p.unwrap_or_default().to_string_lossy().into_owned();
    let (stem, ext) = (part(rec.path.file_stem()), part(rec.path.extension()));
    let word = match lang {
        Lang::Fr => "modifié",
        Lang::En => "modified",
    };
    let to = (1u32..)
        .map(|n| rec.folder.join(format!("{stem} ({word} {n}).{ext}")))
        .find(|p| !p.exists())
        .expect("a free name");
    fs::rename(&rec.path, &to).map_err(|e| map_err(e, &rec.path))?;
    let _ = set_hidden(&to, false);
    Ok(())
}

/// Put a trap back with fresh content; returns the updated record. A changed file is kept
/// under another name first; if that fails, the trap is left as it is.
pub fn restore(
    rec: &TrapRecord,
    data_dir: &Path,
    lang: Lang,
    hidden: bool,
) -> Result<TrapRecord, PlantError> {
    if !rec.folder.is_dir() {
        return Err(PlantError::Unavailable(rec.folder.clone()));
    }
    keep_changed(rec, lang)?;
    write_one(
        &rec.folder,
        rec.path.clone(),
        rec.kind,
        lang,
        data_dir,
        hidden,
        false,
    )
    .inspect_err(|_| {
        // Whatever was there is safe under its other name: a different file here is our own
        // half-written trap.
        if rec.path.exists() && !unchanged(rec) {
            let _ = fs::remove_file(&rec.path);
        }
    })
}

/// Accept the file on disk as the new reference, only if a sync tool wrote it back identical or
/// changed nothing but the metadata of the document. `None` for any other change.
pub fn accept_synced(rec: &TrapRecord, data_dir: &Path) -> Option<TrapRecord> {
    if unchanged(rec) {
        return Some(rec.clone());
    }
    let backup = backup_path(data_dir, &rec.id);
    let ours = fs::read(&backup).ok()?;
    // A trap is a few KB: don't load a huge file.
    if fs::metadata(&rec.path).ok()?.len() > 1 << 20 {
        return None;
    }
    let theirs = fs::read(&rec.path).ok()?;
    if !same_document(rec.kind, &ours, &theirs) {
        return None;
    }
    write_backup(&backup, &theirs).ok()?;
    Some(TrapRecord {
        sha256: sha256_hex(&theirs),
        size: theirs.len() as u64,
        ..rec.clone()
    })
}

/// Delete a trap only if it still holds the bait Canary wrote; a changed file is the
/// user's (or evidence) and stays. The backup copy always goes. Returns whether the trap
/// file is gone.
pub fn remove_if_unchanged(rec: &TrapRecord, data_dir: &Path) -> bool {
    let _ = fs::remove_file(backup_path(data_dir, &rec.id));
    if !rec.path.exists() {
        return true;
    }
    if !unchanged(rec) {
        return false;
    }
    let _ = set_hidden(&rec.path, false);
    fs::remove_file(&rec.path).is_ok()
}

#[cfg(test)]
mod tests {
    use super::super::bait::with_part;
    use super::*;
    use crate::core::bait::Lang;

    fn dirs() -> (tempfile::TempDir, tempfile::TempDir) {
        (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap())
    }

    #[test]
    fn plant_never_overwrites_existing_file() {
        let (f, d) = dirs();
        let name = bait_name(BaitKind::Txt, Lang::Fr, "test", f.path(), 0);
        fs::write(f.path().join(&name), b"my real passwords").unwrap();
        let recs = plant(f.path(), Lang::Fr, d.path(), false).unwrap();
        assert_eq!(
            fs::read(f.path().join(&name)).unwrap(),
            b"my real passwords"
        );
        assert!(recs.iter().all(|r| r.path != f.path().join(&name)));
        assert_eq!(recs.len(), 3, "another name is used instead");
    }

    #[test]
    fn restore_keeps_the_changed_file() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::Fr, d.path(), true).unwrap().remove(0);
        for (n, text) in [(1, "my notes"), (2, "more notes")] {
            set_hidden(&r.path, false).unwrap();
            fs::write(&r.path, text).unwrap();
            restore(&r, d.path(), Lang::Fr, true).unwrap();
            let stem = r.path.file_stem().unwrap().to_string_lossy();
            let kept = f.path().join(format!("{stem} (modifié {n}).txt"));
            assert_eq!(fs::read_to_string(&kept).unwrap(), text);
            assert!(!is_hidden(&kept));
        }
        // An unchanged or missing trap leaves nothing behind.
        let r = restore(&r, d.path(), Lang::Fr, false).unwrap();
        let before = fs::read_dir(f.path()).unwrap().count();
        let r = restore(&r, d.path(), Lang::Fr, false).unwrap();
        fs::remove_file(&r.path).unwrap();
        restore(&r, d.path(), Lang::Fr, false).unwrap();
        assert_eq!(fs::read_dir(f.path()).unwrap().count(), before);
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
        let skip_txt = |k: BaitKind| k == BaitKind::Txt;
        let (recs, err) = plant_some(f.path(), Lang::Fr, "test", d.path(), false, &skip_txt);
        assert!(err.is_none());
        assert_eq!(recs.len(), 2);
        assert!(recs.iter().all(|r| r.kind != BaitKind::Txt));
    }

    #[test]
    fn accept_synced_refuses_encrypted_content() {
        let (f, d) = dirs();
        for r in plant(f.path(), Lang::Fr, d.path(), false).unwrap() {
            fs::write(&r.path, b"ENCRYPTED").unwrap();
            assert!(accept_synced(&r, d.path()).is_none(), "{:?}", r.kind);
        }
    }

    #[test]
    fn accept_synced_takes_an_identical_or_retagged_file() {
        let (f, d) = dirs();
        for r in plant(f.path(), Lang::Fr, d.path(), false).unwrap() {
            assert_eq!(accept_synced(&r, d.path()), Some(r.clone()));
            if r.kind == BaitKind::Txt {
                continue;
            }
            let tagged = with_part(&fs::read(&r.path).unwrap(), "docProps/custom.xml");
            fs::write(&r.path, &tagged).unwrap();
            let n = accept_synced(&r, d.path()).expect("metadata only");
            assert_eq!(n.sha256, sha256_hex(&tagged));
            assert!(unchanged(&n));
        }
    }

    #[test]
    fn a_failed_backup_leaves_no_trap_behind() {
        let (f, d) = dirs();
        // A file where the backup folder should be: every backup write fails.
        fs::write(d.path().join("backup"), b"x").unwrap();
        let (recs, err) = plant_some(f.path(), Lang::Fr, "pc", d.path(), false, &|_| false);
        assert!(recs.is_empty() && err.is_some());
        assert_eq!(fs::read_dir(f.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_failed_restore_keeps_the_intact_trap_and_its_backup() {
        let (f, d) = dirs();
        let r = plant(f.path(), Lang::Fr, d.path(), false)
            .unwrap()
            .remove(0);
        let lock = |on: bool| {
            let mut p = fs::metadata(&r.path).unwrap().permissions();
            p.set_readonly(on);
            fs::set_permissions(&r.path, p).unwrap();
        };
        lock(true);
        assert!(restore(&r, d.path(), Lang::Fr, false).is_err());
        assert!(unchanged(&r));
        let (h, _) = hash_file(&backup_path(d.path(), &r.id)).unwrap();
        assert_eq!(h, r.sha256);
        lock(false);
    }
}
