// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Is a program really what its file name says? A name and version info are free to forge:
//! Windows parts must sit in a folder only administrators can write to, sync tools must
//! carry their vendor's valid signature.

use std::path::{Path, PathBuf};

/// Never named as suspects when genuine (case-insensitive).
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

/// The trusted processes that sync files from other devices, and who signs them.
const SYNC_TOOLS: [(&str, &str); 3] = [
    ("OneDrive.exe", "Microsoft Corporation"),
    ("Dropbox.exe", "Dropbox, Inc"),
    ("GoogleDriveFS.exe", "Google LLC"),
];

/// The program that draws Canary's own windows.
const WEBVIEW: &str = "msedgewebview2.exe";

pub fn is_webview(name: &str) -> bool {
    name.eq_ignore_ascii_case(WEBVIEW)
}

pub fn is_trusted(name: &str) -> bool {
    TRUSTED.iter().any(|t| t.eq_ignore_ascii_case(name))
}

pub fn is_sync(name: &str) -> bool {
    sync_signer(name).is_some()
}

fn sync_signer(name: &str) -> Option<&'static str> {
    SYNC_TOOLS
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, org)| *org)
}

/// Is this trusted-by-name process the real one? A protected system process whose exe path
/// cannot be read is taken as genuine; a sync tool never is.
pub fn genuine(name: &str, exe: Option<&Path>) -> bool {
    let Some(p) = exe else {
        return !is_sync(name) && !is_webview(name);
    };
    if is_webview(name) {
        return in_program_files(p);
    }
    match sync_signer(name) {
        // A renamed genuine program is signed too: outside Program Files, the signed
        // version info must also give this file name.
        Some(org) => {
            signer_org(p).is_some_and(|o| o.trim_end_matches('.') == org)
                && (in_program_files(p)
                    || version_string(p, "OriginalFilename")
                        .is_some_and(|o| o.eq_ignore_ascii_case(name)))
        }
        None => in_system_dir(p) || in_defender_dir(p),
    }
}

/// The real Windows Explorer (or one whose path Windows does not give).
pub fn is_explorer(name: &str, exe: Option<&Path>) -> bool {
    name.eq_ignore_ascii_case("explorer.exe")
        && exe.is_none_or(|p| {
            p.parent()
                .zip(system_dir().parent())
                .is_some_and(|(a, b)| same_path(a, b))
        })
}

fn lower(p: &Path) -> PathBuf {
    PathBuf::from(p.to_string_lossy().to_lowercase())
}

fn same_path(a: &Path, b: &Path) -> bool {
    lower(a) == lower(b)
}

fn under(p: &Path, dir: Option<PathBuf>) -> bool {
    dir.is_some_and(|d| lower(p).starts_with(lower(&d)))
}

/// Directly in System32 or SysWOW64: some of their subfolders are writable by anyone.
pub fn in_system_dir(p: &Path) -> bool {
    let sys = system_dir();
    p.parent()
        .is_some_and(|d| same_path(d, &sys) || same_path(d, &sys.with_file_name("SysWOW64")))
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::UI::Shell as sh;

    pub fn wide(p: &Path) -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    }

    fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        unsafe {
            let mut out: *mut u16 = std::ptr::null_mut();
            let hr = sh::SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut out);
            let path = (hr == 0 && !out.is_null()).then(|| {
                let len = (0..).take_while(|i| *out.add(*i) != 0).count();
                PathBuf::from(String::from_utf16_lossy(std::slice::from_raw_parts(
                    out, len,
                )))
            });
            CoTaskMemFree(out.cast());
            path
        }
    }

    /// From Windows itself, never from an environment variable a user program can set.
    pub fn system_dir() -> PathBuf {
        use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
        let mut buf = [0u16; 260];
        let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
        if n == 0 || n >= buf.len() {
            return PathBuf::from(r"C:\Windows\System32");
        }
        PathBuf::from(String::from_utf16_lossy(&buf[..n]))
    }

    pub fn in_program_files(p: &Path) -> bool {
        under(p, known_folder(&sh::FOLDERID_ProgramFiles))
            || under(p, known_folder(&sh::FOLDERID_ProgramFilesX86))
    }

    pub fn in_defender_dir(p: &Path) -> bool {
        under(
            p,
            known_folder(&sh::FOLDERID_ProgramFiles).map(|d| d.join("Windows Defender")),
        ) || under(
            p,
            known_folder(&sh::FOLDERID_ProgramData)
                .map(|d| d.join(r"Microsoft\Windows Defender\Platform")),
        )
    }

    /// Organization of the certificate that signed this file, if Windows finds the embedded
    /// signature valid. Works offline: no revocation or certificate download.
    pub fn signer_org(exe: &Path) -> Option<String> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_ATTR_TYPE};
        use windows_sys::Win32::Security::WinTrust::*;
        let path = wide(exe);
        let mut file = WINTRUST_FILE_INFO {
            cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
            pcwszFilePath: path.as_ptr(),
            ..Default::default()
        };
        let mut data = WINTRUST_DATA {
            cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
            dwUIChoice: WTD_UI_NONE,
            fdwRevocationChecks: WTD_REVOKE_NONE,
            dwUnionChoice: WTD_CHOICE_FILE,
            Anonymous: WINTRUST_DATA_0 { pFile: &mut file },
            dwStateAction: WTD_STATEACTION_VERIFY,
            dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
            ..Default::default()
        };
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        unsafe {
            let data_ptr: *mut WINTRUST_DATA = &mut data;
            let status = WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data_ptr.cast());
            let mut org = None;
            if status == 0 {
                let prov = WTHelperProvDataFromStateData((*data_ptr).hWVTStateData);
                if !prov.is_null() {
                    let signer = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
                    if !signer.is_null() {
                        let cert = WTHelperGetProvCertFromChain(signer, 0);
                        if !cert.is_null() {
                            let mut buf = [0u16; 256];
                            let n = CertGetNameStringW(
                                (*cert).pCert,
                                CERT_NAME_ATTR_TYPE,
                                0,
                                c"2.5.4.10".as_ptr().cast(), // organizationName
                                buf.as_mut_ptr(),
                                buf.len() as u32,
                            ) as usize;
                            if n > 1 {
                                org = Some(String::from_utf16_lossy(&buf[..n - 1]));
                            }
                        }
                    }
                }
            }
            (*data_ptr).dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(INVALID_HANDLE_VALUE, &mut action, data_ptr.cast());
            org
        }
    }
}

#[cfg(windows)]
use win::{in_defender_dir, in_program_files};
#[cfg(windows)]
pub use win::{signer_org, system_dir};

#[cfg(not(windows))]
mod other {
    use super::*;
    pub fn system_dir() -> PathBuf {
        PathBuf::from("/nonexistent/System32")
    }
    pub fn signer_org(_: &Path) -> Option<String> {
        None
    }
    pub fn in_program_files(p: &Path) -> bool {
        under(p, None)
    }
    pub fn in_defender_dir(p: &Path) -> bool {
        under(p, None)
    }
}
#[cfg(not(windows))]
use other::{in_defender_dir, in_program_files};
#[cfg(not(windows))]
pub use other::{signer_org, system_dir};

/// `CompanyName` from the file's version resource: shown to the user, proves nothing.
pub fn publisher_of(exe: &Path) -> Option<String> {
    version_string(exe, "CompanyName")
}

/// One string of the file's version resource.
fn version_string(exe: &Path, field: &str) -> Option<String> {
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
            let key = wide(&format!("\\StringFileInfo\\{l:04x}{cp:04x}\\{field}"));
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
        let _ = (exe, field);
        None
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn publisher_of_explorer_is_microsoft() {
        let p = publisher_of(&system_dir().with_file_name("explorer.exe")).unwrap();
        assert!(p.contains("Microsoft"), "{p}");
    }

    #[test]
    fn signature_gives_the_signer_and_breaks_when_the_file_changes() {
        let exe = system_dir().with_file_name("explorer.exe");
        assert_eq!(signer_org(&exe).as_deref(), Some("Microsoft Corporation"));
        let d = tempfile::tempdir().unwrap();
        let copy = d.path().join("OneDrive.exe");
        let mut bytes = std::fs::read(&exe).unwrap();
        std::fs::write(&copy, &bytes).unwrap();
        assert_eq!(signer_org(&copy).as_deref(), Some("Microsoft Corporation"));
        let mid = bytes.len() / 2;
        bytes[mid] ^= 0xFF;
        std::fs::write(&copy, &bytes).unwrap();
        assert_eq!(signer_org(&copy), None);
    }

    #[test]
    fn renamed_microsoft_programs_are_not_genuine() {
        let d = tempfile::tempdir().unwrap();
        // Really signed by Microsoft (explorer.exe) or only claiming it (cmd.exe).
        let sources = [
            system_dir().with_file_name("explorer.exe"),
            system_dir().join("cmd.exe"),
        ];
        for src in sources {
            for name in ["OneDrive.exe", "MsMpEng.exe", "SearchIndexer.exe"] {
                let fake = d.path().join(name);
                std::fs::copy(&src, &fake).unwrap();
                assert!(!genuine(name, Some(&fake)), "{name} from {}", src.display());
            }
        }
        assert!(!genuine("OneDrive.exe", None));
        assert!(!is_explorer(
            "explorer.exe",
            Some(&d.path().join("explorer.exe"))
        ));
    }

    #[test]
    fn real_windows_parts_are_genuine() {
        let sys = system_dir();
        assert!(genuine(
            "SearchIndexer.exe",
            Some(&sys.join("SearchIndexer.exe"))
        ));
        assert!(!genuine(
            "SearchIndexer.exe",
            Some(&sys.join(r"spool\drivers\color\SearchIndexer.exe"))
        ));
        assert!(genuine("MsMpEng.exe", None));
        let view = r"Microsoft\EdgeWebView\Application\1.2.3.4\msedgewebview2.exe";
        let real = Path::new(r"C:\Program Files (x86)").join(view);
        assert!(genuine("msedgewebview2.exe", Some(&real)));
        let fake = std::env::temp_dir().join("msedgewebview2.exe");
        assert!(!genuine("msedgewebview2.exe", Some(&fake)));
        assert!(!genuine("msedgewebview2.exe", None));
        assert!(is_explorer(
            "Explorer.EXE",
            Some(&sys.with_file_name("explorer.exe"))
        ));
    }
}
