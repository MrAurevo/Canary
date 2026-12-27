// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Canary's Tauri side: app state, main window, tray actions and UI commands.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_autostart::ManagerExt as _;

use crate::alert::Pending;
use crate::core::engine::Engine;
use crate::core::journal::{self, Action};
use crate::core::kill::BlockResult;
use crate::core::suspect::{Suspect, TRUSTED};
use crate::settings::Settings;

pub struct AppState {
    pub engine: Engine,
    pub settings: Mutex<Settings>,
    pub pending: Pending,
    pub sound: Arc<AtomicBool>,
    pub data_dir: PathBuf,
    pub last_denied: Mutex<Option<Suspect>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn is_en() -> bool {
    crate::resolve_language() == "en"
}

/// Tray icon, tooltip and menu from the current state; tells open windows to reload.
pub fn refresh(app: &AppHandle) {
    if let Some(st) = app.try_state::<AppState>() {
        let paused = st.engine.status().paused;
        let alert = lock(&st.pending).is_some();
        crate::tray::refresh(app, is_en(), paused, alert);
    }
    let _ = app.emit("canary-changed", ());
}

pub fn open_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
        return;
    }
    let _ = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Canary — Mr-Aurevo")
        .inner_size(1180.0, 780.0)
        .min_inner_size(960.0, 640.0)
        .center()
        .decorations(false)
        .shadow(true)
        .resizable(true)
        .background_color(tauri::window::Color(3, 3, 4, 255))
        .build();
}

pub fn on_tray_menu(app: &AppHandle, id: &str) {
    match id {
        "open" => open_main(app),
        "pause" | "resume" => {
            if let Some(st) = app.try_state::<AppState>() {
                let until = (id == "pause").then(|| SystemTime::now() + Duration::from_secs(3600));
                st.engine.pause_until(until);
            }
            refresh(app);
        }
        "quit" => app.exit(0),
        _ => {}
    }
}

/// Command-line entries that must not start the UI: `--kill <pid> <start>` (elevated stop).
pub fn cli(args: &[String]) -> Option<i32> {
    match args.get(1).map(String::as_str) {
        Some("--kill") => {
            let pid = args.get(2)?.parse().ok()?;
            let start = args.get(3)?.parse().ok()?;
            Some(
                if crate::core::kill::terminate(pid, start) == BlockResult::Ok {
                    0
                } else {
                    1
                },
            )
        }
        Some("--cleanup") => Some(crate::cleanup::run_cli()),
        _ => None,
    }
}

// ---------------------------------------------------------------- commands

fn ok(v: Value) -> Value {
    let mut v = v;
    v["ok"] = json!(true);
    v
}

#[tauri::command]
pub fn canary_status(state: State<'_, AppState>) -> Value {
    let settings = lock(&state.settings).clone();
    ok(json!({
        "status": state.engine.status(),
        "settings": settings,
        "trusted": TRUSTED,
        "alertOpen": lock(&state.pending).is_some(),
    }))
}

fn save_settings(state: &AppState, s: &Settings) {
    let _ = s.save(&state.data_dir);
}

#[tauri::command]
pub fn canary_add_folder(app: AppHandle, state: State<'_, AppState>, path: String) -> Value {
    let p = PathBuf::from(path.trim());
    if !p.is_absolute() || !p.is_dir() {
        return json!({ "ok": false, "error": "not_a_folder" });
    }
    let folders = {
        let mut s = lock(&state.settings);
        if s.folders.iter().any(|f| {
            f.to_string_lossy()
                .eq_ignore_ascii_case(&p.to_string_lossy())
        }) {
            return json!({ "ok": false, "error": "already" });
        }
        s.folders.push(p);
        save_settings(&state, &s);
        s.folders.clone()
    };
    state.engine.set_folders(folders);
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_remove_folder(app: AppHandle, state: State<'_, AppState>, path: String) -> Value {
    let folders = {
        let mut s = lock(&state.settings);
        s.folders.retain(|f| f.to_string_lossy() != path);
        save_settings(&state, &s);
        s.folders.clone()
    };
    state.engine.set_folders(folders);
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_remove_trap(app: AppHandle, state: State<'_, AppState>, id: String) -> Value {
    state.engine.remove_trap(&id);
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_replant(app: AppHandle, state: State<'_, AppState>) -> Value {
    state.engine.replant_all();
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_journal(state: State<'_, AppState>, n: Option<usize>) -> Value {
    let mut events = journal::read_last(&state.data_dir, n.unwrap_or(200).min(1000));
    events.reverse();
    ok(json!({ "events": events }))
}

#[tauri::command]
pub fn canary_set_setting(
    app: AppHandle,
    state: State<'_, AppState>,
    key: String,
    value: bool,
) -> Value {
    {
        let mut s = lock(&state.settings);
        match key.as_str() {
            "sound" => {
                s.sound = value;
                state.sound.store(value, Ordering::SeqCst);
            }
            "hidden" => {
                s.hidden = value;
                state.engine.set_hidden(value);
            }
            "autostart" => {
                s.autostart = value;
                let al = app.autolaunch();
                let r = if value { al.enable() } else { al.disable() };
                if let Err(e) = r {
                    return json!({ "ok": false, "error": e.to_string() });
                }
            }
            _ => return json!({ "ok": false, "error": "unknown_key" }),
        }
        save_settings(&state, &s);
    }
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub async fn canary_pick_folder(app: AppHandle) -> Value {
    use tauri_plugin_dialog::DialogExt;
    let (tx, rx) = std::sync::mpsc::channel();
    app.dialog().file().pick_folder(move |p| {
        let _ = tx.send(p);
    });
    match rx.recv().ok().flatten().and_then(|p| p.into_path().ok()) {
        Some(p) => ok(json!({ "path": p.to_string_lossy() })),
        None => json!({ "ok": false, "error": "cancelled" }),
    }
}

#[tauri::command]
pub fn canary_alert_data(state: State<'_, AppState>) -> Value {
    let p = lock(&state.pending).clone();
    let denied = lock(&state.last_denied).clone();
    ok(json!({ "alert": p, "denied": denied }))
}

#[tauri::command]
pub fn canary_alert_decide(app: AppHandle, state: State<'_, AppState>, action: String) -> Value {
    let Some(p) = lock(&state.pending).take() else {
        return json!({ "ok": false, "error": "no_alert" });
    };
    let action = if action == "block" {
        Action::Block
    } else {
        Action::Pass
    };
    // Block stops the suspect on screen only; the merged incidents just get their traps back.
    let result = state.engine.resolve(p.shown_id, action);
    for id in std::iter::once(p.incident.id).chain(p.extra_ids.iter().copied()) {
        if id != p.shown_id {
            state.engine.resolve_restore(id, action);
        }
    }
    *lock(&state.last_denied) = if result == Some(BlockResult::Denied) {
        p.incident.ranking.top.clone()
    } else {
        None
    };
    refresh(&app);
    ok(json!({ "result": result }))
}

/// Relaunch Canary elevated just to stop the suspect Windows refused to stop.
#[tauri::command]
pub fn canary_elevate_kill(state: State<'_, AppState>) -> Value {
    let Some(s) = lock(&state.last_denied).clone() else {
        return json!({ "ok": false, "error": "nothing_denied" });
    };
    match shell_execute(
        "runas",
        &std::env::current_exe()
            .unwrap_or_default()
            .to_string_lossy(),
        &format!("--kill {} {}", s.pid, s.start_time),
    ) {
        true => {
            *lock(&state.last_denied) = None;
            ok(json!({}))
        }
        false => json!({ "ok": false, "error": "cancelled" }),
    }
}

/// Windows Security › Ransomware protection (Controlled folder access).
#[tauri::command]
pub fn canary_open_cfa_settings() -> Value {
    if shell_execute("open", "windowsdefender://ransomwareprotection", "") {
        ok(json!({}))
    } else {
        json!({ "ok": false })
    }
}

#[tauri::command]
pub fn canary_pause(app: AppHandle, state: State<'_, AppState>, minutes: u64) -> Value {
    let until = (minutes > 0).then(|| SystemTime::now() + Duration::from_secs(minutes * 60));
    state.engine.pause_until(until);
    refresh(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_show_alert(app: AppHandle, state: State<'_, AppState>) -> Value {
    if lock(&state.pending).is_none() {
        return json!({ "ok": false, "error": "no_alert" });
    }
    crate::alert::show(&app);
    ok(json!({}))
}

#[tauri::command]
pub fn canary_check_now(state: State<'_, AppState>) -> Value {
    state.engine.check_now();
    ok(json!({}))
}

fn shell_execute(verb: &str, file: &str, params: &str) -> bool {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let w = |s: &str| -> Vec<u16> { s.encode_utf16().chain(Some(0)).collect() };
        let (v, f, p) = (w(verb), w(file), w(params));
        let r = ShellExecuteW(
            std::ptr::null_mut(),
            v.as_ptr(),
            f.as_ptr(),
            p.as_ptr(),
            std::ptr::null(),
            SW_SHOWNORMAL,
        );
        r as isize > 32
    }
    #[cfg(not(windows))]
    {
        let _ = (verb, file, params);
        false
    }
}
