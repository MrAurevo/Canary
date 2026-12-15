// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Notification-area icon: open, pause 1 h / resume, quit. Red while an alert waits.

use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use tauri::AppHandle;

pub const TRAY_ID: &str = "canary-tray";

struct Labels {
    open: &'static str,
    pause: &'static str,
    resume: &'static str,
    quit: &'static str,
    tip_ok: &'static str,
    tip_paused: &'static str,
    tip_alert: &'static str,
}

fn labels(en: bool) -> Labels {
    if en {
        Labels {
            open: "Open Canary",
            pause: "Pause for 1 hour",
            resume: "Resume watching",
            quit: "Quit",
            tip_ok: "Canary — watching",
            tip_paused: "Canary — paused",
            tip_alert: "Canary — a trap was touched!",
        }
    } else {
        Labels {
            open: "Ouvrir Canary",
            pause: "Mettre en pause 1 heure",
            resume: "Reprendre la surveillance",
            quit: "Quitter",
            tip_ok: "Canary — surveillance active",
            tip_paused: "Canary — en pause",
            tip_alert: "Canary — un piège a été touché !",
        }
    }
}

/// A plain red disc with a white bar, drawn in code (no extra asset).
fn alert_icon() -> Image<'static> {
    const N: u32 = 32;
    let mut px = vec![0u8; (N * N * 4) as usize];
    for y in 0..N {
        for x in 0..N {
            let (dx, dy) = (x as f32 - 15.5, y as f32 - 15.5);
            let i = ((y * N + x) * 4) as usize;
            if dx * dx + dy * dy <= 15.5 * 15.5 {
                let bar = (14..=17).contains(&x) && ((6..=19).contains(&y) || (23..=26).contains(&y));
                let c = if bar { [255, 255, 255, 255] } else { [220, 38, 38, 255] };
                px[i..i + 4].copy_from_slice(&c);
            }
        }
    }
    Image::new_owned(px, N, N)
}

fn normal_icon(app: &AppHandle) -> Image<'static> {
    match app.default_window_icon() {
        Some(i) => Image::new_owned(i.rgba().to_vec(), i.width(), i.height()),
        None => alert_icon(),
    }
}

fn build_menu(app: &AppHandle, en: bool, paused: bool) -> tauri::Result<Menu<tauri::Wry>> {
    let l = labels(en);
    let open = MenuItem::with_id(app, "open", l.open, true, None::<&str>)?;
    let pause = MenuItem::with_id(app, if paused { "resume" } else { "pause" }, if paused { l.resume } else { l.pause }, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", l.quit, true, None::<&str>)?;
    Menu::with_items(app, &[&open, &pause, &quit])
}

pub fn create(app: &AppHandle, en: bool) -> tauri::Result<TrayIcon> {
    let icon = normal_icon(app);
    TrayIconBuilder::with_id(TRAY_ID)
        .icon(icon)
        .tooltip(labels(en).tip_ok)
        .menu(&build_menu(app, en, false)?)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, ev| crate::on_tray_menu(app, ev.id().as_ref()))
        .on_tray_icon_event(|tray, ev| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = ev {
                crate::open_main(tray.app_handle());
            }
        })
        .build(app)
}

/// Refresh icon, tooltip and menu from the current state.
pub fn refresh(app: &AppHandle, en: bool, paused: bool, alert: bool) {
    let Some(tray) = app.tray_by_id(TRAY_ID) else { return };
    let l = labels(en);
    let icon = if alert { alert_icon() } else { normal_icon(app) };
    let _ = tray.set_icon(Some(icon));
    let _ = tray.set_tooltip(Some(if alert { l.tip_alert } else if paused { l.tip_paused } else { l.tip_ok }));
    if let Ok(m) = build_menu(app, en, paused) {
        let _ = tray.set_menu(Some(m));
    }
}
