// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! The alert window: one at a time, bottom-right, always on top, created on demand.

use std::sync::{Arc, Mutex};

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, WebviewUrl, WebviewWindowBuilder};

use crate::core::journal::Incident;

pub const ALERT_LABEL: &str = "alert";
pub const ALERT_W: f64 = 440.0;
pub const ALERT_H: f64 = 390.0;
const MARGIN: f64 = 16.0;

/// The alert on screen: the first incident, plus the ids of incidents merged into it.
/// `shown_id` is the incident whose suspect is displayed: Block stops that one only.
#[derive(Debug, Clone, Serialize)]
pub struct PendingAlert {
    pub incident: Incident,
    pub extra_ids: Vec<u64>,
    pub shown_id: u64,
}

pub type Pending = Arc<Mutex<Option<PendingAlert>>>;

/// A new incident while an alert is open joins it (more traps), instead of a 2nd window.
pub fn merge(pending: &mut Option<PendingAlert>, inc: Incident) {
    match pending {
        None => {
            *pending = Some(PendingAlert {
                shown_id: inc.id,
                incident: inc,
                extra_ids: vec![],
            })
        }
        Some(p) => {
            p.extra_ids.push(inc.id);
            for h in inc.hits {
                if !p.incident.hits.iter().any(|x| x.trap_id == h.trap_id) {
                    p.incident.hits.push(h);
                }
            }
            if p.incident.ranking.top.is_none() && inc.ranking.top.is_some() {
                p.shown_id = inc.id;
                p.incident.ranking = inc.ranking;
            }
            p.incident.while_closed &= inc.while_closed;
        }
    }
}

/// Top-left corner (logical px) for a window of `size` at the bottom-right of a work area.
pub fn alert_position(work: (f64, f64, f64, f64), size: (f64, f64)) -> (f64, f64) {
    let (x, y, w, h) = work;
    (x + w - size.0 - MARGIN, y + h - size.1 - MARGIN)
}

pub fn play_alarm() {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Media::Audio::{PlaySoundW, SND_ALIAS, SND_ASYNC};
        let name: Vec<u16> = "SystemHand".encode_utf16().chain(Some(0)).collect();
        PlaySoundW(name.as_ptr(), std::ptr::null_mut(), SND_ALIAS | SND_ASYNC);
    }
}

/// Show (or refresh) the alert window.
pub fn show(app: &AppHandle) {
    if let Some(w) = app.get_webview_window(ALERT_LABEL) {
        let _ = w.emit("alert-updated", ());
        let _ = w.set_focus();
        return;
    }
    let (mut x, mut y) = (100.0, 100.0);
    if let Ok(Some(m)) = app.primary_monitor() {
        let s = m.scale_factor();
        let wa = m.work_area();
        let work = (
            wa.position.x as f64 / s,
            wa.position.y as f64 / s,
            wa.size.width as f64 / s,
            wa.size.height as f64 / s,
        );
        (x, y) = alert_position(work, (ALERT_W, ALERT_H));
    }
    let _ = WebviewWindowBuilder::new(app, ALERT_LABEL, WebviewUrl::App("alert.html".into()))
        .title("Canary")
        .inner_size(ALERT_W, ALERT_H)
        .position(x, y)
        .decorations(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .resizable(false)
        .focused(true)
        .background_color(tauri::window::Color(3, 3, 4, 255))
        .build();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::classify::{Change, TrapHit};
    use crate::core::suspect::{Ranking, Suspect, Verdict};
    use std::path::PathBuf;

    fn inc(id: u64, trap: &str, top: Option<&str>) -> Incident {
        Incident {
            id,
            ts: 0,
            hits: vec![TrapHit {
                trap_id: trap.into(),
                path: PathBuf::from(trap),
                change: Change::Modified,
            }],
            ranking: Ranking {
                verdict: if top.is_some() {
                    Verdict::Process
                } else {
                    Verdict::Unknown
                },
                top: top.map(|n| Suspect {
                    pid: 1,
                    name: n.into(),
                    exe: None,
                    publisher: None,
                    start_time: 1,
                    written_delta: 1,
                }),
                others: vec![],
            },
            while_closed: false,
        }
    }

    #[test]
    fn pending_incident_merges() {
        let mut p = None;
        merge(&mut p, inc(1, "a", None));
        merge(&mut p, inc(2, "b", Some("evil.exe")));
        merge(&mut p, inc(3, "a", Some("other.exe")));
        let p = p.unwrap();
        assert_eq!(p.incident.id, 1);
        assert_eq!(p.extra_ids, vec![2, 3]);
        assert_eq!(p.incident.hits.len(), 2);
        assert_eq!(p.incident.ranking.top.unwrap().name, "evil.exe");
    }

    #[test]
    fn merge_tracks_which_incident_is_shown() {
        let mut p = None;
        merge(&mut p, inc(1, "a", None));
        merge(&mut p, inc(2, "b", Some("evil.exe")));
        merge(&mut p, inc(3, "c", Some("other.exe")));
        let p = p.unwrap();
        assert_eq!(p.shown_id, 2);
        assert_eq!(p.incident.ranking.top.unwrap().name, "evil.exe");
    }

    #[test]
    fn alert_position_bottom_right() {
        assert_eq!(
            alert_position((0.0, 0.0, 1920.0, 1040.0), (440.0, 330.0)),
            (1464.0, 694.0)
        );
        assert_eq!(
            alert_position((-1920.0, 0.0, 1920.0, 1080.0), (100.0, 100.0)),
            (-116.0, 964.0)
        );
    }
}
