// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Mr-Aurevo-X

//! Canary detection core. No Tauri import here: Sentinel / Nexus can reuse it.
pub mod bait;
pub mod classify;
pub mod engine;
pub mod journal;
pub mod kill;
pub mod planter;
pub mod store;
pub mod suspect;
pub mod trust;
