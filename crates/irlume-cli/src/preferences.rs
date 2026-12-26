// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Shared preference and settings observations for CLI status and TUI polling.
use irlume_common::client::SettingsOrigin;
use irlume_common::{PreferencesState, Request, Response, SettingsSnapshot};

pub(crate) fn observed_settings() -> (SettingsSnapshot, SettingsOrigin) {
    irlume_common::client::observe_settings()
}

pub(crate) fn daemon_state() -> Option<PreferencesState> {
    match irlume_common::client::request_poll(&Request::PreferencesStatus) {
        Ok(Response::PreferencesStatus(state)) => Some(state),
        _ => None,
    }
}

pub(crate) fn observed() -> (PreferencesState, &'static str) {
    match daemon_state() {
        Some(state) => (state, "daemon observed"),
        None => (
            PreferencesState::observe(),
            "local observation; daemon preferences unavailable",
        ),
    }
}

pub(crate) fn toggle_label(value: Option<bool>) -> &'static str {
    match value {
        Some(true) => "ON",
        Some(false) => "OFF",
        None => "UNKNOWN",
    }
}
