// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The PAM services one LightDM launch loaded, bound to that launch.
//!
//! LightDM's `ExecStartPost=` commit hook (`lightdm-managed-commit`) proves
//! that the running invocation loaded exactly the configuration bytes its
//! `ExecStartPre=` hook digested, and writes the PAM services those bytes
//! name next to the remote-server receipt, with the same invocation, main
//! process and monotonic start. The stock Debian 12 (1.26.0-8) and Arch
//! (1.33.1) units start a plain `/usr/sbin/lightdm` or `/usr/bin/lightdm`
//! and set `BusName=`, so systemd runs them as `Type=dbus` and the commit
//! runs after LightDM loaded its configuration (it takes its bus name only
//! after loading, `lightdm.c`). Both hooks keep their `-` prefix: a record
//! that could not be made never stops LightDM, it only leaves LiteRT
//! unadmitted while that launch runs.

use std::collections::BTreeSet;

/// The record's name beside the remote-server receipt.
pub(crate) const LOADED_SERVICES_NAME: &str = "lightdm-pam-services.json";
/// Where admission reads it.
pub(crate) const LOADED_SERVICES_PATH: &str =
    "/run/irlume-lightdm-managed/lightdm-pam-services.json";
/// The one schema this reader understands.
/// Schema 2 adds the remote servers the launch's configuration turns on;
/// schema 1 never shipped in a release and is refused as older.
pub(crate) const LOADED_SERVICES_SCHEMA: u32 = 2;
/// The unit the hooks run for.
const UNIT: &str = "lightdm.service";
/// No real configuration names more; the view's policy holds at most 16.
const MAX_SERVICES: usize = 16;

/// The services one launch loaded.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct LoadedServices {
    pub(crate) schema: u32,
    pub(crate) unit: String,
    /// Thirty-two lowercase hex digits, the manager's `InvocationID`.
    pub(crate) invocation_id: String,
    pub(crate) main_pid: u32,
    /// `ExecMainStartTimestampMonotonic`, in microseconds.
    pub(crate) exec_start_monotonic_us: u64,
    /// The digest of the configuration closure the launch loaded, as the
    /// remote-server receipt names it.
    pub(crate) config_generation: String,
    pub(crate) pam_services: BTreeSet<String>,
    /// `[XDMCPServer] enabled` and `[VNCServer] enabled` as LightDM's
    /// `config_get_boolean` reads them from those bytes: on only for the
    /// value `true` once trailing whitespace is removed.
    pub(crate) xdmcp_enabled: bool,
    pub(crate) vnc_enabled: bool,
}

/// What the private view's walk verified: the services whose roots it
/// protects and whether its policy blocks remote seats.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CoveredView {
    pub(crate) services: BTreeSet<String>,
    pub(crate) blocked: bool,
}

impl LoadedServices {
    /// Parse and validate a whole record; anything else is no record.
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, String> {
        let record: Self =
            serde_json::from_slice(bytes).map_err(|e| format!("not a services record: {e}"))?;
        record.validate()?;
        Ok(record)
    }

    pub(crate) fn validate(&self) -> Result<(), String> {
        let hex = |text: &str, len: usize| {
            text.len() == len
                && text
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        };
        if self.schema != LOADED_SERVICES_SCHEMA {
            return Err(format!(
                "services record schema {} is not {LOADED_SERVICES_SCHEMA}",
                self.schema
            ));
        }
        if self.unit != UNIT
            || !hex(&self.invocation_id, 32)
            || self.main_pid == 0
            || self.exec_start_monotonic_us == 0
            || !hex(&self.config_generation, 64)
            || self.pam_services.is_empty()
            || self.pam_services.len() > MAX_SERVICES
            || !self.pam_services.iter().all(|name| pam_service_name(name))
        {
            return Err("malformed services record".into());
        }
        Ok(())
    }

    /// Whether the record names the launch the manager reports.
    pub(crate) fn names(&self, invocation: &[u8], main_pid: u32, started: u64) -> bool {
        let id: String = invocation
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        invocation.len() == 16
            && self.invocation_id == id
            && self.main_pid == main_pid
            && self.exec_start_monotonic_us == started
    }
}

/// A PAM service name the private view can hold: the rule of
/// `pamwire::lightdm_view`'s `service_name`, whose generation copies use the
/// reserved prefix.
pub(crate) fn pam_service_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name != "."
        && name != ".."
        && !name.starts_with("irlume-lightdm-copy-")
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._-".contains(&b))
}
