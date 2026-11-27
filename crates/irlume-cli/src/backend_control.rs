// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

use irlume_common::{
    backend::{read_selection, Backend, Selection, SelectionError, SELECTION_PATH},
    backend_status::{self, BackendReadiness, BackendStatus},
};
use std::{
    path::Path,
    process::ExitCode,
    time::{Duration, Instant},
};

#[derive(Debug)]
pub(crate) struct BackendObservation {
    pub(crate) configured: Result<Selection, SelectionError>,
    pub(crate) active: Option<Selection>,
    pub(crate) starting: bool,
}

pub(crate) fn read_backend_observation() -> BackendObservation {
    observe(
        || read_selection(Path::new(SELECTION_PATH)),
        || {
            backend_status::query(Instant::now() + Duration::from_millis(500))
                .ok()
                .map(|(_, reply)| reply)
        },
    )
}

fn observe(
    mut read: impl FnMut() -> Result<Selection, SelectionError>,
    query: impl FnOnce() -> Option<BackendStatus>,
) -> BackendObservation {
    let before = read();
    if before.is_err() {
        return BackendObservation {
            configured: before,
            active: None,
            starting: false,
        };
    }
    let response = query();
    let configured = read();
    let stable = configured
        .as_ref()
        .is_ok_and(|value| before.as_ref().ok() == Some(value));
    let active = if stable {
        configured
            .as_ref()
            .ok()
            .copied()
            .filter(|selected| response.is_some_and(|reply| reply.confirmed(*selected)))
    } else {
        None
    };
    let starting = stable
        && response.is_some_and(|reply| {
            reply.readiness == BackendReadiness::Starting && reply.active.is_none()
        });
    BackendObservation {
        configured,
        active,
        starting,
    }
}

fn label(backend: Backend) -> &'static str {
    match backend {
        Backend::Hybrid => "Hybrid (ONNX Runtime and TFLite)",
        Backend::LiteRt => "LiteRT",
    }
}

pub(crate) fn run_backend(args: &[String]) -> ExitCode {
    if !matches!(args, [status] if status == "status") {
        eprintln!("usage: irlume auth backend status");
        return ExitCode::from(2);
    }
    let observation = read_backend_observation();
    match observation.configured {
        Ok(selection) => println!("Configured: {}", label(selection.backend)),
        Err(SelectionError::Invalid) => println!("Configured: invalid selection"),
        Err(SelectionError::Untrusted | SelectionError::Io(_)) => {
            println!("Configured: unconfirmed")
        }
    }
    match observation.active {
        Some(selection) => {
            println!(
                "Active: {} (engine ready, not authentication qualification)",
                label(selection.backend)
            );
        }
        None if observation.starting => println!("Active: unconfirmed (engine starting)"),
        None => println!("Active: unconfirmed"),
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_status_stale_or_legacy_is_not_an_active_claim() {
        let default = Selection::default();
        let selected = Selection {
            backend: Backend::LiteRt,
            generation: [9; 16],
        };
        for (first, last, answer, active) in [
            (default, default, None, None),
            (
                selected,
                selected,
                Some(BackendStatus::ready(default)),
                None,
            ),
            (default, selected, Some(BackendStatus::ready(default)), None),
            (
                default,
                selected,
                Some(BackendStatus::ready(selected)),
                None,
            ),
            (selected, selected, Some(BackendStatus::starting()), None),
            (
                selected,
                selected,
                Some(BackendStatus::ready(selected)),
                Some(selected),
            ),
        ] {
            let mut reads = [first, last].into_iter();
            let observed = observe(|| Ok(reads.next().unwrap()), || answer);
            assert_eq!(observed.active, active);
            assert_eq!(observed.configured.unwrap(), last);
        }
        let invalid = observe(
            || Err(SelectionError::Invalid),
            || panic!("invalid selector"),
        );
        assert!(invalid.active.is_none());
    }
}
