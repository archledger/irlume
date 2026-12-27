// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Symmetric CLI for inspecting and managing registered `/etc/irlume/settings.conf`
//! keys (`irlume config list|get|set|reset`).
//!
//! Reads query `irlumed` first via [`irlume_common::Request::SettingsStatus`] so
//! unprivileged callers see root-only `settings.conf` values and daemon-side
//! `IRLUME_*` environment overrides accurately, falling back cleanly to local
//! observation when `irlumed` is unreachable or predates `SettingsStatus`.

#![forbid(unsafe_code)]

use irlume_common::client::SettingsOrigin;
use irlume_common::config::{
    self, AllowExternalSplitCamerasObservation, FaceSensorPolicy, FaceSensorPolicyObservation,
    SETTINGS_CONF,
};
use irlume_common::settings::{
    self, SettingApplyMode, SettingCategory, SettingDef, SettingKey, SettingObservation,
    SettingSafety, SettingSection, SettingSource, SettingsFileState, ALL_SETTINGS,
    DEFAULT_LOGIN_GRACE_MS, DEFAULT_PRIVILEGED_GRACE_MS,
};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::ExitCode;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ListSection {
    All,
    Camera,
    Settings,
}

impl ListSection {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Camera => "camera",
            Self::Settings => "settings",
        }
    }

    pub(crate) fn matches(self, section: SettingSection) -> bool {
        match self {
            Self::All => true,
            Self::Camera => section == SettingSection::Camera,
            Self::Settings => section == SettingSection::Settings,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ResetTarget {
    Key(SettingKey),
    Section(SettingSection),
    All,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ConfigAction {
    List {
        section: ListSection,
    },
    Get {
        key: SettingKey,
    },
    Set {
        key: SettingKey,
        raw_value: String,
        yes: bool,
    },
    Reset {
        target: ResetTarget,
        yes: bool,
    },
}

pub(crate) fn help() -> ExitCode {
    println!(
        "\
irlume config - inspect and update registered /etc/irlume/settings.conf keys

USAGE:
  irlume config list [--section <all|camera|settings>] [--json]
  irlume config get <key> [--json]
  sudo irlume config set <key> <value> [--yes]
  sudo irlume config reset [<key> | --section <camera|settings> | --all] [--yes]

PRECEDENCE:
  IRLUME_* environment variable > /etc/irlume/settings.conf > built-in default

SECTIONS:
  camera    RGB lighting, IR & washout, and camera hardware policy ({camera_count} keys)
  settings  General & security, performance, and model cache ({settings_count} keys)

NOTES:
  - Read commands (`list`, `get`) query irlumed first and require no root.
  - Security-impacting changes and bulk/hardening resets require `--yes`.
  - Setting `face_sensor_policy` to `ir-only-experimental` enforces the same
    consent and fail-closed checks as `irlume auth sensor ir-only --yes`.
  - Changes to `model_cache` require `sudo systemctl restart irlumed`; changes
    to `ignore_lid_state` take effect live on checks and recommend a daemon
    restart so the persistent systemd-logind D-Bus monitor matches.",
        camera_count = keys_in_section(SettingSection::Camera).len(),
        settings_count = keys_in_section(SettingSection::Settings).len(),
    );
    ExitCode::SUCCESS
}

pub(crate) fn run(args: &[String]) -> ExitCode {
    let action = match parse_args(args) {
        Ok(action) => action,
        Err(message) => {
            eprintln!("[config] {message}");
            return ExitCode::from(2);
        }
    };
    match action {
        ConfigAction::List { section } => run_list(section),
        ConfigAction::Get { key } => run_get(key),
        ConfigAction::Set {
            key,
            raw_value,
            yes,
        } => run_set(key, &raw_value, yes),
        ConfigAction::Reset { target, yes } => run_reset(target, yes),
    }
}

/// Validate machine-mode `irlume config list [--section <all|camera|settings>] --json`
/// arguments after `--contract N` has already been negotiated and stripped.
pub(crate) fn parse_list_machine_args(args: &[String]) -> Result<ListSection, String> {
    if args.first().map(String::as_str) != Some("config")
        || args.get(1).map(String::as_str) != Some("list")
    {
        return Err(
            "usage: irlume config list [--section <all|camera|settings>] --json".to_owned(),
        );
    }
    let (section, json) = parse_list_tail(&args[2..])?;
    if !json {
        return Err(
            "usage: irlume config list [--section <all|camera|settings>] --json".to_owned(),
        );
    }
    Ok(section)
}

/// Validate machine-mode `irlume config get <key> --json` arguments after
/// `--contract N` has already been negotiated and stripped.
pub(crate) fn parse_get_machine_args(args: &[String]) -> Result<SettingKey, String> {
    if args.first().map(String::as_str) != Some("config")
        || args.get(1).map(String::as_str) != Some("get")
    {
        return Err("usage: irlume config get <key> --json".to_owned());
    }
    let (key, json) = parse_get_tail(&args[2..])?;
    if !json {
        return Err("usage: irlume config get <key> --json".to_owned());
    }
    Ok(key)
}

fn parse_args(args: &[String]) -> Result<ConfigAction, String> {
    let Some(sub) = args.first().map(String::as_str) else {
        return Err(
            "usage: irlume config <list|get|set|reset> ... (run `irlume config --help`)".to_owned(),
        );
    };
    let tail = &args[1..];
    match sub {
        "list" => parse_list_args(tail),
        "get" => parse_get_args(tail),
        "set" => parse_set_args(tail),
        "reset" => parse_reset_args(tail),
        other => Err(format!(
            "unknown subcommand '{other}'; expected one of: list, get, set, reset"
        )),
    }
}

fn parse_list_args(args: &[String]) -> Result<ConfigAction, String> {
    let (section, json) = parse_list_tail(args)?;
    if json {
        return Err("`--json` is handled by the machine API entrypoint".to_owned());
    }
    Ok(ConfigAction::List { section })
}

fn parse_list_tail(args: &[String]) -> Result<(ListSection, bool), String> {
    let mut section: Option<ListSection> = None;
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--json" {
            if json {
                return Err("duplicate flag: --json".to_owned());
            }
            json = true;
            i += 1;
        } else if token == "--section" {
            if section.is_some() {
                return Err("duplicate flag: --section".to_owned());
            }
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return Err("--section requires a value: all, camera, or settings".to_owned());
            };
            section = Some(parse_list_section(val)?);
            i += 2;
        } else if let Some(val) = token.strip_prefix("--section=") {
            if section.is_some() {
                return Err("duplicate flag: --section".to_owned());
            }
            section = Some(parse_list_section(val)?);
            i += 1;
        } else {
            return Err(format!(
                "unexpected argument '{token}'; usage: irlume config list [--section <all|camera|settings>] [--json]"
            ));
        }
    }
    Ok((section.unwrap_or(ListSection::All), json))
}

fn parse_list_section(raw: &str) -> Result<ListSection, String> {
    match raw {
        "all" => Ok(ListSection::All),
        "camera" => Ok(ListSection::Camera),
        "settings" => Ok(ListSection::Settings),
        other => Err(format!(
            "invalid --section '{other}'; expected one of: all, camera, settings"
        )),
    }
}

fn parse_reset_section(raw: &str) -> Result<SettingSection, String> {
    match raw {
        "camera" => Ok(SettingSection::Camera),
        "settings" => Ok(SettingSection::Settings),
        "all" => {
            Err("use `--all` instead of `--section all` with `irlume config reset`".to_owned())
        }
        other => Err(format!(
            "invalid --section '{other}'; expected one of: camera, settings"
        )),
    }
}

fn parse_get_args(args: &[String]) -> Result<ConfigAction, String> {
    let (key, json) = parse_get_tail(args)?;
    if json {
        return Err("`--json` is handled by the machine API entrypoint".to_owned());
    }
    Ok(ConfigAction::Get { key })
}

fn parse_get_tail(args: &[String]) -> Result<(SettingKey, bool), String> {
    let mut key_arg: Option<&str> = None;
    let mut json = false;
    for token in args {
        let s = token.as_str();
        if s == "--json" {
            if json {
                return Err("duplicate flag: --json".to_owned());
            }
            json = true;
        } else if s.starts_with('-') {
            return Err(format!(
                "unknown flag '{s}'; usage: irlume config get <key> [--json]"
            ));
        } else if key_arg.is_none() {
            key_arg = Some(s);
        } else {
            return Err(format!(
                "unexpected argument '{s}'; usage: irlume config get <key> [--json]"
            ));
        }
    }
    let Some(raw_key) = key_arg else {
        return Err("usage: irlume config get <key> [--json]".to_owned());
    };
    let key = parse_setting_key(raw_key)?;
    Ok((key, json))
}

fn parse_set_args(args: &[String]) -> Result<ConfigAction, String> {
    let mut positionals: Vec<&str> = Vec::new();
    let mut yes = false;
    for token in args {
        let s = token.as_str();
        if s == "--yes" {
            if yes {
                return Err("duplicate flag: --yes".to_owned());
            }
            yes = true;
        } else if s.starts_with('-') && positionals.len() != 1 {
            // Allow negative numbers in value position so `config set grace_ms -5`
            // produces the bounded-integer validation message rather than "unknown flag".
            return Err(format!(
                "unknown flag '{s}'; usage: irlume config set <key> <value> [--yes]"
            ));
        } else {
            positionals.push(s);
        }
    }
    if positionals.len() != 2 {
        return Err("usage: irlume config set <key> <value> [--yes]".to_owned());
    }
    let key = parse_setting_key(positionals[0])?;
    Ok(ConfigAction::Set {
        key,
        raw_value: positionals[1].to_owned(),
        yes,
    })
}

fn parse_reset_args(args: &[String]) -> Result<ConfigAction, String> {
    let mut target: Option<ResetTarget> = None;
    let mut yes = false;
    let mut i = 0;
    while i < args.len() {
        let token = args[i].as_str();
        if token == "--yes" {
            if yes {
                return Err("duplicate flag: --yes".to_owned());
            }
            yes = true;
            i += 1;
        } else if token == "--all" {
            if target.is_some() {
                return Err(
                    "choose only one of <key>, --section <camera|settings>, or --all".to_owned(),
                );
            }
            target = Some(ResetTarget::All);
            i += 1;
        } else if token == "--section" {
            if target.is_some() {
                return Err(
                    "choose only one of <key>, --section <camera|settings>, or --all".to_owned(),
                );
            }
            let Some(val) = args.get(i + 1).map(String::as_str) else {
                return Err("--section requires a value: camera or settings".to_owned());
            };
            target = Some(ResetTarget::Section(parse_reset_section(val)?));
            i += 2;
        } else if let Some(val) = token.strip_prefix("--section=") {
            if target.is_some() {
                return Err(
                    "choose only one of <key>, --section <camera|settings>, or --all".to_owned(),
                );
            }
            target = Some(ResetTarget::Section(parse_reset_section(val)?));
            i += 1;
        } else if token.starts_with('-') {
            return Err(format!(
                "unknown flag '{token}'; usage: irlume config reset [<key> | --section <camera|settings> | --all] [--yes]"
            ));
        } else {
            if target.is_some() {
                return Err(
                    "choose only one of <key>, --section <camera|settings>, or --all".to_owned(),
                );
            }
            target = Some(ResetTarget::Key(parse_setting_key(token)?));
            i += 1;
        }
    }
    let Some(target) = target else {
        return Err(
            "usage: irlume config reset [<key> | --section <camera|settings> | --all] [--yes]"
                .to_owned(),
        );
    };
    Ok(ConfigAction::Reset { target, yes })
}

fn parse_setting_key(raw: &str) -> Result<SettingKey, String> {
    SettingKey::parse(raw).ok_or_else(|| {
        format!(
            "unknown setting '{raw}'; run `irlume config list` to see the {} registered settings",
            ALL_SETTINGS.len()
        )
    })
}

fn keys_in_section(section: SettingSection) -> Vec<SettingKey> {
    ALL_SETTINGS
        .iter()
        .filter(|def| def.section() == section)
        .map(|def| def.key)
        .collect()
}

fn run_list(section: ListSection) -> ExitCode {
    let (snapshot, origin) = crate::preferences::observed_settings();
    let filtered: Vec<SettingObservation> = snapshot
        .settings
        .into_iter()
        .filter(|obs| section.matches(obs.section))
        .collect();

    println!(
        "[config] settings ({}, file: {})",
        origin.label(),
        file_state_label(snapshot.file_state)
    );
    for &category in SettingCategory::ALL {
        if !section.matches(category.section()) {
            continue;
        }
        let rows: Vec<&SettingObservation> = filtered
            .iter()
            .filter(|obs| obs.category == category)
            .collect();
        if rows.is_empty() {
            continue;
        }
        println!("\n{}", category.title());
        for obs in rows {
            println!("  {}", format_list_row(obs));
        }
    }
    let unknown_rows: Vec<&SettingObservation> = filtered
        .iter()
        .filter(|obs| obs.category == SettingCategory::Unknown)
        .collect();
    if !unknown_rows.is_empty() {
        println!("\n{}", SettingCategory::Unknown.title());
        for obs in unknown_rows {
            println!("  {}", format_list_row(obs));
        }
    }

    if origin == SettingsOrigin::Daemon {
        let local_overrides: Vec<&'static str> = ALL_SETTINGS
            .iter()
            .filter(|def| section.matches(def.section()))
            .filter_map(|def| settings::active_env_var(def.key))
            .collect();
        if !local_overrides.is_empty() {
            println!(
                "\nNote: local shell environment sets {}; irlumed runs under its own service environment.",
                local_overrides.join(", ")
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_get(key: SettingKey) -> ExitCode {
    let (snapshot, origin) = crate::preferences::observed_settings();
    let Some(obs) = snapshot.get(key).cloned() else {
        eprintln!(
            "[config] setting '{}' was not reported by the observer",
            key.as_str()
        );
        return ExitCode::FAILURE;
    };

    let def = key.def();
    println!("key         : {}", obs.key);
    println!(
        "section     : {} ({})",
        def.section().as_str(),
        def.category.title()
    );
    println!("effective   : {}", format_effective_value(&obs));
    println!("source      : {}", format_source_label(&obs));
    println!("observer    : {}", origin.label());
    println!(
        "saved file  : {}",
        format_saved_file_line(&obs, snapshot.file_state)
    );
    println!("default     : {}", format_default_value(def));
    println!("accepted    : {}", def.accepted_values_hint());
    println!("apply mode  : {}", apply_mode_detail(def.apply_mode));
    println!("safety      : {}", safety_label(def.safety));
    match (def.env_var, def.legacy_env_var) {
        (Some(env), Some(legacy)) => println!("env var     : {env} (legacy: {legacy}=1)"),
        (Some(env), None) => println!("env var     : {env}"),
        (None, _) => println!("env var     : none (settings.conf only)"),
    }
    if let Some(active) = obs.active_env_var.as_deref() {
        println!("env active  : {active} (overrides settings.conf)");
    } else if origin == SettingsOrigin::Daemon {
        if let Some(local_env) = settings::active_env_var(key) {
            println!(
                "local env   : {local_env} is set in this shell; irlumed may have a different environment"
            );
        }
    }
    if obs.fail_closed {
        println!("fail-closed : active (malformed or unreadable policy protects default posture)");
    }
    println!("summary     : {}", def.summary);
    if key == SettingKey::PrivilegedFaceConsent {
        println!(
            "note        : {} Both pam_irlume and irlumed evaluate this policy and must agree.",
            crate::consent::SCOPE
        );
    }
    if key == SettingKey::RgbBlcPolicy {
        if let Some(note) = rgb_blc_kill_switch_note(&snapshot) {
            println!("note        : {note}");
        }
    }
    ExitCode::SUCCESS
}

fn rgb_blc_kill_switch_note(snapshot: &settings::SettingsSnapshot) -> Option<String> {
    let blc_obs = snapshot.get(SettingKey::RgbBlc)?;
    if blc_obs.effective_value.as_deref() == Some("0") {
        Some(format!(
            "rgb_blc=0 ({}) is active and overrides rgb_blc_policy to 'keep' at capture time.",
            format_source_label(blc_obs),
        ))
    } else {
        None
    }
}

fn run_set(key: SettingKey, raw_value: &str, yes: bool) -> ExitCode {
    let def = key.def();
    let canonical = match def.validate_and_canonicalize(raw_value) {
        Ok(v) => v,
        Err(reason) => {
            eprintln!("[config] invalid value for '{}': {reason}", def.name);
            return ExitCode::from(2);
        }
    };

    if def.requires_confirmation_for_set(&canonical) && !yes {
        eprintln!(
            "[config] {}\nTo accept: sudo irlume config set {} {} --yes",
            set_confirmation_warning(key, &canonical),
            def.name,
            canonical
        );
        return ExitCode::from(2);
    }

    if let Err(reason) = refuse_on_local_env_overrides(&[key]) {
        eprintln!("[config] {reason}");
        return ExitCode::FAILURE;
    }

    let settings_path = config::config_path(SETTINGS_CONF);
    if let Err(reason) = check_settings_writable(&settings_path) {
        eprintln!("[config] {reason}");
        return ExitCode::FAILURE;
    }

    if !crate::is_root() {
        let yes_flag = if def.requires_confirmation_for_set(&canonical) {
            " --yes"
        } else {
            ""
        };
        eprintln!(
            "[config] needs root: run sudo irlume config set {} {}{yes_flag}",
            def.name, canonical
        );
        return ExitCode::FAILURE;
    }

    let write_res = if key == SettingKey::FaceSensorPolicy {
        let policy = if canonical == "ir-only-experimental" {
            FaceSensorPolicy::IrOnlyExperimental
        } else {
            FaceSensorPolicy::Dual
        };
        crate::sensor_policy::write_policy(policy)
    } else {
        write_setting_locked(key, &canonical)
    };

    if let Err(err) = write_res {
        eprintln!(
            "[config] {}",
            format_write_error(def.name, &settings_path, &err)
        );
        return ExitCode::FAILURE;
    }

    println!("[config] saved {}={}", def.name, canonical);
    print_apply_guidance(def.apply_mode, key);
    print_post_set_notes(key, &canonical);
    warn_on_daemon_overrides_or_older_daemon(&[key], Some((key, canonical.as_str())));
    ExitCode::SUCCESS
}

fn run_reset(target: ResetTarget, yes: bool) -> ExitCode {
    let keys: Vec<SettingKey> = match &target {
        ResetTarget::Key(key) => vec![*key],
        ResetTarget::Section(section) => keys_in_section(*section),
        ResetTarget::All => SettingKey::ALL.to_vec(),
    };

    let needs_yes = match &target {
        ResetTarget::Key(key) => key.def().requires_confirmation_for_reset(),
        ResetTarget::Section(_) | ResetTarget::All => true,
    };

    if needs_yes && !yes {
        let (warning, cmd_arg) = reset_confirmation_prompt(&target);
        eprintln!("[config] {warning}\nTo accept: sudo irlume config reset {cmd_arg} --yes");
        return ExitCode::from(2);
    }

    if let Err(reason) = refuse_on_local_env_overrides(&keys) {
        eprintln!("[config] {reason}");
        return ExitCode::FAILURE;
    }

    let settings_path = config::config_path(SETTINGS_CONF);
    if let Err(reason) = check_settings_writable(&settings_path) {
        eprintln!("[config] {reason}");
        return ExitCode::FAILURE;
    }

    if !crate::is_root() {
        let (_, cmd_arg) = reset_confirmation_prompt(&target);
        let yes_flag = if needs_yes { " --yes" } else { "" };
        eprintln!("[config] needs root: run sudo irlume config reset {cmd_arg}{yes_flag}");
        return ExitCode::FAILURE;
    }

    let names: Vec<&str> = keys.iter().map(|k| k.as_str()).collect();
    if let Err(err) = remove_settings_checked(&keys, &names) {
        eprintln!(
            "[config] {}",
            format_write_error("settings", &settings_path, &err)
        );
        return ExitCode::FAILURE;
    }

    match &target {
        ResetTarget::Key(key) => {
            println!(
                "[config] reset {} to built-in default ({})",
                key.as_str(),
                format_default_value(key.def())
            );
            print_apply_guidance(key.def().apply_mode, *key);
        }
        ResetTarget::Section(section) => {
            println!(
                "[config] reset {} keys in section '{}' to built-in defaults (comments and unrelated keys preserved)",
                keys.len(),
                section.as_str()
            );
            print_bulk_apply_guidance(&keys);
        }
        ResetTarget::All => {
            println!(
                "[config] reset all {} registered settings to built-in defaults (comments and unrelated keys preserved)",
                keys.len()
            );
            print_bulk_apply_guidance(&keys);
        }
    }

    if keys.contains(&SettingKey::PrivilegedFaceConsent) {
        println!(
            "{} Both pam_irlume and irlumed evaluate this policy and must agree.",
            crate::consent::SCOPE
        );
    }

    warn_on_daemon_overrides_or_older_daemon(&keys, None);
    ExitCode::SUCCESS
}

fn refuse_on_local_env_overrides(keys: &[SettingKey]) -> Result<(), String> {
    let active: Vec<String> = keys
        .iter()
        .filter_map(|&key| {
            settings::active_env_var(key).map(|env| format!("{env} (overrides '{}')", key.as_str()))
        })
        .collect();
    if active.is_empty() {
        return Ok(());
    }
    let (plural, pronoun) = if active.len() == 1 {
        (" is", "it")
    } else {
        ("s are", "them")
    };
    Err(format!(
        "refusing: local environment override{plural} set: {}; unset {pronoun} before changing saved settings.conf. Nothing was changed.",
        active.join(", "),
    ))
}

fn ensure_no_dangling_settings_link() -> std::io::Result<()> {
    let path = config::config_path(SETTINGS_CONF);
    if !config::no_dangling_link_on(&path) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!(
                "{} is or traverses a dangling symbolic link",
                path.display()
            ),
        ));
    }
    Ok(())
}

fn check_allow_external_split_cameras_strict() -> std::io::Result<()> {
    if matches!(
        config::observe_allow_external_split_cameras(),
        AllowExternalSplitCamerasObservation::Unreadable
            | AllowExternalSplitCamerasObservation::Invalid
    ) {
        return Err(std::io::Error::other(
            "settings.conf has an unreadable or invalid allow_external_split_cameras; inspect settings.conf before changing or resetting it",
        ));
    }
    Ok(())
}

fn is_strict_security_bool(key: SettingKey) -> bool {
    matches!(
        key,
        SettingKey::EnforceBiopolicy
            | SettingKey::ForbidExternalCameras
            | SettingKey::PrivilegedFaceConsent
    )
}

/// Refuse modifying or resetting a strict security-policy boolean key while
/// `settings.conf` is unreadable or already carries a malformed, empty,
/// unrecognized, or duplicated line for that key (for example
/// `enforce_biopolicy: 0`, which `write_kv` and `remove_kvs_locked` would
/// leave untouched while the strict reader keeps failing closed). Caller must
/// already hold the exclusive `settings.conf` lock.
pub(crate) fn check_strict_security_bool_locked(key: SettingKey) -> std::io::Result<()> {
    check_strict_security_bools_locked(&[key])
}

fn check_strict_security_bools_locked(keys: &[SettingKey]) -> std::io::Result<()> {
    let strict_keys: Vec<SettingKey> = keys
        .iter()
        .copied()
        .filter(|&key| is_strict_security_bool(key))
        .collect();
    if strict_keys.is_empty() {
        return Ok(());
    }
    let snap = settings::SettingsSnapshot::observe();
    if snap.file_state == SettingsFileState::Unreadable {
        let key = strict_keys[0];
        return Err(std::io::Error::other(format!(
            "settings.conf has an unreadable {}; inspect settings.conf before changing or resetting it",
            key.as_str()
        )));
    }
    for key in strict_keys {
        if snap.get(key).is_some_and(|obs| obs.file_invalid) {
            return Err(std::io::Error::other(format!(
                "settings.conf has a malformed or duplicated {}; inspect settings.conf before changing or resetting it",
                key.as_str()
            )));
        }
    }
    Ok(())
}

fn write_setting_locked(key: SettingKey, canonical_value: &str) -> std::io::Result<()> {
    ensure_no_dangling_settings_link()?;
    let _lock = config::lock_exclusive(SETTINGS_CONF)?;
    if key == SettingKey::AllowExternalSplitCameras {
        check_allow_external_split_cameras_strict()?;
    }
    check_strict_security_bool_locked(key)?;
    config::write_kv(SETTINGS_CONF, key.as_str(), canonical_value)
}

fn remove_settings_checked(keys: &[SettingKey], names: &[&str]) -> std::io::Result<()> {
    ensure_no_dangling_settings_link()?;
    let lock = config::lock_exclusive(SETTINGS_CONF)?;
    if keys.contains(&SettingKey::FaceSensorPolicy)
        && matches!(
            config::observe_face_sensor_policy(),
            FaceSensorPolicyObservation::Unreadable | FaceSensorPolicyObservation::Invalid
        )
    {
        return Err(std::io::Error::other(
            "settings.conf has an unreadable or invalid face_sensor_policy; inspect settings.conf before changing or resetting it",
        ));
    }
    if keys.contains(&SettingKey::AllowExternalSplitCameras) {
        check_allow_external_split_cameras_strict()?;
    }
    check_strict_security_bools_locked(keys)?;
    config::remove_kvs_locked(SETTINGS_CONF, names, &lock)
}

/// Detect declarative/read-only `settings.conf` setups (especially NixOS store
/// symlinks and read-only targets) before attempting an imperative write.
pub(crate) fn check_settings_writable(path: &Path) -> Result<(), String> {
    let is_nixos = crate::nixos::host_is_nixos();
    if let Ok(sym_meta) = std::fs::symlink_metadata(path) {
        if sym_meta.file_type().is_symlink() {
            match std::fs::canonicalize(path) {
                Ok(target) => {
                    let target_str = target.to_string_lossy();
                    let nix_managed = is_nixos
                        || target_str.starts_with("/nix/store/")
                        || target_str.starts_with("/etc/static/");
                    let target_readonly = std::fs::metadata(&target)
                        .is_ok_and(|meta| meta.permissions().mode() & 0o200 == 0);
                    if nix_managed {
                        return Err(format!(
                            "refusing: {} is a declaratively managed symlink (for example via NixOS environment.etc.\"irlume/settings.conf\"); update your system configuration and rebuild instead of mutating it imperatively (docs/user/NIXOS.md). Nothing was changed.",
                            path.display()
                        ));
                    }
                    if target_readonly {
                        return Err(format!(
                            "refusing: {} links to a read-only file; update the declarative source or permissions instead of mutating it imperatively. Nothing was changed.",
                            path.display()
                        ));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    return Err(format!(
                        "refusing: {} is a dangling symbolic link; fix the link target before changing settings. Nothing was changed.",
                        path.display()
                    ));
                }
                Err(err) => {
                    return Err(format!(
                        "refusing: cannot inspect symbolic link {} ({err}). Nothing was changed.",
                        path.display()
                    ));
                }
            }
        } else if sym_meta.is_file() && is_nixos && (sym_meta.permissions().mode() & 0o200 == 0) {
            return Err(format!(
                "refusing: {} is read-only on NixOS; update your declarative NixOS configuration and rebuild instead (docs/user/NIXOS.md). Nothing was changed.",
                path.display()
            ));
        }
    }
    Ok(())
}

fn format_write_error(subject: &str, path: &Path, err: &std::io::Error) -> String {
    if err.raw_os_error() == Some(libc::EROFS) {
        if crate::nixos::host_is_nixos() {
            return format!(
                "refusing: {} is on a read-only filesystem on NixOS; update your declarative system configuration and rebuild (docs/user/NIXOS.md).",
                path.display()
            );
        }
        return format!(
            "refusing: {} is on a read-only filesystem; update your declarative or image-managed configuration instead.",
            path.display()
        );
    }
    if subject == SettingKey::FaceSensorPolicy.as_str() {
        return "could not update settings.conf; inspect unreadable or invalid settings before changing face_sensor_policy".to_owned();
    }
    format!("could not update {}: {err}", path.display())
}

pub(crate) fn set_confirmation_warning(key: SettingKey, canonical_value: &str) -> String {
    match (key, canonical_value) {
        (SettingKey::FaceSensorPolicy, "ir-only-experimental") => {
            crate::sensor_policy::WARNING.to_owned()
        }
        (SettingKey::PrivilegedFaceConsent, "0") => {
            format!("{}\n{}", crate::consent::SCOPE, crate::consent::WARNING)
        }
        (SettingKey::AllowExternalSplitCameras, "1") => {
            "Allows split camera pairs on cameras not reported as removable: fixed. \
             forbid_external_cameras=1 still blocks external cameras."
                .to_owned()
        }
        (SettingKey::IgnoreLidState, "1") => {
            "Ignores systemd-logind LidClosed state so built-in cameras remain selectable \
             even while the laptop lid reports closed (escape hatch for faulty ACPI lid switches)."
                .to_owned()
        }
        (SettingKey::PrivilegedGroupedPadEvidence, "0") => {
            "Disables grouped/concurrent PAD collection and the login grace window for \
             privileged prompts (sudo, su, doas, polkit), reverting them to the shorter window."
                .to_owned()
        }
        (SettingKey::ForbidExternalCameras, "0") => {
            "Disables the external-camera prohibition so removable USB cameras may authenticate."
                .to_owned()
        }
        (SettingKey::EnforceBiopolicy, "0") => {
            "Disables the opt-in biopolicy operation-class gate.".to_owned()
        }
        _ => "This change alters a security-sensitive machine setting.".to_owned(),
    }
}

fn reset_confirmation_prompt(target: &ResetTarget) -> (String, String) {
    match target {
        ResetTarget::Key(key) => (
            format!(
                "Resetting '{}' removes it from settings.conf and restores its built-in default ({}), which disables this security hardening gate.",
                key.as_str(),
                format_default_value(key.def())
            ),
            key.as_str().to_owned(),
        ),
        ResetTarget::Section(section) => (
            format!(
                "Resetting section '{}' removes all saved keys in that section from settings.conf and restores built-in defaults (including any security hardening keys in that section). Comments and unrelated keys stay intact.",
                section.as_str()
            ),
            format!("--section {}", section.as_str()),
        ),
        ResetTarget::All => (
            format!(
                "Resetting all {} registered settings removes them from settings.conf and restores built-in defaults (including security hardening keys forbid_external_cameras and enforce_biopolicy). Comments and unrelated keys stay intact.",
                ALL_SETTINGS.len()
            ),
            "--all".to_owned(),
        ),
    }
}

fn print_apply_guidance(mode: SettingApplyMode, key: SettingKey) {
    match mode {
        SettingApplyMode::Live => {
            println!("Takes effect live on the next camera open or authentication attempt (no daemon restart required).");
        }
        SettingApplyMode::RestartRecommended => {
            if key == SettingKey::IgnoreLidState {
                println!("Takes effect live on per-request lid checks; run `sudo systemctl restart irlumed` so the persistent systemd-logind D-Bus monitor connection matches.");
            } else {
                println!("Takes effect live on subsequent checks; run `sudo systemctl restart irlumed` so startup state matches.");
            }
        }
        SettingApplyMode::RestartRequired => {
            println!("Requires restarting the daemon to take effect: run `sudo systemctl restart irlumed`.");
        }
        SettingApplyMode::Unknown => {}
    }
}

fn print_bulk_apply_guidance(keys: &[SettingKey]) {
    let has_restart_required = keys
        .iter()
        .any(|k| k.def().apply_mode == SettingApplyMode::RestartRequired);
    let has_restart_recommended = keys
        .iter()
        .any(|k| k.def().apply_mode == SettingApplyMode::RestartRecommended);
    if has_restart_required && has_restart_recommended {
        println!("Live settings take effect immediately; run `sudo systemctl restart irlumed` for `model_cache` and the `ignore_lid_state` D-Bus monitor.");
    } else if has_restart_required {
        println!("Live settings take effect immediately; run `sudo systemctl restart irlumed` for `model_cache`.");
    } else if has_restart_recommended {
        println!("Live settings take effect immediately; run `sudo systemctl restart irlumed` so the `ignore_lid_state` D-Bus monitor matches.");
    } else {
        println!("Takes effect live on the next camera open or authentication attempt (no daemon restart required).");
    }
}

fn print_post_set_notes(key: SettingKey, canonical_value: &str) {
    match key {
        SettingKey::FaceSensorPolicy => {
            println!("{}", crate::sensor_policy::READINESS_NOTE);
            if canonical_value == "ir-only-experimental" {
                println!("{}", crate::sensor_policy::WARNING);
            }
        }
        SettingKey::PrivilegedFaceConsent => {
            println!(
                "{} Both pam_irlume and irlumed evaluate this policy and must agree; an environment override on only one side will not waive the prompt.",
                crate::consent::SCOPE
            );
            if canonical_value == "0" {
                println!("{}", crate::consent::WARNING);
            }
        }
        SettingKey::IrAmbientSubtract => {
            println!("Note: ir_ambient_subtract changes IR frames seen by the matcher; re-enroll your face profile after toggling.");
        }
        _ => {}
    }
}

fn warn_on_daemon_overrides_or_older_daemon(
    keys: &[SettingKey],
    saved: Option<(SettingKey, &str)>,
) {
    // Daemon-observed env check via IPC (catches systemd drop-in Environment= overrides)
    // and older-daemon honesty when the running daemon predates SettingsStatus.
    let (snapshot, origin) = crate::preferences::observed_settings();
    if origin == SettingsOrigin::LocalOlderDaemon {
        println!(
            "Note: running irlumed predates SettingsStatus; saved changes in settings.conf require upgrading or restarting irlumed to take effect live."
        );
        return;
    }
    if origin != SettingsOrigin::Daemon {
        return;
    }
    let mut unrecognized: Vec<&'static str> = Vec::new();
    for &key in keys {
        if let Some(obs) = snapshot.get(key) {
            if obs.env_overridden {
                let env_name = obs
                    .active_env_var
                    .as_deref()
                    .or(key.def().env_var)
                    .unwrap_or("IRLUME_*");
                let effective = format_effective_value(obs);
                let detail = match saved {
                    Some((k, val)) if k == key => format!(
                        "running irlumed currently applies {effective} via {env_name}, which masks saved {}={val}",
                        key.as_str()
                    ),
                    _ => format!(
                        "running irlumed currently applies {effective} via {env_name}, which masks settings.conf for '{}'",
                        key.as_str()
                    ),
                };
                eprintln!(
                    "[config] warning: {detail}. Remove the service drop-in override (`sudo systemctl edit irlumed`) and run `sudo systemctl restart irlumed` for settings.conf to take effect."
                );
            }
        } else {
            unrecognized.push(key.as_str());
        }
    }
    if !unrecognized.is_empty() {
        let target = if unrecognized.len() == 1 {
            format!("'{}'", unrecognized[0])
        } else {
            unrecognized.join(", ")
        };
        eprintln!(
            "[config] warning: running irlumed does not yet recognize {target}; upgrade and restart irlumed (`sudo systemctl restart irlumed`) for saved changes to take effect."
        );
    }
}

/// Warn on stderr when the running `irlumed` has an active environment override
/// (such as a systemd drop-in) masking a `settings.conf` key written by a
/// legacy CLI command (`biopolicy`, `auth consent`, `auth sensor`).
pub(crate) fn warn_legacy_writer_daemon_override(prefix: &str, key: SettingKey, saved_value: &str) {
    let (snapshot, origin) = crate::preferences::observed_settings();
    if origin == SettingsOrigin::Daemon {
        if let Some(obs) = snapshot.get(key) {
            if obs.env_overridden {
                let env_name = obs
                    .active_env_var
                    .as_deref()
                    .or(key.def().env_var)
                    .unwrap_or("IRLUME_*");
                let effective = format_effective_value(obs);
                eprintln!(
                    "{prefix} warning: running irlumed currently applies {effective} via {env_name}, which masks saved {}={saved_value}. Remove the service drop-in override (`sudo systemctl edit irlumed`) and run `sudo systemctl restart irlumed` for settings.conf to take effect.",
                    key.as_str(),
                );
            }
        }
        return;
    }
    if origin == SettingsOrigin::LocalOlderDaemon {
        if let Some(pref) = crate::preferences::daemon_state() {
            let env_name = match key {
                SettingKey::PrivilegedFaceConsent if pref.consent_overridden => {
                    Some("IRLUME_PRIVILEGED_FACE_CONSENT")
                }
                SettingKey::EnforceBiopolicy if pref.biopolicy_overridden => {
                    Some("IRLUME_ENFORCE_BIOPOLICY")
                }
                _ => None,
            };
            if let Some(env_name) = env_name {
                eprintln!(
                    "{prefix} warning: running irlumed currently applies an environment override via {env_name}, which masks saved {}={saved_value}. Remove the service drop-in override (`sudo systemctl edit irlumed`) and run `sudo systemctl restart irlumed` for settings.conf to take effect.",
                    key.as_str(),
                );
            }
        }
    }
}

fn format_list_row(obs: &SettingObservation) -> String {
    let val = format_effective_value(obs);
    let src = format_source_label(obs);
    let mut extras = Vec::new();
    if obs.env_overridden {
        if let Some(saved) = obs.file_value.as_deref() {
            extras.push(format!("saved: {saved}"));
        }
    }
    match obs.apply_mode {
        SettingApplyMode::RestartRequired => extras.push("restart required".to_owned()),
        SettingApplyMode::RestartRecommended => extras.push("restart recommended".to_owned()),
        SettingApplyMode::Live | SettingApplyMode::Unknown => {}
    }
    if obs.fail_closed {
        extras.push("fail-closed".to_owned());
    }
    if extras.is_empty() {
        format!("{:<33} {:<22} [{}]", obs.key, val, src)
    } else {
        format!(
            "{:<33} {:<22} [{}] ({})",
            obs.key,
            val,
            src,
            extras.join(", ")
        )
    }
}

pub(crate) fn format_effective_value(obs: &SettingObservation) -> String {
    match (&obs.effective_value, obs.source, obs.setting_key()) {
        (Some(val), _, Some(SettingKey::GraceMs)) => format!("{val} ms"),
        (Some(val), _, _) => val.clone(),
        (None, SettingSource::Default, Some(SettingKey::GraceMs)) => {
            format!("per-service ({DEFAULT_LOGIN_GRACE_MS}/{DEFAULT_PRIVILEGED_GRACE_MS} ms)")
        }
        (None, SettingSource::EnvOverride, Some(SettingKey::GraceMs)) => {
            "per-service (invalid env)".to_owned()
        }
        (None, SettingSource::Unreadable, _) => "unknown (unreadable)".to_owned(),
        (None, SettingSource::Invalid, _) => "invalid".to_owned(),
        (None, _, _) => "unset".to_owned(),
    }
}

pub(crate) fn format_default_value(def: &SettingDef) -> String {
    match (def.key, def.default_value) {
        (SettingKey::GraceMs, None) => format!(
            "unset (per-service: {DEFAULT_LOGIN_GRACE_MS} ms login/lock, {DEFAULT_PRIVILEGED_GRACE_MS} ms privileged)"
        ),
        (_, Some(v)) => v.to_owned(),
        (_, None) => "unset".to_owned(),
    }
}

pub(crate) fn format_saved_file_line(
    obs: &SettingObservation,
    file_state: SettingsFileState,
) -> String {
    match obs.file_value.as_deref() {
        Some(val) => val.to_owned(),
        None if obs.source == SettingSource::Unreadable
            || file_state == SettingsFileState::Unreadable =>
        {
            "unknown (settings.conf unreadable)".to_owned()
        }
        None if obs.file_invalid || obs.source == SettingSource::Invalid => {
            "invalid in settings.conf".to_owned()
        }
        None => "(not set in settings.conf)".to_owned(),
    }
}

fn format_source_label(obs: &SettingObservation) -> String {
    match obs.source {
        SettingSource::Default => "default".to_owned(),
        SettingSource::File => "settings.conf".to_owned(),
        SettingSource::EnvOverride => match obs.active_env_var.as_deref() {
            Some(env) => format!("env: {env}"),
            None => "env override".to_owned(),
        },
        SettingSource::Unreadable => "unreadable".to_owned(),
        SettingSource::Invalid => "invalid".to_owned(),
        SettingSource::Unknown => "unknown".to_owned(),
    }
}

fn file_state_label(state: SettingsFileState) -> &'static str {
    match state {
        SettingsFileState::Absent => "absent",
        SettingsFileState::Readable => "readable",
        SettingsFileState::Unreadable => "unreadable",
        SettingsFileState::Unknown => "unknown",
    }
}

pub(crate) fn apply_mode_detail(mode: SettingApplyMode) -> &'static str {
    match mode {
        SettingApplyMode::Live => "live (next camera open or auth attempt)",
        SettingApplyMode::RestartRecommended => {
            "restart recommended (live per check; restart irlumed for startup D-Bus monitor)"
        }
        SettingApplyMode::RestartRequired => {
            "restart required (run `sudo systemctl restart irlumed`)"
        }
        SettingApplyMode::Unknown => "unknown",
    }
}

fn safety_label(safety: SettingSafety) -> &'static str {
    match safety {
        SettingSafety::Standard => "standard",
        SettingSafety::Experimental => "experimental",
        SettingSafety::SecurityHardening => "security hardening",
        SettingSafety::SecurityImpact => "security impact",
        SettingSafety::Unknown => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_args_handles_valid_and_invalid_invocations() {
        assert_eq!(
            parse_args(&argv(&["list"])).unwrap(),
            ConfigAction::List {
                section: ListSection::All,
            }
        );
        assert_eq!(
            parse_args(&argv(&["list", "--section=settings"])).unwrap(),
            ConfigAction::List {
                section: ListSection::Settings,
            }
        );
        assert_eq!(
            parse_args(&argv(&["get", "rgb_blc"])).unwrap(),
            ConfigAction::Get {
                key: SettingKey::RgbBlc,
            }
        );
        assert_eq!(
            parse_args(&argv(&["get", "rgb_blc_policy"])).unwrap(),
            ConfigAction::Get {
                key: SettingKey::RgbBlcPolicy,
            }
        );
        assert_eq!(
            parse_args(&argv(&["set", "rgb_blc_policy", "zero"])).unwrap(),
            ConfigAction::Set {
                key: SettingKey::RgbBlcPolicy,
                raw_value: "zero".to_owned(),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["reset", "rgb_blc_policy"])).unwrap(),
            ConfigAction::Reset {
                target: ResetTarget::Key(SettingKey::RgbBlcPolicy),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["get", "profile_rgb_blc"])).unwrap(),
            ConfigAction::Get {
                key: SettingKey::ProfileRgbBlc,
            }
        );
        assert_eq!(
            parse_args(&argv(&["set", "profile_rgb_blc", "ignore"])).unwrap(),
            ConfigAction::Set {
                key: SettingKey::ProfileRgbBlc,
                raw_value: "ignore".to_owned(),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["reset", "profile_rgb_blc"])).unwrap(),
            ConfigAction::Reset {
                target: ResetTarget::Key(SettingKey::ProfileRgbBlc),
                yes: false,
            }
        );
        assert_eq!(
            parse_list_machine_args(&argv(&["config", "list", "--section", "camera", "--json"]))
                .unwrap(),
            ListSection::Camera
        );
        assert_eq!(
            parse_get_machine_args(&argv(&["config", "get", "rgb_blc", "--json"])).unwrap(),
            SettingKey::RgbBlc
        );
        assert_eq!(
            parse_args(&argv(&["set", "grace_ms", "8000"])).unwrap(),
            ConfigAction::Set {
                key: SettingKey::GraceMs,
                raw_value: "8000".to_owned(),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["set", "grace_ms", "-5"])).unwrap(),
            ConfigAction::Set {
                key: SettingKey::GraceMs,
                raw_value: "-5".to_owned(),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["reset", "rgb_blc"])).unwrap(),
            ConfigAction::Reset {
                target: ResetTarget::Key(SettingKey::RgbBlc),
                yes: false,
            }
        );
        assert_eq!(
            parse_args(&argv(&["reset", "--section=camera", "--yes"])).unwrap(),
            ConfigAction::Reset {
                target: ResetTarget::Section(SettingSection::Camera),
                yes: true,
            }
        );
        assert_eq!(
            parse_args(&argv(&["reset", "--all", "--yes"])).unwrap(),
            ConfigAction::Reset {
                target: ResetTarget::All,
                yes: true,
            }
        );

        for bad in [
            vec![],
            vec!["bogus"],
            vec!["list", "--section"],
            vec!["list", "--section", "bogus"],
            vec!["list", "--json"],
            vec!["list", "--json", "--json"],
            vec!["list", "--section=camera", "--section=settings"],
            vec!["get"],
            vec!["get", "nonexistent_key"],
            vec!["get", "rgb_blc", "--json"],
            vec!["get", "rgb_blc", "extra"],
            vec!["set", "rgb_blc"],
            vec!["set", "rgb_blc", "1", "extra"],
            vec!["set", "unknown_key", "1"],
            vec!["reset"],
            vec!["reset", "rgb_blc", "--all"],
            vec!["reset", "--section", "all"],
            vec!["reset", "--section=camera", "--all"],
            vec!["reset", "--yes", "--yes", "--all"],
        ] {
            assert!(parse_args(&argv(&bad)).is_err(), "{bad:?}");
        }

        for bad_machine_list in [
            vec!["config", "list"],
            vec!["config", "list", "--json", "--json"],
            vec!["config", "list", "--section", "bogus", "--json"],
            vec!["config", "list", "--json", "--extra"],
        ] {
            assert!(
                parse_list_machine_args(&argv(&bad_machine_list)).is_err(),
                "{bad_machine_list:?}"
            );
        }

        for bad_machine_get in [
            vec!["config", "get", "rgb_blc"],
            vec!["config", "get", "--json"],
            vec!["config", "get", "unknown_key", "--json"],
            vec!["config", "get", "rgb_blc", "extra", "--json"],
            vec!["config", "get", "rgb_blc", "--json", "--json"],
        ] {
            assert!(
                parse_get_machine_args(&argv(&bad_machine_get)).is_err(),
                "{bad_machine_get:?}"
            );
        }
    }

    #[test]
    fn check_settings_writable_refuses_nixos_and_readonly_symlinks() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (dir, _scratch) = crate::testenv::scratch("config-ro");
        let prev_os = std::env::var_os(crate::os_release::OS_RELEASE_ENV);

        // Non-NixOS with symlink to read-only target -> refused.
        let non_nixos = dir.join("os-fedora");
        std::fs::write(&non_nixos, "ID=fedora\n").unwrap();
        std::env::set_var(crate::os_release::OS_RELEASE_ENV, &non_nixos);

        let store_file = dir.join("store-settings.conf");
        std::fs::write(&store_file, "rgb_blc=1\n").unwrap();
        std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o444)).unwrap();
        let link = dir.join("settings.conf");
        std::os::unix::fs::symlink(&store_file, &link).unwrap();

        let err = check_settings_writable(&link).unwrap_err();
        assert!(err.contains("read-only"), "{err}");

        // NixOS host with symlink -> refused with declarative NixOS guidance even if target writable.
        let nixos = dir.join("os-nixos");
        std::fs::write(&nixos, "NAME=NixOS\nID=nixos\n").unwrap();
        std::env::set_var(crate::os_release::OS_RELEASE_ENV, &nixos);
        std::fs::set_permissions(&store_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        let err = check_settings_writable(&link).unwrap_err();
        assert!(
            err.contains("NixOS") && err.contains("environment.etc") && err.contains("NIXOS.md"),
            "{err}"
        );

        // Dangling symlink -> refused.
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(dir.join("missing-target"), &link).unwrap();
        let err = check_settings_writable(&link).unwrap_err();
        assert!(err.contains("dangling symbolic link"), "{err}");

        match prev_os {
            Some(v) => std::env::set_var(crate::os_release::OS_RELEASE_ENV, v),
            None => std::env::remove_var(crate::os_release::OS_RELEASE_ENV),
        }
    }

    #[test]
    fn format_saved_file_line_reports_unreadable_and_invalid_under_env_override() {
        let base = SettingObservation {
            key: "rgb_blc".into(),
            source: SettingSource::EnvOverride,
            active_env_var: Some("IRLUME_RGB_BLC".into()),
            effective_value: Some("0".into()),
            env_overridden: true,
            ..SettingObservation::default()
        };
        assert_eq!(
            format_saved_file_line(&base, SettingsFileState::Unreadable),
            "unknown (settings.conf unreadable)"
        );
        let invalid = SettingObservation {
            file_invalid: true,
            ..base.clone()
        };
        assert_eq!(
            format_saved_file_line(&invalid, SettingsFileState::Readable),
            "invalid in settings.conf"
        );
        let valid = SettingObservation {
            file_value: Some("1".into()),
            ..base.clone()
        };
        assert_eq!(
            format_saved_file_line(&valid, SettingsFileState::Readable),
            "1"
        );
        assert_eq!(
            format_saved_file_line(&base, SettingsFileState::Readable),
            "(not set in settings.conf)"
        );
    }

    #[test]
    fn rgb_blc_kill_switch_note_reports_active_override_only_when_zero() {
        use settings::{SettingsSnapshot, SETTINGS_SNAPSHOT_SCHEMA};

        let make_snap =
            |blc_val: &str, blc_source: SettingSource, env_var: Option<&str>| SettingsSnapshot {
                schema_version: SETTINGS_SNAPSHOT_SCHEMA,
                file_state: SettingsFileState::Readable,
                settings: vec![SettingObservation {
                    key: SettingKey::RgbBlc.as_str().to_owned(),
                    source: blc_source,
                    active_env_var: env_var.map(str::to_owned),
                    effective_value: Some(blc_val.to_owned()),
                    env_overridden: env_var.is_some(),
                    ..SettingObservation::default()
                }],
            };

        assert!(rgb_blc_kill_switch_note(&make_snap("1", SettingSource::Default, None)).is_none());
        let file_note = rgb_blc_kill_switch_note(&make_snap("0", SettingSource::File, None))
            .expect("rgb_blc=0 from file should surface note");
        assert!(
            file_note.contains("rgb_blc=0")
                && file_note.contains("settings.conf")
                && file_note.contains("'keep'"),
            "{file_note}"
        );
        let env_note = rgb_blc_kill_switch_note(&make_snap(
            "0",
            SettingSource::EnvOverride,
            Some("IRLUME_RGB_BLC"),
        ))
        .expect("rgb_blc=0 from env should surface note");
        assert!(
            env_note.contains("rgb_blc=0")
                && env_note.contains("env: IRLUME_RGB_BLC")
                && env_note.contains("'keep'"),
            "{env_note}"
        );
    }

    #[test]
    fn strict_security_bool_writes_and_resets_refuse_malformed_or_duplicate_lines() {
        let _guard = crate::testenv::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let (dir, _scratch) = crate::testenv::scratch("config-strict-sec-bool");
        let prev_cfg = std::env::var_os("IRLUME_CONFIG_DIR");
        let prev_bio = std::env::var_os("IRLUME_ENFORCE_BIOPOLICY");
        let prev_forbid = std::env::var_os("IRLUME_FORBID_EXTERNAL_CAMERAS");
        let prev_fixed = std::env::var_os("IRLUME_CAMERA_REQUIRE_FIXED");
        let prev_consent = std::env::var_os("IRLUME_PRIVILEGED_FACE_CONSENT");
        std::env::set_var("IRLUME_CONFIG_DIR", &dir);
        std::env::remove_var("IRLUME_ENFORCE_BIOPOLICY");
        std::env::remove_var("IRLUME_FORBID_EXTERNAL_CAMERAS");
        std::env::remove_var("IRLUME_CAMERA_REQUIRE_FIXED");
        std::env::remove_var("IRLUME_PRIVILEGED_FACE_CONSENT");

        let path = dir.join(SETTINGS_CONF);
        for key in [
            SettingKey::EnforceBiopolicy,
            SettingKey::ForbidExternalCameras,
            SettingKey::PrivilegedFaceConsent,
        ] {
            let name = key.as_str();
            for bad in [
                format!("{name}: 0\n"),
                format!("{name}=0\n{name}=1\n"),
                format!("{name}=\n"),
            ] {
                std::fs::write(&path, &bad).unwrap();
                let write_err = write_setting_locked(key, "0")
                    .expect_err("write must refuse malformed/duplicate strict security bool");
                assert!(write_err.to_string().contains(name), "{write_err}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);

                let reset_err = remove_settings_checked(&[key], &[name])
                    .expect_err("reset must refuse malformed/duplicate strict security bool");
                assert!(reset_err.to_string().contains(name), "{reset_err}");
                assert_eq!(std::fs::read_to_string(&path).unwrap(), bad);
            }

            // Valid single line updates and resets cleanly.
            std::fs::write(&path, format!("{name}=1\n")).unwrap();
            write_setting_locked(key, "0").expect("valid single line updates");
            assert_eq!(
                std::fs::read_to_string(&path).unwrap(),
                format!("{name}=0\n")
            );
            remove_settings_checked(&[key], &[name]).expect("valid single line resets");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), "");
        }

        for (var, prev) in [
            ("IRLUME_CONFIG_DIR", prev_cfg),
            ("IRLUME_ENFORCE_BIOPOLICY", prev_bio),
            ("IRLUME_FORBID_EXTERNAL_CAMERAS", prev_forbid),
            ("IRLUME_CAMERA_REQUIRE_FIXED", prev_fixed),
            ("IRLUME_PRIVILEGED_FACE_CONSENT", prev_consent),
        ] {
            match prev {
                Some(v) => std::env::set_var(var, v),
                None => std::env::remove_var(var),
            }
        }
    }
}
