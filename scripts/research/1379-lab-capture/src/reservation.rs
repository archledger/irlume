// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! The lab reservation file and the bare lab contract.
//!
//! The grammar is the C++ parser's in
//! `scripts/research/1379-lab-discovery/lab/lab_contract.cpp`, ported
//! function by function, plus the `ir` and `state` records this rung adds,
//! which only a reservation may carry.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

/// A `bind-media` record: the media device reserved for one role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindMedia {
    pub role: String,
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
    /// The reserved topology version.
    pub version: u64,
    pub path: String,
}

/// A `bind-node` record: the device node reserved for one granted entity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindNode {
    pub entity: String,
    pub entity_id: u32,
    pub major: u32,
    pub minor: u32,
    pub inode: u64,
    pub path: String,
}

/// The `front` record: the RGB route.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Front {
    pub sensor: String,
    pub csi2: String,
    pub video: String,
    pub imgu: String,
}

/// The `ir` record: the IR route and its media bus code.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IrRoute {
    pub sensor: String,
    pub csi2: String,
    pub video: String,
    pub code: u32,
}

/// A link `state` record: the flags a link must have after phase `ordinal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateLink {
    pub ordinal: u8,
    pub role: String,
    pub source: String,
    pub source_pad: u32,
    pub sink: String,
    pub sink_pad: u32,
    pub flags: u32,
}

/// A format `state` record: an ACTIVE subdevice format expected after phase
/// `ordinal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateFormat {
    pub ordinal: u8,
    pub entity: String,
    pub pad: u32,
    pub code: u32,
    pub width: u32,
    pub height: u32,
}

/// One `state` record, in file order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    Link(StateLink),
    Format(StateFormat),
}

/// A parsed reservation, or a bare contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reservation {
    pub nonce: String,
    pub media: Vec<BindMedia>,
    pub nodes: Vec<BindNode>,
    /// The normalized `media`, `entity`, `node` and `link` records, as the
    /// C++ `Reservation.graph` holds them.
    pub graph: Vec<String>,
    pub front: Front,
    pub ir: IrRoute,
    pub grants: Vec<String>,
    pub states: Vec<State>,
    /// The normalized `ipa`, `bind-ipa` and `effect` records, in file order.
    pub discovery_records: Vec<String>,
}

/// Why a reservation or contract was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// The first record is not the header, or its nonce is not 32
    /// lowercase hex digits.
    Header,
    /// A line holds only spaces.
    BlankLine,
    /// A record does not match the grammar of its kind.
    Malformed,
    /// A record, or a key that must be unique, repeats.
    Duplicate,
    /// A record kind this parser does not accept here.
    UnknownRecord,
    /// A required record is absent: `header`, `front`, `ipa`, `media` (one
    /// per role), `ir`, `bind-media` (one per role) or `bind-ipa`.
    Missing(&'static str),
    /// A control or format target listed twice with different values.
    ConflictingEffect,
    /// A grant names neither a role nor an `entity` record.
    UnknownGrant,
    /// A granted entity has no `bind-node` record.
    UnboundGrant,
    /// The `bind-ipa` path differs from the `ipa` path.
    IpaPathMismatch,
    /// An `ir` name is not an `entity` record of role `cio2`.
    IrRole,
    /// An `ir` name has no `grant` record.
    IrUngranted,
    /// An `ir` name has no `bind-node` record.
    IrUnbound,
    /// A link `state` names no `link` record.
    StateUnknownLink,
    /// A format `state` names no `entity` record.
    StateUnknownEntity,
}

/// A refusal and the line it names, counted from 1.
///
/// A record refused while it is read names its own line. A required record
/// that is absent names the line one past the last. A record refused after
/// the last line, against records anywhere in the file, names its own line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReservationError {
    pub line: usize,
    pub refusal: Refusal,
}

impl fmt::Display for ReservationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {:?}", self.line, self.refusal)
    }
}

impl std::error::Error for ReservationError {}

/// Parses a reservation (`BOOK2_LAB_RESERVATION_V1 <nonce>`).
///
/// # Errors
///
/// Returns the first refusal and the line it names.
pub fn parse_reservation(text: &str) -> Result<Reservation, ReservationError> {
    parse(text, true)
}

/// Parses a bare contract (`BOOK2_LAB_CONTRACT_V1`).
///
/// A contract refuses `bind-*`, `ir` and `state` records, so its `nonce`,
/// `media`, `nodes` and `states` are empty and its `ir` is the empty route.
///
/// # Errors
///
/// Returns the first refusal and the line it names.
pub fn parse_contract(text: &str) -> Result<Reservation, ReservationError> {
    parse(text, false)
}

const CONTRACT_HEADER: &str = "BOOK2_LAB_CONTRACT_V1";
const RESERVATION_HEADER: &str = "BOOK2_LAB_RESERVATION_V1";

// Port of `split`, lab_contract.cpp:29-42: tokens separated by runs of
// ASCII spaces; every other byte, a tab included, belongs to a token.
fn split(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < line.len() {
        let Some(start) = line[pos..].find(|c| c != ' ').map(|i| pos + i) else {
            break;
        };
        let end = line[start..].find(' ').map(|i| start + i);
        out.push(line[start..end.unwrap_or(line.len())].to_owned());
        pos = end.unwrap_or(line.len());
    }
    out
}

// Port of `join`, lab_contract.cpp:44-50. `parse` calls it only with
// `from == 0`, so the parameter is not ported.
fn join(tokens: &[String]) -> String {
    tokens.join(" ")
}

// Port of `parse_number`, lab_contract.cpp:52-67: decimal, or `0x` and
// lowercase hex, at most 16 digits either way.
fn parse_number(s: &str, hex: bool) -> Option<u64> {
    let digits = if hex {
        if s.len() < 3 || !s.starts_with("0x") {
            return None;
        }
        &s[2..]
    } else {
        if s.is_empty() {
            return None;
        }
        s
    };
    let digit = |c: u8| c.is_ascii_digit() || (hex && (b'a'..=b'f').contains(&c));
    if !digits.bytes().all(digit) || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, if hex { 16 } else { 10 }).ok()
}

// Port of `parse_u32`, lab_contract.cpp:69-76.
fn parse_u32(s: &str, hex: bool) -> Option<u32> {
    parse_number(s, hex).and_then(|v| u32::try_from(v).ok())
}

// Port of `parse_endpoint`, lab_contract.cpp:78-85: `<name>:<decimal pad>`,
// split at the last colon, with a non-empty name.
fn parse_endpoint(s: &str) -> Option<(String, u32)> {
    let colon = s.rfind(':').filter(|&colon| colon != 0)?;
    let pad = parse_u32(&s[colon + 1..], false)?;
    Some((s[..colon].to_owned(), pad))
}

// Port of `parse_devt`, lab_contract.cpp:87-97: `<major>:<minor>`, split at
// the first colon.
fn parse_devt(s: &str) -> Option<(u32, u32)> {
    let colon = s.find(':')?;
    Some((
        parse_u32(&s[..colon], false)?,
        parse_u32(&s[colon + 1..], false)?,
    ))
}

// Port of `is_role`, lab_contract.cpp:99-102.
fn is_role(s: &str) -> bool {
    s == "cio2" || s == "imgu"
}

// Port of `is_name`, lab_contract.cpp:104-107: non-empty, printable ASCII
// without space.
fn is_name(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c > 0x20 && c < 0x7f)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum EffectKind {
    #[default]
    Link,
    Ctrl,
    Fmt,
}

// The C++ `Effect`, lab_contract.h:45-58, with its defaulted `operator==`.
// This rung keeps an effect only as its record text and reads only the
// fields `consistent_targets` compares; the link fields are parsed so a
// malformed link effect refuses as it does in C++.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Effect {
    kind: EffectKind,
    role: String,
    entity: String,
    pad: u32,
    sink: String,
    sink_pad: u32,
    flags: u32,
    controls: Vec<(u32, i64)>,
    code: u32,
    width: u32,
    height: u32,
    result_code: u32,
}

// Port of `normalize`, lab_contract.cpp:116-119.
fn normalize(e: &mut Effect) {
    e.controls.sort_unstable();
}

// Port of `parse_effect`, lab_contract.cpp:121-162.
fn parse_effect(t: &[String]) -> Option<Effect> {
    let mut e = Effect::default();
    match (t.len(), t.get(1).map(String::as_str)) {
        (6, Some("link")) => {
            e.kind = EffectKind::Link;
            e.role.clone_from(&t[2]);
            (e.entity, e.pad) = parse_endpoint(&t[3])?;
            (e.sink, e.sink_pad) = parse_endpoint(&t[4])?;
            e.flags = parse_u32(&t[5], true)?;
            is_role(&t[2]).then_some(e)
        }
        (4, Some("ctrl")) => {
            e.kind = EffectKind::Ctrl;
            e.entity.clone_from(&t[2]);
            let list = t[3].as_str();
            let mut pos = 0;
            loop {
                let comma = list[pos..].find(',').map(|i| pos + i);
                let item = &list[pos..comma.unwrap_or(list.len())];
                let eq = item.find('=')?;
                let id = parse_u32(&item[..eq], true)?;
                let value = &item[eq + 1..];
                let digits = value.strip_prefix('-');
                // At most 16 decimal digits, so below 2^63.
                let v = i64::try_from(parse_number(digits.unwrap_or(value), false)?).ok()?;
                e.controls.push((id, if digits.is_some() { -v } else { v }));
                match comma {
                    Some(comma) => pos = comma + 1,
                    None => break,
                }
            }
            normalize(&mut e);
            (is_name(&e.entity) && !e.controls.is_empty()).then_some(e)
        }
        (7, Some("fmt")) => {
            e.kind = EffectKind::Fmt;
            e.entity.clone_from(&t[2]);
            let (width, height) = t[5].split_once('x')?;
            e.pad = parse_u32(&t[3], false)?;
            e.code = parse_u32(&t[4], true)?;
            e.width = parse_u32(width, false)?;
            e.height = parse_u32(height, false)?;
            e.result_code = parse_u32(&t[6], true)?;
            is_name(&e.entity).then_some(e)
        }
        _ => None,
    }
}

// Port of `consistent_targets`, lab_contract.cpp:164-186. A control or
// format target listed more than once must name one value, so the order of
// the effects cannot decide the final state. Returns the index of the first
// effect that disagrees, where the C++ returns false.
fn consistent_targets(effects: &[Effect]) -> Option<usize> {
    let mut controls: BTreeMap<(&str, u32), i64> = BTreeMap::new();
    let mut formats: BTreeMap<(&str, u32), (u32, u32, u32, u32)> = BTreeMap::new();
    for (i, e) in effects.iter().enumerate() {
        match e.kind {
            EffectKind::Ctrl => {
                for &(id, value) in &e.controls {
                    if *controls.entry((&e.entity, id)).or_insert(value) != value {
                        return Some(i);
                    }
                }
            }
            EffectKind::Fmt => {
                let want = (e.code, e.width, e.height, e.result_code);
                if *formats.entry((&e.entity, e.pad)).or_insert(want) != want {
                    return Some(i);
                }
            }
            EffectKind::Link => {}
        }
    }
    None
}

// Port of `entity_roles`, lab_contract.cpp:188-198: entity label to role,
// from the entity records of `graph`.
fn entity_roles(graph: &[String]) -> BTreeMap<String, String> {
    let mut roles = BTreeMap::new();
    for g in graph {
        let t = split(g);
        if t[0] == "entity" {
            roles.insert(t[2].clone(), t[1].clone());
        }
    }
    roles
}

// A `state` record: `state <ordinal> <role> <src>:<pad> <sink>:<pad>
// <0xflags>` or `state <ordinal> fmt <entity> <pad> <0xcode> <W>x<H>`, with
// an ordinal of 1 to 3.
fn parse_state(t: &[String]) -> Option<State> {
    let ordinal = parse_u32(t.get(1)?, false)
        .filter(|o| (1..=3).contains(o))
        .and_then(|o| u8::try_from(o).ok())?;
    match (t.len(), t.get(2).map(String::as_str)) {
        (7, Some("fmt")) => {
            let (width, height) = t[6].split_once('x')?;
            is_name(&t[3]).then_some(())?;
            Some(State::Format(StateFormat {
                ordinal,
                entity: t[3].clone(),
                pad: parse_u32(&t[4], false)?,
                code: parse_u32(&t[5], true)?,
                width: parse_u32(width, false)?,
                height: parse_u32(height, false)?,
            }))
        }
        (6, Some(role)) if is_role(role) => {
            let (source, source_pad) = parse_endpoint(&t[3])?;
            let (sink, sink_pad) = parse_endpoint(&t[4])?;
            Some(State::Link(StateLink {
                ordinal,
                role: role.to_owned(),
                source,
                source_pad,
                sink,
                sink_pad,
                flags: parse_u32(&t[5], true)?,
            }))
        }
        _ => None,
    }
}

// The key a `state` record must not repeat: its ordinal and target.
fn state_key(state: &State) -> String {
    match state {
        State::Link(s) => format!(
            "{} {} {}:{} {}:{}",
            s.ordinal, s.role, s.source, s.source_pad, s.sink, s.sink_pad
        ),
        State::Format(s) => format!("{} fmt {} {}", s.ordinal, s.entity, s.pad),
    }
}

// Whether graph record `g` is the `link` record that link state `s` names.
fn names_link(g: &str, s: &StateLink) -> bool {
    let t = split(g);
    t.len() == 5
        && t[0] == "link"
        && t[1] == s.role
        && parse_endpoint(&t[2]) == Some((s.source.clone(), s.source_pad))
        && parse_endpoint(&t[3]) == Some((s.sink.clone(), s.sink_pad))
}

fn at(line: usize, refusal: Refusal) -> ReservationError {
    ReservationError { line, refusal }
}

// Port of `parse`, lab_contract.cpp:200-311, plus the `ir` and `state`
// records. The C++ returns no reservation where this returns an error; the
// refusals are the same set. The ir and state checks after the last line
// run before the C++ binding checks, so an `ir` name without a `bind-node`
// names the `ir` line rather than its grant.
fn parse(text: &str, reservation: bool) -> Result<Reservation, ReservationError> {
    let mut nonce = String::new();
    let mut graph = Vec::new();
    let mut front = None;
    let mut grants: Vec<(String, usize)> = Vec::new();
    let mut effects = Vec::new();
    let mut effect_lines = Vec::new();
    let mut ipa_path = None;
    let mut media = Vec::new();
    let mut nodes = Vec::new();
    let mut bind_ipa = None;
    let mut ir = None;
    let mut states: Vec<(State, usize)> = Vec::new();
    let mut discovery_records = Vec::new();
    let (mut graph_seen, mut grants_seen, mut media_roles) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let (mut bound_media, mut bound_nodes, mut states_seen) =
        (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    let mut header = false;
    let mut number = 0;
    let mut pos = 0;
    while pos < text.len() {
        let end = text[pos..].find('\n').map(|i| pos + i);
        let line = &text[pos..end.unwrap_or(text.len())];
        pos = end.map_or(text.len(), |end| end + 1);
        number += 1;
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let t = split(line);
        if t.is_empty() {
            return Err(at(number, Refusal::BlankLine));
        }
        if !header {
            let ok = if reservation {
                t.len() == 2
                    && t[0] == RESERVATION_HEADER
                    && t[1].len() == 32
                    && t[1].bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
            } else {
                t.len() == 1 && t[0] == CONTRACT_HEADER
            };
            if !ok {
                return Err(at(number, Refusal::Header));
            }
            if reservation {
                nonce.clone_from(&t[1]);
            }
            header = true;
            continue;
        }
        let malformed = Err(at(number, Refusal::Malformed));
        let duplicate = Err(at(number, Refusal::Duplicate));
        match t[0].as_str() {
            kind @ ("media" | "entity" | "node" | "link") => {
                let ok = match kind {
                    "media" => {
                        if !(t.len() == 4 && is_role(&t[1])) {
                            return malformed;
                        }
                        if !media_roles.insert(t[1].clone()) {
                            return duplicate;
                        }
                        true
                    }
                    "entity" => {
                        t.len() >= 4
                            && is_role(&t[1])
                            && is_name(&t[2])
                            && parse_u32(&t[3], true).is_some()
                            && t[4..]
                                .iter()
                                .all(|p| p == "sink" || p == "source" || p == "must-connect-sink")
                    }
                    "node" => {
                        t.len() == 3 && is_name(&t[1]) && (t[2] == "video" || t[2] == "subdev")
                    }
                    _ => {
                        t.len() == 5
                            && is_role(&t[1])
                            && parse_endpoint(&t[2]).is_some()
                            && parse_endpoint(&t[3]).is_some()
                            && parse_u32(&t[4], true).is_some()
                    }
                };
                if !ok {
                    return malformed;
                }
                let normalized = join(&t);
                if !graph_seen.insert(normalized.clone()) {
                    return duplicate;
                }
                graph.push(normalized);
            }
            "front" => {
                if front.is_some() {
                    return duplicate;
                }
                if t.len() != 5 {
                    return malformed;
                }
                front = Some(Front {
                    sensor: t[1].clone(),
                    csi2: t[2].clone(),
                    video: t[3].clone(),
                    imgu: t[4].clone(),
                });
            }
            "grant" => {
                if t.len() != 2 {
                    return malformed;
                }
                if !grants_seen.insert(t[1].clone()) {
                    return duplicate;
                }
                grants.push((t[1].clone(), number));
            }
            "effect" => {
                let Some(e) = parse_effect(&t) else {
                    return malformed;
                };
                effects.push(e);
                effect_lines.push(number);
                discovery_records.push(join(&t));
            }
            "ipa" => {
                if ipa_path.is_some() {
                    return duplicate;
                }
                if t.len() != 5 || parse_u32(&t[4], false).is_none() {
                    return malformed;
                }
                ipa_path = Some(t[1].clone());
                discovery_records.push(join(&t));
            }
            "bind-media" if reservation => {
                if t.len() != 6 || !is_role(&t[1]) {
                    return malformed;
                }
                let (Some((major, minor)), Some(inode), Some(version)) = (
                    parse_devt(&t[2]),
                    parse_number(&t[3], false),
                    parse_number(&t[4], false),
                ) else {
                    return malformed;
                };
                if !bound_media.insert(t[1].clone()) {
                    return duplicate;
                }
                media.push(BindMedia {
                    role: t[1].clone(),
                    major,
                    minor,
                    inode,
                    version,
                    path: t[5].clone(),
                });
            }
            "bind-node" if reservation => {
                if t.len() != 6 || !is_name(&t[1]) {
                    return malformed;
                }
                let (Some(entity_id), Some((major, minor)), Some(inode)) = (
                    parse_u32(&t[2], false),
                    parse_devt(&t[3]),
                    parse_number(&t[4], false),
                ) else {
                    return malformed;
                };
                if !bound_nodes.insert(t[1].clone()) {
                    return duplicate;
                }
                nodes.push(BindNode {
                    entity: t[1].clone(),
                    entity_id,
                    major,
                    minor,
                    inode,
                    path: t[5].clone(),
                });
            }
            "bind-ipa" if reservation => {
                if bind_ipa.is_some() {
                    return duplicate;
                }
                if t.len() != 6
                    || parse_number(&t[2], false).is_none()
                    || parse_number(&t[3], false).is_none()
                    || parse_number(&t[4], false).is_none()
                    || t[5].len() != 64
                    || !t[5].bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
                {
                    return malformed;
                }
                bind_ipa = Some((t[1].clone(), number));
                discovery_records.push(join(&t));
            }
            "ir" if reservation => {
                if ir.is_some() {
                    return duplicate;
                }
                if t.len() != 5 || !t[1..4].iter().all(|n| is_name(n)) {
                    return malformed;
                }
                let Some(code) = parse_u32(&t[4], true) else {
                    return malformed;
                };
                let route = IrRoute {
                    sensor: t[1].clone(),
                    csi2: t[2].clone(),
                    video: t[3].clone(),
                    code,
                };
                ir = Some((route, number));
            }
            "state" if reservation => {
                let Some(state) = parse_state(&t) else {
                    return malformed;
                };
                if !states_seen.insert(state_key(&state)) {
                    return duplicate;
                }
                states.push((state, number));
            }
            _ => return Err(at(number, Refusal::UnknownRecord)),
        }
    }

    // The checks after the last line. A missing record names the line one
    // past the last; any other names the record it refuses.
    let past = number + 1;
    let missing = |record| Err(at(past, Refusal::Missing(record)));
    if !header {
        return missing("header");
    }
    let Some(front) = front else {
        return missing("front");
    };
    let Some(ipa_path) = ipa_path else {
        return missing("ipa");
    };
    if media_roles.len() != 2 {
        return missing("media");
    }
    if let Some(i) = consistent_targets(&effects) {
        return Err(at(effect_lines[i], Refusal::ConflictingEffect));
    }
    let roles = entity_roles(&graph);
    for (g, line) in &grants {
        if !is_role(g) && !roles.contains_key(g) {
            return Err(at(*line, Refusal::UnknownGrant));
        }
    }
    let mut ir_route = IrRoute::default();
    if reservation {
        let Some((route, ir_line)) = ir else {
            return missing("ir");
        };
        for name in [&route.sensor, &route.csi2, &route.video] {
            let refusal = if roles.get(name).map(String::as_str) != Some("cio2") {
                Refusal::IrRole
            } else if !grants_seen.contains(name) {
                Refusal::IrUngranted
            } else if !bound_nodes.contains(name) {
                Refusal::IrUnbound
            } else {
                continue;
            };
            return Err(at(ir_line, refusal));
        }
        ir_route = route;
        for (state, line) in &states {
            let refusal = match state {
                State::Link(s) if !graph.iter().any(|g| names_link(g, s)) => {
                    Refusal::StateUnknownLink
                }
                State::Format(s) if !roles.contains_key(&s.entity) => Refusal::StateUnknownEntity,
                _ => continue,
            };
            return Err(at(*line, refusal));
        }
        if bound_media.len() != 2 {
            return missing("bind-media");
        }
        let Some((bind_path, bind_line)) = bind_ipa else {
            return missing("bind-ipa");
        };
        if bind_path != ipa_path {
            return Err(at(bind_line, Refusal::IpaPathMismatch));
        }
        for (g, line) in &grants {
            if !is_role(g) && !bound_nodes.contains(g) {
                return Err(at(*line, Refusal::UnboundGrant));
            }
        }
    }
    Ok(Reservation {
        nonce,
        media,
        nodes,
        graph,
        front,
        ir: ir_route,
        grants: grants.into_iter().map(|(g, _)| g).collect(),
        states: states.into_iter().map(|(s, _)| s).collect(),
        discovery_records,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        parse_contract, parse_reservation, BindMedia, BindNode, Front, IrRoute, Refusal,
        ReservationError, State, StateFormat, StateLink,
    };
    use crate::operation::{parse_operation, Phase, PhaseKind};

    const FRONT_CONTRACT: &str = include_str!("../../1379-lab-discovery/contract/front.contract");
    const VALID_B03: &str = include_str!("../fixtures/reservation/valid-b03.txt");
    const VALID_LAB: &str = include_str!("../fixtures/reservation/valid-lab.txt");
    const NO_FRONT: &str = include_str!("../fixtures/reservation/no-front.txt");
    const BAD_NONCE: &str = include_str!("../fixtures/reservation/bad-nonce.txt");
    const DUPLICATE_RECORD: &str = include_str!("../fixtures/reservation/duplicate-record.txt");
    const WHITESPACE_LINE: &str = include_str!("../fixtures/reservation/whitespace-line.txt");
    const IR_ROUTE: &str = include_str!("../fixtures/reservation/ir-route.txt");
    const IR_UNBOUND: &str = include_str!("../fixtures/reservation/ir-unbound.txt");

    const NONCE: &str = "0123456789abcdef0123456789abcdef";
    const IR_LINE: &str = "ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a";
    const LAB_LINE: &str = "operation v1 route=ir-rgb-ir nonce=0123456789abcdef0123456789abcdef \
        reservation=/run/book2-lab/reservation journal=/run/book2-lab/attempt \
        helper=/lab/rgb-helper armed=1,3 rgb-mode=sim-1280x960 rgb-frames=16 \
        rgb-deadline-ms=10000 ir-frames=8 ir-exposure=32 ir-gain=16 ir-first-frame-ms=500 \
        ir-frame-ms=200 clearance-ms=1000 phase-confirm-ms=5000 ports-ms=2000 \
        control-ms=5000 helper-uid=0";

    fn refused(line: usize, refusal: Refusal) -> ReservationError {
        ReservationError { line, refusal }
    }

    /// `text` with `extra` inserted as a new line after line `after`.
    fn insert_after(text: &str, after: usize, extra: &str) -> String {
        let mut lines: Vec<&str> = text.lines().collect();
        lines.insert(after, extra);
        lines.join("\n") + "\n"
    }

    #[test]
    fn must_connect_pad_token_parses() {
        let line = "entity cio2 ipu3-csi2_0 0x5002 must-connect-sink source";
        let r = parse_reservation(VALID_LAB).expect("valid-lab.txt parses");
        assert!(r.graph.iter().any(|g| g == line));
        assert!(parse_contract(FRONT_CONTRACT)
            .expect("front.contract parses")
            .graph
            .iter()
            .any(|g| g == line));
        let at = VALID_LAB
            .lines()
            .position(|l| l == line)
            .expect("the receiver record")
            + 1;
        for token in ["must-connect-source", "must-connect", "sink-must-connect"] {
            let text = VALID_LAB.replace(line, &line.replace("must-connect-sink", token));
            assert_eq!(
                parse_reservation(&text),
                Err(refused(at, Refusal::Malformed)),
                "{token}"
            );
        }
        let plain = VALID_LAB.replace("must-connect-sink", "sink");
        assert!(parse_reservation(&plain).is_ok());
    }

    #[test]
    fn valid_lab_reservation_parses() {
        let r = parse_reservation(VALID_LAB).expect("valid-lab.txt parses");
        assert_eq!(r.nonce, NONCE);
        assert_eq!(
            r.media,
            [
                BindMedia {
                    role: "cio2".into(),
                    major: 250,
                    minor: 0,
                    inode: 1001,
                    version: 40,
                    path: "/dev/media0".into(),
                },
                BindMedia {
                    role: "imgu".into(),
                    major: 250,
                    minor: 1,
                    inode: 1002,
                    version: 7,
                    path: "/dev/media1".into(),
                },
            ]
        );
        assert_eq!(r.nodes.len(), 12);
        assert_eq!(
            r.nodes[9],
            BindNode {
                entity: "ov7251_4-0060".into(),
                entity_id: 44,
                major: 81,
                minor: 5,
                inode: 1105,
                path: "/dev/v4l-subdev5".into(),
            }
        );
        // 2 media, 23 entity, 23 node and 17 link records.
        assert_eq!(r.graph.len(), 65);
        assert_eq!(r.graph[0], "media cio2 ipu3-cio2 Intel_IPU3_CIO2");
        assert_eq!(
            r.graph[64],
            "link imgu ipu3-imgu_1:4 ipu3-imgu_1_3a_stat:0 0x0"
        );
        assert_eq!(
            r.front,
            Front {
                sensor: "ov5693_2-0036".into(),
                csi2: "ipu3-csi2_0".into(),
                video: "ipu3-cio2_0".into(),
                imgu: "ipu3-imgu_1".into(),
            }
        );
        assert_eq!(
            r.ir,
            IrRoute {
                sensor: "ov7251_4-0060".into(),
                csi2: "ipu3-csi2_1".into(),
                video: "ipu3-cio2_1".into(),
                code: 0x200a,
            }
        );
        assert_eq!(r.grants.len(), 14);
        assert_eq!(
            r.states,
            [
                State::Link(StateLink {
                    ordinal: 1,
                    role: "cio2".into(),
                    source: "ov5693_2-0036".into(),
                    source_pad: 0,
                    sink: "ipu3-csi2_0".into(),
                    sink_pad: 0,
                    flags: 0x1,
                }),
                State::Format(StateFormat {
                    ordinal: 1,
                    entity: "ov7251_4-0060".into(),
                    pad: 0,
                    code: 0x200a,
                    width: 640,
                    height: 480,
                }),
            ]
        );
        // Seven effect records, the ipa record and the bind-ipa record.
        assert_eq!(r.discovery_records.len(), 9);
        assert_eq!(
            r.discovery_records[0],
            "effect ctrl ov5693_2-0036 0x980914=0,0x980915=0"
        );
        assert_eq!(
            r.discovery_records[7],
            "ipa /usr/lib/libcamera/ipa/ipa_ipu3.so ipu3 ipu3 1"
        );

        let ir_rgb_ir = parse_operation(LAB_LINE).expect("the lab line parses");
        assert_eq!(ir_rgb_ir.nonce, r.nonce);
        assert_eq!(
            ir_rgb_ir.phases(),
            [
                Phase {
                    ordinal: 1,
                    kind: PhaseKind::Ir,
                    armed: true,
                },
                Phase {
                    ordinal: 2,
                    kind: PhaseKind::Rgb,
                    armed: false,
                },
                Phase {
                    ordinal: 3,
                    kind: PhaseKind::Ir,
                    armed: true,
                },
            ]
        );
        let line = LAB_LINE
            .replace("route=ir-rgb-ir", "route=rgb-ir-rgb")
            .replace("armed=1,3", "armed=2");
        let rgb_ir_rgb = parse_operation(&line).expect("the rgb-ir-rgb line parses");
        assert_eq!(
            rgb_ir_rgb.phases(),
            [
                Phase {
                    ordinal: 1,
                    kind: PhaseKind::Rgb,
                    armed: false,
                },
                Phase {
                    ordinal: 2,
                    kind: PhaseKind::Ir,
                    armed: true,
                },
                Phase {
                    ordinal: 3,
                    kind: PhaseKind::Rgb,
                    armed: false,
                },
            ]
        );
    }

    #[test]
    fn each_invalid_fixture_names_its_line() {
        let ir_route = "ir ov7251_4-0060 ipu3-csi2_1 ipu3-imgu_1_output 0x200a";
        for (name, text, line, refusal, record) in [
            (
                "no-front.txt",
                NO_FRONT,
                103,
                Refusal::Missing("front"),
                None,
            ),
            (
                "bad-nonce.txt",
                BAD_NONCE,
                1,
                Refusal::Header,
                Some("BOOK2_LAB_RESERVATION_V1 0123456789ABCDEF0123456789ABCDEF"),
            ),
            (
                "duplicate-record.txt",
                DUPLICATE_RECORD,
                31,
                Refusal::Duplicate,
                Some("node ipu3-cio2_0 video"),
            ),
            (
                "whitespace-line.txt",
                WHITESPACE_LINE,
                6,
                Refusal::BlankLine,
                Some("   "),
            ),
            (
                "ir-route.txt",
                IR_ROUTE,
                70,
                Refusal::IrRole,
                Some(ir_route),
            ),
            (
                "ir-unbound.txt",
                IR_UNBOUND,
                70,
                Refusal::IrUnbound,
                Some(IR_LINE),
            ),
        ] {
            assert_eq!(
                parse_reservation(text),
                Err(refused(line, refusal)),
                "{name}"
            );
            match record {
                Some(record) => assert_eq!(text.lines().nth(line - 1), Some(record), "{name}"),
                // A missing record names the line one past the last.
                None => assert_eq!(text.lines().count() + 1, line, "{name}"),
            }
        }
    }

    #[test]
    fn duplicate_new_records_and_unknown_kinds_refuse() {
        assert_eq!(VALID_LAB.lines().nth(69), Some(IR_LINE));
        let repeated_ir = insert_after(VALID_LAB, 70, IR_LINE);
        assert_eq!(
            parse_reservation(&repeated_ir),
            Err(refused(71, Refusal::Duplicate))
        );
        let state = "state 1 fmt ov7251_4-0060 0 0x200a 640x480";
        let repeated_state = insert_after(VALID_LAB, 72, state);
        assert_eq!(
            parse_reservation(&repeated_state),
            Err(refused(73, Refusal::Duplicate))
        );
        let unknown = format!("{VALID_LAB}bogus record\n");
        assert_eq!(
            parse_reservation(&unknown),
            Err(refused(113, Refusal::UnknownRecord))
        );

        // A bare contract parses, with no ir route, and refuses the new records.
        let contract = parse_contract(FRONT_CONTRACT).expect("front.contract parses");
        assert!(contract.nonce.is_empty() && contract.media.is_empty());
        assert!(contract.nodes.is_empty() && contract.states.is_empty());
        assert_eq!(contract.ir, IrRoute::default());
        assert_eq!(
            contract.graph,
            parse_reservation(VALID_LAB).expect("valid-lab.txt").graph
        );
        for record in [IR_LINE, state] {
            let text = format!("{FRONT_CONTRACT}{record}\n");
            assert_eq!(
                parse_contract(&text),
                Err(refused(92, Refusal::UnknownRecord)),
                "{record}"
            );
        }

        // The C++ parser accepts valid-b03.txt; a reservation also needs `ir`.
        assert_eq!(
            parse_reservation(VALID_B03),
            Err(refused(104, Refusal::Missing("ir")))
        );
        let with_ir = insert_after(
            VALID_B03,
            69,
            "ir ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 0x3007",
        );
        assert!(parse_reservation(&with_ir).is_ok());
    }

    /// `VALID_LAB` with line `n` (from 1) replaced by `to`, or removed.
    fn lab_with(n: usize, to: Option<&str>) -> String {
        let mut lines: Vec<&str> = VALID_LAB.lines().collect();
        match to {
            Some(to) => lines[n - 1] = to,
            None => {
                lines.remove(n - 1);
            }
        }
        lines.join("\n") + "\n"
    }

    #[test]
    fn ported_number_and_name_rules_refuse() {
        assert!(parse_reservation(VALID_LAB).is_ok());
        let bind_ov7251 = "bind-node ov7251_4-0060 44 81:5 1105 /dev/v4l-subdev5";
        let ir = "ir ov7251_4-0060 ipu3-csi2_1 ipu3-cio2_1 0x200a";
        assert_eq!(VALID_LAB.lines().nth(108), Some(bind_ov7251));
        assert_eq!(VALID_LAB.lines().nth(69), Some(ir));
        let cases = [
            // A sign, an uppercase hex digit or prefix, 17 decimal digits,
            // and a value past u32 in a bind-node id.
            (109, bind_ov7251.replace(" 44 ", " +5 ")),
            (70, ir.replace("0x200a", "0x200A")),
            (
                71,
                "state 1 cio2 ov5693_2-0036:0 ipu3-csi2_0:0 0X1".to_string(),
            ),
            (
                98,
                "bind-media cio2 250:0 10000000000000000 40 /dev/media0".to_string(),
            ),
            (109, bind_ov7251.replace(" 44 ", " 4294967296 ")),
            // A control byte in a name, and a CR, tab and NUL in a record.
            (70, ir.replace("ov7251_4-0060", "ov7251\u{1}4-0060")),
            (70, format!("{ir}\r")),
            (70, ir.replace("ov7251_4-0060", "ov7251_4-0060\t")),
            (70, ir.replace("ov7251_4-0060", "ov7251\u{0}4-0060")),
        ];
        for (line, record) in cases {
            assert_eq!(
                parse_reservation(&lab_with(line, Some(&record))),
                Err(refused(line, Refusal::Malformed)),
                "{record:?}"
            );
        }
        // Sixteen decimal digits are still a number.
        let sixteen = "bind-media cio2 250:0 1000000000000000 40 /dev/media0";
        assert!(parse_reservation(&lab_with(98, Some(sixteen))).is_ok());
    }

    #[test]
    fn missing_records_and_ir_and_state_rules_refuse() {
        assert_eq!(
            parse_reservation(""),
            Err(refused(1, Refusal::Missing("header")))
        );
        let past = VALID_LAB.lines().count();
        for (line, record) in [(97, "ipa"), (5, "media"), (99, "bind-media")] {
            assert_eq!(
                parse_reservation(&lab_with(line, None)),
                Err(refused(past, Refusal::Missing(record))),
                "{record}"
            );
        }
        // Rulings of L107: a dropped grant, a link state and a format state
        // that name nothing in the graph.
        assert_eq!(VALID_LAB.lines().nth(84), Some("grant ipu3-csi2_1"));
        assert_eq!(
            parse_reservation(&lab_with(85, None)),
            Err(refused(70, Refusal::IrUngranted))
        );
        let link = insert_after(
            VALID_LAB,
            72,
            "state 2 cio2 ov5693_2-0036:0 ipu3-csi2_1:0 0x1",
        );
        assert_eq!(
            parse_reservation(&link),
            Err(refused(73, Refusal::StateUnknownLink))
        );
        let entity = insert_after(VALID_LAB, 72, "state 2 fmt nosuch 0 0x200a 640x480");
        assert_eq!(
            parse_reservation(&entity),
            Err(refused(73, Refusal::StateUnknownEntity))
        );
    }

    /// The verdicts of `validity.txt`, which the host runner checks against
    /// the C++ parser, hold for this one: every `invalid` fixture is
    /// refused, and every `valid` one is refused only for the `ir` record
    /// the C++ grammar does not know and parses with it added.
    #[test]
    fn validity_verdicts_hold_for_the_rust_parser() {
        const VALIDITY: &str = include_str!("../fixtures/reservation/validity.txt");
        let fixtures = [
            ("bad-nonce.txt", BAD_NONCE),
            ("duplicate-record.txt", DUPLICATE_RECORD),
            ("ir-route.txt", IR_ROUTE),
            ("ir-unbound.txt", IR_UNBOUND),
            ("no-front.txt", NO_FRONT),
            ("valid-b03.txt", VALID_B03),
            ("valid-lab.txt", VALID_LAB),
            ("whitespace-line.txt", WHITESPACE_LINE),
        ];
        let mut judged = [0; 2];
        for line in VALIDITY.lines().filter(|l| !l.starts_with('#')) {
            let (name, verdict) = line.split_once(' ').expect("fixture and verdict");
            let text = fixtures
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, text)| *text)
                .unwrap_or_else(|| panic!("no fixture {name}"));
            match verdict {
                "invalid" => {
                    assert!(parse_reservation(text).is_err(), "{name}");
                    judged[0] += 1;
                }
                "valid" => {
                    let refusal = parse_reservation(text).map(|_| ()).map_err(|e| e.refusal);
                    assert_eq!(refusal, Err(Refusal::Missing("ir")), "{name}");
                    let with_ir =
                        format!("{text}ir ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 0x3007\n");
                    assert!(parse_reservation(&with_ir).is_ok(), "{name}");
                    judged[1] += 1;
                }
                "cpp-unknown" => {}
                other => panic!("unknown verdict {other} for {name}"),
            }
        }
        assert_eq!(judged, [4, 1], "invalid and valid fixtures judged");
    }

    /// Refusals of the ported grammar the fixtures do not cover, most from
    /// `test_lab_contract.cpp:324-332` and `:570-575`. It runs no C++: the
    /// comparison with the C++ oracle is the host runner's gate.
    #[test]
    fn cpp_lab_contract_refusals_agree() {
        let ok = insert_after(
            VALID_B03,
            69,
            "ir ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 0x3007",
        );
        let past = ok.lines().count() + 1;
        for (extra, refusal) in [
            ("bogus record", Refusal::UnknownRecord),
            (
                "front ov5693_2-0036 ipu3-csi2_0 ipu3-cio2_0 ipu3-imgu_0",
                Refusal::Duplicate,
            ),
            ("media cio2 ipu3-cio2 Intel_IPU3_CIO2", Refusal::Duplicate),
            ("grant cio2", Refusal::Duplicate),
            ("grant ipu3-imgu_7", Refusal::UnknownGrant),
            ("grant ov8865_3-0010", Refusal::UnboundGrant),
            (
                "effect ctrl ov5693_2-0036 0x980914=1",
                Refusal::ConflictingEffect,
            ),
            (
                "effect fmt ov5693_2-0036 0 0x0 1296x972 0x3007",
                Refusal::ConflictingEffect,
            ),
            (
                "effect fmt ov5693_2-0036 0 0x0 2592x1944",
                Refusal::Malformed,
            ),
            ("effect ctrl ov5693_2-0036 0x980914=0,", Refusal::Malformed),
            (
                "ipa /usr/lib/libcamera/ipa/ipa_ipu3.so ipu3 ipu3 1",
                Refusal::Duplicate,
            ),
            (
                "entity cio2 ipu3-csi2_9 0x5002 sink middle",
                Refusal::Malformed,
            ),
            (
                "link cio2 ov5693_2-0036:x ipu3-csi2_0:0 0x0",
                Refusal::Malformed,
            ),
            ("bind-media cio2 250:9 1 1 /dev/media9", Refusal::Duplicate),
            (
                "state 4 fmt ov7251_4-0060 0 0x200a 640x480",
                Refusal::Malformed,
            ),
        ] {
            // Each refusal names the appended line.
            let text = format!("{ok}{extra}\n");
            assert_eq!(
                parse_reservation(&text),
                Err(refused(past, refusal)),
                "{extra}"
            );
        }
        let bound = "bind-node ov8865_3-0010 48 81:7 1107 /dev/v4l-subdev7";
        assert!(parse_reservation(&format!("{ok}grant ov8865_3-0010\n{bound}\n")).is_ok());
        let unbound_ipa = ok.replace(
            "bind-ipa /usr/lib/libcamera/ipa/ipa_ipu3.so",
            "bind-ipa /tmp/x.so",
        );
        assert_eq!(
            parse_reservation(&unbound_ipa),
            Err(refused(past - 1, Refusal::IpaPathMismatch))
        );
        let no_bind_ipa: String = ok
            .lines()
            .filter(|l| !l.starts_with("bind-ipa "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            parse_reservation(&no_bind_ipa),
            Err(refused(past - 1, Refusal::Missing("bind-ipa")))
        );
        let as_reservation = parse_reservation(FRONT_CONTRACT);
        assert_eq!(as_reservation, Err(refused(1, Refusal::Header)));
    }
}
