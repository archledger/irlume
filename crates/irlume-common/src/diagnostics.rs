// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Structurally share-safe diagnostic facts.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::io::BufRead as _;
use std::num::NonZeroU32;

pub const SUPPORT_SCHEMA_VERSION: u32 = 1;
pub const MAX_SHARE_SAFE_EVENTS: usize = 256;
pub const MAX_SANITIZED_CAMERAS: usize = 8;
pub const MAX_UNAVAILABLE_SECTIONS: usize = 16;
pub const MAX_HISTORY_MS: u64 = 30 * 60 * 1_000;
/// The schema selected when a subscriber does not request a version.
pub const LEGACY_TRACE_SCHEMA_VERSION: u32 = 1;
/// The schema tier between the legacy vocabulary and the current one: it
/// added the typed authentication refusals and the identity/release timing
/// stages, but not the end-to-end timing stages of the current tier. Kept
/// addressable so an older client that negotiated it keeps working.
pub const V2_TRACE_SCHEMA_VERSION: u32 = 2;
/// The tier that added the end-to-end timing stages (enrollment load,
/// ingress, queue, engine call, credential unseal) but not the setup and
/// finalization stages of the current tier. Kept addressable so an older
/// client that negotiated it keeps working.
pub const V3_TRACE_SCHEMA_VERSION: u32 = 3;
/// The tier that added the capture-setup and finalization stages but not
/// the sequential capture phases and grouped evaluation of the next tier.
/// Kept addressable so an older client that negotiated it keeps working.
pub const V4_TRACE_SCHEMA_VERSION: u32 = 4;
/// The tier that added the sequential capture phases and the grouped
/// evaluation but not the per-stream rate evidence of the next tier.
/// Kept addressable so an older client that negotiated it keeps working.
pub const V5_TRACE_SCHEMA_VERSION: u32 = 5;
/// The tier that added per-stream concurrent rate evidence without parked
/// startup buffer counts. Kept addressable so an older client that negotiated
/// it keeps working and receives projected rate evidence.
pub const V6_TRACE_SCHEMA_VERSION: u32 = 6;
/// The tier that added parked startup buffer counts on concurrent rate
/// evidence without ADR-0048 Face-AE ROI outcome events or settle timings.
/// Kept addressable so schema-7 clients keep working.
pub const V7_TRACE_SCHEMA_VERSION: u32 = 7;
/// The tier that added ADR-0048 Face-AE ROI outcome events and settle timings
/// without distinct Vote-4 speculative identity timing and outcome events.
/// Kept addressable so schema-8 clients keep working.
pub const V8_TRACE_SCHEMA_VERSION: u32 = 8;
/// Latest trace vocabulary, requested explicitly by current clients.
pub const CURRENT_TRACE_SCHEMA_VERSION: u32 = 9;
/// Current schema for callers constructing new records, not a subscription default.
pub const TRACE_SCHEMA_VERSION: u32 = CURRENT_TRACE_SCHEMA_VERSION;
pub const DEFAULT_TRACE_DURATION_MS: u64 = 60_000;
pub const MAX_TRACE_DURATION_MS: u64 = 5 * 60_000;
pub const MAX_TRACE_EVENTS: u64 = 50_000;
pub const MAX_TRACE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_TRACE_LINE_BYTES: usize = 64 * 1024;
const MAX_TRACE_MEASUREMENTS: usize = 32;
const MAX_PARKED_STARTUP_BUFFERS: u32 = 64;
const MAX_ROI_SETTLE_IR_FRAMES: u32 = 64;
const MAX_ROI_SETTLE_RGB_FRAMES: u32 = 1_024;
const MAX_SAFE_LABEL_BYTES: usize = 64;
const MAX_USB_PORT_DEPTH: usize = 8;

/// A daemon-generated opaque identifier shared by events from one operation.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct OperationId([u8; 16]);

impl OperationId {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl fmt::Debug for OperationId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("OperationId")
            .field(&encode_hex(&self.0))
            .finish()
    }
}

impl Serialize for OperationId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for OperationId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        decode_hex::<16>(&value)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("operation ID must be 32 lowercase hex digits"))
    }
}

/// A fixed 16-hex-character correlation token derived from a larger digest.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct DigestToken([u8; 8]);

impl DigestToken {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Truncate a validated lowercase SHA-256 hexadecimal digest.
    ///
    /// # Errors
    ///
    /// Returns an error unless `value` is exactly 64 lowercase hexadecimal
    /// characters.
    pub fn from_sha256_hex(value: &str) -> Result<Self, InvalidDiagnosticValue> {
        if value.len() != 64
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(InvalidDiagnosticValue);
        }
        decode_hex::<8>(&value[..16])
            .map(Self)
            .ok_or(InvalidDiagnosticValue)
    }
}

impl fmt::Debug for DigestToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("DigestToken")
            .field(&encode_hex(&self.0))
            .finish()
    }
}

impl Serialize for DigestToken {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&encode_hex(&self.0))
    }
}

impl<'de> Deserialize<'de> for DigestToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        decode_hex::<8>(&value)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("digest token must be 16 lowercase hex digits"))
    }
}

/// A short injection-safe hardware or backend label.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct SafeLabel(String);

impl SafeLabel {
    /// Validate a diagnostic label.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, oversized, non-ASCII, or path-like input.
    pub fn new(value: impl Into<String>) -> Result<Self, InvalidDiagnosticValue> {
        let value = value.into();
        if value.is_empty()
            || value.len() > MAX_SAFE_LABEL_BYTES
            || !value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b'+' | b':')
            })
        {
            return Err(InvalidDiagnosticValue);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for SafeLabel {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SafeLabel {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?)
            .map_err(|_| serde::de::Error::custom("invalid diagnostic label"))
    }
}

/// Four printable ASCII bytes identifying a stream format.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct FourCc([u8; 4]);

impl FourCc {
    /// Validate a four-character code.
    ///
    /// Accepts printable ASCII bytes (`0x20..=0x7E`, including trailing space
    /// padding used by V4L2 formats such as `Y8  `, `Y10 `, `Y12 `, and
    /// `Y16 `) while requiring at least one non-space graphic ASCII byte.
    ///
    /// # Errors
    ///
    /// Returns an error if any byte is outside printable ASCII or if all four
    /// bytes are spaces.
    pub fn new(value: [u8; 4]) -> Result<Self, InvalidDiagnosticValue> {
        if !value.iter().all(|byte| (b' '..=b'~').contains(byte))
            || !value.iter().any(u8::is_ascii_graphic)
        {
            return Err(InvalidDiagnosticValue);
        }
        Ok(Self(value))
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 4] {
        &self.0
    }

    /// Whether every byte is a non-space graphic ASCII character (`0x21..=0x7E`),
    /// as required by legacy trace schemas `1..=8` (`<= v0.21.0`).
    #[must_use]
    pub const fn is_graphic_only(&self) -> bool {
        let mut i = 0;
        while i < 4 {
            if !self.0[i].is_ascii_graphic() {
                return false;
            }
            i += 1;
        }
        true
    }
}

impl Serialize for FourCc {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let value = std::str::from_utf8(&self.0)
            .map_err(|_| serde::ser::Error::custom("validated FourCC was not ASCII"))?;
        serializer.serialize_str(value)
    }
}

impl<'de> Deserialize<'de> for FourCc {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        let bytes: [u8; 4] = value
            .as_bytes()
            .try_into()
            .map_err(|_| serde::de::Error::custom("FourCC must have four bytes"))?;
        Self::new(bytes).map_err(|_| serde::de::Error::custom("FourCC must be printable ASCII"))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct ExactFraction {
    pub numerator: NonZeroU32,
    pub denominator: NonZeroU32,
}

impl ExactFraction {
    /// Construct a positive exact fraction.
    ///
    /// # Errors
    ///
    /// Returns an error when either component is zero.
    pub fn new(numerator: u32, denominator: u32) -> Result<Self, InvalidDiagnosticValue> {
        Ok(Self {
            numerator: NonZeroU32::new(numerator).ok_or(InvalidDiagnosticValue)?,
            denominator: NonZeroU32::new(denominator).ok_or(InvalidDiagnosticValue)?,
        })
    }
}

impl<'de> Deserialize<'de> for ExactFraction {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            numerator: u32,
            denominator: u32,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.numerator, wire.denominator)
            .map_err(|_| serde::de::Error::custom("fraction components must be nonzero"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ExactStreamContract {
    pub width: u32,
    pub height: u32,
    pub fourcc: FourCc,
    pub interval: ExactFraction,
}

impl<'de> Deserialize<'de> for ExactStreamContract {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            width: u32,
            height: u32,
            fourcc: FourCc,
            interval: ExactFraction,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.width == 0 || wire.height == 0 {
            return Err(serde::de::Error::custom("stream geometry must be nonzero"));
        }
        Ok(Self {
            width: wire.width,
            height: wire.height,
            fourcc: wire.fourcc,
            interval: wire.interval,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraRoleLabel {
    Rgb,
    Ir,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RateShortfallEvidence {
    pub role: CameraRoleLabel,
    pub failure_count: u32,
    pub delivered_num: u64,
    pub delivered_den: u64,
    pub floor_num: u32,
    pub floor_den: u32,
    pub tolerance_percent: u32,
    pub window_count: u32,
    pub window_span_us: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RateShortfallsByRole {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rgb: Option<RateShortfallEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ir: Option<RateShortfallEvidence>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RateShortfallsByArm {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sequential: Option<RateShortfallsByRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concurrent: Option<RateShortfallsByRole>,
}

/// Format a USB BCD field (`bcdDevice` or `bcdUVC`) as `major.minor` when all
/// four nibbles are valid decimal digits (for example `0x0013` -> `"0.13"`,
/// `0x0150` -> `"1.50"`, `0x1002` -> `"10.02"`), falling back to `0xNNNN` for
/// non-BCD vendor values.
#[must_use]
pub fn format_usb_bcd(value: u16) -> String {
    let n3 = (value >> 12) & 0x0f;
    let n2 = (value >> 8) & 0x0f;
    let n1 = (value >> 4) & 0x0f;
    let n0 = value & 0x0f;
    if n3 <= 9 && n2 <= 9 && n1 <= 9 && n0 <= 9 {
        let major = n3 * 10 + n2;
        let minor = n1 * 10 + n0;
        format!("{major}.{minor:02}")
    } else {
        format!("0x{value:04x}")
    }
}

/// Share-safe summary of a Microsoft `MS_CAMERA_CONTROL_XU` extension unit
/// parsed passively from cached USB descriptors.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct SanitizedMsXu {
    pub unit_id: u8,
    pub face_auth: bool,
    pub metadata: bool,
    pub ir_torch: bool,
}

impl<'de> Deserialize<'de> for SanitizedMsXu {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            unit_id: u8,
            face_auth: bool,
            metadata: bool,
            ir_torch: bool,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.unit_id == 0 {
            return Err(serde::de::Error::custom("MS-XU unit_id must be non-zero"));
        }
        Ok(Self {
            unit_id: wire.unit_id,
            face_auth: wire.face_auth,
            metadata: wire.metadata,
            ir_torch: wire.ir_torch,
        })
    }
}

/// Share-safe UVC descriptor metadata parsed passively from cached USB
/// descriptors (never includes string descriptors, serials, or paths).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SanitizedUvcDescriptor {
    pub bcd_device: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bcd_uvc: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ms_xu: Option<SanitizedMsXu>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SanitizedCameraContext {
    pub vid: u16,
    pub pid: u16,
    pub role: CameraRoleLabel,
    pub interface_number: u8,
    pub driver: SafeLabel,
    pub backend: SafeLabel,
    pub speed_millimbps: u64,
    pub controller: SafeLabel,
    pub usb_bus: u16,
    pub usb_port_chain: Vec<u8>,
    pub lifecycle_generation: u64,
    pub serial_present: bool,
    pub descriptor_token: DigestToken,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification_token: Option<DigestToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uvc_descriptor: Option<SanitizedUvcDescriptor>,
    pub requested: ExactStreamContract,
    pub accepted: ExactStreamContract,
}

impl<'de> Deserialize<'de> for SanitizedCameraContext {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            vid: u16,
            pid: u16,
            role: CameraRoleLabel,
            interface_number: u8,
            driver: SafeLabel,
            backend: SafeLabel,
            speed_millimbps: u64,
            controller: SafeLabel,
            usb_bus: u16,
            usb_port_chain: Vec<u8>,
            lifecycle_generation: u64,
            serial_present: bool,
            descriptor_token: DigestToken,
            #[serde(default)]
            qualification_token: Option<DigestToken>,
            #[serde(default)]
            uvc_descriptor: Option<SanitizedUvcDescriptor>,
            requested: ExactStreamContract,
            accepted: ExactStreamContract,
        }
        let wire = Wire::deserialize(deserializer)?;
        if wire.speed_millimbps == 0
            || wire.usb_bus == 0
            || wire.usb_port_chain.is_empty()
            || wire.usb_port_chain.len() > MAX_USB_PORT_DEPTH
            || wire.usb_port_chain.contains(&0)
        {
            return Err(serde::de::Error::custom("invalid sanitized USB context"));
        }
        Ok(Self {
            vid: wire.vid,
            pid: wire.pid,
            role: wire.role,
            interface_number: wire.interface_number,
            driver: wire.driver,
            backend: wire.backend,
            speed_millimbps: wire.speed_millimbps,
            controller: wire.controller,
            usb_bus: wire.usb_bus,
            usb_port_chain: wire.usb_port_chain,
            lifecycle_generation: wire.lifecycle_generation,
            serial_present: wire.serial_present,
            descriptor_token: wire.descriptor_token,
            qualification_token: wire.qualification_token,
            uvc_descriptor: wire.uvc_descriptor,
            requested: wire.requested,
            accepted: wire.accepted,
        })
    }
}

macro_rules! diagnostic_enum {
    ($name:ident { $($variant:ident),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum $name { $($variant),+ }
    };
}

diagnostic_enum!(CaptureSchedule {
    Sequential,
    Concurrent
});
diagnostic_enum!(CaptureScheduleSource {
    EnvironmentOverride,
    StoredQualification,
    SequentialDefault,
    RuntimeHealth,
    NoIrPair,
});
diagnostic_enum!(QualificationState {
    QualifiedConcurrent,
    MeasuredSequential,
    UnqualifiedNoAuthority,
    UnqualifiedContextChanged,
    Inconclusive,
    Unreadable,
    NoIrPair,
});
diagnostic_enum!(QualificationReason {
    ConcurrentUnavailable,
    DeliveredRateShortfall,
    SignalLoss,
    InvalidProvenance,
    NoStoredAuthority,
    ContextChanged,
    IncompleteRounds,
    DimScene,
    ContractDrift,
    MissingProvenance,
    StoreUnreadable,
});
diagnostic_enum!(RuntimeViolationLabel {
    ConcurrentCaptureFailure,
    PairOpenFailure,
    PairArmFailure,
    PairRateEstablishmentFailure,
    StreamRecovery,
    MissingRuntimeContract,
    CameraGenerationChanged,
    StreamContractMismatch,
    DeliveredRateShortfall,
    ContinuityLoss,
    ActiveIrMissing,
    ConfirmedSignalLoss,
});
diagnostic_enum!(OperationClass {
    Authentication,
    Enrollment,
    Identification,
    CaptureQualification,
    CameraDiagnostics,
    SupportProbe,
    Status,
    Lifecycle,
});
diagnostic_enum!(CategoricalOutcome {
    Granted,
    Denied,
    Completed,
    Failed,
    Cancelled,
    Unavailable,
});
diagnostic_enum!(ProbeOutcome {
    Captured,
    FallbackCaptured,
    RgbOnlyCaptured,
    Unavailable,
    Failed,
});
diagnostic_enum!(ProbeRoleOutcome {
    Captured,
    Missing,
    Failed
});
diagnostic_enum!(SupportSection {
    Daemon,
    CameraContext,
    CaptureSchedule,
    RecentEvents,
    SupportProbe,
});
diagnostic_enum!(UnavailableReason {
    DaemonUnavailable,
    DaemonRestarted,
    NoCamera,
    NoIrPair,
    NotAuthorized,
    CollectionFailed,
});

/// Where the retained capture context in a snapshot came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureContextSource {
    /// Published by the active `SupportProbe` operation itself.
    LiveProbe,
    /// Retained in daemon memory from an earlier operation; current connection
    /// is unverified by this snapshot or failed probe.
    Retained,
    /// Forward-compatible fallback for newer daemons.
    #[serde(other)]
    Unknown,
}

/// Coarse relative age bucket for retained capture context.
///
/// Kept coarse so a passive report cannot act as a precise cross-account
/// activity clock when other accounts' events are withheld.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureContextAge {
    /// Published by the current probe operation.
    CurrentOperation,
    /// Published less than 1 minute ago.
    #[serde(rename = "under_1m")]
    Under1m,
    /// Published between 1 and 5 minutes ago.
    #[serde(rename = "minutes_1_to_5")]
    Minutes1To5,
    /// Published between 5 and 30 minutes ago (within event retention).
    #[serde(rename = "minutes_5_to_30")]
    Minutes5To30,
    /// Published more than 30 minutes ago (older than event retention).
    #[serde(rename = "over_30m")]
    Over30m,
    /// Forward-compatible fallback for newer daemons.
    #[serde(other)]
    Unknown,
}

impl CaptureContextAge {
    /// Classify an elapsed age in milliseconds into its coarse privacy-safe bucket.
    #[must_use]
    pub const fn from_age_ms(age_ms: u64) -> Self {
        if age_ms < 60_000 {
            Self::Under1m
        } else if age_ms < 5 * 60_000 {
            Self::Minutes1To5
        } else if age_ms <= MAX_HISTORY_MS {
            Self::Minutes5To30
        } else {
            Self::Over30m
        }
    }
}

/// Closed reason why a support probe could not acquire a camera operation lease.
///
/// Never names any lease owner or account.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeAcquisitionFailure {
    LeaseDeadlineExpired,
    StaleInventory,
    UnknownEndpoint,
    SplitPhysicalCamera,
    SplitActivationDisabled,
    SplitRequiresSequential,
    LeaseAuthorityUnavailable,
    InvalidEndpoint,
    Other,
    #[serde(other)]
    Unknown,
}

/// Which capture route actually completed during a support probe.
///
/// Absent when the probe did not complete a capture (failed or unavailable).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeCompletedRoute {
    Concurrent,
    Sequential,
    RgbOnly,
    #[serde(other)]
    Unknown,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CaptureStatus {
    pub schedule: CaptureSchedule,
    pub source: CaptureScheduleSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_context: Option<DigestToken>,
    pub qualification_state: QualificationState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification_reason: Option<QualificationReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualification_context: Option<DigestToken>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_degradation: Option<RuntimeViolationLabel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authoritative_rate_shortfalls: Option<RateShortfallsByArm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_attempt_rate_shortfalls: Option<RateShortfallsByArm>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_source: Option<CaptureContextSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_age: Option<CaptureContextAge>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ShareSafeEvent {
    pub sequence: u64,
    pub age_ms: u64,
    pub operation_id: OperationId,
    pub operation: OperationClass,
    pub kind: ShareSafeEventKind,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum ShareSafeEventKind {
    LifecycleChanged {
        role: CameraRoleLabel,
        generation: u64,
    },
    CaptureScheduleSelected {
        schedule: CaptureSchedule,
        source: CaptureScheduleSource,
    },
    QualificationChanged {
        state: QualificationState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<QualificationReason>,
    },
    CaptureFallback {
        reason: RuntimeViolationLabel,
    },
    OperationFinished {
        outcome: CategoricalOutcome,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SupportUnavailable {
    pub section: SupportSection,
    pub reason: UnavailableReason,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SupportSnapshot {
    pub support_schema: u32,
    pub daemon_uptime_ms: u64,
    pub retained_history_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queried_since_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_events: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_truncated_by_cap: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureStatus>,
    pub cameras: Vec<SanitizedCameraContext>,
    pub events: Vec<ShareSafeEvent>,
    pub unavailable: Vec<SupportUnavailable>,
}

impl SupportSnapshot {
    #[must_use]
    pub fn bounded(
        daemon_uptime_ms: u64,
        retained_history_ms: u64,
        capture: Option<CaptureStatus>,
        mut cameras: Vec<SanitizedCameraContext>,
        mut events: Vec<ShareSafeEvent>,
        mut unavailable: Vec<SupportUnavailable>,
    ) -> Self {
        cameras.truncate(MAX_SANITIZED_CAMERAS);
        if events.len() > MAX_SHARE_SAFE_EVENTS {
            events.drain(..events.len() - MAX_SHARE_SAFE_EVENTS);
        }
        unavailable.truncate(MAX_UNAVAILABLE_SECTIONS);
        Self {
            support_schema: SUPPORT_SCHEMA_VERSION,
            daemon_uptime_ms,
            retained_history_ms: retained_history_ms.min(MAX_HISTORY_MS),
            queried_since_ms: None,
            max_events: None,
            events_truncated_by_cap: None,
            capture,
            cameras,
            events,
            unavailable,
        }
    }

    /// Attach the effective query window and visible-ring capacity truncation
    /// evidence produced by the daemon.
    #[must_use]
    pub fn with_query_metadata(self, queried_since_ms: u64, events_truncated_by_cap: bool) -> Self {
        self.with_query_metadata_opt(queried_since_ms, Some(events_truncated_by_cap))
    }

    /// Attach the effective query window and optional visible-ring capacity
    /// truncation evidence (`None` when bounded watermark overflow prevents
    /// proving a reader's history was untruncated).
    #[must_use]
    pub fn with_query_metadata_opt(
        mut self,
        queried_since_ms: u64,
        events_truncated_by_cap: Option<bool>,
    ) -> Self {
        self.queried_since_ms = Some(queried_since_ms.min(MAX_HISTORY_MS));
        self.max_events = u32::try_from(MAX_SHARE_SAFE_EVENTS).ok();
        self.events_truncated_by_cap = events_truncated_by_cap;
        self
    }

    #[must_use]
    pub const fn queried_since_ms(&self) -> Option<u64> {
        self.queried_since_ms
    }

    #[must_use]
    pub const fn max_events(&self) -> Option<u32> {
        self.max_events
    }

    #[must_use]
    pub const fn events_truncated_by_cap(&self) -> Option<bool> {
        self.events_truncated_by_cap
    }

    #[must_use]
    pub fn capture(&self) -> Option<&CaptureStatus> {
        self.capture.as_ref()
    }

    #[must_use]
    pub fn cameras(&self) -> &[SanitizedCameraContext] {
        &self.cameras
    }

    #[must_use]
    pub fn events(&self) -> &[ShareSafeEvent] {
        &self.events
    }

    #[must_use]
    pub fn unavailable(&self) -> &[SupportUnavailable] {
        &self.unavailable
    }
}

impl<'de> Deserialize<'de> for SupportSnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            support_schema: u32,
            daemon_uptime_ms: u64,
            retained_history_ms: u64,
            #[serde(default)]
            queried_since_ms: Option<u64>,
            #[serde(default)]
            max_events: Option<u32>,
            #[serde(default)]
            events_truncated_by_cap: Option<bool>,
            #[serde(default)]
            capture: Option<CaptureStatus>,
            #[serde(default)]
            cameras: Vec<SanitizedCameraContext>,
            #[serde(default)]
            events: Vec<ShareSafeEvent>,
            #[serde(default)]
            unavailable: Vec<SupportUnavailable>,
        }
        let wire = Wire::deserialize(deserializer)?;
        let max_events_bound = u32::try_from(MAX_SHARE_SAFE_EVENTS).unwrap_or(u32::MAX);
        if wire.support_schema != SUPPORT_SCHEMA_VERSION
            || wire.retained_history_ms > MAX_HISTORY_MS
            || wire
                .queried_since_ms
                .is_some_and(|window| window > MAX_HISTORY_MS)
            || wire
                .max_events
                .is_some_and(|cap| cap == 0 || cap > max_events_bound)
            || wire.cameras.len() > MAX_SANITIZED_CAMERAS
            || wire.events.len() > MAX_SHARE_SAFE_EVENTS
            || wire
                .events
                .iter()
                .any(|event| event.age_ms > MAX_HISTORY_MS)
            || wire.unavailable.len() > MAX_UNAVAILABLE_SECTIONS
        {
            return Err(serde::de::Error::custom(
                "support snapshot exceeds its contract",
            ));
        }
        Ok(Self {
            support_schema: wire.support_schema,
            daemon_uptime_ms: wire.daemon_uptime_ms,
            retained_history_ms: wire.retained_history_ms,
            queried_since_ms: wire.queried_since_ms,
            max_events: wire.max_events,
            events_truncated_by_cap: wire.events_truncated_by_cap,
            capture: wire.capture,
            cameras: wire.cameras,
            events: wire.events,
            unavailable: wire.unavailable,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SupportProbeResult {
    pub snapshot: SupportSnapshot,
    pub schedule: CaptureSchedule,
    pub source: CaptureScheduleSource,
    pub outcome: ProbeOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<RuntimeViolationLabel>,
    pub rgb: ProbeRoleOutcome,
    pub ir: ProbeRoleOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_route: Option<ProbeCompletedRoute>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acquisition_failure: Option<ProbeAcquisitionFailure>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roles_sampled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_produced: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TraceLimits {
    pub duration_ms: u64,
    pub max_events: u64,
    pub max_bytes: u64,
}

impl TraceLimits {
    #[must_use]
    pub const fn bounded(duration_ms: u64) -> Self {
        Self {
            duration_ms: if duration_ms == 0 {
                DEFAULT_TRACE_DURATION_MS
            } else if duration_ms > MAX_TRACE_DURATION_MS {
                MAX_TRACE_DURATION_MS
            } else {
                duration_ms
            },
            max_events: MAX_TRACE_EVENTS,
            max_bytes: MAX_TRACE_BYTES,
        }
    }

    fn valid(self) -> bool {
        self.duration_ms > 0
            && self.duration_ms <= MAX_TRACE_DURATION_MS
            && self.max_events > 0
            && self.max_events <= MAX_TRACE_EVENTS
            && self.max_bytes > 0
            && self.max_bytes <= MAX_TRACE_BYTES
    }
}

diagnostic_enum!(TraceWarning {
    PrivilegedDiagnosticOracle,
});
// Schema 4 adds `CaptureSetup` (attempt preparation from the completed
// enrollment load - or from overlapped loader spawn alongside camera lease
// acquisition and open on fixed/pinned encrypted paths - until the first
// capture route begins arming its streams: attempt enrollment resolution
// including any secondary-camera store loads, camera lease and open,
// post-open loader join when overlapped, schedule dispatch, per-attempt
// admission; reported once per request by that route whether or not arming
// then succeeds, absent when the request refused before any capture route
// began; `EnrollmentLoad` reports the pure worker-elapsed load/unseal time)
// and `Finalization` (from the release of the owned streaming sessions to the
// engine return: final matching, camera handle close, lease release; reported
// only when a route armed and released an owner, or completed a capture that
// opened and released its own sessions; absent otherwise).
//
// Schema 5 adds the phases of the grouped route's sequential batch, each
// reported when it ends, whether or not it succeeded: `SequentialRgbStart`
// (RGB session start on the open camera: stream setup, buffers, backlight
// write), `SequentialRgbSample` (one denoised RGB sample; the first of a
// session also starts the stream, waits out the auto-exposure warm-up and
// fills the delivered-rate window), `SequentialRgbRelease` (stream stop,
// buffer release, backlight restore; before IR starts), `SequentialIrStart`
// (buffers, metadata queue, emitter enable, stream start and warm-up,
// delivered-rate fill), `SequentialIrSample` (one IR burst and its gate
// frame) and `SequentialIrRelease` (stream stop, metadata close, buffer
// release, emitter restore); a release is reported for every started
// session except on unwinding. `GroupedEvaluation` covers a grouped route's
// evaluation of its collected samples (detection, liveness and PAD per
// sample, identity for the final admissible one), reported once per group
// whatever its result; on split sequential and grouped RGB-only routes the
// batch releases sessions before returning so it lies inside `Finalization`,
// whereas on the ordinary grouped sequential pair route (ADR-0027 amendment
// 2026-12-24) `SequentialIrRelease` is deferred past decision delivery and
// `Finalization` begins after that release. On the grouped sequential pair and grouped RGB-only routes
// an overlap worker runs each sample's RGB detection and ViT PAD score during
// the remaining capture phase (the call in flight when capture ends may finish
// just after it), reported there as `Detection` and `Liveness`; the evaluation
// still reports its own `Liveness` per sample (the gates and, on the pair
// route, IR PAD, without the ViT it was handed), and computes whatever the
// worker did not reach. No phase carries a score or a frame.
// Schema 8 adds `IrFaceRoiSettle` (bounded inter-burst ADR-0048 Face-AE ROI
// settle drain after a washout-triggered native-IR ROI write on concurrent
// pairs, reported whether the drain succeeds or fails) alongside the
// `IrFaceRoi` outcome event. Neither carries face coordinates, brightness, or
// biometric scores.
// Schema 9 adds `SpeculativeIdentityInference` (emitted at Vote-4 speculative
// worker completion rather than Vote-5 consumption time so the stage interval
// reflects actual worker execution) alongside the `SpeculativeIdentity`
// consumed/discarded outcome event. Neither carries scores or coordinates.
diagnostic_enum!(TraceStage {
    CameraOpen,
    StreamArm,
    RateEstablishment,
    RgbCapture,
    IrCapture,
    Detection,
    Liveness,
    IdentityInference,
    StreamOwnerRelease,
    Matching,
    EmitterRestore,
    EnrollmentLoad,
    IngressParse,
    QueueWait,
    EngineAuthenticate,
    CredentialUnseal,
    CaptureSetup,
    Finalization,
    SequentialRgbStart,
    SequentialRgbSample,
    SequentialRgbRelease,
    SequentialIrStart,
    SequentialIrSample,
    SequentialIrRelease,
    GroupedEvaluation,
    IrFaceRoiSettle,
    SpeculativeIdentityInference,
});
diagnostic_enum!(TraceRefusalReason {
    RgbPadPending,
    NoFace,
    Uncertain,
    SpoofNoIrFace,
    Spoof,
    BelowThreshold,
    SetupUnavailable,
    DeadlineExpired,
    RuntimeUnavailable,
    OtherDeny,
});
diagnostic_enum!(TraceMetric {
    DeliveredFramesPerSecond,
    MinimumFramesPerSecond,
    CaptureSkewMilliseconds,
    RgbBrightness,
    RgbSpecularFraction,
    RgbMoireScore,
    IrBrightness,
    IrAmbientShare,
    IrCenterEdgeRatio,
    IrEyeGlint,
    IrSaturatedFraction,
    FaceFraction,
    HeadYawAsymmetry,
    HeadPitchFraction,
    LivenessScore,
    MatchCosine,
    FusionProbability,
});
diagnostic_enum!(TraceVerdict {
    Live,
    Spoof,
    Uncertain,
    Match,
    NoMatch,
});
diagnostic_enum!(EmitterTraceOutcome {
    Applied,
    AlreadyActive,
    Refused,
    Restored,
    RestoreFailed,
    Unavailable,
});
// Share-safe outcome of one washout-triggered native-IR UVC 1.50 Face-AE ROI
// attempt (ADR-0048 §8, schema 8). Never carries face coordinates or scores.
diagnostic_enum!(IrFaceRoiTraceOutcome {
    Applied,
    Disabled,
    Unsupported,
    Rejected,
    Contended,
    CircuitBroken,
});
// Share-safe disposition of an overlapped Vote-4 speculative identity result
// at Vote-5 decision time (schema 9). Never carries embeddings, boxes, or scores.
diagnostic_enum!(SpeculativeIdentityOutcome {
    Consumed,
    Discarded,
});
// Schema 6 adds `RateEvidence`, one record per stream after a pair's
// rate establishment: whether the stream paid its full delivered-rate
// window or was admitted on the continuity probe, why, how many deltas it
// collected, and when its own window collection began and ended relative
// to the pair fill (ADR-0021). No record carries a score or a frame.
/// How one stream's delivered-rate window was established for a capture
/// session (ADR-0021). A completion is a full window that met its floor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RateEvidenceDecision {
    /// No completion to reuse, so the session paid the full window: its
    /// first session for this node and role in the process, a changed
    /// node, or an earlier invalidating event.
    FullWindow,
    /// A completion is recorded but older than the 24-hour bound.
    StaleFullWindow,
    /// Reuse is switched off by `IRLUME_RATE_AMORTIZATION=0`.
    DisabledFullWindow,
    /// A completion admitted the session on its own continuity probe.
    ProbeAdmitted,
    /// The probe missed: the completion was revoked and the session paid
    /// the full window.
    ProbeMissed,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
pub struct TraceMeasurement {
    pub metric: TraceMetric,
    pub value: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threshold: Option<f64>,
}

impl TraceMeasurement {
    /// Construct one finite diagnostic measurement.
    ///
    /// # Errors
    ///
    /// Returns an error when the value or optional threshold is not finite.
    pub fn new(
        metric: TraceMetric,
        value: f64,
        threshold: Option<f64>,
    ) -> Result<Self, InvalidDiagnosticValue> {
        if !value.is_finite() || threshold.is_some_and(|value| !value.is_finite()) {
            return Err(InvalidDiagnosticValue);
        }
        Ok(Self {
            metric,
            value,
            threshold,
        })
    }
}

impl<'de> Deserialize<'de> for TraceMeasurement {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Wire {
            metric: TraceMetric,
            value: f64,
            #[serde(default)]
            threshold: Option<f64>,
        }
        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.metric, wire.value, wire.threshold)
            .map_err(|_| serde::de::Error::custom("trace measurements must be finite"))
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TraceEventKind {
    TraceStarted {
        limits: TraceLimits,
        warning: TraceWarning,
    },
    Shared {
        transition: ShareSafeEventKind,
    },
    StreamContract {
        role: CameraRoleLabel,
        requested: ExactStreamContract,
        accepted: ExactStreamContract,
    },
    StreamEvidence {
        role: CameraRoleLabel,
        delivered: ExactFraction,
        minimum: ExactFraction,
        dropped_frames: u64,
        continuity_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        active_ir: Option<bool>,
    },
    Emitter {
        outcome: EmitterTraceOutcome,
    },
    /// Native-IR UVC 1.50 Face-AE ROI attempt outcome (ADR-0048 §8, schema 8).
    ///
    /// Emitted for each `apply_face_roi` attempt and for a post-proactive
    /// `SettleExisting` settle drain (which emits a reactive `Applied` event
    /// carrying settle counts without issuing a second V4L2 write, so up to 3
    /// `Applied` events can appear across a 2-write attempt). Settle frame
    /// counts are populated together on every non-error
    /// `drain_pair_for_roi_settle` return for reactive `Applied` events
    /// (`proactive == false`, including drains bounded by the settle deadline
    /// or 28-frame ceiling) and omitted when the settle drain exits via error,
    /// cancellation, or unwind. Proactive Round-1 writes (`proactive == true`,
    /// ADR-0048 amendment 2026-12-25) skip settling by design and always omit
    /// settle frame counts.
    IrFaceRoi {
        outcome: IrFaceRoiTraceOutcome,
        #[serde(default, skip_serializing_if = "is_false")]
        proactive: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settle_ir_frames: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settle_lit_frames: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        settle_rgb_frames: Option<u32>,
    },
    StageTiming {
        stage: TraceStage,
        elapsed_us: u64,
    },
    /// Whether an overlapped Vote-4 speculative identity computation was
    /// consumed or discarded at Vote-5 decision time (schema 9).
    SpeculativeIdentity {
        outcome: SpeculativeIdentityOutcome,
    },
    DetectorCount {
        role: CameraRoleLabel,
        count: u32,
    },
    /// How one stream's delivered-rate window was established (schema 6;
    /// `parked_startup_buffers` added in schema 7).
    RateEvidence {
        role: CameraRoleLabel,
        decision: RateEvidenceDecision,
        /// Deltas held by the window that established the session: 5
        /// through 15 after `ProbeAdmitted`, the full width otherwise.
        deltas: u32,
        /// Deltas the missed probe had collected, from 0 through 15.
        /// Present only for `ProbeMissed`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        probe_deltas: Option<u32>,
        /// Microseconds from the start of the pair fill to the start of
        /// this stream's own window collection.
        offset_us: u64,
        /// Microseconds this stream's own window collection took.
        elapsed_us: u64,
        /// Faulty startup buffers parked and set aside on this stream during
        /// the paired preparation pass before a fresh rate window succeeded
        /// (schema 7). Omitted when zero.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        parked_startup_buffers: Option<u32>,
    },
    Decision {
        verdict: TraceVerdict,
        measurements: Vec<TraceMeasurement>,
    },
    AuthenticationRefusal {
        reason: TraceRefusalReason,
    },
    EventsDropped {
        count: u64,
    },
    Finished {
        outcome: CategoricalOutcome,
    },
}

impl TraceEventKind {
    /// Whether this closed event vocabulary is available in the selected
    /// schema. Legacy subscribers omit newer events before queue accounting:
    /// an older parser rejects an unknown enum variant at deserialization,
    /// so a stage or event a tier did not define must never reach it.
    #[must_use]
    pub const fn supports_schema(&self, schema: u32) -> bool {
        macro_rules! end_to_end_timing_stage {
            () => {
                TraceStage::EnrollmentLoad
                    | TraceStage::IngressParse
                    | TraceStage::QueueWait
                    | TraceStage::EngineAuthenticate
                    | TraceStage::CredentialUnseal
            };
        }
        macro_rules! setup_and_finalization_stage {
            () => {
                TraceStage::CaptureSetup | TraceStage::Finalization
            };
        }
        macro_rules! sequential_capture_stage {
            () => {
                TraceStage::SequentialRgbStart
                    | TraceStage::SequentialRgbSample
                    | TraceStage::SequentialRgbRelease
                    | TraceStage::SequentialIrStart
                    | TraceStage::SequentialIrSample
                    | TraceStage::SequentialIrRelease
                    | TraceStage::GroupedEvaluation
            };
        }
        if let Self::RateEvidence {
            parked_startup_buffers,
            ..
        } = self
        {
            // Schema 6 defines per-stream rate evidence without parked
            // startup counts; schema 7+ adds `parked_startup_buffers`.
            return match schema {
                V6_TRACE_SCHEMA_VERSION => parked_startup_buffers.is_none(),
                V7_TRACE_SCHEMA_VERSION
                | V8_TRACE_SCHEMA_VERSION
                | CURRENT_TRACE_SCHEMA_VERSION => true,
                _ => false,
            };
        }
        if matches!(
            self,
            Self::IrFaceRoi { .. }
                | Self::StageTiming {
                    stage: TraceStage::IrFaceRoiSettle,
                    ..
                }
        ) {
            return matches!(
                schema,
                V8_TRACE_SCHEMA_VERSION | CURRENT_TRACE_SCHEMA_VERSION
            );
        }
        if let Self::StreamContract {
            requested,
            accepted,
            ..
        } = self
        {
            if !requested.fourcc.is_graphic_only() || !accepted.fourcc.is_graphic_only() {
                // Legacy trace clients (schemas 1..=8, <= v0.21.0) reject space-padded
                // V4L2 FourCC codes such as `Y8  ` or `Y16 `; restrict them to schema 9+.
                return schema == CURRENT_TRACE_SCHEMA_VERSION;
            }
        }
        if matches!(
            self,
            Self::SpeculativeIdentity { .. }
                | Self::StageTiming {
                    stage: TraceStage::SpeculativeIdentityInference,
                    ..
                }
        ) {
            return schema == CURRENT_TRACE_SCHEMA_VERSION;
        }
        match schema {
            LEGACY_TRACE_SCHEMA_VERSION => !matches!(
                self,
                Self::AuthenticationRefusal { .. }
                    | Self::StageTiming {
                        stage: TraceStage::IdentityInference
                            | TraceStage::StreamOwnerRelease
                            | end_to_end_timing_stage!()
                            | setup_and_finalization_stage!()
                            | sequential_capture_stage!(),
                        ..
                    }
            ),
            V2_TRACE_SCHEMA_VERSION => !matches!(
                self,
                Self::StageTiming {
                    stage: end_to_end_timing_stage!()
                        | setup_and_finalization_stage!()
                        | sequential_capture_stage!(),
                    ..
                }
            ),
            V3_TRACE_SCHEMA_VERSION => !matches!(
                self,
                Self::StageTiming {
                    stage: setup_and_finalization_stage!() | sequential_capture_stage!(),
                    ..
                }
            ),
            V4_TRACE_SCHEMA_VERSION => !matches!(
                self,
                Self::StageTiming {
                    stage: sequential_capture_stage!(),
                    ..
                }
            ),
            V5_TRACE_SCHEMA_VERSION
            | V6_TRACE_SCHEMA_VERSION
            | V7_TRACE_SCHEMA_VERSION
            | V8_TRACE_SCHEMA_VERSION
            | CURRENT_TRACE_SCHEMA_VERSION => true,
            _ => false,
        }
    }

    /// Project this event into the vocabulary of `schema`, stripping newer
    /// optional fields when an older tier supports the event variant itself.
    #[must_use]
    pub fn for_schema(self, schema: u32) -> Option<Self> {
        if schema == V6_TRACE_SCHEMA_VERSION {
            if let Self::RateEvidence {
                role,
                decision,
                deltas,
                probe_deltas,
                offset_us,
                elapsed_us,
                parked_startup_buffers: _,
            } = self
            {
                return Some(Self::RateEvidence {
                    role,
                    decision,
                    deltas,
                    probe_deltas,
                    offset_us,
                    elapsed_us,
                    parked_startup_buffers: None,
                });
            }
        }
        self.supports_schema(schema).then_some(self)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TraceRecord {
    pub trace_schema: u32,
    pub sequence: u64,
    pub monotonic_us: u64,
    pub utc_unix_ms: u64,
    pub operation_id: OperationId,
    pub operation: OperationClass,
    pub event: TraceEventKind,
    pub terminal: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct ParsedTrace {
    records: Vec<TraceRecord>,
}

/// Incremental validator for a live trace stream. A caller may persist each
/// line only after [`Self::push_line`] accepts it, then publish only after
/// [`Self::finish`] confirms one final terminal record.
pub struct TraceValidator {
    limits: TraceLimits,
    total_bytes: u64,
    records: u64,
    terminal_seen: bool,
    trace_schema: Option<u32>,
}

impl TraceValidator {
    /// Start validating against daemon-applied bounds.
    ///
    /// # Errors
    ///
    /// Refuses limits outside the public trace contract.
    pub fn new(limits: TraceLimits) -> Result<Self, TraceParseError> {
        if !limits.valid() {
            return Err(TraceParseError::Limit);
        }
        Ok(Self {
            limits,
            total_bytes: 0,
            records: 0,
            terminal_seen: false,
            trace_schema: None,
        })
    }

    /// Validate and return one complete JSONL record.
    ///
    /// # Errors
    ///
    /// Refuses byte/record limits, malformed schema, sequence gaps, invalid
    /// event bounds, or any record after the terminal.
    pub fn push_line(&mut self, line: &[u8]) -> Result<TraceRecord, TraceParseError> {
        let line_bytes = u64::try_from(line.len()).map_err(|_| TraceParseError::Limit)?;
        self.total_bytes = self
            .total_bytes
            .checked_add(line_bytes)
            .ok_or(TraceParseError::Limit)?;
        if self.total_bytes > self.limits.max_bytes
            || line.len() > MAX_TRACE_LINE_BYTES
            || self.records >= self.limits.max_events
        {
            return Err(TraceParseError::Limit);
        }
        if self.terminal_seen {
            return Err(TraceParseError::Terminal);
        }
        let record: TraceRecord = serde_json::from_slice(line).map_err(TraceParseError::Json)?;
        if !record.event.supports_schema(record.trace_schema)
            || self
                .trace_schema
                .is_some_and(|schema| schema != record.trace_schema)
        {
            return Err(TraceParseError::Schema);
        }
        if record.sequence != self.records {
            return Err(TraceParseError::Sequence);
        }
        validate_trace_event(&record.event)?;
        let is_start = matches!(record.event, TraceEventKind::TraceStarted { .. });
        let is_finished = matches!(record.event, TraceEventKind::Finished { .. });
        // Sequence 0 must be a unique non-terminal TraceStarted; later records
        // must never repeat TraceStarted. Terminal flag and Finished event
        // must agree in both directions.
        if self.records == 0 {
            if !is_start {
                return Err(TraceParseError::InvalidEvent);
            }
        } else if is_start {
            return Err(TraceParseError::InvalidEvent);
        }
        if record.terminal != is_finished {
            return Err(TraceParseError::Terminal);
        }
        self.trace_schema = Some(record.trace_schema);
        self.terminal_seen = record.terminal;
        self.records = self.records.saturating_add(1);
        Ok(record)
    }

    /// Confirm the stream ended after a leading start record and exactly one
    /// final terminal record.
    ///
    /// # Errors
    ///
    /// Refuses an empty, start-only, end-only, or truncated stream.
    pub fn finish(self) -> Result<(), TraceParseError> {
        if self.records < 2 || !self.terminal_seen {
            return Err(TraceParseError::Terminal);
        }
        Ok(())
    }
}

impl ParsedTrace {
    #[must_use]
    pub fn records(&self) -> &[TraceRecord] {
        &self.records
    }
}

#[derive(Debug)]
pub enum TraceParseError {
    Io(std::io::Error),
    Json(serde_json::Error),
    Limit,
    Schema,
    Sequence,
    Terminal,
    InvalidEvent,
}

impl fmt::Display for TraceParseError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "trace read failed: {error}"),
            Self::Json(error) => write!(formatter, "invalid trace JSON: {error}"),
            Self::Limit => formatter.write_str("trace exceeds its bounded limits"),
            Self::Schema => formatter.write_str("unsupported trace schema"),
            Self::Sequence => formatter.write_str("trace sequence is not contiguous"),
            Self::Terminal => formatter.write_str("trace needs exactly one final terminal record"),
            Self::InvalidEvent => formatter.write_str("trace event violates its contract"),
        }
    }
}

impl std::error::Error for TraceParseError {}

/// Parse and validate one complete bounded JSONL trace.
///
/// # Errors
///
/// Rejects I/O/JSON errors, oversized input, schema or sequence drift, invalid
/// event bounds, and missing/duplicate/non-final terminal records.
pub fn parse_trace<R: std::io::BufRead>(
    mut reader: R,
    limits: TraceLimits,
) -> Result<ParsedTrace, TraceParseError> {
    let mut validator = TraceValidator::new(limits)?;
    let mut records = Vec::new();
    let mut line = Vec::new();
    loop {
        line.clear();
        // Bound allocation before reading, not only when validating the line.
        // One extra byte distinguishes an exhausted budget from a clean EOF.
        let read_limit = u64::try_from(MAX_TRACE_LINE_BYTES)
            .unwrap_or(u64::MAX)
            .min(limits.max_bytes.saturating_sub(validator.total_bytes))
            .saturating_add(1);
        let read = std::io::Read::take(&mut reader, read_limit)
            .read_until(b'\n', &mut line)
            .map_err(TraceParseError::Io)?;
        if read == 0 {
            break;
        }
        records.push(validator.push_line(&line)?);
    }
    validator.finish()?;
    Ok(ParsedTrace { records })
}

fn validate_trace_event(event: &TraceEventKind) -> Result<(), TraceParseError> {
    match event {
        TraceEventKind::TraceStarted { limits, .. } if !limits.valid() => {
            Err(TraceParseError::Limit)
        }
        TraceEventKind::Decision { measurements, .. }
            if measurements.len() > MAX_TRACE_MEASUREMENTS =>
        {
            Err(TraceParseError::InvalidEvent)
        }
        TraceEventKind::EventsDropped { count: 0 } => Err(TraceParseError::InvalidEvent),
        TraceEventKind::RateEvidence {
            decision,
            deltas,
            probe_deltas,
            parked_startup_buffers,
            ..
        } => {
            use RateEvidenceDecision::{
                DisabledFullWindow, FullWindow, ProbeAdmitted, ProbeMissed, StaleFullWindow,
            };
            if !parked_startup_buffers
                .is_none_or(|count| (1..=MAX_PARKED_STARTUP_BUFFERS).contains(&count))
            {
                return Err(TraceParseError::InvalidEvent);
            }
            match (*decision, *deltas, *probe_deltas) {
                (ProbeAdmitted, 5..=15, None)
                | (ProbeMissed, 30, Some(0..=15))
                | (FullWindow | StaleFullWindow | DisabledFullWindow, 30, None) => Ok(()),
                _ => Err(TraceParseError::InvalidEvent),
            }
        }
        TraceEventKind::IrFaceRoi {
            outcome,
            proactive,
            settle_ir_frames,
            settle_lit_frames,
            settle_rgb_frames,
        } => match (
            *outcome,
            *proactive,
            *settle_ir_frames,
            *settle_lit_frames,
            *settle_rgb_frames,
        ) {
            (_, _, None, None, None) => Ok(()),
            (IrFaceRoiTraceOutcome::Applied, false, Some(ir), Some(lit), Some(rgb))
                if ir <= MAX_ROI_SETTLE_IR_FRAMES
                    && lit <= ir
                    && rgb <= MAX_ROI_SETTLE_RGB_FRAMES =>
            {
                Ok(())
            }
            _ => Err(TraceParseError::InvalidEvent),
        },
        _ => Ok(()),
    }
}

/// A non-blocking recipient for already-sanitized production decisions.
pub trait DiagnosticSink: Send + Sync {
    /// Only an opted-in verification connection consumes live advice.
    fn wants_verification_guidance(&self) -> bool {
        false
    }

    /// Whether the opted-in verification connection requested multi-hint
    /// detailed coaching rather than legacy coarse guidance.
    fn wants_extended_verification_guidance(&self) -> bool {
        false
    }

    /// Request-local feedback only, never a trace or support event. A hint and
    /// deadline show that advisory transition until then; `None` retires it.
    fn verification_guidance(&self, _state: Option<(crate::AuthGuidance, std::time::Instant)>) {}

    /// Whether the opted-in authentication connection requested nonterminal
    /// display brightness boost advisories during dark RGB retries.
    fn wants_brightness_boost(&self) -> bool {
        false
    }

    /// Request-local advisory display brightness boost state (`true` to request
    /// boost, `false` to clear). Never written to trace or support snapshots.
    fn brightness_boost(&self, _active: bool) {}

    fn emit_share_safe(&self, _kind: ShareSafeEventKind) {}

    fn emit_trace(&self, _kind: TraceEventKind) {}

    fn publish_support_context(
        &self,
        _capture: CaptureStatus,
        _cameras: Vec<SanitizedCameraContext>,
    ) {
    }
}

impl DiagnosticSink for () {}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDiagnosticValue;

impl fmt::Display for InvalidDiagnosticValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("invalid bounded diagnostic value")
    }
}

impl std::error::Error for InvalidDiagnosticValue {}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 0x0f)]));
    }
    result
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    // Uppercase would create multiple wire spellings for one token.
    if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        return None;
    }
    let mut result = [0_u8; N];
    for (index, &[high, low]) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        result[index] = (hex_nibble(high)? << 4) | hex_nibble(low)?;
    }
    Some(result)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response};
    use serde_json::Value;
    use std::collections::BTreeSet;

    fn stream(fourcc: &[u8; 4]) -> ExactStreamContract {
        ExactStreamContract {
            width: 640,
            height: 480,
            fourcc: FourCc::new(*fourcc).unwrap(),
            interval: ExactFraction::new(1, 30).unwrap(),
        }
    }

    fn camera(role: CameraRoleLabel) -> SanitizedCameraContext {
        SanitizedCameraContext {
            vid: 0x046d,
            pid: 0x085e,
            role,
            interface_number: 2,
            driver: SafeLabel::new("uvcvideo").unwrap(),
            backend: SafeLabel::new("uvc_v4l2").unwrap(),
            speed_millimbps: 5_000_000,
            controller: SafeLabel::new("0000:00:14.0").unwrap(),
            usb_bus: 3,
            usb_port_chain: vec![4, 2],
            lifecycle_generation: 7,
            serial_present: true,
            descriptor_token: DigestToken::from_bytes([0x12; 8]),
            qualification_token: Some(DigestToken::from_bytes([0x34; 8])),
            uvc_descriptor: None,
            requested: stream(b"MJPG"),
            accepted: stream(b"MJPG"),
        }
    }

    #[test]
    fn sha256_digest_projection_is_canonical_and_bounded() {
        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            DigestToken::from_sha256_hex(digest),
            Ok(DigestToken::from_bytes([
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
            ]))
        );
        assert!(DigestToken::from_sha256_hex(&digest.to_uppercase()).is_err());
        assert!(DigestToken::from_sha256_hex(&digest[..63]).is_err());
    }

    #[test]
    fn fourcc_accepts_space_padded_v4l2_formats_and_rejects_blank_or_control_bytes() {
        for valid in [*b"Y8  ", *b"Y10 ", *b"Y12 ", *b"Y16 ", *b"GREY", *b"YUYV"] {
            let parsed = FourCc::new(valid).expect("valid V4L2 FourCC");
            assert_eq!(parsed.as_bytes(), &valid);
            let encoded = serde_json::to_string(&parsed).expect("serialize FourCC");
            let decoded: FourCc = serde_json::from_str(&encoded).expect("deserialize FourCC");
            assert_eq!(decoded, parsed);
        }

        for invalid in [
            *b"    ",
            *b"\0Y8 ",
            *b"Y8\t ",
            *b"Y8\n ",
            *b"Y8\x1f ",
            *b"Y8\x7f ",
            [0x80, b'Y', b'8', b' '],
        ] {
            assert_eq!(FourCc::new(invalid), Err(InvalidDiagnosticValue));
        }
        assert!(serde_json::from_str::<FourCc>(r#""    ""#).is_err());
        assert!(serde_json::from_str::<FourCc>(r#""Y8\t ""#).is_err());
        assert!(serde_json::from_str::<FourCc>(r#""Y8""#).is_err());
    }

    fn capture_status() -> CaptureStatus {
        CaptureStatus {
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            runtime_context: Some(DigestToken::from_bytes([0x56; 8])),
            qualification_state: QualificationState::MeasuredSequential,
            qualification_reason: Some(QualificationReason::DeliveredRateShortfall),
            qualification_context: Some(DigestToken::from_bytes([0x78; 8])),
            runtime_degradation: Some(RuntimeViolationLabel::DeliveredRateShortfall),
            authoritative_rate_shortfalls: None,
            latest_attempt_rate_shortfalls: None,
            context_source: Some(CaptureContextSource::Retained),
            context_age: Some(CaptureContextAge::Under1m),
        }
    }

    #[test]
    fn rate_shortfall_contract_serializes_exact_fixed_slots() {
        let shortfalls = RateShortfallsByArm {
            sequential: Some(RateShortfallsByRole::default()),
            concurrent: Some(RateShortfallsByRole {
                rgb: Some(RateShortfallEvidence {
                    role: CameraRoleLabel::Rgb,
                    failure_count: 4,
                    delivered_num: 10,
                    delivered_den: 1,
                    floor_num: 15,
                    floor_den: 1,
                    tolerance_percent: 98,
                    window_count: 30,
                    window_span_us: 3_000_000,
                }),
                ir: Some(RateShortfallEvidence {
                    role: CameraRoleLabel::Ir,
                    failure_count: 1,
                    delivered_num: 29_761,
                    delivered_den: 1_000,
                    floor_num: 30,
                    floor_den: 1,
                    tolerance_percent: 98,
                    window_count: 30,
                    window_span_us: 1_008_030,
                }),
            }),
        };

        assert_eq!(
            serde_json::to_value(&shortfalls).unwrap(),
            serde_json::json!({
                "sequential": {},
                "concurrent": {
                    "rgb": {
                        "role": "rgb",
                        "failure_count": 4,
                        "delivered_num": 10,
                        "delivered_den": 1,
                        "floor_num": 15,
                        "floor_den": 1,
                        "tolerance_percent": 98,
                        "window_count": 30,
                        "window_span_us": 3_000_000
                    },
                    "ir": {
                        "role": "ir",
                        "failure_count": 1,
                        "delivered_num": 29_761,
                        "delivered_den": 1_000,
                        "floor_num": 30,
                        "floor_den": 1,
                        "tolerance_percent": 98,
                        "window_count": 30,
                        "window_span_us": 1_008_030
                    }
                }
            })
        );
        assert_eq!(
            serde_json::from_value::<RateShortfallsByArm>(
                serde_json::to_value(&shortfalls).unwrap()
            )
            .unwrap(),
            shortfalls
        );
        assert_eq!(
            serde_json::to_value(RateShortfallsByArm::default()).unwrap(),
            serde_json::json!({})
        );
    }

    #[test]
    fn old_capture_status_defaults_rate_shortfall_sections_to_absent() {
        let old = r#"{"schedule":"sequential","source":"stored_qualification","qualification_state":"measured_sequential"}"#;
        let status: CaptureStatus = serde_json::from_str(old).unwrap();
        assert_eq!(status.authoritative_rate_shortfalls, None);
        assert_eq!(status.latest_attempt_rate_shortfalls, None);
    }

    fn event(sequence: u64) -> ShareSafeEvent {
        ShareSafeEvent {
            sequence,
            age_ms: 25,
            operation_id: OperationId::from_bytes([sequence as u8; 16]),
            operation: OperationClass::Authentication,
            kind: ShareSafeEventKind::CaptureFallback {
                reason: RuntimeViolationLabel::DeliveredRateShortfall,
            },
        }
    }

    fn snapshot() -> SupportSnapshot {
        SupportSnapshot {
            support_schema: SUPPORT_SCHEMA_VERSION,
            daemon_uptime_ms: 42_000,
            retained_history_ms: 30 * 60 * 1_000,
            queried_since_ms: Some(60_000),
            max_events: Some(MAX_SHARE_SAFE_EVENTS as u32),
            events_truncated_by_cap: Some(false),
            capture: Some(capture_status()),
            cameras: vec![camera(CameraRoleLabel::Rgb), camera(CameraRoleLabel::Ir)],
            events: vec![event(1)],
            unavailable: vec![SupportUnavailable {
                section: SupportSection::RecentEvents,
                reason: UnavailableReason::DaemonRestarted,
            }],
        }
    }

    fn collect_keys(value: &Value, keys: &mut BTreeSet<String>) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    keys.insert(key.clone());
                    collect_keys(value, keys);
                }
            }
            Value::Array(values) => {
                for value in values {
                    collect_keys(value, keys);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn share_safe_serialization_has_no_identity_or_biometric_fields() {
        let mut keys = BTreeSet::new();
        collect_keys(&serde_json::to_value(snapshot()).unwrap(), &mut keys);
        for forbidden in [
            "user",
            "username",
            "profile",
            "serial",
            "raw_serial",
            "device_path",
            "frame",
            "crop",
            "embedding",
            "landmark",
            "score",
            "threshold",
            "credential",
            "payload",
        ] {
            assert!(!keys.contains(forbidden), "forbidden field: {forbidden}");
        }
    }

    #[test]
    fn public_diagnostic_struct_fields_exclude_raw_or_identity_names() {
        let source = include_str!("diagnostics.rs");
        for line in source.lines().map(str::trim) {
            let Some(field) = line
                .strip_prefix("pub ")
                .and_then(|rest| rest.split(':').next())
            else {
                continue;
            };
            assert!(
                !matches!(
                    field,
                    "user"
                        | "username"
                        | "profile"
                        | "serial"
                        | "raw_serial"
                        | "device_path"
                        | "frame"
                        | "crop"
                        | "embedding"
                        | "landmark"
                        | "score"
                        | "credential"
                        | "payload"
                ),
                "forbidden public diagnostic field: {field}"
            );
        }
    }

    #[test]
    fn support_snapshot_round_trips_with_every_optional_section_populated() {
        let snapshot = snapshot();
        let bytes = serde_json::to_vec(&snapshot).unwrap();
        assert_eq!(
            serde_json::from_slice::<SupportSnapshot>(&bytes).unwrap(),
            snapshot
        );
    }

    #[test]
    fn deserialization_rejects_oversized_history_and_malformed_tokens() {
        let mut value = serde_json::to_value(snapshot()).unwrap();
        let valid_event = serde_json::to_value(event(1)).unwrap();
        value["events"] = Value::Array(
            (0..=MAX_SHARE_SAFE_EVENTS)
                .map(|_| valid_event.clone())
                .collect(),
        );
        assert!(serde_json::from_value::<SupportSnapshot>(value).is_err());

        assert!(serde_json::from_str::<DigestToken>(r#""0123456789abcdeZ""#).is_err());
        assert!(serde_json::from_str::<SafeLabel>(r#""/dev/video0""#).is_err());
    }

    #[test]
    fn bounded_construction_keeps_the_newest_history_and_caps_all_vectors() {
        let snapshot = SupportSnapshot::bounded(
            1,
            u64::MAX,
            None,
            (0..MAX_SANITIZED_CAMERAS + 1)
                .map(|_| camera(CameraRoleLabel::Rgb))
                .collect(),
            (0..MAX_SHARE_SAFE_EVENTS as u64 + 2).map(event).collect(),
            (0..MAX_UNAVAILABLE_SECTIONS + 1)
                .map(|_| SupportUnavailable {
                    section: SupportSection::RecentEvents,
                    reason: UnavailableReason::DaemonRestarted,
                })
                .collect(),
        );
        assert_eq!(snapshot.cameras.len(), MAX_SANITIZED_CAMERAS);
        assert_eq!(snapshot.events.len(), MAX_SHARE_SAFE_EVENTS);
        assert_eq!(snapshot.events.first().unwrap().sequence, 2);
        assert_eq!(snapshot.unavailable.len(), MAX_UNAVAILABLE_SECTIONS);
        assert_eq!(snapshot.retained_history_ms, MAX_HISTORY_MS);
    }

    #[test]
    fn future_optional_snapshot_sections_are_ignored_but_core_bounds_remain() {
        let mut value = serde_json::to_value(snapshot()).unwrap();
        value["future_optional_section"] = serde_json::json!({"state": "unknown"});
        assert!(serde_json::from_value::<SupportSnapshot>(value).is_ok());

        let mut invalid_camera = serde_json::to_value(camera(CameraRoleLabel::Rgb)).unwrap();
        invalid_camera["usb_port_chain"] = serde_json::json!([1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert!(serde_json::from_value::<SanitizedCameraContext>(invalid_camera).is_err());
        assert!(ExactFraction::new(0, 30).is_err());
        assert!(SafeLabel::new("a".repeat(MAX_SAFE_LABEL_BYTES + 1)).is_err());
    }

    #[test]
    fn support_requests_and_responses_round_trip_without_caller_correlation() {
        for request in [
            Request::SupportSnapshot { since_ms: 60_000 },
            Request::SupportProbe { since_ms: 60_000 },
        ] {
            let json = serde_json::to_string(&request).unwrap();
            assert!(!json.contains("operation_id"));
            assert!(serde_json::from_str::<Request>(&json).is_ok());
        }

        let probe = SupportProbeResult {
            snapshot: snapshot(),
            schedule: CaptureSchedule::Sequential,
            source: CaptureScheduleSource::StoredQualification,
            outcome: ProbeOutcome::FallbackCaptured,
            fallback_reason: Some(RuntimeViolationLabel::DeliveredRateShortfall),
            rgb: ProbeRoleOutcome::Captured,
            ir: ProbeRoleOutcome::Captured,
            completed_route: Some(ProbeCompletedRoute::Sequential),
            acquisition_failure: None,
            roles_sampled: Some(true),
            context_produced: Some(true),
        };
        for response in [
            Response::SupportSnapshot(Box::new(snapshot())),
            Response::SupportProbe(Box::new(probe)),
        ] {
            let json = serde_json::to_string(&response).unwrap();
            assert!(serde_json::from_str::<Response>(&json).is_ok());
        }
    }

    fn trace_record(sequence: u64, event: TraceEventKind, terminal: bool) -> TraceRecord {
        TraceRecord {
            trace_schema: TRACE_SCHEMA_VERSION,
            sequence,
            monotonic_us: sequence * 10,
            utc_unix_ms: 1_700_000_000_000 + sequence,
            operation_id: OperationId::from_bytes([0x42; 16]),
            operation: OperationClass::Authentication,
            event,
            terminal,
        }
    }

    fn trace_start_record(schema: u32, limits: TraceLimits) -> TraceRecord {
        let mut record = trace_record(
            0,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        );
        record.trace_schema = schema;
        record
    }

    fn started_validator(schema: u32, limits: TraceLimits) -> TraceValidator {
        let mut validator = TraceValidator::new(limits).unwrap();
        let start = trace_start_record(schema, limits);
        validator
            .push_line(&serde_json::to_vec(&start).unwrap())
            .unwrap();
        validator
    }

    fn trace_jsonl(records: &[TraceRecord]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        bytes
    }

    #[test]
    fn trace_subscription_preserves_explicit_schema_and_legacy_omission() {
        let legacy = serde_json::json!({"TraceSubscribe": {"duration_ms": 1000}});
        let request: Request = serde_json::from_value(legacy.clone()).unwrap();
        assert_eq!(serde_json::to_value(request).unwrap(), legacy);
        for schema in [1, 2, 99] {
            let wire = serde_json::json!({
                "TraceSubscribe": {"duration_ms": 1000, "trace_schema": schema}
            });
            let request: Request = serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), wire);
        }
    }

    #[test]
    fn trace_parser_accepts_both_wire_versions_but_never_mixes_them() {
        let limits = TraceLimits::bounded(1000);
        let mut records = vec![
            trace_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            trace_record(
                1,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        for schema in 1..=CURRENT_TRACE_SCHEMA_VERSION {
            for record in &mut records {
                record.trace_schema = schema;
            }
            assert!(
                parse_trace(std::io::Cursor::new(trace_jsonl(&records)), limits).is_ok(),
                "valid schema {schema} must remain readable"
            );
            records[1].trace_schema = if schema == 1 { 2 } else { 1 };
            assert!(matches!(
                parse_trace(std::io::Cursor::new(trace_jsonl(&records)), limits),
                Err(TraceParseError::Schema)
            ));
        }
        for schema in [0, CURRENT_TRACE_SCHEMA_VERSION + 1, u32::MAX] {
            for record in &mut records {
                record.trace_schema = schema;
            }
            assert!(matches!(
                parse_trace(std::io::Cursor::new(trace_jsonl(&records)), limits),
                Err(TraceParseError::Schema)
            ));
        }
    }

    #[test]
    fn trace_v2_closed_refusals_and_timings_are_not_valid_v1_records() {
        let limits = TraceLimits::bounded(1000);
        let mut events = vec![
            serde_json::json!({"event":"stage_timing", "stage":"identity_inference", "elapsed_us":12}),
            serde_json::json!({"event":"stage_timing", "stage":"stream_owner_release", "elapsed_us":13}),
        ];
        for reason in [
            "rgb_pad_pending",
            "no_face",
            "uncertain",
            "spoof_no_ir_face",
            "spoof",
            "below_threshold",
            "setup_unavailable",
            "deadline_expired",
            "runtime_unavailable",
            "other_deny",
        ] {
            events.push(serde_json::json!({"event":"authentication_refusal", "reason":reason}));
        }
        for event in events {
            let typed = serde_json::from_value::<TraceEventKind>(event.clone())
                .expect("schema 2 closed event vocabulary must deserialize");
            assert_eq!(serde_json::to_value(&typed).unwrap(), event);
            for schema in [1, 2] {
                let mut record = trace_record(1, typed.clone(), false);
                record.trace_schema = schema;
                let mut validator = started_validator(schema, limits);
                let result = validator.push_line(&serde_json::to_vec(&record).unwrap());
                assert_eq!(result.is_ok(), schema == 2, "{event} under schema {schema}");
                if schema == 1 {
                    assert!(matches!(result, Err(TraceParseError::Schema)));
                }
            }
        }
        for reason in [
            serde_json::json!("unrestricted prose"),
            serde_json::json!(5),
            serde_json::Value::Null,
        ] {
            assert!(serde_json::from_value::<TraceEventKind>(serde_json::json!({
                "event":"authentication_refusal", "reason":reason,
            }))
            .is_err());
        }
    }

    /// The schema-3 end-to-end timing stages are a closed vocabulary tier of
    /// their own: an older parser (schema 1 or 2 subscriber) fails
    /// deserialization on an unknown enum variant, so the daemon must never
    /// send one down those subscriptions, which is what `supports_schema`
    /// encodes and this test pins.
    #[test]
    fn trace_v3_timing_stages_are_not_valid_v1_or_v2_records() {
        let limits = TraceLimits::bounded(1000);
        for stage in [
            "enrollment_load",
            "ingress_parse",
            "queue_wait",
            "engine_authenticate",
            "credential_unseal",
        ] {
            let event = serde_json::json!({
                "event":"stage_timing", "stage":stage, "elapsed_us":12
            });
            let typed = serde_json::from_value::<TraceEventKind>(event.clone())
                .expect("schema 3 closed event vocabulary must deserialize");
            assert_eq!(serde_json::to_value(&typed).unwrap(), event);
            // Every pre-existing stage stays valid at every tier it already
            // was, and the new tier accepts all of them.
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            assert!(!typed.supports_schema(V2_TRACE_SCHEMA_VERSION), "{event}");
            assert!(
                !typed.supports_schema(LEGACY_TRACE_SCHEMA_VERSION),
                "{event}"
            );
            for schema in [1, 2] {
                let mut record = trace_record(0, typed.clone(), false);
                record.trace_schema = schema;
                let mut validator = TraceValidator::new(limits).unwrap();
                assert!(
                    matches!(
                        validator.push_line(&serde_json::to_vec(&record).unwrap()),
                        Err(TraceParseError::Schema)
                    ),
                    "{event} under schema {schema}"
                );
            }
        }
    }

    #[test]
    fn trace_v4_setup_and_finalization_stages_are_not_valid_below_v4() {
        let limits = TraceLimits::bounded(1000);
        for stage in ["capture_setup", "finalization"] {
            let event = serde_json::json!({
                "event":"stage_timing", "stage":stage, "elapsed_us":12
            });
            let typed = serde_json::from_value::<TraceEventKind>(event.clone())
                .expect("schema 4 closed event vocabulary must deserialize");
            assert_eq!(serde_json::to_value(&typed).unwrap(), event);
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            for schema in [
                V3_TRACE_SCHEMA_VERSION,
                V2_TRACE_SCHEMA_VERSION,
                LEGACY_TRACE_SCHEMA_VERSION,
            ] {
                assert!(!typed.supports_schema(schema), "{event} under {schema}");
                let mut record = trace_record(0, typed.clone(), false);
                record.trace_schema = schema;
                let mut validator = TraceValidator::new(limits).unwrap();
                assert!(
                    matches!(
                        validator.push_line(&serde_json::to_vec(&record).unwrap()),
                        Err(TraceParseError::Schema)
                    ),
                    "{event} under schema {schema}"
                );
            }
        }
        // Every earlier stage remains valid at the new tier.
        for stage in ["stream_arm", "stream_owner_release", "credential_unseal"] {
            let typed = serde_json::from_value::<TraceEventKind>(
                serde_json::json!({"event":"stage_timing", "stage":stage, "elapsed_us":1}),
            )
            .unwrap();
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            assert!(typed.supports_schema(V3_TRACE_SCHEMA_VERSION));
        }
    }

    /// Schema 5 adds the sequential capture phases and the grouped
    /// evaluation; every older tier's parser would fail on them, so no
    /// schema 1 to 4 record may carry one.
    #[test]
    fn trace_v5_sequential_capture_stages_are_not_valid_below_v5() {
        let limits = TraceLimits::bounded(1000);
        for stage in [
            "sequential_rgb_start",
            "sequential_rgb_sample",
            "sequential_rgb_release",
            "sequential_ir_start",
            "sequential_ir_sample",
            "sequential_ir_release",
            "grouped_evaluation",
        ] {
            let event = serde_json::json!({
                "event":"stage_timing", "stage":stage, "elapsed_us":12
            });
            let typed = serde_json::from_value::<TraceEventKind>(event.clone())
                .expect("schema 5 closed event vocabulary must deserialize");
            assert_eq!(serde_json::to_value(&typed).unwrap(), event);
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            let mut record = trace_record(1, typed.clone(), false);
            record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
            let mut validator = started_validator(CURRENT_TRACE_SCHEMA_VERSION, limits);
            assert!(validator
                .push_line(&serde_json::to_vec(&record).unwrap())
                .is_ok());
            for schema in [
                V4_TRACE_SCHEMA_VERSION,
                V3_TRACE_SCHEMA_VERSION,
                V2_TRACE_SCHEMA_VERSION,
                LEGACY_TRACE_SCHEMA_VERSION,
            ] {
                assert!(!typed.supports_schema(schema), "{event} under {schema}");
                record.trace_schema = schema;
                let mut validator = started_validator(schema, limits);
                assert!(
                    matches!(
                        validator.push_line(&serde_json::to_vec(&record).unwrap()),
                        Err(TraceParseError::Schema)
                    ),
                    "{event} under schema {schema}"
                );
            }
        }
        // Every earlier stage remains valid at the new tier and at schema 4.
        for stage in [
            "rgb_capture",
            "ir_capture",
            "stream_owner_release",
            "capture_setup",
            "finalization",
        ] {
            let typed = serde_json::from_value::<TraceEventKind>(
                serde_json::json!({"event":"stage_timing", "stage":stage, "elapsed_us":1}),
            )
            .unwrap();
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            assert!(typed.supports_schema(V4_TRACE_SCHEMA_VERSION));
        }
    }

    /// Schema 6 adds the per-stream rate evidence; every older tier's
    /// parser would fail on the unknown event, so no schema 1 to 5 record
    /// may carry one.
    #[test]
    fn trace_v6_rate_evidence_is_not_valid_below_v6() {
        let limits = TraceLimits::bounded(1000);
        let events = [
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"full_window",
                "deltas":30, "offset_us":95, "elapsed_us":8_390_000
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"ir", "decision":"stale_full_window",
                "deltas":30, "offset_us":333_000, "elapsed_us":2_010_000
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"disabled_full_window",
                "deltas":30, "offset_us":0, "elapsed_us":1_000
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"ir", "decision":"probe_admitted",
                "deltas":5, "offset_us":333_000, "elapsed_us":340_000
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"probe_missed",
                "deltas":30, "probe_deltas":15, "offset_us":0, "elapsed_us":8_390_000
            }),
        ];
        for event in events {
            let typed = serde_json::from_value::<TraceEventKind>(event.clone())
                .expect("schema 6 closed event vocabulary must deserialize");
            assert_eq!(serde_json::to_value(&typed).unwrap(), event);
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            let mut record = trace_record(1, typed.clone(), false);
            record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
            let mut validator = started_validator(CURRENT_TRACE_SCHEMA_VERSION, limits);
            assert!(validator
                .push_line(&serde_json::to_vec(&record).unwrap())
                .is_ok());
            for schema in [
                V5_TRACE_SCHEMA_VERSION,
                V4_TRACE_SCHEMA_VERSION,
                V3_TRACE_SCHEMA_VERSION,
                V2_TRACE_SCHEMA_VERSION,
                LEGACY_TRACE_SCHEMA_VERSION,
            ] {
                assert!(!typed.supports_schema(schema), "{event} under {schema}");
                record.trace_schema = schema;
                let mut validator = started_validator(schema, limits);
                assert!(
                    matches!(
                        validator.push_line(&serde_json::to_vec(&record).unwrap()),
                        Err(TraceParseError::Schema)
                    ),
                    "{event} under schema {schema}"
                );
            }
        }
        // The closed vocabulary refuses any other decision, role or prose.
        for event in [
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"admitted",
                "deltas":5, "offset_us":0, "elapsed_us":1
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"thermal", "decision":"probe_admitted",
                "deltas":5, "offset_us":0, "elapsed_us":1
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"fast enough",
                "deltas":5, "offset_us":0, "elapsed_us":1
            }),
            serde_json::json!({
                "event":"rate_evidence", "role":"rgb", "decision":"probe_admitted",
                "offset_us":0, "elapsed_us":1
            }),
        ] {
            assert!(
                serde_json::from_value::<TraceEventKind>(event.clone()).is_err(),
                "{event}"
            );
        }
        // Every earlier event remains valid at the new tier and at schema 5.
        for event in [
            serde_json::json!({"event":"stage_timing", "stage":"rate_establishment", "elapsed_us":1}),
            serde_json::json!({"event":"stage_timing", "stage":"sequential_ir_start", "elapsed_us":1}),
        ] {
            let typed = serde_json::from_value::<TraceEventKind>(event).unwrap();
            assert!(typed.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            assert!(typed.supports_schema(V5_TRACE_SCHEMA_VERSION));
        }
    }

    #[test]
    fn trace_v6_rate_evidence_enforces_decision_delta_counts() {
        use RateEvidenceDecision::{
            DisabledFullWindow, FullWindow, ProbeAdmitted, ProbeMissed, StaleFullWindow,
        };

        let validate = |decision, deltas, probe_deltas| {
            let event = TraceEventKind::RateEvidence {
                role: CameraRoleLabel::Rgb,
                decision,
                deltas,
                probe_deltas,
                offset_us: 0,
                elapsed_us: 1_000,
                parked_startup_buffers: None,
            };
            let mut record = trace_record(1, event, false);
            record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
            started_validator(CURRENT_TRACE_SCHEMA_VERSION, TraceLimits::bounded(1000))
                .push_line(&serde_json::to_vec(&record).unwrap())
        };
        for decision in [FullWindow, StaleFullWindow, DisabledFullWindow] {
            assert!(validate(decision, 30, None).is_ok(), "{decision:?}");
            for (deltas, probe_deltas) in [(30, Some(5)), (29, None), (31, None)] {
                assert!(
                    matches!(
                        validate(decision, deltas, probe_deltas),
                        Err(TraceParseError::InvalidEvent)
                    ),
                    "{decision:?}, {deltas}, {probe_deltas:?}"
                );
            }
        }
        for deltas in [5, 11, 15] {
            assert!(validate(ProbeAdmitted, deltas, None).is_ok());
        }
        for (decision, deltas, probe_deltas) in [
            (ProbeAdmitted, 4, None),
            (ProbeAdmitted, 16, None),
            (ProbeAdmitted, 5, Some(5)),
            (ProbeAdmitted, 5, Some(30)),
            (ProbeMissed, 29, Some(0)),
            (ProbeMissed, 31, Some(15)),
            (ProbeMissed, 30, None),
            (ProbeMissed, 30, Some(16)),
        ] {
            assert!(
                matches!(
                    validate(decision, deltas, probe_deltas),
                    Err(TraceParseError::InvalidEvent)
                ),
                "{decision:?}, {deltas}, {probe_deltas:?}"
            );
        }
        for probe_deltas in [0, 5, 15] {
            assert!(validate(ProbeMissed, 30, Some(probe_deltas)).is_ok());
        }
    }

    #[test]
    fn trace_schema_allows_finite_measurements_but_forbids_biometric_payloads() {
        let record = trace_record(
            0,
            TraceEventKind::Decision {
                verdict: TraceVerdict::Live,
                measurements: vec![TraceMeasurement::new(
                    TraceMetric::LivenessScore,
                    0.82,
                    Some(0.75),
                )
                .unwrap()],
            },
            false,
        );
        let value = serde_json::to_value(record).unwrap();
        assert_eq!(value["event"]["measurements"][0]["value"], 0.82);
        assert_eq!(value["event"]["measurements"][0]["threshold"], 0.75);
        let mut keys = BTreeSet::new();
        collect_keys(&value, &mut keys);
        for forbidden in [
            "user",
            "username",
            "profile",
            "serial",
            "device_path",
            "frame",
            "crop",
            "landmark",
            "embedding",
            "credential",
            "emitter_payload",
        ] {
            assert!(
                !keys.contains(forbidden),
                "forbidden trace key: {forbidden}"
            );
        }
        assert!(TraceMeasurement::new(TraceMetric::MatchCosine, f64::NAN, None).is_err());
    }

    #[test]
    fn trace_parser_accepts_one_contiguous_stream_with_one_final_terminal() {
        let limits = TraceLimits::bounded(60_000);
        let records = vec![
            trace_record(
                0,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            ),
            trace_record(
                1,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            ),
        ];
        let parsed = parse_trace(std::io::Cursor::new(trace_jsonl(&records)), limits).unwrap();
        assert_eq!(parsed.records(), records);
    }

    #[test]
    fn trace_parser_rejects_gaps_duplicate_terminal_and_oversize() {
        let limits = TraceLimits::bounded(60_000);
        let started = |sequence| {
            trace_record(
                sequence,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                false,
            )
        };
        let finished = |sequence| {
            trace_record(
                sequence,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                true,
            )
        };
        assert!(matches!(
            parse_trace(std::io::Cursor::new(trace_jsonl(&[finished(1)])), limits),
            Err(TraceParseError::Sequence)
        ));
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[started(0), finished(1), finished(2)])),
                limits
            ),
            Err(TraceParseError::Terminal)
        ));
        let oversized = vec![b'x'; MAX_TRACE_LINE_BYTES + 1];
        assert!(matches!(
            parse_trace(std::io::Cursor::new(oversized), limits),
            Err(TraceParseError::Limit)
        ));
    }

    #[test]
    fn trace_parser_requires_unique_leading_start_and_terminal_finish_agreement() {
        let limits = TraceLimits::bounded(60_000);
        let started = |sequence, terminal| {
            trace_record(
                sequence,
                TraceEventKind::TraceStarted {
                    limits,
                    warning: TraceWarning::PrivilegedDiagnosticOracle,
                },
                terminal,
            )
        };
        let finished = |sequence, terminal| {
            trace_record(
                sequence,
                TraceEventKind::Finished {
                    outcome: CategoricalOutcome::Completed,
                },
                terminal,
            )
        };
        let stage = |sequence| {
            trace_record(
                sequence,
                TraceEventKind::StageTiming {
                    stage: TraceStage::Detection,
                    elapsed_us: 100,
                },
                false,
            )
        };

        // End-only trace (single Finished at seq 0, terminal=true) must be rejected.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[finished(0, true)])),
                limits
            ),
            Err(TraceParseError::InvalidEvent)
        ));
        // Missing start (StageTiming at seq 0 followed by Finished at seq 1) must be rejected.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[stage(0), finished(1, true)])),
                limits
            ),
            Err(TraceParseError::InvalidEvent)
        ));
        // Start-only trace (no terminal Finished) must be rejected.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[started(0, false)])),
                limits
            ),
            Err(TraceParseError::Terminal)
        ));
        // Terminal TraceStarted must be rejected.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[started(0, true)])),
                limits
            ),
            Err(TraceParseError::Terminal)
        ));
        // Duplicate / late TraceStarted at seq 1 must be rejected.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[
                    started(0, false),
                    started(1, false),
                    finished(2, true),
                ])),
                limits
            ),
            Err(TraceParseError::InvalidEvent)
        ));
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[
                    started(0, false),
                    stage(1),
                    started(2, false),
                    finished(3, true),
                ])),
                limits
            ),
            Err(TraceParseError::InvalidEvent)
        ));
        // Non-terminal Finished event must be rejected even if followed by a terminal Finished.
        assert!(matches!(
            parse_trace(
                std::io::Cursor::new(trace_jsonl(&[
                    started(0, false),
                    finished(1, false),
                    finished(2, true),
                ])),
                limits
            ),
            Err(TraceParseError::Terminal)
        ));
        // Valid idle start + finish pair stays accepted across every supported schema.
        for schema in 1..=CURRENT_TRACE_SCHEMA_VERSION {
            let mut pair = vec![started(0, false), finished(1, true)];
            for rec in &mut pair {
                rec.trace_schema = schema;
            }
            let parsed = parse_trace(std::io::Cursor::new(trace_jsonl(&pair)), limits)
                .unwrap_or_else(|err| panic!("idle pair failed on schema {schema}: {err}"));
            assert_eq!(parsed.records().len(), 2);
        }
    }

    #[test]
    fn trace_parser_bounds_each_read_before_rejecting_an_oversized_line() {
        for terminated in [false, true] {
            let mut input = vec![b'x'; 2 * 1024 * 1024];
            if terminated {
                input.push(b'\n');
            }
            let mut reader = std::io::Cursor::new(input);
            assert!(matches!(
                parse_trace(&mut reader, TraceLimits::bounded(1000)),
                Err(TraceParseError::Limit)
            ));
            assert!(
                reader.position() <= MAX_TRACE_LINE_BYTES as u64 + 1,
                "oversized line consumed {} bytes before refusal",
                reader.position()
            );
        }
    }

    #[test]
    fn trace_parser_bounds_each_read_by_the_remaining_total_bytes() {
        let limits = TraceLimits::bounded(1000);
        let prefix = trace_jsonl(&[trace_record(
            0,
            TraceEventKind::TraceStarted {
                limits,
                warning: TraceWarning::PrivilegedDiagnosticOracle,
            },
            false,
        )]);
        for remaining in [0, 17] {
            let mut input = prefix.clone();
            input.extend(std::iter::repeat_n(b'x', 1024));
            let mut reader = std::io::Cursor::new(input);
            let limits = TraceLimits {
                max_bytes: prefix.len() as u64 + remaining,
                ..limits
            };
            assert!(matches!(
                parse_trace(&mut reader, limits),
                Err(TraceParseError::Limit)
            ));
            assert!(
                reader.position() <= limits.max_bytes + 1,
                "remaining budget {remaining} consumed {} bytes in total",
                reader.position()
            );
        }
    }

    #[test]
    fn trace_parser_accepts_exact_line_and_total_limits_with_or_without_final_newline() {
        let base_limits = TraceLimits::bounded(1000);
        let start = trace_start_record(CURRENT_TRACE_SCHEMA_VERSION, base_limits);
        let start_line = trace_jsonl(std::slice::from_ref(&start));
        let limits = TraceLimits {
            max_bytes: start_line.len() as u64 + MAX_TRACE_LINE_BYTES as u64,
            ..base_limits
        };
        let finished = trace_record(
            1,
            TraceEventKind::Finished {
                outcome: CategoricalOutcome::Completed,
            },
            true,
        );
        for terminated in [false, true] {
            let mut finished_line = serde_json::to_vec(&finished).unwrap();
            finished_line.resize(MAX_TRACE_LINE_BYTES, b' ');
            if terminated {
                *finished_line.last_mut().unwrap() = b'\n';
            }
            let mut input = start_line.clone();
            input.extend_from_slice(&finished_line);
            let parsed = parse_trace(std::io::Cursor::new(input), limits).unwrap();
            assert_eq!(parsed.records(), &[start.clone(), finished.clone()]);
        }
    }

    #[test]
    fn rate_evidence_schema_6_projection_and_schema_7_validation() {
        let parked = TraceEventKind::RateEvidence {
            role: CameraRoleLabel::Ir,
            decision: RateEvidenceDecision::FullWindow,
            deltas: 30,
            probe_deltas: None,
            offset_us: 412_000,
            elapsed_us: 1_000_000,
            parked_startup_buffers: Some(2),
        };
        assert!(parked.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
        assert!(parked.supports_schema(V7_TRACE_SCHEMA_VERSION));
        assert!(!parked.supports_schema(V6_TRACE_SCHEMA_VERSION));
        assert!(!parked.supports_schema(V5_TRACE_SCHEMA_VERSION));

        let projected = parked
            .clone()
            .for_schema(V6_TRACE_SCHEMA_VERSION)
            .expect("schema 6 must project RateEvidence without parked_startup_buffers");
        assert!(projected.supports_schema(V6_TRACE_SCHEMA_VERSION));
        assert!(matches!(
            projected,
            TraceEventKind::RateEvidence {
                parked_startup_buffers: None,
                ..
            }
        ));
        assert!(parked.clone().for_schema(V5_TRACE_SCHEMA_VERSION).is_none());

        for bad in [Some(0), Some(65)] {
            let invalid = TraceEventKind::RateEvidence {
                role: CameraRoleLabel::Rgb,
                decision: RateEvidenceDecision::FullWindow,
                deltas: 30,
                probe_deltas: None,
                offset_us: 0,
                elapsed_us: 1_000,
                parked_startup_buffers: bad,
            };
            assert!(
                matches!(
                    validate_trace_event(&invalid),
                    Err(TraceParseError::InvalidEvent)
                ),
                "bad parked count {bad:?} must be refused"
            );
        }
        assert!(validate_trace_event(&parked).is_ok());

        let limits = TraceLimits::bounded(1000);
        let mut record = trace_record(1, parked.clone(), false);
        record.trace_schema = V6_TRACE_SCHEMA_VERSION;
        let mut validator = started_validator(V6_TRACE_SCHEMA_VERSION, limits);
        assert!(matches!(
            validator.push_line(&serde_json::to_vec(&record).unwrap()),
            Err(TraceParseError::Schema)
        ));

        record.trace_schema = V7_TRACE_SCHEMA_VERSION;
        let mut validator = started_validator(V7_TRACE_SCHEMA_VERSION, limits);
        assert!(validator
            .push_line(&serde_json::to_vec(&record).unwrap())
            .is_ok());

        record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
        let mut validator = started_validator(CURRENT_TRACE_SCHEMA_VERSION, limits);
        assert!(validator
            .push_line(&serde_json::to_vec(&record).unwrap())
            .is_ok());
    }

    #[test]
    fn schema_8_ir_face_roi_and_settle_stage_respect_schema_tiers_and_bounds() {
        let applied = TraceEventKind::IrFaceRoi {
            outcome: IrFaceRoiTraceOutcome::Applied,
            proactive: false,
            settle_ir_frames: Some(24),
            settle_lit_frames: Some(12),
            settle_rgb_frames: Some(9),
        };
        let proactive_applied = TraceEventKind::IrFaceRoi {
            outcome: IrFaceRoiTraceOutcome::Applied,
            proactive: true,
            settle_ir_frames: None,
            settle_lit_frames: None,
            settle_rgb_frames: None,
        };
        let unsupported = TraceEventKind::IrFaceRoi {
            outcome: IrFaceRoiTraceOutcome::Unsupported,
            proactive: false,
            settle_ir_frames: None,
            settle_lit_frames: None,
            settle_rgb_frames: None,
        };
        let settle_stage = TraceEventKind::StageTiming {
            stage: TraceStage::IrFaceRoiSettle,
            elapsed_us: 1_200_500,
        };

        for event in [&applied, &proactive_applied, &unsupported, &settle_stage] {
            assert!(event.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            for older in [
                LEGACY_TRACE_SCHEMA_VERSION,
                V2_TRACE_SCHEMA_VERSION,
                V3_TRACE_SCHEMA_VERSION,
                V4_TRACE_SCHEMA_VERSION,
                V5_TRACE_SCHEMA_VERSION,
                V6_TRACE_SCHEMA_VERSION,
                V7_TRACE_SCHEMA_VERSION,
            ] {
                assert!(!event.supports_schema(older), "schema {older}: {event:?}");
                assert!(
                    event.clone().for_schema(older).is_none(),
                    "schema {older} must omit {event:?}"
                );
            }
            assert!(validate_trace_event(event).is_ok());
        }

        // Applied with None settle counts (aborted settle or proactive), proactive non-Applied,
        // and boundary settle counts are valid.
        for valid in [
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: true,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Unsupported,
                proactive: true,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(0),
                settle_lit_frames: Some(0),
                settle_rgb_frames: Some(0),
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(MAX_ROI_SETTLE_IR_FRAMES),
                settle_lit_frames: Some(MAX_ROI_SETTLE_IR_FRAMES),
                settle_rgb_frames: Some(MAX_ROI_SETTLE_RGB_FRAMES),
            },
        ] {
            assert!(
                validate_trace_event(&valid).is_ok(),
                "boundary IrFaceRoi event must be accepted: {valid:?}"
            );
        }

        // Exact snake_case wire JSON round-trip, skip_serializing_if, and INV-6 key bounds.
        for (outcome, wire_name) in [
            (IrFaceRoiTraceOutcome::Applied, "applied"),
            (IrFaceRoiTraceOutcome::Disabled, "disabled"),
            (IrFaceRoiTraceOutcome::Unsupported, "unsupported"),
            (IrFaceRoiTraceOutcome::Rejected, "rejected"),
            (IrFaceRoiTraceOutcome::Contended, "contended"),
            (IrFaceRoiTraceOutcome::CircuitBroken, "circuit_broken"),
        ] {
            let ev = TraceEventKind::IrFaceRoi {
                outcome,
                proactive: false,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            };
            let val = serde_json::to_value(&ev).unwrap();
            let obj = val.as_object().unwrap();
            assert_eq!(
                obj.len(),
                2,
                "None settle fields and proactive=false must be omitted: {val}"
            );
            assert_eq!(
                obj.get("event").and_then(|v| v.as_str()),
                Some("ir_face_roi")
            );
            assert_eq!(obj.get("outcome").and_then(|v| v.as_str()), Some(wire_name));
            let decoded: TraceEventKind = serde_json::from_value(val).unwrap();
            assert_eq!(decoded, ev);

            let proactive_ev = TraceEventKind::IrFaceRoi {
                outcome,
                proactive: true,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            };
            let pval = serde_json::to_value(&proactive_ev).unwrap();
            let pobj = pval.as_object().unwrap();
            assert_eq!(
                pobj.len(),
                3,
                "proactive=true must serialize explicitly: {pval}"
            );
            assert_eq!(pobj.get("proactive").and_then(|v| v.as_bool()), Some(true));
            let pdecoded: TraceEventKind = serde_json::from_value(pval).unwrap();
            assert_eq!(pdecoded, proactive_ev);
        }
        // Pre-amendment schema 8 JSON without `proactive` deserializes as proactive=false.
        let legacy_s8: TraceEventKind =
            serde_json::from_str(r#"{"event":"ir_face_roi","outcome":"applied"}"#).unwrap();
        assert_eq!(
            legacy_s8,
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: None,
                settle_lit_frames: None,
                settle_rgb_frames: None,
            }
        );
        let applied_val = serde_json::to_value(&applied).unwrap();
        let applied_obj = applied_val.as_object().unwrap();
        let mut keys: Vec<&str> = applied_obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            [
                "event",
                "outcome",
                "settle_ir_frames",
                "settle_lit_frames",
                "settle_rgb_frames",
            ],
            "IrFaceRoi wire keys must stay strictly within INV-6 share-safe fields"
        );
        assert_eq!(
            serde_json::from_value::<TraceEventKind>(applied_val).unwrap(),
            applied
        );
        let stage_val = serde_json::to_value(&settle_stage).unwrap();
        assert_eq!(
            stage_val,
            serde_json::json!({
                "event": "stage_timing",
                "stage": "ir_face_roi_settle",
                "elapsed_us": 1_200_500
            })
        );
        assert_eq!(
            serde_json::from_value::<TraceEventKind>(stage_val).unwrap(),
            settle_stage
        );

        // Malformed wire JSON must be rejected at deserialization.
        for bad_json in [
            r#"{"event":"ir_face_roi","outcome":"unknown"}"#,
            r#"{"event":"ir_face_roi","outcome":"applied","settle_ir_frames":-1,"settle_lit_frames":0,"settle_rgb_frames":0}"#,
            r#"{"event":"ir_face_roi","outcome":"applied","proactive":"yes"}"#,
            r#"{"event":"ir_face_roi"}"#,
        ] {
            assert!(
                serde_json::from_str::<TraceEventKind>(bad_json).is_err(),
                "malformed JSON must fail deserialization: {bad_json}"
            );
        }

        // Invalid combinations must be rejected.
        for invalid in [
            // Proactive fire-and-forget cannot carry settle frame counts
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: true,
                settle_ir_frames: Some(12),
                settle_lit_frames: Some(6),
                settle_rgb_frames: Some(4),
            },
            // Non-Applied with settle counts
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Rejected,
                proactive: false,
                settle_ir_frames: Some(1),
                settle_lit_frames: Some(0),
                settle_rgb_frames: Some(1),
            },
            // Partial settle counts (all three missing-one permutations)
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(10),
                settle_lit_frames: None,
                settle_rgb_frames: Some(4),
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: None,
                settle_lit_frames: Some(1),
                settle_rgb_frames: Some(1),
            },
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(1),
                settle_lit_frames: Some(1),
                settle_rgb_frames: None,
            },
            // lit > ir
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(10),
                settle_lit_frames: Some(11),
                settle_rgb_frames: Some(4),
            },
            // Exceeds IR frame ceiling
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(MAX_ROI_SETTLE_IR_FRAMES + 1),
                settle_lit_frames: Some(0),
                settle_rgb_frames: Some(0),
            },
            // Exceeds RGB frame ceiling
            TraceEventKind::IrFaceRoi {
                outcome: IrFaceRoiTraceOutcome::Applied,
                proactive: false,
                settle_ir_frames: Some(1),
                settle_lit_frames: Some(1),
                settle_rgb_frames: Some(MAX_ROI_SETTLE_RGB_FRAMES + 1),
            },
        ] {
            assert!(
                matches!(
                    validate_trace_event(&invalid),
                    Err(TraceParseError::InvalidEvent)
                ),
                "invalid IrFaceRoi event must be rejected: {invalid:?}"
            );
        }

        // Offline parser rejects schema-8 events in schema-7 records and accepts
        // them in schema 8 and current schema 9.
        let limits = TraceLimits::bounded(1_000);
        for event in [applied, proactive_applied, settle_stage] {
            let mut record = trace_record(1, event, false);
            record.trace_schema = V7_TRACE_SCHEMA_VERSION;
            let mut validator = started_validator(V7_TRACE_SCHEMA_VERSION, limits);
            assert!(matches!(
                validator.push_line(&serde_json::to_vec(&record).unwrap()),
                Err(TraceParseError::Schema)
            ));
            for accepted in [V8_TRACE_SCHEMA_VERSION, CURRENT_TRACE_SCHEMA_VERSION] {
                record.trace_schema = accepted;
                let mut validator = started_validator(accepted, limits);
                assert!(validator
                    .push_line(&serde_json::to_vec(&record).unwrap())
                    .is_ok());
            }
        }
    }

    #[test]
    fn schema_9_speculative_identity_stage_and_outcome_respect_schema_tiers() {
        let stage = TraceEventKind::StageTiming {
            stage: TraceStage::SpeculativeIdentityInference,
            elapsed_us: 18_500,
        };
        let consumed = TraceEventKind::SpeculativeIdentity {
            outcome: SpeculativeIdentityOutcome::Consumed,
        };
        let discarded = TraceEventKind::SpeculativeIdentity {
            outcome: SpeculativeIdentityOutcome::Discarded,
        };

        assert_eq!(
            serde_json::to_value(&stage).unwrap(),
            serde_json::json!({
                "event": "stage_timing",
                "stage": "speculative_identity_inference",
                "elapsed_us": 18_500
            })
        );
        assert_eq!(
            serde_json::to_value(&consumed).unwrap(),
            serde_json::json!({
                "event": "speculative_identity",
                "outcome": "consumed"
            })
        );
        assert_eq!(
            serde_json::to_value(&discarded).unwrap(),
            serde_json::json!({
                "event": "speculative_identity",
                "outcome": "discarded"
            })
        );

        let limits = TraceLimits::bounded(1_000);
        for event in [&stage, &consumed, &discarded] {
            assert!(event.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            for older in 1..=V8_TRACE_SCHEMA_VERSION {
                assert!(!event.supports_schema(older), "schema {older}: {event:?}");
                assert!(event.clone().for_schema(older).is_none());
                let mut record = trace_record(1, event.clone(), false);
                record.trace_schema = older;
                let mut validator = started_validator(older, limits);
                assert!(matches!(
                    validator.push_line(&serde_json::to_vec(&record).unwrap()),
                    Err(TraceParseError::Schema)
                ));
            }
            let mut record = trace_record(1, event.clone(), false);
            record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
            let mut validator = started_validator(CURRENT_TRACE_SCHEMA_VERSION, limits);
            assert!(validator
                .push_line(&serde_json::to_vec(&record).unwrap())
                .is_ok());
        }
    }

    #[test]
    fn padded_fourcc_stream_contract_is_restricted_to_current_trace_schema() {
        let limits = TraceLimits::bounded(1_000);
        let graphic = TraceEventKind::StreamContract {
            role: CameraRoleLabel::Ir,
            requested: stream(b"GREY"),
            accepted: stream(b"YUYV"),
        };
        for schema in 1..=CURRENT_TRACE_SCHEMA_VERSION {
            assert!(graphic.supports_schema(schema), "graphic schema {schema}");
            assert_eq!(graphic.clone().for_schema(schema), Some(graphic.clone()));
            let mut record = trace_record(1, graphic.clone(), false);
            record.trace_schema = schema;
            let mut validator = started_validator(schema, limits);
            assert!(
                validator
                    .push_line(&serde_json::to_vec(&record).unwrap())
                    .is_ok(),
                "graphic FourCC must remain valid on schema {schema}"
            );
        }

        for event in [
            TraceEventKind::StreamContract {
                role: CameraRoleLabel::Ir,
                requested: stream(b"Y8  "),
                accepted: stream(b"GREY"),
            },
            TraceEventKind::StreamContract {
                role: CameraRoleLabel::Ir,
                requested: stream(b"GREY"),
                accepted: stream(b"Y16 "),
            },
            TraceEventKind::StreamContract {
                role: CameraRoleLabel::Ir,
                requested: stream(b"Y10 "),
                accepted: stream(b"Y12 "),
            },
        ] {
            assert!(event.supports_schema(CURRENT_TRACE_SCHEMA_VERSION));
            assert_eq!(
                event.clone().for_schema(CURRENT_TRACE_SCHEMA_VERSION),
                Some(event.clone())
            );
            for older in 1..=V8_TRACE_SCHEMA_VERSION {
                assert!(
                    !event.supports_schema(older),
                    "padded FourCC must be rejected on schema {older}: {event:?}"
                );
                assert!(event.clone().for_schema(older).is_none());
                let mut record = trace_record(1, event.clone(), false);
                record.trace_schema = older;
                let mut validator = started_validator(older, limits);
                assert!(matches!(
                    validator.push_line(&serde_json::to_vec(&record).unwrap()),
                    Err(TraceParseError::Schema)
                ));
            }
            let mut record = trace_record(1, event.clone(), false);
            record.trace_schema = CURRENT_TRACE_SCHEMA_VERSION;
            let mut validator = started_validator(CURRENT_TRACE_SCHEMA_VERSION, limits);
            assert!(validator
                .push_line(&serde_json::to_vec(&record).unwrap())
                .is_ok());
        }
    }

    #[test]
    fn sanitized_uvc_descriptor_round_trip_rejects_zero_unit_id_and_formats_bcd() {
        assert_eq!(format_usb_bcd(0x0013), "0.13");
        assert_eq!(format_usb_bcd(0x0150), "1.50");
        assert_eq!(format_usb_bcd(0x0317), "3.17");
        assert_eq!(format_usb_bcd(0x1002), "10.02");
        assert_eq!(format_usb_bcd(0x01a0), "0x01a0");

        let desc = SanitizedUvcDescriptor {
            bcd_device: 0x0013,
            bcd_uvc: Some(0x0150),
            ms_xu: Some(SanitizedMsXu {
                unit_id: 10,
                face_auth: true,
                metadata: true,
                ir_torch: false,
            }),
        };
        let json = serde_json::to_string(&desc).unwrap();
        let parsed: SanitizedUvcDescriptor = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed, desc);

        let zero_unit = serde_json::json!({
            "bcd_device": 19,
            "ms_xu": {
                "unit_id": 0,
                "face_auth": true,
                "metadata": false,
                "ir_torch": false
            }
        });
        assert!(serde_json::from_value::<SanitizedUvcDescriptor>(zero_unit).is_err());

        let legacy = serde_json::to_value(camera(CameraRoleLabel::Rgb)).unwrap();
        assert!(legacy.get("uvc_descriptor").is_none());
        let decoded: SanitizedCameraContext = serde_json::from_value(legacy).unwrap();
        assert_eq!(decoded.uvc_descriptor, None);
    }

    #[test]
    fn capture_context_age_buckets_match_privacy_coarse_boundaries() {
        assert_eq!(
            CaptureContextAge::from_age_ms(0),
            CaptureContextAge::Under1m
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(59_999),
            CaptureContextAge::Under1m
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(60_000),
            CaptureContextAge::Minutes1To5
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(299_999),
            CaptureContextAge::Minutes1To5
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(300_000),
            CaptureContextAge::Minutes5To30
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(MAX_HISTORY_MS),
            CaptureContextAge::Minutes5To30
        );
        assert_eq!(
            CaptureContextAge::from_age_ms(MAX_HISTORY_MS + 1),
            CaptureContextAge::Over30m
        );
    }

    #[test]
    fn old_wire_payloads_default_optional_provenance_and_query_fields() {
        let old_capture = r#"{"schedule":"sequential","source":"stored_qualification","qualification_state":"measured_sequential"}"#;
        let capture: CaptureStatus = serde_json::from_str(old_capture).unwrap();
        assert_eq!(capture.context_source, None);
        assert_eq!(capture.context_age, None);

        let old_snapshot = serde_json::json!({
            "support_schema": 1,
            "daemon_uptime_ms": 42_000,
            "retained_history_ms": 60_000,
            "cameras": [],
            "events": [],
            "unavailable": []
        });
        let snap: SupportSnapshot = serde_json::from_value(old_snapshot).unwrap();
        assert_eq!(snap.queried_since_ms(), None);
        assert_eq!(snap.max_events(), None);
        assert_eq!(snap.events_truncated_by_cap(), None);

        let old_probe = serde_json::json!({
            "snapshot": serde_json::to_value(&snap).unwrap(),
            "schedule": "concurrent",
            "source": "stored_qualification",
            "outcome": "fallback_captured",
            "fallback_reason": "pair_arm_failure",
            "rgb": "captured",
            "ir": "captured"
        });
        let probe: SupportProbeResult = serde_json::from_value(old_probe).unwrap();
        assert_eq!(probe.completed_route, None);
        assert_eq!(probe.acquisition_failure, None);
        assert_eq!(probe.roles_sampled, None);
        assert_eq!(probe.context_produced, None);

        // Unknown future enum variants fall back to Unknown cleanly.
        assert_eq!(
            serde_json::from_str::<CaptureContextSource>(r#""future_source""#).unwrap(),
            CaptureContextSource::Unknown
        );
        assert_eq!(
            serde_json::from_str::<CaptureContextAge>(r#""future_bucket""#).unwrap(),
            CaptureContextAge::Unknown
        );
        assert_eq!(
            serde_json::from_str::<ProbeAcquisitionFailure>(r#""future_reason""#).unwrap(),
            ProbeAcquisitionFailure::Unknown
        );
        assert_eq!(
            serde_json::from_str::<ProbeCompletedRoute>(r#""future_route""#).unwrap(),
            ProbeCompletedRoute::Unknown
        );
    }

    #[test]
    fn capture_context_age_serializes_with_exact_schema_names_and_roundtrips() {
        for (variant, expected) in [
            (
                CaptureContextAge::CurrentOperation,
                r#""current_operation""#,
            ),
            (CaptureContextAge::Under1m, r#""under_1m""#),
            (CaptureContextAge::Minutes1To5, r#""minutes_1_to_5""#),
            (CaptureContextAge::Minutes5To30, r#""minutes_5_to_30""#),
            (CaptureContextAge::Over30m, r#""over_30m""#),
            (CaptureContextAge::Unknown, r#""unknown""#),
        ] {
            let encoded = serde_json::to_string(&variant).unwrap();
            assert_eq!(encoded, expected, "JSON spelling mismatch for {variant:?}");
            let decoded: CaptureContextAge = serde_json::from_str(&encoded).unwrap();
            assert_eq!(decoded, variant);
        }
    }

    #[test]
    fn snapshot_deserialization_rejects_out_of_bounds_query_metadata() {
        for (field, value) in [
            ("queried_since_ms", serde_json::json!(MAX_HISTORY_MS + 1)),
            ("max_events", serde_json::json!(0)),
            ("max_events", serde_json::json!(MAX_SHARE_SAFE_EVENTS + 1)),
        ] {
            let mut raw = serde_json::to_value(snapshot()).unwrap();
            raw[field] = value;
            assert!(
                serde_json::from_value::<SupportSnapshot>(raw).is_err(),
                "expected rejection for {field}"
            );
        }
    }
}
