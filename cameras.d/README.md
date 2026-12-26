# Shipped per-camera-model profiles (`cameras.d/`)

Source directory for read-only per-camera-model profiles installed to
`/usr/share/irlume/cameras.d/` by every FHS packaging lane (and
`$out/share/irlume/cameras.d/` on NixOS; see
[ADR-0023](../docs/architecture/adr/0023-camera-profile-layer.md) and
[ADR-0045](../docs/architecture/adr/0045-bounded-rgb-mjpg-decode.md)).
Only `*.toml` files are installed into `/usr/share/irlume/cameras.d/` (mode
`0644` inside a `0755` directory); this `README.md` remains in the repository
and is ignored by `irlume_camera::profiles::load_dir`, which scans `*.toml`
entries only.

## File naming and strict validation

- Canonical filename: `<vid>-<pid>.toml`, where `<vid>` and `<pid>` are four
  lowercase hexadecimal characters matching `[identity].vid` and
  `[identity].pid`.
- File constraints: regular non-symlink file, at most 64 KiB (`65536` bytes),
  and not group- or world-writable (`mode & 0o022 == 0`).
- Strict schema parsing (`deny_unknown_fields`): unknown keys at any level,
  unknown enum values, empty or oversized strings (`> 256` bytes), invalid
  `artifact_sha256` (must be 64 lowercase hex characters), duplicate
  identities, or filename/identity mismatches reject the entire file.
- Files declaring an unsupported future `schema_version > 3` are ignored as
  future data rather than reported as malformed.

## Supported schema versions

- `schema_version = 1`: evidence-only (`[identity]` and `[evidence]` only;
  declaring `[capture]` is rejected).
- `schema_version = 2`: adds an optional `[capture]` table with:
  - `preferred_rgb_format`: optional `"YUYV"`, `"NV12"`, or `"MJPG"`.
  - `preferred_rgb_bus_speed`: optional `"any"` (default), `"usb2"`, or
    `"usb3"`; rejected if set without `preferred_rgb_format`.
  - `parallel_stream_start`: optional boolean preference for paired stream
    startup ordering.
- `schema_version = 3`: extends `[capture]` with:
  - `preferred_rgb_blc`: optional `"boost"`, `"keep"`, or `"zero"` (rejects
    `"auto"`, `"off"`, `"0"`, `"1"`, raw integers, and arbitrary strings;
    rejected in schema v1 and v2).

## Authority boundaries and contribution requirements

- Profiles are optional capture preferences. They never create, extend, or
  bypass ADR-0007 capture qualifications, delivered-rate floors, PAD gates,
  explicit `--rgb-format` overrides, or the hardware-verified Logitech BRIO
  `800x600 YUYV` concurrent quirk. Operators can disable schema v2
  `preferred_rgb_format` at runtime with `IRLUME_PROFILE_RGB_FORMAT=0`
  (`profile_rgb_format=ignore`) and schema v3 `preferred_rgb_blc` with
  `IRLUME_PROFILE_RGB_BLC=0` (`profile_rgb_blc=ignore`).
- No speculative profiles ship ahead of hardware measurement. Each added
  `<vid>-<pid>.toml` file requires accompanying share-safe evidence artifacts
  matching `evidence.artifact_sha256` (ADR-0023 section 8; RGB `MJPG`
  preferences also require paired `--concurrent --compare-formats` latency and
  RGB PAD stability evidence per ADR-0045 section 4).
- CI automatically validates every `cameras.d/*.toml` file through the real
  `irlume_camera::profiles::load_dir` parser
  (`crates/irlume-camera/tests/cameras_d_contract.rs`).
