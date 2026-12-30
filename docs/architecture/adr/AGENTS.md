# AGENTS.md: architecture decision records

The root [AGENTS.md](../../../AGENTS.md) applies. ADRs record security-posture and
design decisions. Weakening a guarantee (votes, budgets, modes, authorization
posture) needs an ADR ([docs/architecture/CODE_REVIEW.md](../CODE_REVIEW.md)); other
security-posture changes (grant arms, consent, rate limits, fallbacks) usually
do, so sketch one in the PR early ([CONTRIBUTING.md](../../../.github/CONTRIBUTING.md)
"Changes that touch cameras, PAM, or the daemon").

## Recipe: write an ADR

1. Take the next number after the highest file here. Name the file
   `NNNN-kebab-title.md` and title it `# ADR-NNNN: Title`.
2. Use the sections of ADR-0021 onward: `## Status` (Proposed or Accepted, the
   date, and what it amends, supersedes or depends on), `## Context`,
   `## Decision` with numbered `### 1.` subsections (ADR-0024, 0025, 0030) or
   numbered bold items (ADR-0029), `## Consequences`, optionally `## Phasing`,
   and `## Acceptance tests` (ADR-0024 onward). ADR-0020 and older use bold
   `**Status:**` and `**Date:**` lines, and ADR-0007 and 0008 plain `Status:`
   and `Date:` lines and a `# ADR 0007:` title; do not copy those forms.
3. Prefer landing it alone, before the implementation, as
   `docs(adr): ADR-NNNN <title>` (#799, #807, #810, #812); ADR-0026 and ADR-0027
   shipped with their implementation (#802, #806), so ask the maintainer which
   the change needs. Implementation PRs and CHANGELOG entries then cite
   `ADR-NNNN §x`.
4. Record a later change as a dated `## Amendment YYYY-MM-DD: ...` section
   (ADR-0021). When a new ADR makes it, name the amended ADR in the new one's
   Status (ADR-0027) and add a dated "Amended by ADR-NNNN" note at the changed
   text of the old one (ADR-0020).
   A new ADR that withdraws one says `Withdraws ADR-NNNN` in its Status
   (ADR-0038, ADR-0039), and the withdrawn ADR's Status opens with a dated
   `Withdrawn YYYY-MM-DD by ADR-NNNN` line saying its text is kept as the
   record (ADR-0022, ADR-0033).
5. Plain punctuation, no em dashes (.github/CONTRIBUTING.md "Writing style").

Before camera or TUI work, read ADR-0007, 0023, 0024, 0027, 0028, 0029 and
0030; before camera work, also ADR-0020, 0021, 0031 (YUYV-luma IR endpoints),
0032 (split-pair authorization, admission posture and activation gates),
0041, 0042 (embedded RGB and IR cameras), 0045 (bounded pure-Rust MJPEG
decoding), 0048 (washout-only native-IR UVC 1.50 Face-AE ROI), 0050
(Phase 2 NIR lock-in radiometry and deny-only near-field 3D-mesh photometry)
and 0051 (exact algebraic 3-of-5 RGB ViT early-spoof short-circuit and Phase
3A shadow remediation);
before Phase 4 forensics, relighting, swap-guard, or shadow-telemetry work,
read ADR-0052 (remediation, shared rollback controls, bounded non-denying
diagnostic activation, and deferral record); before Phase 5 Tier-2 active
optics, manual V4L2 lock, or PLR deferral work, ADR-0053 (Phase 5 Tier-2
remediation, opt-in V4L2 manual AE/AWB/gain lock, and hardware deferral);
before self-test or verification-tier work, ADR-0046 (tier-aware
`Request::VerifyTest`); before inference backend or runtime work, ADR-0043
(machine-wide backend selection), ADR-0044 (bundled ONNX Runtime built without
telemetry) and ADR-0047 (host-local prepacked ONNX model cache).
