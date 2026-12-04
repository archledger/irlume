# Book 2 native backend: rung 2, Stage B readiness

The maintainer approved proceeding with the reviewed Stage B revision 4
on Archhost on 2026-12-04, after preparing the host for the offline
builds and disposable guest runs.

- Base: `7c6eefe86ae90a6deb77511eae52cddd4234f498`. The Book 2 lab files,
  design and Stage A plan match the reviewed baseline `8acebff2`.
- Reviewed plan SHA-256:
  `ea8fa515660ac054fdbc8cfe5b688faf7c217b9024fed4342144f38fac6aca91`.
  Independent review confirmed the three revision 3 blockers were addressed.
- Copy the prerequisites beneath an owner-only parent and retain the
  original master. The protected copy passed the Git object and revision
  checks for Linux and libcamera, the wheel and `bc` digest checks, and
  smoke tests for the rebuilt offline Meson environment and `bc`.
- Run B01 and B02 once per case. Run B03, the Stage A stream regressions,
  and the Stage B cases in two recorded rounds. Do not claim independent
  rounds until the verifier rejects reuse of a prior round's receipts
  (Stage A deferred item 58).
- Follow revision 4's proposed lab design. Keep `rgb-ctrl-unlisted` only
  if the development trace identifies its deterministic first streaming
  control write. Use enforcement, rather than record-all traces, to
  verify guard refusals.

The readiness check found 11.78 GiB of free scratch space and over
12 GiB of available memory, with no competing build or VM observed.
Recheck available space, memory and exclusivity before each full build.
Linux must be on the scratch filesystem for the build's hard-linked
checkout. Retain provenance and record the actual build and guest results
separately from these readiness checks.

Stage B covers only the synthetic front RGB path in the disposable lab.
Physical camera access, reporter testing, production activation, and
Stage C are outside this approval.
