# LiteRT opt-in beyond Debian 12: design

Date: 2026-12-01. Status: approved by the owner on 2026-12-01. The ADR-0043
amendment that records the decision is planned and is written with the second
pull request.

Evidence: the research this design rests on is private evidence kept in the
project's shared ledger and is not distributed with the repository. This spec
carries the facts each decision depends on, with the primary source named
where it is known: systemd's D-Bus sources at the release tags, each
distribution's package database and source packages, pacman's and rpm's
sources, the kernel's vTPM proxy documentation, and the swtpm and libtpms
sources. Anyone without the notes can re-derive a fact from those sources.
Inferences and unverified items are listed in section 9.

## 1. Intent

The machine-wide inference backend opt-in (ADR-0043) lets an administrator
switch irlume between the Hybrid engine and the LiteRT engine. Today it is
admitted only on Debian 12 with systemd 252 and LightDM. The owner wants it as
a supported choice on Arch Linux, Fedora and the Ubuntu family, with the
display managers GDM, SDDM and Plasma Login besides LightDM.

The rule that outranks every other goal: password sign-in stays available at
every moment of a switch, on every combination.

Why now: the opt-in is Debian-only while the project already packages a base
for each of these families, and the owner's own machines (Arch and Fedora,
with Plasma Login and SDDM) show it as unsupported.

## 2. Goals, non-goals, anti-goals

Goals:

- G1 One admission model for every family and display manager, driven by data,
  with no family-specific code path in the activation transaction.
- G2 Two tiers. A combination is *admitted* when its technical checks pass and
  *qualified* when its live qualification record exists. The TUI and the docs
  show the tier.
- G3 The first admitted combination is Arch with Plasma Login (the owner's
  archhost), delivered through the nightly lane with local packages.
- G4 Packaging recipes for the capable base and the payload on Arch, Fedora and
  Ubuntu, built from one manifest.
- G5 The prerequisites that make a switch safe on any display manager: the stop
  order, the PAM module's behavior on a closed or reset connection, and a
  bounded wait.

Non-goals for now:

- The official Fedora repositories (they forbid prebuilt libraries; Copr is
  the channel).
- Fedora 43 (end of life on 2026-12-02).
- Any new signing or trust mechanism. The receipt and the package boundary stay
  as ADR-0043 defines them.
- Architectures other than x86_64.
- Publishing the payload on any channel while the two standing holds remain:
  the RGB ViT weight redistribution rights and the APT package identity.

Anti-goals (a failure even if it technically works):

- A switch that delays or blocks a password sign-in, or the opening of its
  session, on an admitted combination.
- A combination shown as qualified without its evidence.
- A second copy of the Debian logic for each family (copies drift).
- Any change to what a stock Hybrid install does by default.

## 3. Constraints

From the code (main `24f63a3a`):

- The receipt `/usr/share/irlume/backend-activation-v1.json` is written by the
  capable base build and binds the daemon image and three unit files
  (ADR-0043 section 4). It is not tied to a distribution.
- The platform gate `verify_platform()`
  (`crates/irlume-common/src/backend_receipt.rs:233`) requires Debian 12 and
  x86_64.
- The transaction takes `fcntl` locks on two dpkg lock files
  (`crates/irlume-common/src/backend.rs:334`).
- The systemd adapter refuses any manager whose version does not start with
  "252" (`crates/irlume-cli/src/backend_systemd/admit.rs:267`) and depends on
  the v252 text of one diagnostic.
- Admission requires `display-manager.service` to resolve to `lightdm.service`
  (`admit.rs:560-585`). LightDM's safety during a restart comes from a private
  PAM view bind-mounted for `lightdm.service` alone
  (`packaging/lightdm/50-irlume-pam.conf`).
- The PAM module allows 5 s to connect and 25 s to read or write, and returns
  `PAM_IGNORE` on a decline or a timeout (`crates/irlume-pam/src/lib.rs:114-124`
  and `1737-1741`). The socket keeps listening while the service restarts.

From the research:

- systemd per release on 2026-11-30: Arch 262, Fedora 44 at 259, Fedora 45 at
  262, Ubuntu 24.04 at 255, Ubuntu 26.04 at 259, Debian 12 at 252.
- Every D-Bus property irlume reads keeps its type from 249 to 262, and
  `Socket.Service` exists on none of them. busctl's JSON code was rewritten in
  v258 and has not been compared byte for byte.
- With the socket listening during a restart, a sign-in can be held for up to
  25 s on GDM, SDDM and Plasma Login. No display manager documents a timeout.
- The payload's symbol floor (GLIBC 2.34, GLIBCXX 3.4.30) is met on every
  target.
- Channels: the AUR stores recipes only, with a `-bin` name for prebuilt
  deliverables; Copr builds from an SRPM whose `Source:` entries may carry the
  prebuilt files; a PPA accepts source uploads only. nfpm writes Arch
  dependency strings verbatim, so the Debian syntax needs an Arch override.
- The package managers lock in opposite ways: pacman creates `db.lck`
  exclusively (its existence means locked); rpm holds an `fcntl` lock on a file
  that always exists.
- Package databases record different digests per file (dpkg MD5, pacman
  SHA-256, an rpm digest). The receipt and the signed `SHA256SUMS` stay the
  portable integrity check.

## 4. Approaches considered

The owner handed over the how ("we can always make adjustment if
data/evidence/research determine that another path is better"), so the choice
below is the coordinator's.

A. **One admission table plus per-family packaging recipes (chosen).** The
hard-coded platform, version and display-manager checks become rows of a table
in source; each family gets a recipe for the capable base and the payload. One
transaction, one adapter, N rows. It costs the table, a capture per systemd
major and per combination, and the prerequisites in 5.3. It is the only way
that does not grow a new code path per family.

B. **A port of the Debian flow per family (rejected).** A copy of the gate,
adapter and packaging for Arch, Fedora and Ubuntu. Quick to a first lane, but
three copies drift and every new display manager needs a third port.

C. **A distribution-neutral payload installer (rejected).** One archive and a
command that fetches and verifies it. No packaging work, but it bypasses the
package boundary the receipt relies on and would need a new trust mechanism,
which ADR-0043 rules out.

## 5. The design

### 5.1 The admission table

A table in `irlume-common` replaces the platform gate, the version check and
the display-manager check. One row per admitted combination holds:

- the family: the `os-release` identity and the release the row was captured
  on;
- the systemd majors admitted for the row, each with a captured fixture of the
  typed replies and a table of the stock unit values for that major;
- the display manager: the unit that `display-manager.service` must resolve to
  and the PAM service files it reads on this family. For a shared-stack row,
  the wiring a row requires is the one irlume itself writes for that display
  manager and family (the lines and control flags of `pamwire`), read from
  files under `/etc/pam.d` that are root-owned and not writable by group or
  others. A hand-edited stack is not admitted, and the refusal names the
  wiring command. A row that uses LightDM's private PAM view is admitted when
  the alias resolves to LightDM, as Debian 12 is today, and the complete
  generated view validates: every service file the generator materializes and
  every file they include, walked as libpam would inside LightDM's namespace,
  is root-owned and not writable by group or others, and a missing or
  untrusted file anywhere refuses. The view's recipe is trusted to its
  generator, a root unit that builds it from root-owned host files, and a
  recipe check and a digest over the view are the follow-up that would let
  these rows qualify. No other display manager needs LightDM's private PAM view: P1 and P3 keep the shared wiring
  safe, and 5.4 proves it per row;
- the stock unit bytes the receipt is checked against: the service unit, the
  socket unit and the ORT drop-in as this family's package ships them,
  compiled from that family's packaging files. The receipt's format does not
  change; the checker comes to know several sets of stock bytes instead of
  Debian's alone. A family whose base ships no ORT drop-in (Arch, on the
  system onnxruntime) ships one that pins that path, so that every capable
  base carries the three files the receipt names;
- the package manager: how to tell whether it is busy (pacman: `db.lck`
  exists; rpm: `fcntl` `F_GETLK` on `/usr/lib/sysimage/rpm/.rpm.lock`, held
  with `fcntl` and never deleted; dpkg: the two lock files);
- admission only: a row admits its combination or it does not. The row holds
  no qualification; the *qualified* tier is an overlay read from the installed
  record file (5.2).

A row admits a switch only when the receipt verifies, the manager's major has a
fixture, the loaded units match the stock values for that major, the display
manager matches its row and the package manager is not busy. Everything else
ADR-0043 requires stays as it is.

Versions are admitted by systemd major, not by package string, so point
updates keep working; each major gets a fixture captured on a real system of
that release before it is admitted. Debian 12 and 252 stay as they are.

The Ubuntu family is the two releases the PPA builds for (24.04 and 26.04).
Rows are keyed by family, systemd major and display manager, not by flavor:
Kubuntu is Ubuntu with SDDM and needs no row of its own; only a different
`os-release` identity (Linux Mint, for example) is out. Each family gets rows
for the display managers it ships that irlume wires: LightDM everywhere, and
Plasma Login, SDDM or GDM as present.

The wiring of the first rows, read from each family's source packages (every
family ships these files under `/etc/pam.d`): Plasma Login on Arch includes
`system-login`; on Fedora it substacks `password-auth`. SDDM on Arch includes
`system-login`; on Fedora 44 and 45 it substacks `password-auth` (45 adds
`pam_oo7`); Kubuntu 26.04 includes `common-auth`. GDM on Ubuntu 24.04 and
26.04 includes `common-auth`, with fingerprint in its own `gdm-fingerprint`
service and off by default. Plasma Login keeps SDDM's single conversation
driven by one submit and has no timer, so irlume's own wait limit is the only
limit on a sign-in there.

### 5.2 Tiers

- *Admitted*: every technical check passes and no live qualification exists
  yet. The TUI shows "admitted, not yet live-qualified on this system" beside
  the choice, and the switch keeps the acknowledgement it already requires.
- *Qualified*: a record exists in the repository for the row: date, build
  identity, and the results of 5.4 on the exact shipping build. No label.
- *Admitted* comes from the table compiled into the daemon. *Qualified* cannot:
  a record carried inside a build would be written before that build was
  tested. It comes instead from a record file under `/usr/share/irlume/`,
  installed by a package (the payload package or a small records package) and
  opened like the receipt, naming the build it qualified by its hashes: the
  daemon image, the receipt and the payload's `SHA256SUMS`. An install is
  qualified only when its own hashes match a record. The record also names,
  per display-manager row, the PAM stack it was qualified with (a SHA-256
  over the resolved stack: the raw bytes and identity of the service file and
  of every file it includes or substacks), so a change to any of them, a
  whitespace-only edit included, returns the row to admitted until it is
  qualified again. Rows that use LightDM's
  private PAM view are left out for now and stay admitted, because the host's
  `/etc/pam.d` is not the stack LightDM runs; a digest over the generated view
  and the sources it is generated from would let them qualify later. The
  record decides a label only; admission stays with the table, so no new trust
  mechanism is needed.
- Debian 12 with LightDM is a row like the others: admitted by the table and
  shown with the label. It is a private-view row, so it stays at the admitted
  tier even when a record exists, until the view-aware digest is specified;
  the qualification guide also lists open items for it. That adds one line to the TUI on Debian; the
  owner may choose otherwise at approval.

### 5.3 Prerequisites before any new display manager is admitted

In this order, each test first:

- P1 The PAM module and its client return at once with `PAM_IGNORE` when the
  connection closes or resets. The client already returns on the first read at
  EOF or reset (`crates/irlume-common/src/client.rs:624-652`, `670-694`; read,
  not timed), so this is a test that pins it, not new logic. A check of peer
  credentials is dropped: a daemon that exits closes its connections.
- P2 The wait when the daemon accepts a connection and never replies. The
  PAM module cannot know which engine is selected without the socket, so the
  budget is one number for every install, Hybrid included. It is not cut
  blindly: first measure the slowest valid reply (the cold start of each
  engine on the slowest supported hardware), then set the bound for a silent
  daemon above that with a margin. If the measurement leaves no room below
  25 s, the budget stays and the restart case rests on P1 and P3 alone. fprintd
  on Debian uses 10 s; that is the reference, not the decision. The
  measurement covers every request a sign-in and a session opening make, not
  only the face request (P4). The bound applies to each request, so a session
  opening is bounded by the sum of its parts: the wallet-salt helper's limit
  plus each request's budget. That sum applies only to a hung daemon that
  accepts and never replies, a state a switch does not produce: during a
  switch the daemon is stopping or restarting, so each session-phase request
  meets a closed, reset or refused connection and returns at once (P1, P3).
- P3 The transaction stops the socket first, then the service, and verifies
  both stopped. Only with both stopped does `connect()` fail at once. Between
  the two stops the running daemon still holds the listener it inherited
  through socket activation, so a client can still connect; a request accepted
  then is closed when the daemon stops, and P1 makes the client return at once.
  The "service mid-restart" state of 5.4 measures exactly this window. The
  order inside the systemd adapter is verified and pinned by a test.
- P4 Answered from source: a typed, non-empty password returns before any
  daemon request at sign-in (`crates/irlume-pam/src/lib.rs:764-778`). It reaches
  the daemon again when the session opens: every greeter wiring adds
  session-phase `reseal` lines (`crates/irlume-cli/src/pamwire/transform.rs:176-186`,
  `214-224`), and opening the session runs a wallet-salt helper with a 15 s
  limit, then `ResealPassword` and possibly `UnsealKeyring`, each with the read
  budget (`lib.rs:921`, `976-987`, `1041-1046`). A switch does not delay that
  opening: its requests meet a closed, reset or refused connection and return
  at once (P1, P3). Only a hung daemon that accepts and never replies makes it
  wait, at most the sum P2 gives, and never the prompt. A test pins the
  first half; the second is covered by P2 and 5.4. The sign-in half holds for
  the `ondemand` profile; under `facefirst` (older or undetected GDM) the face
  request precedes the password, so there the password floor rests on P1 and
  P3, with a silent daemon bounded by the reply budget.
- P5 On GDM, face stays on `gdm-password` for now. P1 to P3 are what protect
  the password there; a separate GDM service is weighed again after 5.4.

### 5.4 Qualification: the gate per combination

On each admitted combination, on the exact shipping build, measure in four
states (the service stopped with the socket active; both stopped; the service
mid-restart; the daemon accepting and never replying): the time to the
password prompt, the time to a successful password sign-in, and the time from
that password to an open session. The bound is the one P2 sets, and immediate
in the stopped-socket state. Each request and the whole session opening are
measured and both recorded: each request against the P2 bound, and the
opening against the sum P2 gives in the never-replying state only; in the other
three states the opening is expected not to wait. The checks of the existing guide that still apply
(enrollment visibility per store, recovery after an interruption) run with it.
Live runs need the owner's separate authorization for hardware tests.

### 5.5 Packaging per family

- One payload manifest. Debian keeps nfpm's deb. Arch takes an AUR `-bin`
  recipe that downloads the release assets and pins `sha256sums`, with the
  capability dependency written in Arch syntax; until the release can be
  published, an nfpm Arch package from a local repository or `pacman -U`.
  Fedora takes a Copr SRPM whose `Source:` entries carry the payload files, as
  onnxruntime already does. Ubuntu takes a PPA source package.
- The capable base is each family's existing base recipe with a build option
  that enables the feature and writes the receipt: the Arch PKGBUILD, the
  Fedora spec, the PPA rules.
- The capability relation does not change: the payload depends on
  `irlume (= version)` and on `irlume-backend-activation-v1-<receipt hash>`.
- Publishing the payload on any channel waits for the two holds in section 2.
- For the owner's machines meanwhile, the nightly lane builds the capable base
  and the payload locally, installed with pacman in two steps as today.

### 5.6 Delivery order

Several pull requests, in this order:

1. Prerequisites P1 to P4.
2. The admission table with the Debian 12 row (no behavior change), the Arch
   262 fixture, the package-manager busy checks, the tier field and the TUI
   label.
3. Arch packaging and the Arch rows for Plasma Login and LightDM, captured
   from archhost. Arch with Plasma Login is the first admitted combination.
   It also tightens Debian 12 with LightDM, fail closed: an install whose
   generated private view is missing or untrusted is not admitted until the
   view is regenerated (`irlume login lightdm-prestart lightdm.service`, which
   runs before every LightDM start), and the pull request says so.
4. The qualification run for Arch with Plasma Login (on the owner's word).
   Then the Arch SDDM row, after the lessons of steps 3 and 4.
5. Fedora 44 and 45 rows for Plasma Login and GDM, and the Copr recipe.
6. Ubuntu 24.04 and 26.04 rows for GDM, SDDM (which covers Kubuntu) and
   LightDM, and the PPA recipe.
7. The ADR-0043 amendment, the admission table reference and the qualification
   record format.

Size: a project of several weeks, not a small change.

### 5.7 Rollback

A row is removed or demoted in the table; a record file is removed to drop a
qualification. No data format changes: the selector record, the receipt's
format and the Hybrid restore are untouched, so a switch made on an admitted
combination is undone exactly as today.

## 6. Left to the builder

- The exact form of the table and its fixtures, and the capture tool.
- The busy-check implementation per package manager.
- The number for the wait budget, within the target, from the measurement.
- The AUR, Copr and PPA recipe details.
- Test structure and names.

## 7. Decisions already taken

- Families: Arch, Fedora, Ubuntu (with Debian 12 as today). Display managers:
  GDM, SDDM, Plasma Login (with LightDM as today).
- Two tiers, with the label.
- Fedora 43 is out; official Fedora repositories are out.
- systemd admitted by major with a fixture per major.
- Socket stopped first; the module drops to the password on a closed or reset
  connection; the wait for a silent daemon is set from measurement, and changes
  only if the measurement leaves room (section 9).
- Face stays on `gdm-password` for now.
- Channels: AUR `-bin`, Copr, PPA; local pacman repository or `pacman -U`
  meanwhile.
- Change course when evidence shows a better path.

## 8. Calls made after the builder's check

A builder read this document and asked eight questions. None needed the owner:
each is settled here as the coordinator's call, and the owner checks them at
approval.

1. The receipt is checked against each family's own stock unit bytes, not
   Debian's (5.1). The alternative, making every family adopt Debian's bundled
   onnxruntime path, would put a second runtime on Arch.
2. The shorter wait is conditional on measurement (P2). Cutting it for every
   install unmeasured would change what a stock Hybrid install does, which
   section 2 forbids.
3. *Qualified* is read from a record file, not compiled in (5.2). A tier
   compiled into a build could never describe that build as tested.
4. A row requires the wiring irlume writes; no private PAM view elsewhere
   (5.1).
5. Debian 12 with LightDM shows the label like every other row (5.2).
6. Kubuntu is Ubuntu with SDDM; LightDM rows on every family (5.1, 5.6).
7. No peer-credential check: the client already returns at once on a closed
   connection (P1).
8. The wait and the measurements cover the opening of a session after a typed
   password, not only the sign-in (P2, 5.4).

## 9. Evidence gaps that gate steps

Closed since the first draft, each from its primary source (the private
research notes record file and line): the Ubuntu GDM and the SDDM PAM files of
each family (each distribution's source packages); Fedora's SELinux label for
the payload library (`lib_t`, from Fedora's SELinux policy; irlumed runs
unconfined, so no new rule); the rpm lock path and digest on Fedora 44 and 45
(rpm's sources and Fedora's package database); Plasma Login's conversation (one
submit, no timer; the Plasma Login Manager sources); the client's return at
once on EOF or reset (this repository, `crates/irlume-common/src/client.rs`);
the `ondemand` question (P4; `crates/irlume-pam/src/lib.rs`); busctl's JSON
bytes for the types irlume reads, v252 against v262 (systemd's sources at those
tags).

The runtime library's CPU feature needs and text relocations are closed for
the pinned runtime: read on archhost (its ELF headers and dynamic section), it
is an x86-64 position-independent shared object with no text relocation and no
ISA-baseline property above generic x86-64, and it loads there; its needed
libraries are libm, libstdc++, libgcc_s, libc and the loader. Each release's
package check repeats that read and a load on the build machine, and the
daemon's payload check at switch time refuses, fail closed, a library that
cannot load.

Still open, each with what it blocks. A gap stays open until someone closes it
against a primary source of the kind named above:

- Live busctl captures on 255, 258, 259 and 262 (blocks those majors' fixtures;
  the first is Arch 262 on archhost).
- GDM's session-worker timers and each display manager's reaction to
  `PAM_ABORT` or `PAM_CONV_ERR` part-way (blocks the full restart matrix; 5.4
  measures it).
- Whether a read-only `F_GETLK` probe works on rpm's lock (blocks the Fedora
  busy-check; inferred, not run).
