# PAM reply budget

`pam_irlume.so` waits at most `DAEMON_REPLY_BUDGET` (in
`crates/irlume-pam/src/lib.rs`) for one reply from `irlumed` once the daemon
has accepted the connection. A closed, reset or stopped socket returns to the
password at once; this budget is the only wait left when the daemon accepts
and never answers. The value is 25 s. It changes only with a measurement
recorded in the table below, and the change cites its row.

## What is bounded

One number for every install, Hybrid included: the module cannot know which
engine the daemon runs without asking the socket. It covers these requests a
sign-in and a session opening send:

- `UnsealPassword` or `Authenticate`;
- `ResealPassword` and `UnsealKeyring`.

`Health` and `FaceSensorStatus` are measured alongside; they are bounded by
their own 1.5 s deadline (`privileged_face_is_rgb_only`), not by this budget.

The wallet-salt helper keeps its own 15 s
(`WALLET_SALT_HELPER_TIMEOUT`, `crates/irlume-common/src/client.rs`).

## Machine

The slowest supported machine the owner names, recorded by CPU model, memory
and storage. Measure both engines, Hybrid and LiteRT.

## States

- Cold: `sudo systemctl stop irlumed.service`, with the socket left active, so
  the request socket-activates the daemon.
- Warm: the daemon already running and idle.

## Runs

10 runs per engine, state and request kind. No tool in the repository times
the PAM module's own request, so each timed run is a CLI stand-in:
`irlume identify` for the face kinds (`Authenticate`, `UnsealPassword`) and
`irlume status` for the session kinds (`ResealPassword`, `UnsealKeyring`).
Each row names the stand-in it used and whether an unseal time was added to
its `M` ([Decision rule](#decision-rule)).

No stand-in performs the TPM work. `UnsealPassword` and `UnsealKeyring` are
`Authentication`-class credential releases that unseal a secret from the TPM;
`UnsealPassword` does it after the face match. `ResealPassword` unseals the
armed envelope and reseals it when it no longer matches. `irlume identify` sends
`Identify`, a capture and match with no unseal, and `irlume status` sends
`ListProfiles`, a `Status`-class request. `irlume status` therefore stands in
for the connection and queueing of a session request, not for the TPM work
`UnsealKeyring` and `ResealPassword` perform.

A sign-in with a live enrolled face at the real greeter, and a typed-password
sign-in for the session kinds, confirm that the module's own requests get a
valid reply. They are recorded as confirmed. Each runs inside a trace
recording ([Timing](#timing)), and the `span_us` of its `UnsealPassword`,
`UnsealKeyring` or `ResealPassword` operation is the unseal time for that
request kind on that machine. No CLI stand-in performs the TPM work
`UnsealKeyring` and `ResealPassword` do at session opening; the confirmed
typed-password sign-in's spans are their only source.

## Timing

Around each run:

```sh
sudo irlume trace record --duration 120s --output FILE.jsonl
irlume trace analyze FILE.jsonl
```

What `trace analyze` reports (`crates/irlume-cli/src/trace.rs`):

- One block per operation id, headed `Operation ID (CLASS)`. A completed
  operation with stage timings prints `span_us`, `stage_union_us` and
  `residual_us` (`render_analysis`). `span_us` is the daemon-side duration
  of that request: from its earliest record or reconstructed stage start to
  its last record. For a queued request the earliest stage is `IngressParse`,
  measured from before the request is read
  (`serve_peer_until` in `crates/irlume-daemon/src/main.rs`).
- An operation with no stage timings prints `no stage timings` and no
  duration; one cut off before its `OperationFinished` prints `REFUSED`
  (`render_analysis`).
- The whole analysis is refused, with no numbers, for a trace older than
  schema 5, an operation id reused across classes or after its completion,
  timestamps that go backwards within an operation, or any dropped events
  (`analyze`).
- A request answered on the connection thread before it is queued creates
  no timed operation, so the trace gives it no duration. That covers any
  request served before the engine is ready, and a `Status`-class request
  that the inline status path answers; `Health`, `FaceSensorStatus` and
  `ResealPassword` are `Status`-class (`diagnostic_operation_class` in
  `crates/irlume-daemon/src/main.rs`).

Time every run on the client side with its stand-in, from sending the
request to receiving its complete reply. `span_us`, when the request has one,
is recorded beside the row as context, never as `M`:

```sh
/usr/bin/time -f %e irlume identify   # face kinds
/usr/bin/time -f %e irlume status     # session kinds
```

Record the cold start for every cold run beside its row, as context only
(it is never added to `M`), from
`journalctl -u irlumed -o short-monotonic`: from socket activation (the
`irlumed: using the socket systemd bound (socket activation)` line) to the
ready line. Before it starts, a campaign names one line as its ready marker
and uses it for every row, so the rows stay comparable. The daemon logs
`irlumed: socket ready at ...; requests queue while startup finishes`
before its engine has loaded, so that line alone does not end the cold
start.

## Decision rule

A row's slowest valid reply `M` is the maximum, over its runs, of the
end-to-end reply time the client observes: from the moment the stand-in's
request is sent to the moment its complete reply is received, taken once per
run on the client side. The journal's cold-start figure is recorded beside
the row as context and is never added to `M`.

For a row whose request kind unseals (`UnsealPassword`, `UnsealKeyring`,
`ResealPassword`), `M` is that client-side maximum plus the unseal time from
the campaign's confirmed sign-in on the same machine ([Runs](#runs)), added
before the bound rule below is applied. For `UnsealPassword` that span also contains the face
match, so the sum overstates `M`; it never understates it. The row records
that an unseal time was added and its value. A campaign with no confirmed
sign-in for an unsealing kind has no `M` for that kind and sets no bound.

One bound per campaign, from the largest `M` across the campaign's rows
(cold, from a stopped daemon, and warm): `ceil(1.5 * M)` seconds when that is
below 25; otherwise 25 stays, and the daemon-restart case rests on P1 (a
closed or reset connection returns to the password at once) and P3 (a backend
switch stops the socket before the service, so `connect()` fails at once)
alone. fprintd on Debian uses 10 s; that is the reference, not the decision.

## Record

Each measurement campaign appends its rows, then one line under them that
states the campaign's single bound and the row it came from. A change to
`DAEMON_REPLY_BUDGET` cites its campaign's rows.

| Date | Machine | Build identity | Engine | State | Request kind | Stand-in | Unseal time added | Sign-in confirmed | Runs | `M` | Context (ready marker, cold start, `span_us`) |
| ---- | ------- | -------------- | ------ | ----- | ------------ | -------- | ----------------- | ----------------- | ---- | --- | --------------------------------------------- |
