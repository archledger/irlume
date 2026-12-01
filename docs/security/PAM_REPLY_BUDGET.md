# PAM reply budget

`pam_irlume.so` waits at most `DAEMON_REPLY_BUDGET` (in
`crates/irlume-pam/src/lib.rs`) for one reply from `irlumed` once the daemon
has accepted the connection. A closed or reset socket returns to the password
at once; this budget is the only wait left when the daemon accepts and never
answers. The value is 25 s. It changes only with a measurement recorded in the
table below, and the change cites its row.

## What is bounded

One number for every install, Hybrid included: the module cannot know which
engine the daemon runs without asking the socket. It covers every request a
sign-in and a session opening send:

- `Health` and `FaceSensorStatus`, which already share their own 1.5 s
  deadline (`privileged_face_is_rgb_only`);
- `UnsealPassword` or `Authenticate`;
- `ResealPassword` and `UnsealKeyring`.

The wallet-salt helper keeps its own 15 s
(`WALLET_SALT_HELPER_TIMEOUT`, `crates/irlume-common/src/client.rs:41`).

## Machine

The slowest supported machine the owner names, recorded by CPU model, memory
and storage. Measure both engines, Hybrid and LiteRT.

## States

- Cold: `sudo systemctl stop irlumed.service`, with the socket left active, so
  the request socket-activates the daemon.
- Warm: the daemon already running and idle.

## Runs

10 runs per engine, state and request kind. The face kinds (`Authenticate`,
`UnsealPassword`) run with a live enrolled face at the real greeter. The
session kinds (`ResealPassword`, `UnsealKeyring`) run through a typed-password
sign-in.

## Timing

Around each run:

```sh
sudo irlume trace record --duration 120s --output FILE.jsonl
irlume trace analyze FILE.jsonl
```

What `trace analyze` reports (`render_analysis` and `analyze` in
`crates/irlume-cli/src/trace.rs`):

- One block per operation id, headed `Operation ID (CLASS)`. A completed
  operation with stage timings prints `span_us`, `stage_union_us` and
  `residual_us` (`trace.rs:630-720`). `span_us` is the daemon-side duration
  of that request: from its earliest record or reconstructed stage start to
  its last record. For a queued request the earliest stage is `IngressParse`,
  measured from before the request is read
  (`crates/irlume-daemon/src/main.rs:4353`, `serve_peer_until`).
- An operation with no stage timings prints `no stage timings` and no
  duration; one cut off before its `OperationFinished` prints `REFUSED`
  (`trace.rs:648-675`).
- The whole analysis is refused, with no numbers, for a trace older than
  schema 5, an operation id reused across classes or after its completion,
  timestamps that go backwards within an operation, or any dropped events
  (`trace.rs:968-1081`).
- A request answered on the connection thread before it is queued creates
  no timed operation, so the trace gives it no duration. That covers any
  request served before the engine is ready, and a `Status`-class request
  that the inline status path answers; `Health`, `FaceSensorStatus` and
  `ResealPassword` are `Status`-class (`diagnostic_operation_class`,
  `crates/irlume-daemon/src/main.rs:7643`).

Every run's `M` comes from a client-side end-to-end time; `span_us`, when a
request kind has one, is recorded beside the row as context, never as `M`.
Time every run on the client side, from sending the request to receiving its
complete reply, with the command for its kind; `irlume status` stands in for
the camera-free requests, and the row names the command used:

```sh
/usr/bin/time -f %e irlume identify   # face
/usr/bin/time -f %e irlume status     # camera-free
```

Record the cold start for every cold run beside its row, as context only
(it is never added to `M`), from
`journalctl -u irlumed -o short-monotonic`: from socket activation (the
`irlumed: using the socket systemd bound (socket activation)` line) to the
ready line. Name the line used as ready in the row: the daemon logs
`irlumed: socket ready at ...; requests queue while startup finishes`
before its engine has loaded, so that line alone does not end the cold
start.

## Decision rule

The slowest valid reply `M` is the maximum, over all runs (cold, from a
stopped daemon, and warm), of the end-to-end reply time the client observes:
from the moment the request is sent to the moment its complete reply is
received, taken once per run on the client side. The journal's cold-start
figure is recorded beside the row as context and is never added to `M`.
The bound is `ceil(1.5 * M)` seconds when that is below 25; otherwise 25
stays, and the daemon-restart case rests on P1 (a closed or reset connection
returns to the password at once) and P3 (a backend switch stops the socket
before the service, so `connect()` fails at once) alone. fprintd on Debian
uses 10 s; that is the reference, not the decision.

## Record

Each measurement run appends one row. A change to `DAEMON_REPLY_BUDGET` cites
its row.

| Date | Machine | Build identity | Engine | State | Request kind | Runs | `M` | Resulting bound |
| ---- | ------- | -------------- | ------ | ----- | ------------ | ---- | --- | --------------- |
