# Code style

How this codebase solves the problems it keeps running into. Every rule here was
derived from code already in the tree, and every example is a real one,
simplified.

`CLAUDE.md` is the rulebook — what may exist, the runtime contracts, the
verification gate. This file is narrower: given that a thing is allowed, it
says which of the several working ways to write it this repository has settled
on. Sections are numbered so a review finding can point at one.

---

## 1. Controller state

### 1.1 Atomics for flags and snapshots, `coreMutex` for transitions

Engine start/stop bodies hold `coreMutex`. Anything read from another
goroutine — running flags, link state, cached JSON payloads — is an atomic:

```go
current       atomic.Pointer[engineSession] // the controller's; nil = none
linkProbeMs   atomic.Int64                  // the session's; snapshot
serverSelJSON atomic.Value                  // the session's; string, "" = none
```

A field guarded sometimes by the mutex and sometimes not is a finding. So is a
new `sync.Mutex` where the existing pattern (one small mutex per subsystem:
`statsMu`, `ipFetchMu`) already has an owner for that state.

### 1.2 Background loops: quit/done, stop before close

Every loop a session starts follows `startLiveness`'s shape — local
channel copies, `close(quit)` to stop, `<-done` to wait:

```go
quit := make(chan struct{})
done := make(chan struct{})
s.selWatchQuit, s.selWatchDone = quit, done
go func() {
    defer close(done)
    for {
        select {
        case <-quit:
            return
        case <-ticker.C:
        }
        ...
    }
}()
```

The stop side **swaps the pointers out under `loopsMu`, then closes and waits
outside the lock** — holding a lock across the wait deadlocks any loop that
needs it, and the swap is what makes a second concurrent stop safe instead of a
double-close panic. A blocking call inside the loop takes a context the loop
cancels when `quit` closes (the liveness probe), so a stop never waits out the
call's timeout. A loop reading an engine instance stops **before** the instance closes: a
stop ends the session's loops (`engineSession.end`) ahead of the goroutine that
closes its engine. A `time.Sleep` poll, a `context.Context` where the
tree uses channels, or a goroutine with no done-wait are findings.

One sanctioned exception: the external-IP fetch worker (`ipresolve.go`) is a
single-flight busy/again worker with a generation counter instead of
quit/done. A stop cancels the round and waits, outside `ipFetchMu`, for the
fetch goroutine. That goroutine returns at once on the cancel and never waits
for an engine's dial. Nothing the worker produces may escape an ended session or
an exit it no longer has — the round reads its config and the generation under
`ipFetchMu`, and the generation is re-checked under that lock before the state
is stored. Copy that
shape only with the same guarantee.

The deferred event queue (`deferredStatus`, `status_sink.go`) is the second:
a process-lifetime drain started on demand, with no quit/done, because
`emitStatus` must never block on it. It delivers in emission order, its lock is
never held across a callback, and past `maxDeferredStatus` it sheds the oldest
`LogEvent`/`ConnEvent` only. The status sink it calls must not block.

The third is a listener's accept loop (`internal/linkrelay`). Its stop flips
`closed` under the relay's mutex, cancels the context the dials took, closes the
listener and the open connections, waits for the accept loop (`serveDone`) and
for every handler (a `WaitGroup`), and only then releases what the handlers
used. Whoever stops it second waits on `stopped` instead of returning early, so
a stop always returns with the link released. An accept error that is not a stop
ends the relay through the same path. A single-use listener has no stop to
call: its lifetime or its first login closes it, and the connection it carries
ends with either side.

The fourth is a tunnel's watch of its routes (`tunnel_watch.go`). The tunnel's
close ends it with `quit` and does not wait: the watch may be what closes the
tunnel, and a loss it still reports ends nothing, since `endLostTunnel` acts only
on the tunnel that stands.

A start that races a stop is caught by `sessionGen`: the start captures the
generation, the stop bumps it in `endCurrentSession`, and the start's tail
(`finishStart`) ends the loops its session armed after that. Without it a stop
landing in the tail leaves them running — on desktop the liveness prober would
then measure the physical NIC and the IP fetch would publish the user's real
address as the tunnel exit.

### 1.3 Session state: cache, clear, replay

State a reattaching client needs (last ServerEvent/IPEvent) lives in
`atomic.Value` JSON strings with three obligations, all in one change:

- set through one function that dedupes by payload before emitting,
- cleared in `engineSession.end`,
- replayed in `replaySession`.

New session-scoped state that misses one of the three legs is a finding.

Process-global environment as per-connection state (`applyGeoAssetsDir`) is a
fourth, narrower shape: snapshot-on-first-override and restore-at-the-next
opt-less start, mutated only under `coreMutex`, and applied at the top of every
start path that loads geo data. An engine that reads the variable but skips the
call inherits the previous session's override.

## 2. Events

### 2.1 One emitter

Everything reaches Dart through `x.emitStatus(code, message)`. Only
`LogEvent`/`LogError` obey the verbosity gate; never add gating for other
codes, and never post to the sink directly. During an FFI call `emitStatus`
defers through `deferredStatus` (§1.2) instead of calling the sink.

Log lines go through `emitLog(level, component, message)`, and the level is the
writer's: an engine's own severity (xray's message, mihomo's event, zap's level
in tun2socks), or
`logfmt.Warnf`/`logfmt.Errorf` for the core's own lines, a plain `log.Printf`
being info. Those two write the level as the line's leading token ("warn: ",
"error: "), which is the one place the standard log path reads a level from
text; nothing reads one out of the message's words. The level alone picks the
verbosity gate and `LogEvent` versus `LogError`.

`emitLog` scrubs a line's text before its JSON is built, and `emitStatus`
scrubs the lifecycle and stats-error texts (`logfmt.Scrub`). xray's lines
arrive with addresses masked ("half"); the inspector reads the unmasked access
record. A scrubber pattern is tested against `internal/logfmt/testdata/
engine_lines.txt`, real lines with made-up credentials, which a line without
one must pass unchanged, and its own case goes in `testdata/scrub_cases.txt`
rather than in the test source: Defender on Windows quarantines a test binary
that embeds some of these links.

### 2.2 Payloads: marshal structs, dedupe before emit

Event payloads are small structs with json tags, marshaled — see
`externalIPState`, `serverinfo.Selection`. The one exception is the 1 Hz stats
line, which stays `fmt.Sprintf` on purpose. Emit paths dedupe by comparing the
new payload string to the cached one; an event that re-fires identical data on
a timer is a finding.

Fields are add-only with `omitempty` for optionals. Renaming or repurposing a
field breaks the Dart parser silently — the plugin's `tryParse` returns null
and the event vanishes.

### 2.3 A new event code lands in four places

`controller.go` const, the plugin's `GlitchVpnCoreFfiEventCode` (same value),
a payload struct, a smoke assertion. A diff adding fewer than four is
incomplete.

## 3. Engine wiring symmetry

Both engines' starts have three branches, shared in `engine_session.go`, and a
feature lands in all three:

- already running → emit `EngineAlreadyRunning` + `EngineConnected` +
  `reemitSessionState()` + `startStats`,
- fresh start goroutine (`runStart` around the engine's own launch) → on error:
  `EngineError`; on success: session-state init, IP-resolve config, liveness
  (`watch`), stats, `EngineConnected`,
- stop handler → stop loops and clear state **synchronously**, then the async
  teardown goroutine.

A change of session under a standing tunnel is the same for both engines too
(`session_change.go`): the core pauses the flow switch and closes the running
engine. `startOnTunnel` brings up the engine that takes over the waiting flows.
A failed start uses the same path to restart the previous configuration.

A fourth, narrow leg sits between the guards and `EngineConnecting`: rejecting
a malformed request (`optsFromRequest`). It emits `EngineError` and ends
nothing: the caller's request never became a session, and the live one is what
the guards above just protected.

A feature wired into xray but not mihomo (or vice versa) without a stated
reason is a finding.

## 4. Build-tag composition

- A file that imports an engine's packages carries that engine's negative tag:
  `//go:build !no_xray` on `xray_selection.go`, `!no_mihomo` on
  `engine_mihomo.go`. Shared code (`serverstate.go`, `ipresolve.go`,
  `liveness.go`) imports no engine packages.
- Engine registration is a build-tagged `init()`; shared code reaches engines
  only through `engineRegistry` and the `Engine` interface.
- Stubs exist for excluded compositions (`tunnel_stub.go`, `tun2socks_stub.go`,
  `ipc_stub.go`); a new cross-cutting symbol referenced from shared code gets
  a stub in the same change.
- Anything mihomo-TUN related needs `with_gvisor` in tests; the CI matrix and
  the `go list -deps` license guards are the arbiter.
- `internal/serverinfo` deliberately re-parses links the engines also parse:
  it is imported by untagged code and must not reach `xrayconfig` /
  `mihomoconfig`. The mirrors (the `+`-as-space rule in remarks, the port a
  link may leave out) move together — a change to link parsing lands in both,
  or a link the engine accepts reports an empty host in the ServerEvent.
  `ss://`, `vmess://`, the socks and http proxy links and the WireGuard links
  are the exception: `internal/sharelink`, `internal/vmesslink`,
  `internal/proxylink` and `internal/awgconfig` import no engine, so the
  builders and serverinfo read them through that one parser instead of
  mirroring it.

## 5. Opts

`EngineStart` knobs ride `Opts map[string]string`.

- Keys are camelCase and parsed only in `optsFromRequest` into typed
  `engineOpts` fields — engines never read the raw map.
- Parsing is forgiving with an explicit default: `boolOpt`, `intOpt`,
  `probeURLOpt` (rejects non-http(s) instead of failing the connect). A
  tri-state "on unless explicitly disabled" reads presence first:

```go
resolveIP := true
if v, ok := o["resolveExternalIp"]; ok && strings.TrimSpace(v) != "" {
    resolveIP = boolOpt(v)
}
```

- Engines ignore fields they do not support; an opt must never error an
  engine that has no use for it.
- Routing payloads are the exception to forgiving parsing: malformed
  `routingTiers` fails the connect instead of degrading — silently dropping
  block rules would bypass the kill-switch. `domainStrategy` is the other
  exception (rejected in `buildXray`): a typo silently falling back to AsIs
  would disable IP-rule matching for domain-form requests. The two reject
  through different channels — `routingTiers` synchronously (error return +
  `EngineError`), `domainStrategy` asynchronously (`EngineError` only), because
  untagged `engine.go` cannot import `xrayconfig` to learn the value set.
- A matcher one engine cannot carry intact is refused for all of them, in
  `routing.Profile.Validate` (run by `routingFromOpts`), never inside one
  engine's config builder: the same rule list must mean the same on every
  engine. The CSV rule keys are refused outright, as keys no engine reads.
- A builder reads a tier through `routing.Tier.Steps`, the tier as
  first-match rules, never through the raw `Block`/`Direct`/`Proxy` lists:
  the order inside a tier lives in one place.

## 6. Comments

The full rule is CLAUDE.md §2.7. In this tree it means: doc comments carry a
contract or a trap, not a restatement of the signature; struct fields carry
value domains (`// vless | trojan | ss | hysteria2 | awg`); one-liner
functions carry nothing.

```go
// Bad — restates the name.
// localEngineRunning reports whether the local engine is running.

// Good — the trap the code cannot say.
// Android liveness via UAPI counters - our package is excluded from the VPN there.
```

## 7. Tests

- Unit tests construct a bare `&CoreController{}` and register a capturing
  sink via `setStatusSink` (package-internal, no replay side effects);
  restore with `t.Cleanup`.
- Geo fixtures are built in-process with `proto.Marshal` over the v2fly
  `router.GeoSiteList`/`GeoIPList` shapes, never checked in; every fixture
  carries a `CN` list, because mihomo validates a .dat by loading that one.
- Asserting on engine log text (`eventLog.waitForLog`) is allowed only when the
  observable is unreachable otherwise — a loopback stub cannot receive traffic
  from the NIC-bound direct outbound, so the DNS split is read from xray's own
  "will use DNS in order" line. The shape includes
  `core.ApplyStatusVerbosity(2)` with a `t.Cleanup` restore.
- A protocol stub the engine talks to (the UDP DNS responder) lives in the test
  file that needs it and answers the minimum that engine asks for; shared
  harness pieces belong in `smoke_test.go`.
- Timing knobs that tests need are package vars (`selectionWatchInterval`),
  overridden and restored in the test, not exported.
- Table tests where variants differ by data; separate funcs where they differ
  by flow. Test names say the behaviour, not the method.
- End-to-end behaviour belongs in `internal/smoke` behind the `integration`
  tag: `startProxyEngine` + `captureEvents` + local `httptest` upstreams. The
  smoke `TestMain` pins `SetServiceIPC(false)`; any new test binary touching
  engines does the same.
- Live tests read `GLITCH_LIVE_LINKS_FILE` and skip when unset. Links are
  never committed, never logged.
- `-race` is clean for `./internal/...`. It is **not** clean for the smoke
  suite with a leastping balancer: xray-core's `GetObservation` reads the
  observer's status slice without its lock (v26.10.21
  `app/observatory/observer.go:41`) and its own router hits that on every
  dispatch. Do not chase those reports, and do not consume `GetObservation`
  from our side — the xray pick is read from traffic counters instead.

## 8. Windows service IPC

- Local-first: a command acts on the in-process engine when one runs and
  forwards otherwise (CLAUDE.md §2.6). New code paths inherit this by calling
  the existing `engineStop`/`startStats` helpers rather than
  `serviceXxx` directly.
- A new pipe command is three pieces in one change: `dispatchCommand` case,
  `serviceXxx()` wrapper in `ipc_windows_client.go`, no-op stub in
  `ipc_stub.go`.
- Events need nothing: every `emitStatus` pair traverses the pipe as-is.
- The service gates an `engine_start` before the engine sees it, in
  `dispatchCommand` alone: a refusal answers with one of the reply constants,
  and a request that runs is rewritten to the service's own folder
  (`stageGeoAssets`). §5 still holds for the engines: they read `engineOpts`,
  never the map the service rewrote.
- A path a caller names is opened through `openWithoutFollowing`, which
  refuses a reparse point anywhere on the way on the handle it opened. No
  look-then-open check of a caller's path: the look follows what the open
  would, and tells the caller what lies behind it.
- A client reaches the service only through `dialService`, which takes the
  pipe name the service published, dials at identification level (the service
  reads the caller's token from it), and refuses a pipe that LocalSystem or the
  Administrators group does not own or that a process other than the
  service's serves. An event client writes one byte first,
  so the service can read who subscribes.
- The service checks the caller on every command, not once per connection,
  and runs the command under `pipeAccess.runAdmitted`, which a change of
  served user waits for: a `dispatchCommand` case returns promptly and never
  waits on another command.
- Each pipe's connections live in a `pipeConnections`, which caps them in
  total and per account and closes the ones no longer admitted; a caller past
  its share of the command pipe gets `tooManyConnectionsReply`, never
  `accessDeniedReply`. Dropping a
  connection means closing it, never only forgetting it: a peer that stops
  reading would otherwise keep it, its goroutines and its queue.
- A service pipe is never closed while the service runs: a name freed for a
  moment is any account's to take. The service opens both pipes under fresh
  names before it publishes them, withdraws the names before it closes the
  pipes, and does not start if it cannot publish. A change of served user
  runs `onServedUserChange` under the change's write lock, and
  `followServedUser` rewrites each descriptor in place.
- A read the service's access rests on is retried, not trusted to the next
  notice: `pipeAccess.refresh` hides the traffic at the first failure, doubles
  its delay up to a cap, falls back to the state that admits the fewest
  (nobody served) when the grace period ends, and keeps reading after it.
- The command payload is a flat JSON object with snake_case action names
  (`replay_session`, `listen_stats`) and explicit field names — no positional
  data.
