# CLAUDE.md

Rules for agents working in this repository. These override default behaviour.

## 1. What this project is

libglitchcore is a Go library built as a C shared library (`-buildmode=c-shared`)
that runs VPN engines behind one FFI surface: **xray** (VLESS / VMess /
Trojan / Shadowsocks / Hysteria2 / SOCKS5 / HTTP, and WireGuard from a stored
outbound) and **mihomo**
(Hysteria2, TUIC, AnyTLS, WireGuard and AmneziaWG). It is
consumed by the Flutter plugin
`glitch-vpn/glitch_vpn_core_plugin`, which downloads release binaries pinned by
version + sha256. Platforms: Android, Windows, Linux.

The FFI shell is `main.go` (package main, cgo exports). Everything else lives
under `internal/`. One `CoreController`, one session at a time, which another
can take the place of while the tunnel stands (*Changing the session*).

### Decisions already made — do not re-litigate

| Topic | Decision |
|---|---|
| FFI surface | **Frozen by default.** New data flows ride the status port as new event codes; new knobs ride `EngineStart`'s `Opts` map. A new C export is a last resort: it changes `libglitchcore.h`, forces ffigen regen in the plugin (CI fails on drift) and needs a service IPC command on Windows |
| Engine composition | Negative build tags `no_xray` / `no_mihomo`; the tagless build links everything. `with_gvisor` is always on in real builds and tests |
| TUN layer | One per session. The main variant (no tag) runs both engines on our sing-tun fork (`github.com/glitch-vpn/sing-tun`): the core's own tunnel (*The tunnel*) hands each the flows of sing-tun's gVisor stack, xray at its dispatcher and mihomo at its TUN listener's handler, and it links no tun2socks; sing-tun's Wintun binding creates the adapter. With `with_tun2socks`, xray uses the bridge. Mihomo uses it only in a build with xray on Windows or on Android with `GLITCH_MIHOMO_ANDROID_BRIDGE=1`. Elsewhere mihomo keeps the core's sing-tun tunnel. "One Wintun binding" means one binding drives the adapter in a process: a package a build links but never calls (sing-tun's Wintun in the alternative, reached through mihomo's listener) does not count. On Windows the main variant's binding loads the `wintun.dll` beside the module that holds the core, by full path and never from the search path (the tun2socks variant's upstream binding loads by name from the executable's directory); no copy of Wintun is built into a binary. The service and an elevated in-process core create the adapter once, in the background (`KeepDesktopAdapter`, which `InitializeController` and the service call, never `Initialize`, so a test cannot create one), under `desktopAdapterGate`; the fork's `New` starts every session of both engines on it, and a session's close clears the routes, addresses and DNS set by hand and leaves the device (and what Windows gives an interface), which goes with the process or the service's orderly stop. A connect tries a failed create again under the gate (`claimDesktopAdapter`, both engines), and makes the adapter anew when Windows holds it disabled, removed or under an interface id that is not its name's (`makeAdapter`: Windows keeps both over a removal and a restart, so the device is removed first); and a connect that finds the name held by another process fails before a device is opened, with the reason in the status (`errAdapterHeld`, naming the other core), rather than run on an adapter that goes with its owner. The keeper is built only where sing-tun drives the TUN (the bridge creates its own adapter when it drives the TUN). xray-core's TUN, WireGuard and masque packages link `golang.zx2c4.com/wintun`, which no config the core builds uses: `go.mod` replaces it with `third_party/wintun`, a stub that refuses every call in the main variant and the upstream binding, copied, under `with_tun2socks`; the CI guard holds the linked package to the stub's file list. `make build TUN_LAYER=tun2socks` builds the alternative. CI builds and tests every composition in both variants |
| Licensing | Repo is MIT; compositions with mihomo are GPL-3.0 combined works via `sing`, and so is every main-variant composition with xray, which links sing-tun. Only the xray-only tun2socks variant is GPL-free (the person, 2026-11-05). CI `go list -deps` guards keep excluded engines out of the link, and tun2socks out of the main variant |
| Deploy builds | A release's libraries come from CI's `make build` (Docker). A Windows machine with mingw and the Dart headers builds the Windows DLL, the service and Wintun into `build_output/ffi/windows` by hand, with the Makefile's tags and ldflags, for an app walked on a local link (`LIBGLITCHCORE_LOCAL`) before a release |
| Windows elevation | Client library forwards engine commands to the `GlitchVpnCore` system service over named pipes (`useServiceIPC`); proxy mode stays in-process |
| Language | Everything in the repo is **English** (code, comments, commits, docs) |
| Docs tone | Dry, human, no AI-writing tells, no product branding — technical names only (libglitchcore, glitch_vpn_core) |

## 2. Hard rules

1. **Do not add or change C exports casually.** Prefer an event code + `Opts`
   key. If an export is unavoidable, say so and account for: header change,
   plugin ffigen regen, Windows service `dispatchCommand` case + client
   wrapper + `ipc_stub.go` stub. Android-only JNI methods use private C
   shims in `notif_stats_android.go` and `notif_jni_android.c`.
2. **`//export` preambles use plain C types only.** Anything included there
   leaks into `libglitchcore.h` and breaks ffigen (see
   `notif_stats_android.go`). JNI and other native headers stay in `.c` files.
3. **Engine-specific code lives in build-tagged files.** A file importing
   `xray-core` or `mihomo` packages carries the matching
   `//go:build !no_*` tag. The CI matrix (3 compositions, each in both TUN-layer variants) and the
   license guards must stay green.
4. **Any test touching `internal/core` engine or stats paths calls
   `core.SetServiceIPC(false)` in `TestMain`.** `useServiceIPC` defaults to
   true on Windows; without this a test process attaches to the user's real
   running VPN service and can stop their session or its stats stream. Note
   that `SetStatusSink` is one of those paths: registering a sink replays the
   session, and on a client build that means an IPC command to the service.
5. **No config contents in logs or event payloads.** Share links and INI
   configs carry credentials. `ServerEvent` deliberately exposes identity only
   (name/host/port/protocol); keep it that way unless an opt explicitly asks
   for more. A wrapped error can still quote a link, so every log line passes
   `logfmt.Scrub` on its way out (`emitLog`, before the JSON is built), and so
   does the foreign text put into a status: a stats error in `emitStatus`, an
   engine's error in `startFailureText` and `emitEngineError`. The lifecycle
   words the app matches (`Connected`, `Port in use: …`) are the core's own and
   are never scrubbed; a new free-text path goes through one of these. A proxy
   session's login and password are no pattern's to find, so the engine's start
   registers them with `logfmt.AddSessionSecrets` once it is the session that
   runs (`beginProxySession`). Nothing removes a value: a client connection of
   an ended session still writes it, and the next session adds its own. Live-test
   links live outside the repo (`GLITCH_LIVE_LINKS_FILE`), never committed.
6. **Cross-process routing is local-first.** `engineStop` / `engineIsRunning`
   / `startStats` / `stopStats` act on the in-process engine when one runs and
   forward to the service only otherwise. A proxy-mode session must never
   translate into a command against the service's session.
7. **Comments: prefer silence.** A comment exists only for a non-obvious WHY,
   a contract, or a trap the code cannot express. Never restate the code,
   never narrate history, never explain what a name already says. One short
   line beats a paragraph.
8. **Report honestly.** If tests fail, say so with output. Never claim a build
   passed without running it. No partial work flagged as "caveat: X later" —
   implement properly or ask to defer.

## 3. Repository layout

```
main.go                    # the entire cgo/FFI shell (//export functions)
notif_stats_android.go     # Go exports for Android notification and reset JNI
notif_jni_android.c        # Android GlitchVpnService JNI methods, and the calls into it
session_guard_android.go   # binds those calls: the session guard and the session's end
internal/
  core/                    # controller, engines, stats, liveness, ipresolve,
                           # session state, Windows service + IPC, platform TUN
  xrayconfig/              # share links and stored Xray outbounds (document.go) -> xray config (+ balancer/observatory)
  mihomoconfig/            # share links -> mihomo config (+ proxy group)
  awgconfig/               # awg:// / wireguard:// / wg:// / INI parsing for mihomo
  serverinfo/              # link -> display identity for ServerEvent
  sharelink/               # URL-shaped links parsed with credentials kept out of errors
  vmesslink/               # vmess:// (base64 JSON and URI) -> one shape
  proxylink/               # socks:// and http(s):// proxy links -> one shape
  pinger/                  # MeasurePings (standalone per-engine probes) and the dial through one link
  linkrelay/               # OpenLinkRelay/CloseLinkRelay: a loopback SOCKS5 listener over that dial, no session; OpenSingleUse: one for a single connection
  linkcheck/               # CheckLinks: offline per-engine link checks
  linkverdict/             # refusal codes and safe verdict details
  xraydialer/              # xray system dialer, sockets each instance dials under a tag of its own (closed with it), sweep of its gRPC/XHTTP map entries
  xraydialer/instance/     # xray instance construction and outbound checks
  liveness/                # up/down debounce tracker
  smoke/                   # end-to-end self-verification (integration tag)
  loopbackport/            # loopback ports free on TCP and UDP, for the tests
  routing/ dnsconfig/ logfmt/ conninspect/ procname/
cmd/cutcount/              # counts where a network cuts connections to servers; part of no release
tools/gonotices/           # writes THIRD_PARTY_GO_MODULES.txt (make notices)
third_party/nolzo/         # stub for github.com/rasky/go-lzo (GPL-2.0 only): refuses LZO
Makefile, Dockerfile       # deploy builds (Docker)
.github/workflows/         # ci (tag matrix + license guards), release
wiki/                      # user-facing docs (GitHub wiki page names);
                           # README stays short and links here
```

## 4. Runtime contracts

### Status port events

`(int32 code, string message)` posted to the registered Dart port; in service
mode the same pairs traverse the event pipe unmodified. The registry:

| Code | Name | Payload |
|---|---|---|
| 300 | StatsEvent | `{"rx","tx","durationMs","rssBytes","goMemBytes"[,"linkUp","probeMs"]}` |
| 301 | StatsError | text |
| 302 | ServerEvent | `serverinfo.Selection` JSON — connected server + pool; re-emitted on change and on replay |
| 303 | IPEvent | `{"ipv4","ipv6","ipv4Error","ipv6Error","ipv4Country","ipv6Country","ipv6Verdict"}` — external IPs fetched through the tunnel, each with the country Cloudflare's trace (`https://1.1.1.1/cdn-cgi/trace`, `https://[2606:4700:4700::1111]/cdn-cgi/trace`) names for it: two upper-case letters, absent when the trace names none (`XX`, `T1`) or failed and ipify answered instead. `ipv6Verdict` is always present: `absent` when the exit's IPv6 decision reads absent (IPv6 flows through it are reset), `unknown` otherwise |
| 304 | OwnTrafficEvent | `{"revision","generation","phase"[,"reason"]}` — app-owned traffic path state, replayed on reattach |
| 305 | PingResultEvent | `{"runId","index","engine","alive","delayMs"[,"error"]}` — one result as each link probe finishes |
| 400/401 | LogEvent/LogError | logfmt JSON `{ts,level,component,message}`; 401 is level error or fatal; the only codes gated by verbosity |
| 402 | ConnEvent | connection inspector record; a mihomo client's connection is sent as its dial succeeds or a rule refuses it, through the deferred queue, never waiting for the sink. `recording` numbers the recording it was matched under: the number grows as the inspector is turned on or off and as a session ends (`recordingSwitch`), and an event of an earlier one is dropped where it is delivered: at the sink, in the service's queue and in the client, which knows the service's number from the answer to `set_conn_inspector` |
| 500–507 | Engine lifecycle | text; `[<engine>] <what>`. 504 ends with `: TUN still open` when the tunnel did not close within the stop's 5 s: an old reader can still take packets from the platform's TUN |
| 508 | ServiceReattached | text `[service] Reattached`; Windows client builds: emitted once each time the client subscribes again to the service's event pipe after an earlier subscription (never on the first) and the service has answered, so what was set on the service is to be set again |
| 509 | ServiceGone | text `[service] Gone`; Windows client builds: the service process that took the client's last subscription or engine start is no longer the service's (not running, uninstalled, or another process id). Once for each process, within half a second of its end, and before 508 when another process took its place. A pipe that breaks, is busy or refuses access with the same process behind it says nothing. It tells nothing about a session: the caller asks `EngineIsRunning` |
| 510 | SessionSwapEvent | `{"id","instance","revision","phase","engine","from"[,"reason","text","swapOf","leftOut"]}` — see *Changing the session* |
| 511 | SessionSnapshotEvent | `{"instance","revision","engine","leftOut"[,"open","last","swapOf"]}` — the session and its latest change, after every 501: a start's, a replay's and an "already running"; also the end of a replay when no session runs |
| 600 | HotspotSharingEvent | `{"shared":"tunnel"\|"wifi"\|"none","blocked","error"}` — Windows only, see *Hotspot sharing*; a share ICS refused is `shared:"none"` with an `error` |
| 601 | TrafficBlockEvent | `{"on","localNetworks"[,"error"][,"awaitingKeep"][,"notKept"][,"trial"][,"linkRelay"]}` — Windows only; the PC-wide block, after every change (a repeat of the same payload included) and at service start, replayed by `replaySession`. `error` is a change or a start that could not apply it. `awaitingKeep` is the seconds left on the service's clock while a turn-on waits to be kept, and `trial` is the id a keep must send back. `notKept` is a turn-on the service put back, once: when the wait ends, and, after a restart or a reboot, the first time a subscribed client is sent it. `linkRelay` is `true` from a service that has the command `link_relay` (*A relay past the block*) |

Adding a code means: const in `controller.go`, the same value in the plugin's
`GlitchVpnCoreFfiEventCode`, payload struct with json tags, and a smoke
subtest. Payload fields are add-only — the plugin parses leniently but renames
break it.

Startup errors use `EngineError` with `[<engine>] Failed to start: <error>`.
When another process holds the desktop adapter, the text is
`[<engine>] Adapter held: <error>`. A proxy-mode start whose port another
socket holds ends with `[<engine>] Port in use: 127.0.0.1:<port>`, with nothing
left running: xray reads it from its listener's bind error, and the core binds
mihomo's proxy listener itself (`listenProxyInbound`), since mihomo's executor
only logs a failed bind. The proxy login that `Scrub` removes (as given,
percent-encoded, and as `login:password` in base64) stays removed for the life
of the process; the engine's start adds the login of the session that runs.

The core owns mihomo's proxy listener and the connections it accepts
(`proxyClients`): the session's end, however it comes, closes them before the
port is given back, so a connection a client kept over the stop is not served
by what is left of the engine. xray closes its own, a SOCKS5 association's
control connection a moment later or not at all.

With a login mihomo's session holds the UDP port too and carries nothing on
it, since mihomo names that port to a client that asks for UDP
(`listenProxyInbound`); a UDP socket already on it reads `Port in use`. xray
refuses the request and binds TCP alone.

A direct flow to the proxy's own port on a loopback address would come back in
through it without end. It is refused at the socket, where the address is final
whatever name led there (`refuseOwnListener`): xray's system dialer asks before
every connect, and on mihomo the core makes the direct dial itself (`dialLeaf`)
and asks before each direct datagram. A start whose server is written as that
address, or as `localhost`, is a `Port in use` as well
(`refuseOwnListenerAsServer`). A server's other names are not looked up at the
start: xray refuses the dial of one that leads there, mihomo does not, since its
server outbounds take no control on their sockets.

On Windows a port held by a socket on the IPv4 wildcard (a dual-stack IPv6 one
too), one held exclusively and one in a reserved range (WSAEACCES on the bind)
read `Port in use` as well, and the proxy listener is bound
`SO_EXCLUSIVEADDRUSE` so that no program takes the port from under it. The
wildcard holder is read from the system's TCP and UDP tables
(`procname.HoldsIPv4Wildcard`), where a dual-stack wildcard is listed beside
an IPv4 one and an IPv6-only one is not; a socket on another loopback address,
on `[::1]`, or another program's outgoing connection that has the port as its
local port is no conflict.

`EngineStart` and `EngineIsRunning` return 0, 1 or 2, and a start with
`"swap":"1"` also 3 (`glitchCoreResult*`). 2 is `glitchCoreResultServiceUnavailable`, on Windows
client builds only. A start returns it when the service did not get the request
or its answer did not arrive, and emits no 502; a start the service refused is
1 with its 502. `EngineIsRunning` returns it when the service gave no usable
answer, so 1 always means that the engine does not run. `ActiveEngine` reads
both as an empty string.

### Link pings

`MeasurePings` accepts `links`, `engine`, `probeUrl`, `timeoutMs`, `concurrency`,
`ownTraffic`, `checkCut` and `runId`. The default timeout is 5 000 ms per link.
Each probe takes three samples and reports the lowest successful delay. Omitted or zero
`concurrency` uses one slot per MiB of the smaller of a quarter of the
available physical memory and a fifth of the total physical memory, with a
minimum of 8, a maximum of 256, and a cap at the number of links. When only
the available memory is known, that quarter is the budget. Without a reading
of the available memory, the core uses up to 64 slots. A positive `concurrency` sets the
caller's limit.

A nonempty `runId` enables event 305 in the calling process. The batch reply is
an array in input order. Each result identifies its original zero-based `index`
and reports `engine`, `alive`, `delayMs` and `error` when present. Use a unique
`runId` for every active run. A request that repeats an active ID returns `[]`.

`{"cancel":"<runId>"}` returns `[]` immediately and cancels that run's in-flight
probes. The original run's reply includes results from probes that started,
including any canceled in flight. An unknown or finished ID is a no-op.

On Windows a ping measures this computer's own way to each server, connected or
not and with the traffic block on or off:

- The client asks the service (`measure_pings`), whose sockets the block lets
  out: a result a line as it comes, over the command's own pipe, whose close ends
  the run; so does a byte the client writes, who then reads on until the service
  closes the pipe, with nothing of the run left open. The caller gets a time,
  `not_measured` or `unreachable`, and nothing a server wrote. The service also limits the ping address and the timeout. Two
  runs go at a time and the next waits. An unreadable active user ends them
  all. The client's process measures by itself beside a
  session of its own, and with no service to ask or one that does not know the
  command.
- While a tunnel stands, a session starts or the block is on, `wayOutside` leads
  the sockets: each is bound to the adapter `interfaceOutside` names, and a
  server's name is looked for in the hosts file, then asked of the device's
  resolvers alone. A name without a dot is not asked. Otherwise nothing is
  bound and pings are what they are elsewhere. Mihomo looks up by itself the
  names it dials over UDP, so those are resolved first (`resolveUDPServers`).
- The error `not_measured` says nothing about the server, and a caller keeps what
  it knew: there is no network, the server's name was not found (Windows knows
  more ways to find one), the engine panicked, the block holds a process with no
  service, mihomo would ask public resolvers for an ECH list, under the block xray
  would ask the DNS server a link names for one, xray's WireGuard
  would look the ping address up in the tunnel, a start or a change of the block
  ended the run, or the link has the keys of the session's WireGuard tunnel (next).

A WireGuard or AmneziaWG server answers whoever greeted it last with a pair of
keys, so on every platform a ping never greets one with a pair the session uses
(`admitPing`; the keys are read from links, INI configs and Xray documents, a hop
behind a relay and a routed target included). A server of the session's pool is
measured through the session's own tunnel to it, on the session's engine whichever
the request pins, and the ping page's name is looked up through that tunnel; on Xray
a resolver on the local networks is asked directly where the session asks it so. Any
other link with such a pair is `not_measured`, and so is every link with keys while a session starts or changes. A
start ends the pings that have such a tunnel, waits for them to close it, and
greets no sooner than 50 ms after: a server ignores a second greeting that comes
within 20. `OpenLinkRelay` is held to the same (`admitPing`): a relay to a server of
the pool goes through the session's tunnel on the session's engine, one with the
session's keys in another link, or with any keys while a session starts, is
`pathUnavailable`, and a start or a change ends a relay with such keys.
On Windows both processes count: the client's pings and relays end before it
asks the service for a session or a change, and the service's before a session of
the client's own.

A ping and the liveness probe follow no redirect: the first answer is the
measurement. A probe whose answer's body stalls until its time is over has
failed; a pool's check on Xray is answered by the headers. A panic costs a ping its own link (`catchPanic`), except in a
goroutine the engine began itself or as a fatal error of the runtime: those end
the process, on Windows the service and the session with it.

Some networks drop everything after the first packets or the first 16 to 20 KB
of a connection to a server. With `checkCut` true a link that answered is opened
anew and asked on one connection until it has brought back `carriedBytes`
(`pinger/carry.go`). It costs some thirty times the bytes of the delay alone, so
it is off when absent and is for a ping a person asked for. The link is reported
dead only when two such connections, each answered nine times, stopped at the
same place, a third asked in the same way was answered after that, and the two
stayed open and silent. A device that slept or had its clock set in between
proves nothing, and a run stopped in the middle gives `not_measured`. Everything
else keeps the ping's answer. A cut server takes 12 to 20 s, by its distance.
Only `steadyPages`, Google's two, are asked this way, since another page can
close or go silent by its own rule: any other ping address has no check. Links
that open a WireGuard tunnel, pings with `ownTraffic`, and pings whose sockets
enter a standing tunnel, which on Windows are led round it, are measured for the
delay alone. A check that cannot be finished keeps the ping's answer too.
`cmd/cutcount` counts where a cut falls, to set `carriedBytes`.

### The tunnel

`tunnel` (`tunnel.go`) is the device, or the start's copy of the platform's fd,
the claim on the desktop adapter and the gVisor stack. It belongs to the core:
a session gets its flows from the tunnel's `flowSwitch`, which points at one
session at a time, and never sees the device. `tunnelSpec` is all that a tunnel
takes from a session, and names no server, resolver or rule: what makes two
sessions need different tunnels goes there and nowhere else. A connection stays
with the session that took it; a datagram goes to the one pointed at when it
arrives. An echo request is dropped in the switch, for every engine.

Mihomo's own TUN stays off (`raw.Tun` is never enabled). What its listener did
beside the flows is here: `newMihomoFlows` is its handler, with every query for
port 53 answered by its resolver; `dialMihomoBesideTunnel`, called before the
config is applied, binds its sockets by `outsideNetwork`, has it read the
interfaces anew at every change of the network and reset its resolvers'
connections when the default one moves, and keeps the tunnel's own resolver out
of its system lookups. A start applies the config first and opens
the tunnel last, so the first flow meets a running engine; a stop closes the
tunnel first. `outsideNetwork` exists only where the core routes the tunnel
itself: netlink, which its monitor needs, is closed to apps on Android. It also
resets the server connections of the tunnel's session, of either engine, when
the network that carried them is gone: the default interface, by the IPv4 routes,
is another one, is back after there was none, or has lost the IPv4 address its
sockets leave from (`sourceOn`) or, once a server was dialed at an IPv6 address,
the network of the IPv6 one. On mihomo a direct flow to an IPv6 address counts as
such a server. The first report, a loss of the interface, a new MTU, an address
that comes and one that goes unused reset nothing. The monitor waits for a second
without a change before it reports, so a burst is one. A move during a start or a
change resets the session that comes of it, and one reported after the tunnel's
close resets none.

On Windows each tunnel watches its own routes from its opening to its close
(`tunnel_watch.go`): every 2 s it reads the route table for the prefixes the
session's options put on the adapter, and nothing else of the route or the
adapter. Two reads in a row that miss one end the session (`endLostTunnel`); a
read that fails counts as neither, and one read alone can fall in the moment
Windows sets the routes anew. The client hears 502 with
`[<engine>] Tunnel lost: <reason>`, without 503 or 504, and then the 511 a
replay is owed: one asked for while the tunnel closes sends nothing at once. A stop or a start asked for while the tunnel closes reports in its place.
The core does not connect again, and the traffic block stays as it was. The
tun2socks variant's tunnel is not watched, and neither is one the platform
routes or one whose adapter could not be found at its opening, which the log
says. A route of another adapter that wins over the tunnel's is no loss.

### Changing the session

`EngineStart` with `"swap":"1"` and a unique `swapId` in the options requests
a new session under a standing tunnel. The ID is 1 to 64 ASCII letters, digits,
underscores or hyphens. The library and the Windows service both advertise
`sessionSwapId`. A missing or malformed ID or unsupported service gives 3.

`swapOf` names the one session the change is for, by its mark. The core gives
the mark itself (`usableMark`): a 511, and a 510 that ends a change, carry
`swapOf`, the string to send back, while a change of that session would be
taken. The field is absent while a change is open, with no session, for a proxy
session and in the tun2socks variant, and never in `open` or `last`. A client
keeps the field of the last of these events and forgets it at every 500 to 504
and at 508 and 509; it builds no mark of its own. Every start, stop, change and rollback
moves the mark, and an event with the new one, or one of those, follows; that of
a lost tunnel comes once the tunnel is closed. When another session runs, none
does, the mark is empty or malformed, or any change is under way, the answer is
3, before the options are judged: no event is sent, and the running engine and the open change stay as
they are. Compared under `turn`, where the change begins, so nothing comes in
between. Such a caller does not stop and start on a 3. The library and the
service advertise `sessionSwapOf`; the library answers 3 itself for a service
that does not, since it would ignore the option. Without `swapOf` a change is
of whichever session runs, and takes over an open one.

- Each 510 echoes the request ID as `id`. Its `revision` increases within one
  controller `instance`. A replay repeats the opening with its original revision.
  The owner's 511 names the running `engine` (empty for none), the `open` 510
  if any and the `last` terminal 510 until a stop or fresh session. A client
  matches a result by ID, even when it missed the opening. The Windows service
  acknowledges replay with `sessionSnapshot: true`; the 511 itself is sent
  through the event pipe. A replay during a start sends 500, one during a stop
  sends 503, and one during rollback teardown sends nothing at once; each sends
  511 with its settled state after the final lifecycle event. A stop that a
  later start overtook, and a start that found another engine, can end without
  an event of their own, and then that 511 is the end. A start whose failure was
  reported is over for a replay, though its goroutine may still run: it sends
  511 with no engine. The client asks for the replay when a port registers and
  once more at its first event subscription, since one asked for before it has
  no pipe to come through; a session of its own process comes first both times.
  So a client can hear a replay twice, and every other subscriber of the service
  hears each. A successful reply without data identifies an older
  service, so the library emits 511 with `{"legacy":true}` for legacy
  reconciliation. An unanswered or malformed reply says nothing about whether
  an engine runs.
- It answers 3 (`glitchCoreResultReplace`), with nothing touched and nothing
  said, when the tunnel cannot stand: no session is up, either side is a proxy
  session, the request brings a new `tunFd`, `tunnelSpec` differs, or xray
  would take a core-owned adapter outside Windows. A Windows client with the
  experimental own-traffic capability also replaces when the old or new
  session uses a policy, so the DLL and service install it on a fresh start. The
  caller then stops and starts, with its hold (*Traffic block*). The
  tun2socks variant always answers 3 and lacks the capability `sessionSwap`. A
  Windows client asks the service whether it knows the opt (`ping`) before it
  sends it, and answers 3 itself for one that does not. The command must reach
  the same process that answered the capability question.
- A Windows event subscription is installed against the service process
  version captured before dialing. A command that discovers the same PID
  during the dial can confirm that subscription. Once it stands, later frames
  go into the status queue only while that process version still owns it.
- Every other answer begins a change: 510 `switching`, then one end, before
  the next change begins. `switched` comes after 304 and the new session's 302,
  and 303 follows once its link is up; stats (300) are the old session's before
  it and the new one's, from nothing, after it. If the new engine cannot start,
  the core restarts the old configuration before sending `failed` with reason
  `start`, and its counters, duration and last exit address carry on. On xray
  a server's name that does not resolve is no such failure, whatever the
  traffic block says, unless it is the only server and carries VLESS in the
  clear: the change ends with `switched`, and each dial looks the name up. A
  superseded change ends with `failed` and reason `superseded`. After a stop's 503 no 510
  comes, and none after the 502 of a lost tunnel (*The tunnel*).
- Under `coreMutex`, the flow switch holds new TCP connections and queues
  datagrams while the old engine closes and the new one starts. The tunnel and
  its routes stand throughout. All old connections close, including direct
  ones. A later change takes over the waiting flows. If neither engine can be
  started, the core ends the session and closes the tunnel before sending
  `failed` with reason `restore`, then 502. The last failure remains in 511.
  If Stop wins while rollback waits for the reader, it sends 503 then 504,
  marked `TUN still open` if the close is still in progress.
- Android advertises `androidSessionGuard` with same-tunnel changes. The
  service confirms the standing interface through JNI by `swapId` before
  the candidate or a restored engine takes held traffic. A missing or refused
  confirmation or its three-second deadline closes the tunnel before 510
  `failed/interface`, then 502. Stop and newer changes invalidate the
  confirmation while the platform call runs outside the core locks.
  For `interface` and `restore`, JNI queues release of the matching service
  descriptor after native teardown, before the terminal 510. This runs even
  when no Dart isolate is attached or the permission check is still waiting.
  Their Android 502 carries the reserved payload `{"androidTerminalSwap":true}`
  because it can reach a different status port. The terminal 510 and 511
  replay retain the error text. Windows 502 still carries the error text.
- The engine's link state comes from
  liveness after the change. Delivery of the lifecycle events is serialized
  by `turn`; the sink must avoid calling start, stop or replay from them.
- Each mihomo run owns its TUN datagram NAT keys and rejects
  packets from other runs before routing. On close, wait for admitted network
  operations and replies, since mihomo may never release every queued packet.
  DNS transports belong to one parsed config and retire before it is replaced.
- Mihomo holds one config for the process. A liveness reset suspends its
  tunnel while applying the config. The reset's `mihomoGate` holds traffic
  through that interval, and the apps' UDP DNS. The run's own lookups are
  resumed before the apply: mihomo checks the pool's members during it, and one
  whose name is refused counts as dead until the next check, 300 s later.
- Mihomo checks a provider's members ten at a time and gives a silent one five
  seconds. `checkAtOnce` gives each pool a `poolProvider`, whose parts check side
  by side in every round, whoever asks for it: the main pool's fifty first, and
  the pools of rules in what is over, ten each at the least. Nothing else may
  check a member for a pool: two results of one round would undo each other.
- Mihomo's url-test keeps a choice for ten seconds, and one made before any
  member has answered is the first of the list. So a flow into a `heldPool` waits
  for the first answer, or until every member has failed, three seconds at most;
  past them it goes to the first member, and mihomo makes no choice. One that
  waits as a reset comes goes over to the new pool, and its three seconds go on
  there: mihomo gives the whole dial five. Nothing else that is asked of the pool
  (`Unwrap`, `Now`) waits. No flow is ended because a check failed: a slow path
  and a dead one look the same.
- The service stages a change's geo files in the running session's own folder
  when they are the same. Starts serialize staging through registration. A
  sweep keeps the folders of the current session and of every start or change
  worker still running, including one superseded while it opened its lists.

### Geo lists that cannot be read

No geo file fails a start. `leaveOutGeoLists` runs as either engine is built, on
a start, a change and a rollback, and takes every list its engine cannot load
out of `opts.routing`, which all later readers use. mihomo's check is the load
the parse repeats from its cache, so it costs nothing. xray's only decodes, with
no forced collection of garbage: xray skips an entry it cannot use, so what else
can fail is its table of names, where one with a zero byte collides with the one
without it. A list that matches every site or every address is left out on both
engines too (`MatchesEverySite`, `MatchesEveryAddress` in `internal/routing`):
an entry with nothing in it is a keyword that every name has, and a block rule
over it would end every connection. The names go to `leftOut`, always present on a 511 and on a 510 that
ends a change (`[]` for none), never in `open` or `last`; a rollback keeps those
of the session it brings back. A name holds the attributes (`geosite:mix@ads`),
since on mihomo a list can be broken outside the part a rule reads; `geoip:!cn`
reads the list `geoip:cn` and is named so.

mihomo's rules ask its loader for their list at every flow, and the loader knows
one folder, so nothing may move mihomo's home under a running session.
`swapMayLack` therefore reads the new lists with `readGeoListBeside`, before the
running engine is touched. Its value is the lists the new session may go without:
a count says nothing of which rule is lost, and only the client can tell the
lists of a new file from those of the one before. Another list refuses the change
with the reason `rules`. The service says in its ping that it knows the option,
and the library answers 3 for one that does not.

mihomo's marks of a verified file (`initGeoSite`, `initGeoIP`) are set by hand,
by linkname: its own verification loads `cn`, and deletes the file without one.

### Fake addresses

An app keeps the address fake-ip gave it for longer than a session lasts, so
every address given out goes on naming its site in the sessions that follow:
of either engine, and of one with fake-ip or IPv6 off. The pools belong to the
process. A stop does not empty them, since a replace is a stop and a start and
the core cannot tell the two apart; nothing is written to disk. A pool's size
is its only bound, per family: 65 535 names for xray, 1 000 for mihomo, the
name used least recently going first.

xray's instances get the process's pools through an app in place of xray's own
(`keepFakeAddresses`), whose start would empty them. A parsed mihomo config is
given the earlier pools' entries before it is applied (`executeMihomoConfig`,
the one caller of mihomo's `ApplyConfig` besides the teardown), and mihomo's
host mapper is wrapped to look in xray's pools too. The four pools share no
address (`xrayconfig/dns.go`, `mihomoconfig.go`).

xray's DNS module cannot tell who asks: freedom, to dial direct, or a WireGuard
outbound, which takes no names. An instance with such an outbound has a second
module (`xrayconfig.TunnelNames`), which never asks the direct resolvers.
`LookUpForTunnel` and `Dial` replace the name before the outbound sees it, so
xray's own `targetStrategy` lookup never runs in a session. The lookup comes
after the route is chosen. The balancer's health check keeps its name for the
tunnel's device, which asks `1.1.1.1` and keeps the answer: a lookup of ours in
every check, at a resolver over HTTPS on a slow link, read good servers dead.

### Mihomo server names

Keep an empty general DNS list empty in session options so a change or
rollback can distinguish it from an explicit choice of Cloudflare.
`routeQueries` sends a server's own name to the general resolvers outside
the tunnel in all three modes. When the list is empty, even if the caller
set `directServers`, `DefaultServerResolvers` supplies the list. On Android
and Windows mihomo asks Cloudflare and Google over HTTPS in parallel, since
some networks answer plain questions falsely. Both can see
the server's name. If an A query is still open one second later, the
device's DNS joins it. Either public answer can still win. A denial can win
too, and so can the device's false answer where HTTPS takes longer than that
second or is closed. Linux keeps Cloudflare alone, in plain. Keep these
server defaults separate from app, direct and bootstrap DNS. Resolvers that
somebody chose are asked alone here, and never the device's, where xray asks the
device first.

A site's name goes to the server with a TCP flow, but mihomo sends a datagram to
an address. The outbound that carries the flow finds it (`findAddress`) by the
general DNS servers, asked through itself, before mihomo's own outbound is
called: that one asks the process-wide resolver, which asks in the open while a
config is replaced and is gone at a stop. The resolver goes with its outbound,
so a flow caught by a reset or a stop asks nobody. A DNS server that mihomo would
ask past the outbound, as `system://`, is left out, and the default stands in
only where none is left. One on a local network is asked too, since it may stand
behind the server; where it does not answer, nobody else is asked and the
datagram goes nowhere. A name blocked as a domain or by a list is refused there
too, since mihomo routes a socket's first datagram alone. `ip-version` of a mihomo document is read a
second time for this, as mihomo's outbound does not show it: compare with
`Base.ResolveUDP` at each update of mihomo. A WireGuard outbound has its own
resolvers inside its tunnel.

Mihomo passes over a rule whose server takes no UDP and sends a flow that no
rule takes direct, so where the rest goes through the server the last rule after
the catch-all refuses.

`easytier://device` in a debug log means the device resolver. Mihomo logs
the client when the race starts, before the delay. The core registers it
through `dns.RegisterEasyTierDnsClient`: once for lookups outside a
session, and for each session the core's tunnel feeds under a name of its
own (`easytier://device-3`), which `bindDNS` puts into the parsed config.
A session's lookup is admitted and ended with its other DNS work, since a
Hysteria2 dial waiting on it holds a lock that a reset needs. The client
uses `lookupIPv4`, drops known fake addresses, `0.0.0.0` and loopback, and
gives real answers a 60-second TTL. An empty result must be an error so
the public clients can still answer. Return on cancellation even if the
device read is blocked. Mihomo waits for every client to return.

`MeasurePings`, but past a tunnel on Windows, and `OpenLinkRelay`, but past the block, carry no DNS selection. A mihomo dial
uses the running config's server resolver in the same process. Before a
config is applied and after teardown it can reach `resolver.SystemResolver`,
as can an ECH lookup or a resolver hostname inside WireGuard. Install it
once in `mihomoconfig` before any dial. On Windows and Linux it uses the
device's resolvers and fails if none is available. The upstream singleton
would then ask public servers of its own.

Android uses the same public pair and delayed device lookup outside a
session, regardless of the saved DNS choice. A chain can already dial its
first hop during the build, so `UseSessionDNS` gives this resolver the
session's general list before building. `mihomoRun.close` restores the
previous resolver even on failure. Never put session choices into CMFA's
process-wide `UpdateSystemDNS` list. An explicit `system://` on CMFA has
no device servers to ask.

### The first packet into WireGuard on mihomo

mihomo brings a WireGuard or AmneziaWG device up in the background, and the
device drops what it is given until then. `wireGuardAdapter` holds the first
flows of every such outbound, a session's, a ping's or a relay's, until its device
is up. One of them raises it and the rest wait for that, each no longer than its own
context: with a keepalive the device greets its server inside `Up`, which behind a
silent hop ends only with the outbound's close. Two waits are mihomo's own and
outlast that: a flow that comes while another looks up the server's name waits
for the lookup, and a close waits for a write that the hop before it has blocked.

mihomo has no method for its device, so `wireGuardDevice` reads the outbound's
unexported field by reflection. A mihomo that keeps it elsewhere fails every
WireGuard dial with an error that says so, never a panic, and the tests of
`mihomoconfig` with it. Run them on each update of mihomo.

The device of AmneziaWG 3 leaves room for the S4 padding before it waits for a
packet, the first time mostly before it has read S4; the server drops that one
packet. So one empty UDP datagram goes into the tunnel ahead of the first flow,
the core's own check included: to `192.0.2.1`, port 9, or to `2001:db8::1` where the
tunnel has no IPv4 address. Both belong to nobody. It is sent only to an AmneziaWG 3
server with S4 above zero, once for each device: a start, a reset and a change of
the session make new ones, and so do a ping and a relay. Whether the device
spoiled it cannot be told, so the server may read it and send it on. With several
peers it greets the one whose allowed addresses hold that address, if any, which
the first flow may not have needed: where a flow by name goes is known only after
a lookup inside the tunnel, too late for the packet that has to go first.

### The end of a TUIC connection on mihomo

mihomo's TUIC outbound has no close, and the finalizers of its clients never run,
since each reaches itself. `tuicAdapter` holds every connection of such an outbound,
version 4 and 5, a session's, a ping's or a relay's, and its close ends them, the
dials under way too, and empties the pool of clients, which would keep the outbound
and the session's config in memory. The dial and the pool are unexported fields, set
by reflection as `wireGuardDevice` reads its own: a mihomo that keeps them elsewhere
refuses every TUIC server with an error, and the tests of `mihomoconfig` fail.

Behind a hop the server hears of the close only if the path outlives it. So
`closeMihomoOutbounds` closes the outbounds beside each other but a hop after those
that dial through it, for which it waits a second in all, and the path of a TUIC
outbound stays 100 ms after its connection: a SOCKS or QUIC hop drops the last
datagram of a path that ends right behind it.

`TestOutbounds_LeaveNoSocketOpenOnceClosed` holds the same for every kind that keeps
a connection between flows; a new one gets a row there. A connection of XHTTP ends
only with its flows, so whoever closes such an outbound closes them too.

### Server sockets (Windows)

The tunnel's routes name no server, so a server's socket left unbound enters
the tunnel it carries and loops. Every socket xray opens toward a server, of any
transport, passes `instanceSocketDial.open`, which asks the session's
`SocketRoute` (`xrayServerRoute`) just before it opens it: the interface with
the machine's default route at that moment, and an address for a name. The
config holds no interface for a server. A transport that dials by a way of its
own has to be brought there (`server_route_test.go` lists those that do pass).
A link names a transport mask only from the tables in `xrayconfig/finalmask.go`:
one there dials with its stream's own socket options, and nothing of it is left
after a reset or a stop (`TestSmoke_XrayMaskedSession`, which a new row joins).
The standalone UDP header fails that and is refused, as is a second TCP custom
header. `udphop` fails it too and is left out, since its server answers without
it. A new row also bounds in `withinLimits` what its numbers and lists cost, on
32 bits too, and a verdict builds nothing that stays in the process.
`xraydialer.Close` drops from Xray's own cache of sudoku tables
(`sudoku.tableSetCache`, by name, which an Xray update can rename: the tests
fail then) those no open instance uses. A ping's instance is assembled by
`instance.newBesideSystemDialer`, a copy of Xray's constructor that fills the
private `ctx` by name: read the two side by side at an Xray update
(`TestAProbesInstanceIsXraysOwn`). The core chooses the socket on
both XHTTP legs. What a stream does not run, or its server never sees, is left
out instead of refused: `leaveOutUnused`, and `resolveXHTTPExtra` for a download.
mKCP (`xrayconfig/mkcp.go`) wears the masks that `seed` and `headerType` stand
for, a fixed one when a link names neither, unless `fm` or a panel's packet sizes
say that all are named. The client's pace is bounded, never refused. mKCP does not
hear that its socket has closed, so `endWithSockets` ends it on a reset or a stop.
A Shadowsocks server takes datagrams beside its stream, so its link keeps the UDP
masks whatever the transport (`maskOwnDatagrams`).
An ECH config list to be asked of a DNS server is asked by the core
(`xraydialer/ech_lookup.go`), over a socket dialed as its server's own are and
kept for as long as the record allows, ten minutes at most, by the session that
asked or by the run of pings (`ShareECHKeys`), and for no other: a list of servers
behind one name asks once. An asking belongs to the dials of one network: a
reset ends it, what it brings later is dropped, and the next flow asks anew. When
the asking fails, the last list of a running session serves; with none yet,
flows wait for the next asking, a second later. Xray is handed a
resolver inside the process, since its own lookup outlives the dial. XHTTP builds its clients under one lock
for the whole process, so its lists are asked for before Xray's dialer runs
(`askBeforeXHTTP`), which `transport_dialers.go` puts itself in front of by name.
An address on a network of the machine's own is reached by that network's
adapter (`interfaceOutside`). With no default route any other dial is refused. A
loopback server stays unbound. Mihomo's sockets ask the same function.

The direct outbounds' sockets ask `xrayDirectRoute` in the same place, so they
too leave by the interface that is the default as they open. A server-connection
reset leaves direct sockets open. Ending the session closes them. A direct name is dialed at its IPv4 address where it has one
(`DirectIPv4First`).

Xray uses the physical interface's resolvers for server names while a
tunnel stands, the switch is on or a hold applies. It asks at start and
at each dial by name, since the system lookup would go through the tunnel and
return a fake address under fake-ip. Shadowsocks, SOCKS5, HTTP and an XHTTP download
server keep their names, and so does any server whose name gets no answer
at start, so a session starts with no network and carries traffic once
there is one. The log then says once why a name got no address, with no
name and no address in it. A pool leaves out one kind of server at start, and
the log counts them: VLESS in the clear to a public-looking name that did not
resolve, since only its address can show it private. A name that is private
as it stands (`.lan`, `.local`, one without a dot) is kept, and each dial tries
the private addresses it finds for it in turn (`private_address.go`). An XHTTP
download server is judged by its own address and security.

### Xray server names

The device's resolvers are asked first. A name they give no address for (a
denial, silence, `0.0.0.0`, `127.*`, an address of a fake pool) is kept, and its
dial asks the second resolver (`second_resolver.go`): the session's `servers`,
those alone, each given by its address and plain or over HTTPS, or Cloudflare and
then Google over HTTPS when it names none. An address serves for a minute. A
failure is asked about again after 1, 2, 4 seconds and so on, up to a minute, or
15 minutes after an encrypted resolver's denial, which no network can make up.
A denial ends the search only where nobody chose a resolver.

A false address can look like any other. So a session that has never been up
(`addressTurns`) asks the second resolver before a scheduled reset and, where
that gives another public address, dials the two by turns, one a reset, a pool's
at least 70 s long. A probe's answer keeps the address until the session ends,
and so do bytes, but for the first five seconds of a turn, when they can belong
to the address before. The address changes below the stream's security, so the
handshake is the same at both.

Only a server that proves itself (`xrayconfig.ProvesItself`: TLS, REALITY, VLESS
encryption, VMess, Shadowsocks) is asked about past the device or moved: a proxy
or a server in the clear would hand its credentials to a stranger. One at a
private, link-local or shared address takes no turns, and its name is not told.

### Traffic block (Windows)

A kept block installs persistent and boot-time ALE and inbound Ethernet frame
filters. Connectorless IPv4 and IPv6 frames are held when the service is
absent. A connectorless adapter qualifies for a MAC permit when it has a
gateway-backed IPv4 default route learned independently of router
advertisements. The persistent set also permits the hotspot's interface
while the service shares it.

The tunnel's permit is two filters: the adapter that has the local address,
with the same adapter as the next hop of a packet that leaves, or as the one
a packet came in by. Everything else with the tunnel's address is blocked.
The engines' fake IPv6 addresses (`fakeIPv6Pools`, `fc00::/17`) are blocked
outside the tunnel whatever the local networks' setting. RFC 4193 gives homes
`fd00::/8`; one numbered by hand from `fc00::/17` is not reached while the
block is on. All of these live in the ALE filters and add nothing per packet.

Windows judges a TCP connection older than the block at its next packet and
then ends it. Each such connection that the block does not permit is also held
by its addresses and ports at the outbound transport layer, IPv4 and IPv6
(`trafficblock_open.go`). These filters are static WFP objects in a sublayer of
their own: written and deleted in the block's transactions, a repair's
included, they stay while no service runs and go when BFE stops, as at a
restart of Windows. The running service looks every two seconds and lets go of
the connections that have ended. `connectionsOutsideTunnel` names what is
permitted, and follows any permit added to `outsideTunnelFilters`.

Forwarding and weak host sends stay off on the tunnel's adapter, for both
families (`keepTunnelAddressInside`): set as a session starts and as the
switch or a hold is laid, and kept by the watcher, whether or not the switch
is on. While it is on, a start that cannot set them fails. The hotspot
carries its guests without them.

The service keeps a separate Wintun adapter, Glitch Kill Switch, up while
the block is on. It drains public traffic that reaches it. The route list
leaves the private ranges to the LAN. Public sink routes are /2 or longer,
with metric 1. Both native tunnels install equal or more specific routes at
metric 0. The service's frame permit lives in a
dynamic WFP session and requires the sink and all its routes. The service
closes that permit before replacing the static filters or removing the sink.
If parking fails, event 601 carries the error and the frame block stays in
effect. The tun2socks variant has no sink or dynamic frame permit. WSL loses
network access while the traffic block is on in that variant.

When the block is on, xray resolves its servers' names on the physical default
interface using that interface's DNS servers. It asks the servers that stayed
silent again, as Windows' own client does, until the lookup's three seconds
end, retries truncated UDP answers over TCP on the same interface and keeps
an unresolved name for the dial. A DNS server on the computer itself is asked in
its place in the list; the block can hold what it asks in its turn, and then the
second resolver serves (*Xray server names*). Once every server
stayed silent for one name of a pool, the pool's other names are not asked.
Mihomo binds its own sockets and keeps its
servers' addresses within the tunnel's route coverage, subject to the
profile's LAN policy.

A hold between sessions (`trafficblock_replace.go`) applies the same filters
while one session takes the place of another, whatever the switch says. The
caller asks for it with `{"holdSeconds":1-30,"localNetworks":bool}` before it
stops the old session, and `SetTrafficBlock` answers 0 once the filters stand.
They go in with one transaction, whole or not at all; with any other answer
nothing is held, the old session runs on untouched, and the caller goes on.

- It ends by itself at the first of: the start requested since is up (where the
  engine's start finishes, with the adapter's routes set and the stack reading)
  or failed or was refused, a second stop (the first one after the request is
  the old session's), the limit, `{"holdSeconds":0}`, a repair, another served
  user, the app's event pipe gone past its grace, the service's stop. A start
  that was under way before the request ends nothing.
- Its filters live in a dynamic WFP session under a sublayer of their own and
  name no provider, so they go with the process. Never give them a persistent
  object, a registry mark or a stored record.
- It is no state of the switch, and event 601 does not speak of it: the caller
  has the result code, and the session's own events tell when it ends.
- The list is the switch's (`betweenSessionsFilters`), with the local networks
  the caller names, as the switch is set, while the switch is off. A hold parks
  no adapter, so frames from connectorless adapters, the hotspot's guests
  included, are held as at boot.
- While the switch is on the hold lays nothing. A turn-off during a hold lays
  its filters before the switch's go, and a turn-on lifts them after.
- Xray uses the physical interface's resolvers for the new session's servers,
  as with the switch on.
- The client refuses it (4) without the service and over a proxy session of its
  own process, and ends the service's when a proxy session takes over.

### Connections older than the tunnel (Windows)

Windows leaves an open connection on the adapter it was opened on, so one from
before the start goes on past the VPN. As each start that brings the tunnel up
finishes, with its routes set and before Connected, `endOlderConnections` ends
them once: TCP over IPv4 by `SetTcpEntry`, which drops an idle one too, resets
the far end and leaves nothing behind. A proxy session and a change of session
under a standing tunnel do not; while the switch is on it ends them itself. A
step that fails is a line in the log, and the session comes up all the same.

`olderChoice` says which: a flow whose far end Windows would now route into the
tunnel. It spares the core's own process and the app's (each process that holds
an event subscription, so that a subscription's download goes on), a flow that
has the tunnel's address, the local network and another VPN's routes, and a
local port this computer listens on, which is a connection that came in. What
cannot be read ends nothing. Rules that send direct are not told apart: such a
connection is lost once, and the next one enters the tunnel.

What holds a flow back past the act is lifted as the session ends and before the
switch goes on (`endOnTunnel`, `liftOlderFlowsLocked`). It stands through a
change of session, which does not act again. `TestMain`
replaces the act, since a start in a test would cut the computer's connections;
the real call is tried by a `TestWFP` test on a connection of its own.

UDP sockets and TCP connections over IPv6 are ended by filters (`endOlderFlows`,
`older_flows.go`), in a dynamic WFP session that a crash takes with it.

- Each names one address and port, and for TCP the far end too; never a program,
  a port alone or a range. Above them the local networks, loopback, DHCP and the
  service are permitted: a port let go can be given to the engine.
- A socket bound by `connect` stands in Windows' UDP table with the unspecified
  address. So a socket there is named at every address of an adapter with a
  default route that is not a VPN's, and one on `::` at those of both families.
- They go by themselves after 40 s (`olderFlowsBlockedFor`): nothing stays blocked
  while the switch is off. QUIC and calls give up at about 30 s and open another
  socket, which has the tunnel's address, and none of the filters names that.
- What goes on past the tunnel afterwards: a program that never gives its socket
  up, mostly another VPN's own tunnel or a UDP server on this computer, and an
  IPv6 connection silent both ways for that long, since Windows ends one at its
  next packet.

### One connection past the block (Windows)

`OpenFetchPass({"host","port"[,"servers"]})` answers `{"port","user","pass"}`: a SOCKS5
listener in the client's process for one TCP connection to that host, which the
service opens past its own block. No filter is touched and nothing is stored.
The feature is `fetchPass`; off Windows and in service builds it answers
`{"error":"unsupported"}`.

- What it gives away is a direct TCP stream to any public host and port, to any
  program the command pipe admits. That it carries one request, and one the
  user allowed, is the client's word; the service cannot see it. The same
  programs can turn the switch off, but event 601 tells of that, so the service
  logs one line for a pass, without the host.
- The pass is the connection of the pipe command `fetch_pass`: it leaves the
  command loop for good, and either end closing closes the other at once
  (`linkrelay.Carry`). A byte sent before the answer ends it.
- One at a time for the service, and only while the switch is on and kept, no
  start or change is in flight, no session's link is up or unknown, and the
  active user can be read (`mayFetchPastBlockLocked`). Privileged callers are
  held to the same.
- `endFetchPass` ends it, a lookup or a dial under way included, at a start, a
  change of session, any request of `SetTrafficBlock`, a repair, another served
  user, an active user who cannot be read, a suspend and the service's stop. It
  takes no lock, as the loop that answers the service manager calls it, so a pass
  is registered before its admission is checked. Two minutes end it too.
- Unless the server closed first, an end resets the connection to it: after a
  plain close Windows goes on sending what is queued.
- Every socket is bound to the physical default adapter of its family, the
  lookups' too, and a family without one is skipped: an unbound socket opens
  inside a dead tunnel. Addresses pass `owntraffic.AllowedAddress`, and the one
  checked is the one dialed. The time shares are in `fetch_pass.go`.
- A host the machine's DNS servers give no address for is asked of the second
  resolver, as an xray server is (*Xray server names*): of `servers` in the
  request, the DNS servers somebody chose (the first eight), or of the public
  pair where that list is empty. A request without the field says nothing of a
  choice, and nobody else is asked.
- The listener lives ten seconds and is taken by the first client with the
  login. A refusal comes as a SOCKS5 reply code of `ownTrafficReply`: 0x80 no
  network, 0x81 no service or no answer from it, 0x83 refused, 0x85 only
  addresses that are not public, 0x87 ended, 0x88 the host was not reached.

### A relay past the block (Windows)

While the block is on and kept and there is no session, `OpenLinkRelay` opens its
relay in the service (`link_relay`, the request and the answer are the export's
own), whose sockets the block lets out. The client reaches it on the loopback,
which the block permits to every program. No filter is touched.

- The client asks the service first, unless a session of its own runs. It opens
  the relay itself where there is no service or no answer, the service is an older
  one (`unknown action`), its pipe did not take the command (`too many connections`,
  `access denied`), or it says `noEligibleRoute`: the block is off or on
  trial, there is a session, a dead one too, a start is in flight, or the active
  user cannot be read. Beside a session, with the block or without, the service takes
  one kind of link, that of a server whose tunnel the session has, and carries it
  through the session. A link with WireGuard keys is not opened by the client where
  the service was there and did not answer or refused the caller. It is
  `pathUnavailable` where the active user cannot be read or the relay was ended as it
  opened. The client counts it from before it asks until the pipe closes or its own
  relay ends, so an answer that a start or a change overtook opens nothing.
  Under a block Windows refuses that relay's sockets. Any
  other refusal is the caller's: `unsupported`, `pathUnavailable` for a link that
  did not open, `too many relays open`. None has a word of the engine's.
- The command's pipe is the relay's life. Its close or a byte from the client ends
  the relay, and the service closes it once the link is released, also when the
  relay ends by itself: after 60 seconds with no logged-in connection at most. Whatever
  renews `untilNextStart` ends it too, and it counts among `tunnelPings`, so a
  start greets its server after it.
- Four at a time: a relay holds one of the caller's eight command pipes.
- The link is opened in `serve`, under no lock, since mihomo looks a name up as it
  opens. Sockets and lookups go by `wayOutside`, as a ping's do: an Xray document
  with WireGuard is refused.
- Under the block an engine's sockets lead to the link's servers alone. A link whose
  ECH list has to be looked up is refused (`ErrECHLookup`: `unsupported` for a relay,
  `not_measured` for a ping): on mihomo, which would ask public resolvers, by the
  proxy's options, and on Xray by the config it runs, where it would be handed the
  DNS server's name (`markECHLookup`), however the link spells it.
- A link whose protocol shows the target on the way (`pinger.SendsInTheClear`:
  SOCKS5, HTTP without TLS, VLESS without TLS or encryption, Shadowsocks without a
  cipher, any that relies on TLS while its XHTTP download has none), or on which an
  engine panics as it is read, is `unsupported`: nobody was asked whether the network may read whom a
  download is from.
- The pipe says whose a program is, not which: any of the served user's can ask
  for a relay through a link of its own. The relay's login keeps it from another's.
  Any program can connect to a relay's port: sixteen that have not logged in stay
  at a time, the oldest going first, and none puts the idle end off.
- An engine's panic in the opening, a dial or a connection fails that alone
  (`pinger.NewDialer`). One in a goroutine the engine began ends the process.
- The core's log lines name neither the link nor a host. With logging at info or
  above Xray names each download's host, as it does a session's.

### Hotspot sharing (Windows)

`PrepareHotspot()` and `SetHotspotSharing(json)` (`{"on","blockWhileTunnelDown","blockedClients":[MAC…]}`,
at most 8 devices (the frames a MAC sends are dropped), the whole wanted state, idempotent) are the two exports the plugin's hotspot uses; both
answer 3 off Windows and go over the service pipe (`set_hotspot_sharing` with a result code in `data`;
`prepare_hotspot` starts the repair off the pipe and answers `{"result","done"}` to a token the client sends, asked again
until done, so no command holds the pipe while ICS restarts).
`hotspot_sharing.go` is the order over a `hotspotOS` interface (tested over fakes); the Windows calls are
`hotspot_windows.go` (HNetCfgClient.dll's undocumented sharing exports, loaded from System32; finding the
hotspot's adapter; forwarding through winipcfg), `hotspot_wfp_windows.go` (the per-device block, a filter on the MAC and the hotspot's interface at the inbound Ethernet frame layer) and
`hotspot_ics_windows.go` (the repair).
The order follows the controller's own lifecycle events from `emitStatus` (the controller tracks the
phase from the start, so a hotspot turned on under a running tunnel begins from it) and the tunnel's
adapter, found by its GUID: the tunnel counts as down only when the engine says so and no session runs on
the adapter (the kept adapter outlives its sessions and is not up between them). Proxy mode is the session's own flag, always "down".

- The rule: forwarding on the hotspot's interface is on only while ICS's public side is the connection
  the phase wants. Unknown, refused, or a tunnel still going away is forwarding off.
- The pair ICS reports (`HNetCfgGet*Index`) is read from `HKLM\...\SharedAccess`, which any local user can
  write, so it is never evidence for forwarding: what the order knows is its own last successful
  `HNetCfgStartSharing(public, hotspot adapter)`, dropped when the hotspot's adapter goes away, comes back
  as another index, a share is refused, or the report says ICS is elsewhere. It shares again on every
  `SetHotspotSharing` and every tunnel-up. The report is believed only to take that record away, and
  names the public side of a standing pair the order stops, on the hotspot's own adapter.
- The hotspot's interface is the one Wi-Fi Direct virtual adapter that is up, found by the driver's
  component id in the network class's registry key (administrators write it), never by a name or by
  ICS's private index. With two up, or the adapters unlisted, nothing is shared or stopped on a guess and
  forwarding is turned off on every adapter that might be it, and on the last known one at every failed
  listing. With sharing on and none up the event is quiet and `blocked` for 10 s, then carries an error
  (the plugin stops the hotspot). A Windows without the sharing exports
  shares nothing, so forwarding stays off and the event says `none` with an error.
- ICS shares the physical connection, not the tunnel's adapter, while the tunnel is down: sharing the
  tunnel's turns the hotspot off when it goes. An index of an adapter that no longer exists is never the
  physical connection; the one shared last is looked at again before it is shared again.
- Every `HNetCfgStartSharing` turns forwarding on again, so forwarding is settled after each, and a
  periodic check puts it back when ICS resumes by itself. The check runs while sharing is on.
- `SetHotspotSharing` stores the state and returns; the worker applies it and answers with event 600, so
  a command never waits behind a reconcile.
- `on:false` stops the pair this order last shared by the indices it shared, even when the adapter is
  already gone (the plugin sends it once the hotspot is down); a pair it did not share is stopped only where its private
  side is the hotspot's adapter and its public side is the tunnel's adapter or a gone one. A pair on a
  physical connection is the user's own hotspot.
- Never restart `SharedAccess` while a hotspot's adapter is up: it turns the hotspot off. `PrepareHotspot`
  refuses, and looks again right before the restart. The service runs the repair off its pipe and gives a
  finished answer only to the poll sequence (token) that started it.
- The repair clears only what names an adapter that is gone (HomeNet rows, a preferred public side); a
  share of an adapter that exists is left alone. It needs the service or an elevated process.
  `INetSharingManager` answers an elevated caller only.

### Liveness

The link's up/down state (`linkUp` in the stats event) comes from the user's own traffic first, and a
probe only where that is silent (`liveness.go`). The counters it reads never contain the core's own
probes or the exit echo: on xray they are taken at the dispatcher (`xray_user_traffic.go`, a flow
entering as `ExitEchoTag` is left out) and count a flow in both directions only once its route has
reached the main exit's outbounds, holding what it sent until then, so a flow routed direct, blocked or to
another server counts nothing; on mihomo the main exit's own outbounds count,
and leave out a dial that names no user's source (a probe, a group's health check, its DNS client). Do not read xray's outbound counters for it: they include the proxy protocol's replies
and mux end frames. A probe the silence asks for is at least 5 s after the last round and waits twice as
long each time the link is found alive with nothing coming back, up to `livenessIntervalSec`, starting
over when bytes arrive after sends. After a round that failed, a round sends one probe, not two, and
after two such rounds probes are spaced by a backoff from `livenessQuickIntervalSec` to the same
interval, two in flight at most; it starts over only when a probe answers, not when the user's data
reads the link up, so a probe URL the exit never reaches is asked about no oftener while data flows in
bursts than while the link reads down. An idle tunnel, one
that only sends, one that reads down and one whose probe never answers settle at one probe an idle
interval (120 an hour by default), and an exit flow beside direct or blocked traffic at none after the
first. A flow that sends continuously and is answered only every few seconds is asked about as the
silence window comes round, at most every 5 s.

The Android notification reads the same state in the JNI call `glitchEngineTraffic`, which answers
`rx,tx,link` while an engine runs, `starting` while a start has not returned and an empty string when
there is neither. `link` is `up` or `down` as `linkUp` says, and empty while nothing conclusive was
observed (`EngineTrafficLine`).

Reading down resets the server connections at once and then after waits of
10 s, 30 s and 60 s, followed by the idle interval. The schedule is cleared
once the link has stayed up for 60 s; a fall back to down before then
continues it. Each reset wakes a fresh probe, including a reset requested by
Android's `GlitchVpnService.nativeEngineUnderlyingNetwork` or by the tunnel's
own watch of the network (*The tunnel*). Xray closes
the session's tracked TCP and UDP sockets, and its balancers' servers are asked
again (*Choice of a server on Xray*). Mihomo parses its session config
again, closes the old outbounds and the tracked flows that end at a server
outbound, and applies the new outbounds with `force=false`. The tunnel stands
through it.

### Choice of a server on Xray

`xrayPoolChecks` (`xray_pool_checks.go`) stands in the place of xray's
observatory, which cannot be woken, for the balancers of the main exit and of
the named groups. It checks all the servers at once, five seconds at most, a
minute after the last round and again at once after a reset, which ends the
round under way: what the reset breaks is held against no server. After a start
or a reset a flow into a pool waits for the first answer, a second at most. A
pool goes by the last round that found a server, which is this one from its
first answer on: a server that has not answered in it is told as dead, since
random and roundrobin take one that is left out for a good one. xray does not
say which pool it asks for, so the wait ends for all once each has an answer, and
a named group with no live server holds every flow into a pool for that second.
The checks enter as `ExitEchoTag`, so none counts as the user's.

### The Android service

Several isolates share the process, and any of them can be gone when an event
comes, so the service learns what it needs without one.

- `GlitchVpnService.nativeSendEventsTo(port)` is `RegisterStatusPort` for the
  service, which picks the isolate that hears the core. The port's isolate has
  called `InitDartApiDL` first; one handed over earlier is dropped at the first
  event. `InitDartApiDL` leaves the status port alone.
- A start's opt `platformSession` names the session the service holds for it:
  a positive decimal in a string, and anything else counts as none. The names
  only grow. The controller keeps the name of the start accepted last, a start
  of the session already running included; one without a name clears it. A
  change of session does not read the opt.
- A start for a newer session ends an older one's start still in flight, of
  either engine, as a stop does, and takes its place. A start for an older
  session answers 0 and is not run. Nothing is said of either, a refusal
  included (`refuseStart`, `engineSession.emit`), since a client could not tell
  whose event it is, and an engine that comes up late never becomes the current
  one (`watch`). A session already up is not replaced: a newer start gets 505 or
  506, as one without a name does.
- Once nothing starts, stops or runs, which is when `glitchEngineTraffic`
  answers an empty string, the core calls the static
  `GlitchVpnService.sessionOver(long)` with the name it keeps (`settle`). It is
  called under `turn`, on a thread of the core, and can come twice: it posts
  and returns. A start refused before it was accepted and a change that failed
  for good (`finishSessionGuard`) are not told this way.
- The call and the status port have no order between them: a queued 502 or 504
  can be posted after it. The service's end must not wait for either event.
- `nativeBindSessionGuard` binds `sessionOver` with the guard's two methods. A
  service without it is told nothing, and so is one whose start names none.
- `EngineStopSession(platformSession)` stops whatever starts or runs while that
  is the name kept, with the events of `EngineStop`: 503, then 504 unless a later
  start owns an engine by then. It answers 0 with no event of its own when that
  stop is under way already, and 1 with nothing touched or said for another name
  or with nothing to stop. The comparison and the acceptance of a start both
  hold `turn`. No Windows start names a session, so the service has no command
  for it. `GlitchVpnService.nativeStopSession(long)` is the same call for the
  Android service, whose session may have no isolate left to stop it. It says
  nothing of the answer and waits for `turn`, so never on the main thread.

### Controller concurrency

- `coreMutex` guards the bodies of starts, changes and stops; quick flags are
  atomics. Locks are taken in the order `coreMutex`, `turn`, `statsMu`,
  `mihomoParseMu`, `mihomoConfigMu`.
  `emitStatus` takes only the deferred queue's leaf lock, never held across a
  callback, and is safe under `coreMutex`.
- `mihomoConfigMu` serializes what Mihomo runs: starts, changes, stops and
  liveness resets. A reset holds it without taking `coreMutex`, which may be
  held by a stop waiting on liveness. The parsing of a config, long with large
  lists, has `mihomoParseMu` instead.
- While an FFI export runs (`inFFICall`), callbacks are deferred to one
  goroutine that delivers them in order (`deferredStatus`) — never invoke the
  sink synchronously from a leaf FFI call, and never drop an event for it.
- Every background loop follows the quit/done channel pattern (see
  `startLiveness` / `startSelectionWatch`): close(quit), wait done, and stop
  watchers **before** closing the engine instance they read.
- An `engineSession` (`session.go`) is one run of an engine and all that belongs
  to it: what it was started from, the engine as it runs (`engineRun`), its
  counters, its loops and the state it shows. During a change the old session
  stays current for replay and stats while its engine is stopped. Mihomo
  counts and tracks its session's flows at its outbounds (`followOutbounds`).
- The controller's `current` session is the one a client is told about and
  whose numbers it reads; another one's events go nowhere (`emit`). Its state
  is replayed by `replaySession` — on status-port registration, at a Windows
  client's first event subscription and via the `replay_session` IPC command.
  It reports Connected for the logical session during a change, including its
  cached state and the pending `switching` event. A fresh start in flight is
  replayed as Connecting and a stop as Disconnecting until their end is
  reported, and that end goes to whoever is attached by then.
  A start of the session already running is no replay: `replyAlreadyRunning`
  sends 505, 501, the state and 511, with the open change if there is one.
- A session ends in two halves: `end` at once, after which it dials nothing
  (`over`) and none of its loops run, then `closeCurrentLocked`, which closes
  the tunnel and the engine. `sessionGen` moves with the first half, which is
  how a start that raced a stop ends the session it made too late
  (`finishStart`).
- Starts and stops of both engines keep one set of rules
  (`engine_session.go`): a start counts as running from its request, so a stop
  then is taken; "already running" only for the current generation's session,
  and an earlier one's is replaced under `coreMutex`; a stop leaves a session
  started as late as itself, and reports Disconnected only after the starts it
  ended have returned, as they count as running until then, and says nothing
  when a later start owns an engine by then: that start reports for it. Engines
  go through `startSession`/`runStart`/`finishStart` and `stopSession` rather
  than their own copies.

### Verification of a change (definition of done)

1. `CGO_ENABLED=0 go test -tags=with_gvisor ./internal/...` plus the CI tag
   matrix (`no_mihomo` / `no_xray`). A test must also hold on the GitHub
   Windows runner, which differs from a local run twice: its TEMP is an 8.3
   short path (`C:\Users\RUNNER~1\...`), so a path compared as text with one
   Windows resolved (`GetFinalPathNameByHandle`) passes locally and fails in
   CI; and it runs elevated, so what it creates is owned by the Administrators
   group (the token's default owner), not the user.
2. Smoke: `CGO_ENABLED=0 go test -tags="integration with_gvisor"
   ./internal/smoke/`. A new feature gets a subtest here — the loopback suite
   proves link → config → engine → events end-to-end with no network. The
   first run after relinking can time out (Defender scans the fresh binary);
   rerun before debugging.
3. Root cgo package: mingw gcc (`C:\ProgramData\mingw64\mingw64\bin`) +
   Flutter's Dart headers, `go vet -tags "with_gvisor"` and
   `-tags "service with_gvisor"`.
4. gofmt: the working tree is CRLF (`core.autocrlf=true`) so `gofmt -l .` is
   noise — check LF-normalized copies of changed files. Never rewrite repo
   files with PowerShell `Get-Content`/`Set-Content` (mangles emoji, adds BOM).
5. A feature is not done until the Dart plugin API and its example app are
   plumbed in the same step, in `glitch_vpn_core_plugin`.
6. Preparing a commit includes running the `style-reviewer` and
   `core-safety-reviewer` agents over the diff.

## 5. Commits and releases

- Conventional commits (`feat:`, `fix:`, `refactor:`, `chore:`), English,
  imperative. Never commit or push unless asked.
- A change reaches `main` through a pull request and the merge queue
  (`gh pr merge --rebase`). A pull request runs gofmt and the module notices;
  the queue runs every job on the commit it puts on `main`, and so does a run
  started by hand. The required check is `Core CI`.
- Release = tag `v*` → GitHub Actions builds the zip → bump
  `libglitchcore_version` + `libglitchcore_sha256` in the plugin's
  `pubspec.yaml`. Unreleased core against the plugin:
  `LIBGLITCHCORE_LOCAL=/path/to/build_output/ffi`.
- Tag the commit the queue put on `main`. The release workflow runs no tests
  and refuses a commit without a successful `merge_group` run of `ci.yml`; a
  commit in the middle of a pull request has none.

## 6. Commands

```bash
make build [ENGINES=xray]           # deploy build, Docker
make test                            # tests in the build container
make wintun-symbols                  # CI: the Windows binary's Wintun symbols, in the container
make notices                         # rewrite THIRD_PARTY_GO_MODULES.txt after a dependency change
make notices-check                   # CI: that file is current and go.mod is tidy

CGO_ENABLED=0 go test -tags=with_gvisor ./internal/...
CGO_ENABLED=0 go test -tags="integration with_gvisor" ./internal/smoke/ -v
GLITCH_LIVE_LINKS_FILE=<path> CGO_ENABLED=0 \
  go test -tags="integration with_gvisor" ./internal/smoke/ -run TestLive -v

# root cgo vet / local DLL (compile check only, not a deliverable)
GOOS=windows CGO_ENABLED=1 CC=gcc \
  CGO_CFLAGS="-I<flutter>/bin/cache/dart-sdk/include" \
  go vet -tags "with_gvisor" ./
```
