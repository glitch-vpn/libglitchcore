# Getting Started

## Get a build

Releases carry prebuilt artifacts per platform:

```
ffi/
  android/arm64-v8a/libglitchcore.so
  android/armeabi-v7a/libglitchcore.so
  android/x86_64/libglitchcore.so
  linux/libglitchcore.so
  windows/libglitchcore.dll
  windows/glitch_vpn_core_service.exe
  windows/wintun.dll
  libglitchcore.h
```

Or build them yourself — see [Engine Compositions](Engine-Compositions) if
you do not need both engines.

How you load the library is up to you:

* **Android** — put the `.so` files under `src/main/jniLibs/<abi>/` (or wrap
  them in an AAR) and call them through JNI, JNA or your framework's FFI.
  The core supplies private JNI entries for notification traffic, server
  connection reset and the choice of the status port in `GlitchVpnService`.
* **Desktop** — load the `.dll`/`.so` with your language's FFI.
* **Flutter** — use the [plugin](https://github.com/glitch-vpn/glitch_vpn_core_plugin),
  which already carries the platform glue (TUN, Windows service, foreground
  service).

## The calls that matter

```c
InitDartApiDL(NativeApi.initializeApiDLData); // from Dart, before the port
InitializeController();                    // once per process
RegisterStatusPort(port);                  // events arrive here
EngineStart("xray", request_json);         // request_json described below
EngineIsRunning("xray");
EngineStop("xray");
```

`EngineStart` returns 0 when the start was accepted and 1 when it was refused;
the reason of a refusal arrives as event 502. `EngineIsRunning` returns 0 when
the engine runs and 1 when it does not. On Windows with the service both can
also return 2, the service is unavailable: a start whose request did not reach
the service or whose answer did not arrive, with no event 502 for it, and a
question the service did not answer.

`CoreCapabilities()` returns the engines this particular binary contains, so a
UI can hide what is not there.

On Android, a start can name the session your `VpnService` opened for it:
`"opts": {"platformSession": "7"}`, a positive number written as a string, like
every value in `opts`. Give each session a greater number than the one before:
a start for a newer session takes the place of an older one's that is still
starting, and a start for an older session returns 0 and does nothing. Once the
engine of the newest session is gone,
whether it failed or was stopped, the core calls the static method
`GlitchVpnService.sessionOver(long)` with that number, so the service can close
the TUN when no status port is listening. The call comes on a thread of the
core, before or after the event that says the same, and may repeat or name an
earlier session; compare the number, post the work and return. Call
`nativeBindSessionGuard()` first. `EngineStopSession(7)` stops whatever starts
or runs while the session is still that one. It returns 0 once the stop is taken,
with the events of `EngineStop`, and 1 with no event when the number is another
session's or nothing is left to stop. The service can ask for the same stop
through the static method `GlitchVpnService.nativeStopSession(long)`, which
returns nothing. Call it off the main thread.

## Recovering a stalled link

`linkUp` in the traffic stats reflects traffic received through the exit or
the result of a tunnel probe. When the link reads down, the core resets
server connections and probes immediately. Xray closes the session's server
sockets and asks the servers of a pool again. Mihomo closes the old outbounds and the tracked flows that end at a
server outbound, then applies the session's config with fresh outbounds. If
the link remains down, the core repeats the reset after waits of 10, 30 and
60 seconds, then at `livenessIntervalSec` (30 seconds by default). The
schedule is cleared once the link has stayed up for 60 seconds; a fall back
to down before then continues it.

On Android, the network-change callback names the transport beneath the
tunnel (Wi-Fi, mobile data, Ethernet, none) and can request the same
connection reset and immediate probe through
`GlitchVpnService.nativeEngineUnderlyingNetwork`. A tunnel that the core routes
itself, as on Windows, does so when the network it left by is gone. Each reset
logs its reason.
The engine keeps its TUN and session while its transports reconnect.

## The start request

Everything engine-specific travels as JSON, which is why the ABI stays put
when an engine gains an option:

```json
{
  "config": "vless://…#Germany\nvless://…#Netherlands",
  "tunFd": 42,
  "logLevel": 0,
  "opts": {
    "routingTiers": "[{\"proxy\":[\"domain:vk.ru\"]},{\"direct\":[\"domain:ru\",\"geoip:ru\"]}]",
    "localNetworksDirect": "1",
    "balancerStrategy": "leastping",
    "geoAssetsDir": "C:\\ProgramData\\myapp\\geo"
  },
  "dnsConfig": {
    "mode": "fake-ip",
    "servers": ["https://dns.google/dns-query"],
    "directServers": ["192.168.1.1"]
  }
}
```

* `config` — one share link, or several separated by newlines, which turns the
  session into a balancer pool. A raw WireGuard/AmneziaWG INI config only
  goes alone; in a pool, send it as `awg://` followed by the base64url of the
  INI, with an optional `#name`, or as a `wireguard://` / `wg://` link in the
  form v2rayNG, v2rayN and Hiddify write. A link with `reserved` bytes runs on
  mihomo, whose WireGuard outbound sends them. SOCKS5 proxies
  (`socks://`, `socks5://`, `socks5h://`) run on xray and mihomo, HTTP proxies
  (`http://`, `https://`) on xray alone: they carry no UDP, which xray drops and mihomo would send direct. The userinfo
  is `user:pass` or its base64; `socks4://` is refused, and so is an `https://`
  proxy that asks to skip certificate checks (pin it with `pcs`).

  These links and the WireGuard ones are cut by hand, not by a URL parser:
  the fragment starts at the first `#`, the query at the first `?` before
  it, and the userinfo runs to the last `@` before the query. A userinfo that
  holds a `/` or an `@` as written must be bare base64 (letters, digits, `+`,
  `/`, `-`, `_`, then up to two `=`) that decodes, in the standard or the URL
  alphabet, padded or not, to a valid UTF-8 login with a `:` and no control
  character for `socks`, `socks5`, `socks5h`, `http` and `https`, and to
  exactly 32 bytes for `wireguard` and `wg`. Any other link holding one is
  refused, since `user:pass@good:80/@evil:80` or `goodexample/@evil:80` would
  otherwise name another server than a URL parser shows. Host and port run to the first `/` after the userinfo, and
  the path is dropped. A control character, as written or percent-decoded in
  the userinfo, the name or a query value, fails the link.
* `tunFd` — a TUN file descriptor (Android `VpnService`). Leave it out on
  desktop, where the library opens its own adapter, or set `opts.proxyPort`
  instead for a loopback SOCKS proxy with no TUN and no elevation (xray and
  mihomo). Proxy mode is also the easiest way
  to try the library out. `opts.proxyUser` and
  `opts.proxyPass` put a username and password on that proxy, which then
  carries TCP only: SOCKS5 UDP cannot be tied to the login. Without them
  every local app can use it, UDP included. A direct connection through the
  proxy to its own port on a loopback address is refused, and a start one of
  whose servers is given as that address or as `localhost` fails with
  `Port in use`.
* `opts` — flat string map. Routing tiers are evaluated in order, first match
  wins. Within a tier the more specific entry wins whatever its outcome, so
  `domain:vk.com` sent through the proxy is an exception to `geoip:ru` sent
  direct: `full:`, then `domain:` (more labels first), then an IP or CIDR (the
  narrower first), then `keyword:` and `regexp:`, then `geosite:`, `geoip:`
  and a `domain:` of one label (`domain:by`, a country's whole zone) as one
  rank. At equal rank block beats direct beats proxy, so `geosite:` ads in
  `block` take the ad hosts of a country sent direct. A block yields
  only to a more specific entry of its own kind, names or addresses: a flow
  whose name the tier sends direct is still blocked when its address is
  blocked in the same tier, and the other way round. A `process:`
  block leads its tier and the tier's other `process:` entries close it. A
  flow a `process:` proxy entry sends through the VPN meets every tier's block
  entries and goes to the proxy, and one a `process:` direct entry sends direct
  meets them and goes direct, so an exception to a block does not reach
  either: that path fails closed. Matchers are `geoip:nl`,
  `geosite:category-ads-all`, `domain:example.com`, `full:host`, `keyword:str`,
  `regexp:expr`, `process:app.exe` or a bare IP/CIDR. A start fails on a
  domain, `full:` or `keyword:` matcher holding a comma, and on a regexp with
  a space beside a comma: mihomo splits its rule lines there.
* `opts.routingTargets` and a tier's `routes` — a route sends what it matches
  to a named server, group or chain instead of the pool. Inside a tier the
  outcomes rank block, direct, routes in the order given, proxy. The targets
  are `{"version":1,"servers":[{"id","link"}],"groups":[{"id","servers"}],
  "chains":[{"id","hops"}]}` and a route is `{"to":"<id>","match":[…]}`. An id
  is 1–16 characters of `a-z0-9`, unique across the three kinds; a group
  balances over servers with `balancerStrategy`; a chain of 2–4 distinct
  servers dials its first hop directly and every later hop through the one
  before it, and its last hop exits. A route takes no `process:` matcher. A
  start fails on an unknown version, a duplicate, unknown or malformed id, an
  empty group, a chain out of bounds or naming a server twice, more than 64
  servers, 16 groups or 16 chains, a route naming an id the targets do not
  define, and a link the engine cannot build; an older core refuses `routes`
  as an unknown field, and `CoreCapabilities()` lists `routeTargets` where they
  work. Only what a route names is built. On xray a chain takes vless, vmess,
  ss, trojan and hysteria2 servers; a later hop keeps its host name for the hop
  before it to resolve. On mihomo a later hop that runs over UDP (Hysteria2, TUIC,
  WireGuard, every peer endpoint included) given by name is looked up at start
  with a DNS query over TCP dialled through the hop before it, on the first
  public plain server of `dnsConfig` or else 1.1.1.1, and built with the answer;
  a lookup that fails fails the start. A later hop that would look up its ECH
  config itself (`ech=1` on mihomo, `ech=` naming a DNS server on xray) is
  refused: give the config list in the link. The server a chain starts with, and
  one outside a chain, may name a DNS server on xray
  (`ech=name+https://server/dns-query`), which is asked over that server's own
  way out. An xhttp hop's download leg dials
  through the hop before it too. A refusal is the start's error text.
* `dnsConfig` — resolvers (plain, DoT, DoH, DoQ), fake-ip mode, a hosts table
  and separate resolvers for direct-routed names.

## Events

Everything the caller needs to render arrives on the status port as
`(code, payload)`:

| Code | Meaning |
|---|---|
| 500–507 | engine lifecycle: connecting, connected, error, disconnecting, disconnected, already running, conflict, stop rejected |
| 508 | `[service] Reattached`: on Windows, the client subscribed again to the service after an earlier subscription, and what was set on the service (the hotspot's state, the logs' verbosity, the connection inspector, the memory limit) has to be set again |
| 510 | `{"id","instance","revision","phase":"switching"\|"switched"\|"failed","engine","from","reason","text","swapOf","leftOut"}` — the steps of a change of session under a standing tunnel, see *Changing the server without a reconnect* |
| 509 | `[service] Gone`: on Windows, the service process the client used has ended or another one took its place; sent once for each process, and before 508. Ask `EngineIsRunning` whether a session survives |
| 511 | `{"instance","revision","engine","leftOut"[,"open","last","swapOf"]}` — the session, after every 501 and at the end of a replay: the running `engine`, empty for none, the change under way and the last one that ended. `leftOut` lists the geo lists the session runs without since they could not be read, as `["geosite:ads"]`, lower-case; a 510 that ends a change carries it too |
| 300 / 301 | traffic + memory stats (1 Hz), stats error; rx/tx are the session's proxied traffic on every engine, direct-routed traffic excluded |
| 302 | connected server: name, host, port, protocol, and the whole pool |
| 303 | external IPv4/IPv6 of the exit with the country of each (Cloudflare's trace, ipify as the fallback, which names none), fetched through the proxy whatever the routing tiers say |
| 400 / 401 | structured logs (off by default); 401 carries the error and fatal lines; credentials are redacted and xray masks addresses |
| 402 | per-connection inspector (opt-in) |
| 600 | Windows hotspot sharing: `{"shared":"tunnel"\|"wifi"\|"none","blocked","error"}`; `shared` is what the core itself shared with the hotspot's adapter, and a share ICS refused is `none` with an `error` |
| 601 | Windows traffic block: `{"on","localNetworks"[,"error"][,"awaitingKeep"][,"notKept"][,"trial"][,"linkRelay"]}`; after every change, a repeat of the same state included, and at service start, and again when a status port is registered. `awaitingKeep` is the seconds left while a turn-on waits to be kept, and `trial` is the id a keep sends back. `notKept` is a turn-on put back, sent once, and cleared once a subscribed client has been sent it. `linkRelay` is `true` where the service opens link relays past the block |

The Windows hotspot is driven by two calls. `PrepareHotspot()` repairs ICS's
stale state before a hotspot starts and answers 0, 1 (the service cannot be
reached), 3 (unsupported), 4 (a hotspot runs), 5 (needs elevation) or 6
(failed). `SetHotspotSharing(json)` takes
`{"on","blockWhileTunnelDown","blockedClients":[MAC, …]}` (at most 8 devices, each blocked by dropping the frames its MAC sends in on the hotspot's adapter;
the whole state each call) and answers 0, 1 (not initialised, or the service
cannot be reached), 2 (a request that does not parse) or 3 (unsupported); the
state it reaches arrives as event 600. Off Windows both answer 3.

`SetTrafficBlock(json)` is the Windows kill switch,
`{"on","localNetworks"[,"keepWithinSeconds"][,"keep"][,"trial"]}`.
`on` is required. `keepWithinSeconds` (1-60) makes a turn-on wait: the block
is applied at once, event 601 carries `awaitingKeep` (the seconds left on the
service's clock) and `trial`, and the same request with `"keep":true` and that
`trial` within that time keeps it. The seconds start when the change has
committed. With no keep in time the service puts the block back and 601 carries
`notKept`. `on:false` is a turn-off even if `keep` is set. A new change while
one waits replaces it and names a new `trial`, and what is restored is the
state from before the first. A keep with nothing waiting, or with no `trial`
or another one, answers 2. The service holds the timer. The wait is stored
with the block, so a service restart or a reboot puts it back too, and
`notKept` is then sent once, the first time a subscribed client is sent it.
It is a setting of the PC,
applied at once in both directions, not an `EngineStart` option: disconnect,
quit, an engine or service failure, an update and a reboot leave a kept block
on. It answers 0, 1 (the change could not be applied; event 601 carries
`error`), 2 (a request that does not parse, that omits `on`, whose
`keepWithinSeconds` is outside 1-60, or a keep with nothing waiting, with no
`trial`, or with another one),
3 (unsupported), 4 (no service), 5 (the service needs a restart: its token
has no per-service SID and nothing new was installed) or 6 (the service is
not set to start automatically, so Windows would leave the filters disabled
and nothing new is installed). Event 601 carries that error, with `on` false
when the block-all filters are missing or disabled and true when they are in
effect. The installer sets the service SID type, auto-start and the BFE
dependency; the core does not change them. The service binary run elevated
as `repair` deletes the filters with no service and no network, confirms the
provider is gone, and tells a running service to read the block again. If BFE
does not start after a boot, the boot-time filters hold and neither the app
nor `repair` can open a WFP session until it does. Off
Windows it answers 3.
In the main variant the service keeps a separate **Glitch Kill Switch**
adapter up while the switch is on. It drops forwarded public traffic that
reaches it. A connected VPN tunnel takes priority, and the sink leaves private
ranges available to the LAN policy. Hotspot guests' public traffic follows
the same routes. Ethernet frame filters hold connectorless virtual adapters
at boot and when the service loses the sink. The tun2socks build uses those
filters without a sink, so WSL has no network while the switch is on.

Event 601 can report an adapter error with `on:true` because the frame
filters are active. Repair may stop the service to release its dynamic frame
permit. Xray resolves its servers' names through the physical interface's DNS
servers while the switch is on or a tunnel is up. Trial IDs fit in a JSON safe integer.

**Changing the server without a reconnect**

Where `CoreCapabilities` lists `sessionSwap`, `EngineStart` with the opt
`"swap":"1"` over a running session puts the new one in its place and leaves
the tunnel standing. The core stops the old engine and closes its connections,
including direct ones. New connections wait in the tunnel for the next engine
to start. The engine may be the other one.

| Answer | Meaning |
|---|---|
| 0 | The change is under way. Event 510 says how it ends |
| 1 | The request is no good. Event 510 has said so, and the old session runs on |
| 2 | The service did not answer, as for any start |
| 3 | The tunnel cannot stand through this change: no session is up, one of the two is a proxy session, or IPv6, the MTU, `localNetworksDirect` or the `tunFd` differ. Nothing was touched; stop the session and start the new one |

A change nobody asked for should not cost the user a rule. Where
`CoreCapabilities` lists `sessionSwapMayLack`, the opt `swapMayLack` names the
geo lists the new session may go without, as `leftOut` names them and with
commas between them, empty for none. The core then reads the new lists before it
touches the running engine, and where another would be left out the change ends
with 510 `failed`, reason `rules` and the text `[<engine>] Fewer rules: <lists>`.
The session and its connections go on. Send `swapOf` with it.

Where `CoreCapabilities` lists `sessionSwapOf`, the opt `swapOf` makes the
change only of the session it names. Events 511 and 510 carry `swapOf` while
the running session can be changed: give that string back as it is. Keep the one
of the last 510 or 511, none if that event had none, and forget it at every
500–504 and at 508 and 509. A plain start refused over a running session can
send 502 as well, and that session's mark is forgotten with it. To have the
mark again, after 508 too, register the status port again: the replay ends with
a 511. If that session has ended or was changed, a change is under
way, or the mark is empty or malformed, the answer is 3 and nothing is touched. Use it for a change nobody asked for at that moment, and do not stop
and start on that 3.

Events: 510 `switching`; 302 with the new server; 510 `switched`; 303 once the
link is up. If the new engine fails to start, the core restarts the old
configuration and sends `failed` with reason `start` and the cause in `text`.
The old counters, duration and exit address carry on. When another change
takes over, the earlier one ends with reason `superseded`. None of
500–504 is sent, unless the session is stopped: `EngineStop` at any moment ends
the session and the change, with 503 and 504 and no more 510. Traffic and
duration start from nothing at `switched`.

**Replacing a session**

`SetTrafficBlock` also takes `{"holdSeconds":1-30,"localNetworks":bool}`: until
the next session is up, the service holds the traffic outside the tunnel by the
switch's rules, whatever the switch says. `localNetworks` is the switch's
setting. The order of calls:

1. `SetTrafficBlock({"holdSeconds":30,"localNetworks":…})`. 0 says that the
   traffic is held; on any other answer nothing of it is, the running session is
   untouched, and the caller goes on.
2. One `EngineStop` of the old session, and its 504. On Android a 504 that ends
   with `: TUN still open` says that the old engine can still read the TUN it was
   given: give the next one another.
3. `EngineStart` of the new one.

The hold ends by itself when that start is up, fails or is refused, at a second
`EngineStop`, at its limit, and with the service's process, however that ends.
A caller that gives up between the stop and the start sends
`{"holdSeconds":0}`. Asking again starts it over. It leaves the switch as it
is, and no event speaks of it. `holdSeconds` outside 0-30, or sent with any
field but `localNetworks`, answers 2, as a core without it does; with no service,
or while a proxy session runs in the calling process, the answer is 4, and 5
when the service needs a restart. While it lasts, guests of the PC's hotspot and
WSL reach nothing.

**Traffic block limits**

- A more specific route can beat the sink, including one from DHCP option 121, a short subnet mask, an ICMP or NDP redirect, or a router advertisement's on-link prefix or specific route.
- A guest using the LAN router for DNS sends cleartext queries that the router can forward.
- The dynamic frame permit can stay active for up to two seconds after the sink stops working.
- WSL mirrored networking is outside the traffic block's coverage.

Registering a status port over a live engine replays the current state —
connected status, server, external IP, stats — so a restarted UI restores
itself without reconnecting. During a start it replays 500 (connecting), and
during a stop 503 (disconnecting). The event that ends either goes to whichever
port is registered by then, and 511 follows it. After a quick stop and start 511
can come alone; with an empty `engine` nothing runs.

## Geo databases

geoip.dat and geosite.dat are not bundled and never downloaded. Ship or fetch
them yourself and pass the directory as `opts.geoAssetsDir` (absolute path).
Details and failure modes: [Bottlenecks](Bottlenecks#geo-databases).

## Windows without UAC prompts

TUN mode needs elevation. The release ships `glitch_vpn_core_service.exe`: if
your installer registers it as a system service, the unprivileged library
forwards engine commands to it over a named pipe and the user sees no prompt.
Without the service, the caller has to run elevated. Proxy mode needs neither.
The service serves the user at the console; see
[Bottlenecks](Bottlenecks#windows). It keeps its pipe names under
`HKLM\SOFTWARE\glitch_vpn_core` while it runs and deletes the key when it stops,
so an uninstaller stops the service before it deletes it.

The service runs the engines out of `%ProgramData%\GlitchVpnCore`, a folder
it creates for LocalSystem and the Administrators alone and refuses when
somebody else made it first. `geoAssetsDir` is only read there: the service
copies `geoip.dat` and `geosite.dat` into a folder of each start's own, where
mihomo also keeps its home. A file that is missing, that another program holds
open, that is off a local drive (`X:\...`), is reached through a junction or a
symlink, or is over 256 MiB is not taken: the session starts without its lists.
A start that names `proxyPort`
without `proxyUser` and `proxyPass` is refused by the service too; the
library never sends it one.
