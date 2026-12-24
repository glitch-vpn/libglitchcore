# Bottlenecks

Known limits and sharp edges. Everything here is deliberate or upstream; where
a workaround exists it is named.

## One engine at a time

The controller runs a single engine per process. A start against a live
different engine is rejected with `EngineConflictOtherCore` (506) rather than
silently switching. Callers that offer engine choice must disconnect first.

## Routing reaches the engine only through connect

Rules are part of the start request. There is no live-update path: changing a
rule means reconnecting. This is accepted behaviour, not an oversight — the
engines rebuild their routers from a config, and a partial in-place update is
where leaks come from.

## Geo databases

The core neither bundles nor downloads geoip.dat/geosite.dat. Pass a directory
with `opts.geoAssetsDir`; it travels inside the start request, so it also
reaches the engine when it runs inside the Windows service, where an env var
set by the app process would not.

* **No default on Android or Linux.** Windows and macOS fall back to the
  directory beside the binary; Android has no such place and nothing is
  packaged in the APK, so geo rules there require `geoAssetsDir`, as they do on
  Linux.
* **mihomo's home is the same directory.** mihomo reads the .dat files from its
  home and writes `cache.db` there, so it needs a writable directory even
  without geo rules: `geoAssetsDir`, else `xray.location.asset`. On Android
  and Linux, where neither has a default, a mihomo start without one fails;
  pass the app's files directory, or set `xray.location.asset` to it once
  through `SetEnvVar`.
* **mihomo validates by loading the `cn` list.** A trimmed .dat without it is
  rejected. Upstream mihomo would delete such a file and download a
  replacement; the core verifies first and fails the start with the file
  intact, and its download URLs are blanked so nothing is fetched behind your
  back.
* **Replacing files in place needs a restart.** mihomo memoises matchers per
  directory, so overwriting geoip.dat and reconnecting keeps the old data for
  the rest of the process lifetime. Write a new directory per version.
* **A missing file fails the connect.** With geo rules present and no usable
  files, xray cannot build its config and mihomo reports the missing file.
  Loud, not silent.
* mihomo may write cache files into the directory you supply, except under
  the Windows service, which copies the geo files into a directory of its own
  and writes there (see [Getting Started](Getting-Started#windows-without-uac-prompts)).

## DNS

* **xray has no DoT, and DoQ only for direct names.** `tls://` resolvers are
  skipped with a log line. A `quic://` or `+local` resolver, and `localhost`,
  has no path through the proxy, so it answers only the lookups that leave
  direct. A name that travels through the proxy is asked first of the other
  `servers`, or of `1.1.1.1` when none is left or only `directServers` are
  named (logged); use `https://`, `tcp://` or a plain address for them. The
  limit: a lookup those resolvers leave unanswered can still go on to a direct
  one.
* **A query travels as its flow would.** Through the proxy where the
  catch-all proxies, direct where it is direct, and a tier's direct names take
  `directServers`. With fake-ip off an app's query goes upstream that way, and
  the split for the names a tier sends the other way is expressed per name
  (xray: per-server domain scopes; mihomo: a nameserver policy over `domain:`,
  `full:` and `geosite:` entries), so a direct list of only
  `geoip:`/CIDR/`process:` entries leaves nothing to scope and the resolvers
  are ignored (xray logs it). In `direct-all` the direct resolvers become the
  default, the general list answers direct behind them, and a copy of the
  general list is scoped to the explicit proxy rules. With fake-ip on, both
  engines answer A and AAAA from the pool and suppress HTTPS and SVCB answers
  for names on the pool so address hints cannot expose the real addresses.
  TXT, MX, SRV and other queries go through the tunnel for a proxied name or
  to the direct resolvers for a direct name. A DNS rule can refuse the query
  for a blocked name before it goes upstream. In xray, an address lookup
  needed to choose a route for one of these queries asks the resolvers a flow
  to the name would (*domainStrategy* below).
  The xray address module resolves the filter's names through the proxy and otherwise
  looks a name up only to dial it direct (`asis`, or `direct-all`), so the
  direct resolvers answer those lookups, the general ones behind them, and
  both leave direct. Each of xray's resolvers sends its queries under an
  inbound tag of its own, ahead of the tiers: a tier holding a resolver's
  address does not route its queries, a direct resolver that is also a general
  one is told apart, and a resolver on the local networks is reached direct
  by either. On mihomo a direct dial resolves its name through
  `direct-nameserver` - the direct resolvers, or the general ones plain when
  none are named: a direct flow is seen on the way anyway - and a resolver
  given by name is found through the session's resolvers that are addresses
  (`default-nameserver`), not mihomo's own four. Under
  `ipondemand` in `proxy-all` a direct app's names do reach the proxy on xray,
  whose router looks them up before the route is known; on mihomo the
  direct app's flow looks the name up once through `direct-nameserver` and
  checks the address blocks against what it gets, so the names stay direct,
  and a name a block names is refused before any lookup. A server's own hostname
  is resolved by the system resolver, from the device, on both engines: it
  has to be reached before anything can travel through it.
* **A WireGuard or AmneziaWG outbound resolves inside its tunnel** with the
  session's resolvers as its own. That outbound takes no bootstrap resolvers,
  so a resolver given by name (`https://dns.google/dns-query`) has its name
  looked up by the system resolver, from the device; a `hosts` entry for the
  resolver's name avoids that lookup.
* **A hosts entry opts its name out of fake-ip.** Static hosts are consulted
  before any nameserver, so the app gets the real address and domain-plane
  routing for that name depends on sniffing.
* **A sniffed name decides the route, not the address dialed.** A client
  whose SNI or Host names something other than the address it dials meets the
  rules of that name, so a `domain:` direct entry sends whatever address it
  dials direct. In `proxy-all` mode a `geoip:` or CIDR direct entry refuses an
  address it does not hold.
* **Hosts values are filtered per entry.** An entry with several values keeps
  only IPs (an alias target is single-valued by definition), because mihomo
  fails the whole config on a value it cannot parse and xray drops the whole
  table.

## domainStrategy: privacy and matching

A flow opened by a name, which is every flow under fake-ip and in proxy mode,
has no address for a `geoip:` or CIDR entry to match. The strategy says when it
gets one. A profile with no such entry looks nothing up.

`asis` (the default) never looks a name up for routing: the entries by address
take only flows that come with an address.

`ipifnonmatch`, on both engines, looks up a name that no entry by name took,
once, and the entries by address read the answer:

* **Who hears the name.** In `proxy-all` the general `servers` (`1.1.1.1` when
  none is named), through the proxy only, so they see the server's address. In
  `direct-all` the resolvers a direct dial asks anyway. Nobody else does: with
  no resolver the proxy can reach (one on the local networks, on xray a
  `+local`, `quic://`, `tls://` or `localhost` one, on mihomo any `system://`
  or `dhcp://` one, or one with a `#` part of its own) no name is looked up,
  and names are routed as under `asis`. The resolvers for direct names stay
  what they are under `asis`. When a name has no answer after half a second, the
  same resolvers are also asked for a random name under `.invalid`, to tell a
  dead name from a silent resolver.
* **How long it takes.** 1.5 s at most, however many resolvers there are, and
  in practice the resolver's answer once per name while the engine's cache
  holds it. A name nobody answers for costs its own flows that time and no
  others. When the resolvers say nothing at all no flow waits; names are routed
  as under `asis`, a few lookups go on behind them, and the first answer in time
  brings the entries by address back.
* **What counts as an answer.** Public IPv4 addresses. A private, loopback or
  shared address in it is ignored, so a page cannot reach the local network
  through a name of its own, whatever `geoip:private` says. A profile whose
  entries by address hold no public IPv4 address looks nothing up. A name with
  only IPv6 addresses is routed as under `asis`.
* **Which flows.** TCP, and UDP to port 443, which is QUIC. UDP to other ports,
  calls and games among it, is routed as under `asis`: such an app talks to
  several hosts from one socket and would change its address in the middle. So
  a call or a game in a country sent direct goes through the proxy unless an
  entry by name takes it, and an entry by address does not block it by its name.
  On xray's proxy port no UDP meets the entries, QUIC neither: its SOCKS server
  keeps all of a client's datagrams on the route of the first.
* **Which entry takes it.** The first in order that holds any of the addresses,
  so a blocked address refuses the site unless an earlier entry took it. In
  `proxy-all` a site sent direct is dialed at the address the entry holds and
  not looked up again: a site with addresses in and out of a country opens at
  the one in it, in the narrowest entry when several hold one. When that
  address does not answer, the site does not open while the DNS answer lasts. A
  name sent to a server goes there as a name.
* **What stays as it is.** The apps `process:` entries send direct or through
  the VPN: their names are not looked up for routing. A name nothing takes goes
  to the mode's outcome, with a pool to the server the pool selects.
* On mihomo an app's UDP socket stays with the outbound of its first datagram.
  One that sends to a second site after its first, on port 443, went direct by
  address starts over as under `asis`; the datagram that shows it can be lost.
* On mihomo a lookup holds the running config, so a change of it in proxy mode
  can wait out the 1.5 s.

`ipondemand`, on xray alone (mihomo fails the start), has xray's router look a
name up at the first entry by address it meets. In `proxy-all` those lookups
travel through the proxy, to a resolver on the local networks direct, and
`directServers` are left out (logged), so a direct tier's name is resolved
through the proxy too when freedom dials it. In `direct-all` the direct
resolvers answer them, direct, also for a proxied name a tier lists after an
address rule. A `geoip:` or CIDR `block` or `proxy` entry takes a name when any
of its addresses is in it, for a flow a `process:` proxy entry sends through
the VPN too. In `proxy-all` a `direct` one sends a flow direct only to an
address it holds, and a name it covers in part is refused: xray picks the
outbound before the address and cannot fall back. With IPv6 on, a name whose
AAAA address an IPv4-only list does not hold counts as covered in part. In
`direct-all` such a name goes direct, as an unlisted one does. A name xray
cannot resolve meets the entries by name alone.

## Per-process rules are tier-blind on desktop

`process:` matchers feed a flat map consumed by the TUN layer's handler (the
sing-tun handler in the main variant, the tun2socks dialer in the other), so tier
order does not apply to them: the global priority block > direct > proxy wins.
A flow the dialer sends direct or through the VPN still goes to the engine,
under an inbound of its own, where every tier's block meets it first. A direct
app's own DNS queries are not intercepted, so it keeps its own resolver: a
block by name meets its flows through content sniffing, and through queries it
sends the system resolver, which answer with fake IPs. On mihomo an address
block meets a name at every address DIRECT could dial it at: the name is
looked up once through the direct resolvers, each address is checked against
the blocks, and the flow is refused when one is blocked or the name cannot be
answered. A TCP flow to such a name is dialed at the addresses that passed, in
the order the resolvers gave them until one answers, and at no other; a UDP
flow is sent to the first of them. The main variant does this in an outbound
of its own in front of mihomo's DIRECT, the tun2socks variant in the bridge
before the engine sees the flow. Domain and IP matchers honour tier order
normally.

On the core's tunnel (the main variant, Windows included) mihomo reads the app
behind each flow, and the config writes the process rules ahead of the tiers in
the same order: a blocked app is refused, an app sent direct meets every tier's
block and then goes direct, an app sent to the VPN meets them and the local
networks and then goes to the VPN. An address block meets a name an app sent
direct arrives as: the flow's outbound asks the direct resolvers for the name
once, refuses the flow when an address they give is blocked or they cannot
answer, and dials only the addresses it checked.

## Windows

* TUN needs elevation. Without the shipped system service the caller must run
  elevated; with it, engine commands cross a named pipe and the user sees no
  prompt. Proxy mode needs neither.
* In the main variant a session whose TUN no longer has its routes ends within
  a few seconds, with event 502 `[<engine>] Tunnel lost: …`; it does not
  connect again by itself. A TUN whose routes the core cannot read is not
  watched, and the log says so when that is so from the start. Another
  adapter's route that wins over the TUN's does not count as a loss. The
  tun2socks variant does not watch its TUN's routes.
* In the main variant sing-tun creates the adapter, its routes and its DNS for
  both engines, and its strict route (Windows filtering rules) keeps DNS and
  IPv6 from leaving by another interface than the TUN; only the engine's own
  process is exempt. The private ranges are left out of the TUN's routes when
  the profile keeps local networks direct; the proxy servers are not, so what
  another program sends to a server's address goes through the tunnel. The
  engine's own sockets, to a server or direct, are bound to the interface that
  holds the default route, or to the one on the address's own network, looked up
  anew for each connection. With no default route at all only the networks the
  machine is on can be reached. A TUN that has
  no IPv6 address blocks IPv6 for that reason: with IPv6 off the TUN takes none.
  An echo request to an address beyond the TUN is dropped, so a ping shows no
  latency that crossed no tunnel. A ping of the TUN's own address is answered
  by the operating system before it reaches the TUN, so nothing outside the
  host sees that reply.
* The service runs as LocalSystem, and its pipes admit LocalSystem, elevated
  administrators and the user at the console — or, with nobody there, the one
  user of an active remote session. Every command and every event subscriber
  is checked against that user, so after a switch of users the one switched
  away from is refused until they come back. On a switch the connection
  inspector and logging are turned off, and so they
  are while the service cannot tell who is at the machine, when only
  LocalSystem and elevated administrators may turn them back on. With several
  remote users at once and nobody at the console, only elevated
  administrators get through.
* When a different user comes to the console, the service stops the session
  the previous user started, so the new user starts with the VPN off; nobody
  being served stops nothing, the same user coming back finds it running, and
  a session LocalSystem started is left alone.
* Admission is per user, not per session: the served user is admitted from
  any session they are signed in to, and an elevated administrator's client
  stays admitted across a switch of users.
* The service draws new pipe names at each start and publishes them under
  `HKLM\SOFTWARE\glitch_vpn_core` (`CommandPipe`, `EventPipe`), a key only
  LocalSystem may write; a service that cannot publish them does not start,
  and it deletes the key when it stops. The library reads them there and
  refuses a pipe that LocalSystem or the Administrators group does not own, or
  that a process other than the service's serves. That check reads the
  service's state, which takes query-status access on it: the default
  descriptor of a service grants that to interactive users (console and
  remote desktop), so a client under a batch or network logon cannot dial.
* Each command runs while a change of served user waits for it, so every
  command returns promptly: a command that waits on another would hold up the
  change and, once the change waits, every command after it.
* The service caps the connections each pipe holds open, in total and for one
  account, and refuses any beyond them (`maxCommandConnections`,
  `maxEventConnections` and their per-caller counterparts in
  `internal/core/service_windows.go`).
* Direct egress binds the physical NIC (`IP_UNICAST_IF`), which is what keeps
  direct traffic out of the TUN default route — but it also means a loopback
  service on 127.0.0.1 is unreachable from the direct outbound.

## Upstream quirks we live with

* xray's observatory reads its status without holding its own lock, so the
  balancer pick is read from traffic counters instead, and `-race` noise from
  that package is upstream.
* mihomo's home directory is process-global; the core re-applies it per
  connection and clears the geodata caches when it changes.
* xray no longer skips certificate verification (`allowInsecure` was removed
  on 2026-06-01). A VLESS, VMess or Trojan link that asks for it
  (`allowInsecure`, `insecure` or `allow_insecure`) fails the xray start; pin
  the certificate with `pcs`, and `vcn` for the name to check it against.
  mihomo still skips verification when a link asks, and reads `pcs` and `vcn`
  too.
