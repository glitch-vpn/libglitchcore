# Check links

`CoreCapabilities()` lists `linkCheck` when this export is available:

```c
char *CheckLinks(char *requestJSON);
```

Pass UTF-8 JSON. Each item in `links` is one share link or a standalone
WireGuard/AmneziaWG INI. `fingerprint` is optional and has the same meaning as
the start option:

```json
{"links":["socks5://proxy.example:1080"],"fingerprint":""}
```

The result has one entry per input, in the same order, including duplicates.
Both engine keys are always present:

```json
{"results":[{"xray":{"carried":true,"laterHop":false,"code":"","detail":""},"mihomo":{"carried":true,"laterHop":true,"code":"","detail":""}}]}
```

`carried` means that the engine accepted the link's single-outbound build.
`laterHop` means the engine accepted the link's build as a named hop after the
first hop in a chain. Named hops use the fingerprint on the link, so `laterHop`
can be `true` even when the request's `fingerprint` override makes `carried`
`false`. When `carried` is `false`, `code` and `detail` describe the pool refusal:

| Code | Meaning |
|---|---|
| `not_in_build` | This binary does not include the engine. |
| `protocol` | The engine does not carry the link's protocol. |
| `malformed` | The core could not parse the link. |
| `unsupported` | The core does not carry this combination or option. |
| `unsafe` | The core refuses a configuration that would weaken transport security or routing. |
| `invalid` | A setting the core recognizes has an invalid value. |
| `engine` | The engine's own build rejected the configuration. |

`detail` is for display, not parsing; it does not contain input values. Invalid
request JSON returns `{"error":"Invalid link check request."}`. Free the
returned string with `FreeStatusMessage()`.

The check runs in the calling process, even on Windows, and requires no
controller initialization. It does not dial, resolve names, open a listener,
or start an engine. It does not check reachability, authentication by the remote
server, chain-wide settings, or other start options. The engine builders may
emit diagnostics through their existing log handlers. Xray checks a hostname
as given: a start that pre-resolves a public name to a private address can
accept an unencrypted VLESS link that the check refuses.
