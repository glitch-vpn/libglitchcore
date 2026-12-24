# Stored outbound links

Write `mihomo://PAYLOAD` or `xray://PAYLOAD`, optionally followed by `#NAME`.
Use unpadded RFC 4648 base64url of UTF-8 JSON. Reject whitespace, padding,
nonzero unused bits, paths and queries. Schemes ignore ASCII case.
Limit received and canonical links, including fragments, to 65,536 bytes.
Reserve object envelopes for future versions.

## One server and its chain

Encode an array of 1–16 outbound objects in one dialect, server first,
then dependencies nearest first. Each uses the next for every leg.
Only the last dials directly. Match exact, case-sensitive text within one source.

- Match top-level mihomo `dialer-proxy` to `name`. Keep strings. Render
  integers in decimal and binary64 floats in shortest round-trip
  scientific notation (uppercase E, signed exponent of at least two digits,
  e.g. `1E+05`). Missing or null names give empty text. Reject other types.
- Match Xray `streamSettings.sockopt.dialerProxy` to `tag` (strings).
  Check every XHTTP `downloadSettings`, including in `extra`. Both legs
  must name the same target or both omit it. With upload `penetrate: true`,
  a download omitting its reference inherits the upload’s.

A `freedom` helper for fragmentation or noise alone becomes a mask on each
referring leg, never a hop. In `streamSettings.finalmask` prepend
`{"type":"fragment","settings":…}` to `tcp` using `settings.fragment`
with `interval` renamed to `delay`. For `settings.noises`, prepend
`{"type":"noise","settings":{"noise":[…]}}` to `udp`. Preserve order.
Replace `"type":"rand","packet":R` with `"rand":R`. Drop unrestricted
`applyTo` (empty, `ip`, `all`). Omit absent masks. Reject scoped noise,
other `freedom` targets and lossy conversions.

Otherwise require one supported server. Empty or null references, missing
or ambiguous targets, groups, built-ins like `DIRECT`, cycles and excess
hops make the **whole server unsupported**. Report it and continue.
Never truncate or fall back to direct.

Remove resolved references, keeping enclosing objects. Reject either reference
key left anywhere. After validation readers and writers drop top-level
mihomo `name` or Xray `tag`. Keep nested labels and unknown members.
Use the first mihomo name or Xray remarks for NAME.

## Canonical JSON

Check decoded keys before removal. For lookup, removal and duplicates
map A–Z to a–z, U+017F to `s`, U+212A to `k` and, for mihomo,
`_` to `-`. Keep other scalars. Reject matches within an object,
even `Host` beside `host`. Mihomo requires exact `type` and value (e.g. `socks5`).

Write compact RFC 8259 JSON. Sort keys by ascending decoded UTF-8 bytes.
Keep array order. Accept JSON whitespace, unsorted objects and equivalent
escapes. Limit depth to 32 containers including the array.
Reject invalid UTF-8 and unpaired surrogates. Never normalize Unicode.
Backslash-escape `"` and `\`. Write U+2028 and U+2029 as `\u2028` and
`\u2029`. Reject controls (U+0000–001F and U+007F–009F) in keys and write
them as uppercase `\u00XX` in values. Emit all else literally.

Keep exact decimals even beyond 2^53. Expand exponents (magnitude ≤324).
Trim leading integer and trailing fractional zeros, keeping one integer
digit. Normalize negative zero to zero. Omit empty fractions except that
mihomo retains `.0` for integral values written with a point or exponent.
Nonzero numbers must round to finite nonzero binary64.

## Clash YAML

Expand aliases and plain `<<` merges before applying limits. Merge a map
or list of maps by exact key. Explicit keys win, then earlier maps.
Reject cycles, invalid merges, duplicate explicit keys and non-string keys.

| Scalar | JSON |
| --- | --- |
| Quoted, block or `!!str` | String |
| Plain empty, `~`, `null`, `Null`, `NULL` | Null |
| `true`, `True`, `TRUE` and corresponding false forms | Boolean |
| Optional sign, decimal or base prefix `0b`, `0o`, `0x` (either case), leading-zero octal | Decimal integer (`0443` → 291) |
| Decimal point or exponent | Number (`1e5` → 100000.0) |
| `.inf`, `+.inf`, `-.inf`, `.nan` in any case, explicit tags except `!!str` | Unsupported |
| Other plain text, including dates and `yes` | String |

Ignore all underscores in numbers starting with a digit or sign. After a
leading point ignore only those between digits. Try signed then unsigned
64-bit integers (unsigned requires no sign), then decimal floats (`08` → 8.0).
Keep oversized decimal integers exact. Binary64 overflow (`12e45678`) and
out-of-range `0b`, `0o`, `0x` integers retain their original strings.

## Name fragment

Drop controls and U+2028/U+2029 from source names. Keep other whitespace. Omit `#` if
empty. Dart `Uri.encodeComponent` leaves ASCII letters, digits and `-_.!~*'()`
bare. Escape other UTF-8 bytes as uppercase `%HH` (space `%20`, plus `%2B`).
Readers accept either hex case and empty fragments. Reject other bare bytes,
bad escapes, invalid UTF-8 and forbidden characters even when escaped.

[Vectors](../internal/documentlink/testdata/vectors.json) give `input` JSON,
decoded `name` and exact `link` (empty rejects input). Reject `invalidLink`.
`sourceName` precedes filtering. `identity` describes the first server. Import
the first `yaml` or `xray` entry. `unsupported` stops import before encoding.

## Builder duties

Assign names and tags. Route every independent leg through the next hop.
Validate protocols, addresses, ports, routing and local resources before use.
Accept engine-supported scalars. For mihomo try signed then unsigned 64-bit
integers, binary64 for larger integers and floats. Keep documents and values
out of errors, verdict details and logs.
