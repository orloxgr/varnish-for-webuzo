# Native comparison context

The guest-composition URL grammar previously accepted only an ESI descriptor
and optional public scope. An application-issued comparison URL carrying
`ultracache_part_measure` therefore failed with `guest-grammar` before native
materialization, even after the PHP owner had accepted the comparison claim.

The parser now accepts that canonical selector only when its opaque value
exactly matches the original request supplied by the native caller. It applies
to standalone guest composition, inline selection version 1 and personal
selection, including inline version 2. JSON field order cannot change the
expected original URL. The full signed URL remains the identity used by retained
HTML coverage, public includes, fragment plans, rendered rows and child caching.
Nothing strips or normalizes the comparison selector.

PHP remains responsible for HMAC verification, active-claim ownership,
cancellation and expiration. The native parser checks the canonical wire form
and exact context equality; a structurally valid synthetic signature does not
prove an active PHP claim. Public/private scope, body hashes, occurrence counts,
plan and row binding, lifetimes and revision fences retain their existing owners.
Basic, the batch-operation URI grammar and legacy expanded guest delivery are
unchanged. No application replay or new retry mechanism is introduced.

## Webuzo verification

The focused shared delta follows Hestia
`78520a1368c4b3a7674399f5e61c43fd035e9eb4`. It passes the caller-bound original
URL through the existing parser entry points; it does not replace Webuzo's
shared baseline or change its routing, installer or service ownership.

Two local compiled function tests exercise the actual production URL helpers
and scope checks, with warnings treated as errors and no zlib dependency.
They cover ordinary and explicit-public URLs, exact comparison contexts,
the 8192-byte boundary, and refusal of missing, foreign, duplicate, malformed
or noncanonical context, extra child arguments and private/out-of-scope URLs.
Opaque token structure is distinct from PHP signature/active-claim authority.

The initial local full-parser attempt was blocked in both the unchanged baseline
and candidate by compiler warning diagnostics and missing `zlib.h`. Production
flags were not weakened. The two URL-helper checks remain separate evidence.

The exact frozen Webuzo source at
`88f42b39feec20faa9d66f270af9b80baa8d3518` was subsequently transferred to the
coordinated Linux lab. Its source archive SHA-256 was
`e10339fe0041f08a303b1a6c220f974b71524a56f4c1dae57cc11537d50a1bfe`.
All 402 source-file hashes matched the frozen archive in each of three cycles.
The complete module built against the matching installed SDK, producing SHA-256
`608afc611f5a928d41e03ddd4572be3d712a2364b4436d25dee6202aa939bf0e`.

Six actual portable-parser methods passed, two per cycle: signed guest context,
existing guest composition and existing inline selection. The tests cover JSON
field order, exact original-URL binding, retained HTML/include coverage and the
existing ordinary/private outcome controls. No tests were skipped, flags
weakened, headers shimmed or source files overlaid. The evidence archives,
module bytes, source manifests and passing logs were independently checked
after export. Shared services were unchanged and owned test resources removed.

This verifies the frozen Webuzo build and parser, not Webuzo HTTP, WordPress or
browser behavior. Hestia's separate HTTP/application results remain specific to
its adapter. No Webuzo VM or live installation was changed, and this work did
not publish a new release. See the
[upstream validation boundary](https://github.com/orloxgr/varnish-for-hestia/blob/78520a1368c4b3a7674399f5e61c43fd035e9eb4/docs/signed-comparison-context.md).
