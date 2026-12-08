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

The full portable parser regression is included. Its local execution remains
blocked: the unchanged baseline already fails with the installed compiler's
warning diagnostics and missing `zlib.h`. Production flags were not weakened.
Function checks do not prove JSON field binding, exact HTML coverage, a complete
VMOD build or Webuzo HTTP/application behavior. No Webuzo VM or live service
was started or modified for this adaptation.

The upstream owner separately reports six Linux parser tests and two native
HTTP scenarios with a synthetic issuer. Those are Hestia results, not a Webuzo
runtime qualification or successful real PHP-issued WordPress comparison.
See the [upstream validation boundary](https://github.com/orloxgr/varnish-for-hestia/blob/78520a1368c4b3a7674399f5e61c43fd035e9eb4/docs/signed-comparison-context.md).
