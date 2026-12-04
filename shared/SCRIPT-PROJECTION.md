# Initial script projection response contract

Status: agreed integration contract, not an implemented/advertised capability.
The production source-frame/original-order COPY path is described in
`docs/expanded-copy-prototype.md`. The optional application projection parser,
derived-unit binding and actual application/native plan transport remain work
to complete before activation. Basic has no ESI or application dependency.

## Optional original prepare response

`scriptProjection` is optional metadata in the existing authenticated original
prepare response. It creates no renderer, queue, scheduler, public cache
permission or second provider execution. Its exact twelve fields are:

```
version: 1
frameId: <same issued source-frame ID>
publicSourceContext: <same complete current public source context>
entryMode: "initial-document"
javascriptPolicy: <same independently registered JavaScript policy>
applicationScope: <same registered application scope>
manifestIdentity: <same exact opaque selected locator digest>
sourceSha256: <SHA-256 of the original composed output bytes>
sha256: <SHA-256 of the final projected COPY output bytes>
segments: [<ordered source or derived spans>]
derivedUnits: [<derived rows sorted by binary UTF-8 unit reference>]
planDigest: <digest defined below>
```

No unknown or duplicate fields are accepted. These identities bind the actual
CAPTURED same-prepare frame and current acquired/accepted native unit pointers;
hashes do not replace that authority. `sourceSha256`, `sha256` and `planDigest`
are private response metadata, never public cache metadata.

Every segment has exactly these eight fields:

```
unit, occurrence, generation, scope, offset, length, bodySha256, sha256
```

Source unit/occurrence/generation/scope must match the issued frame and actual
native/public or accepted terminal private row. Offset and length select exact
output bytes. The entire body hash and selected span hash must match those
actual bytes. Public spans cannot copy hidden native ESI extents or authored
include markup. Empty native decoded extents remain part of the frame but
create no zero-byte output placement.

Each derived row has exactly these fields:

```
unit, scope: "private", generation, bodySha256, byteLength, bodyBase64,
origin: { sha256, spans: [<ordered original source-only spans>] }
```

Unit references are nonempty UTF-8 strings without NUL. Derived references must
be unique and cannot collide with any source unit or occurrence reference.
Derived rows are sorted by the binary UTF-8 reference bytes. Every row must be
used. Derived bodies are nonempty, canonical base64 on wire, and match their
byte length and SHA-256. A derived output span uses `unit == occurrence` equal
to its derived reference, private scope, the exact derived generation and the
whole derived body. No derived body is admitted as public/shared data.

Origin spans use the same eight fields but may refer only to actual original
source units. They must represent one contiguous exact range of the original
composed COPY view, preserving source identity and original output order. They
are not an arbitrary list of independently valid slices or a URL map. Native
validation checks the original range bytes and its `origin.sha256`. Internal
application range offset/length is not a wire field. Derivation provenance does
not itself authorize cached replay or change the registered JavaScript policy.

## Canonical plan digest

SHA-256 consumes the following exact frame. `LP(x)` is `U32BE(byteLength(x))`
followed by the actual bytes of `x`. Strings use UTF-8; hexadecimal digests use
their lowercase ASCII representation. `U32BE` and `U64BE` are unsigned big-endian
integers. JSON integers must be exact nonnegative integers within their stated
wire/native representation range. Count/length/allocation arithmetic rejects
overflow; no separate policy cap is introduced.

```
LP("ultracache-script-projection-v1")
U32BE(version=1)
LP(frameId)
LP(publicSourceContext)
LP(entryMode)
LP(javascriptPolicy)
LP(applicationScope)
LP(manifestIdentity)
LP(sourceSha256)
LP(sha256)
U32BE(segmentCount)
for each ordered segment:
    LP(unit), LP(occurrence), LP(generation), LP(scope)
    U64BE(offset), U64BE(length), LP(bodySha256), LP(sha256)
U32BE(derivedCount)
for each derived row sorted by binary UTF-8 unit reference:
    LP(unit), LP(scope="private"), LP(generation), LP(bodySha256)
    U64BE(byteLength), LP(decoded actual body bytes)
    LP(origin.sha256)
    U32BE(originSpanCount)
    for each ordered original origin span:
        LP(unit), LP(occurrence), LP(generation), LP(scope)
        U64BE(offset), U64BE(length), LP(bodySha256), LP(sha256)
```

Canonical base64 spelling does not enter the digest: actual decoded bytes do.
Both the original and final COPY stream hashes must be checked before output.
An invalid optional projection with current original authority falls back to
original-order owned COPY once. A revoked source refuses before output rather
than repeating origin work or ordinary ESI acquisition.

## Remaining cached-reuse integration

Frame IDs and private generations are request-bound. A fresh projection program
cannot be replayed literally from cache. Fast projected reuse still requires
stable public-source-context prelookup, actual cached-unit materialization and
rebinding, plus complete-plan verification under the current JavaScript/body
representation identity. Legacy and complete-private-source body identities
must remain separate across claims, reads, writes, admission and replay. Matching
URL/owner alone is insufficient. Genuine legacy reuse remains enabled while
this independent integration is completed; no initial-JavaScript capability is
globally advertised yet.
