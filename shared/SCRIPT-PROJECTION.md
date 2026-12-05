# Initial script projection response contract

Status: fresh-prepare native adoption behind an explicit per-execution receiver
handshake, without global initial-JavaScript capability activation.
The production source-frame/original-order COPY path is described in
`docs/expanded-copy-prototype.md`. A portable C grammar/canonical digest component
validates this data independently of native authority. The native binding kernel
checks actual sources/derived units after the original COPY is sealed. The
production prepare response caller adopts an explicitly negotiated plan; actual
WordPress/native transport, complete script semantics and browser qualification
remain incomplete. Basic has no ESI or application dependency.

## Optional original prepare response

`scriptProjection` extends the existing authenticated original prepare response.
It creates no renderer, queue, scheduler, public cache permission or second
provider execution. It is optional for legacy-safe rows and mandatory for the
explicit complete representation below. Its exact twelve fields are:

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

Portable parsing checks the exact grammar, owned data, canonical base64, UTF-8,
integer/range arithmetic, canonical derived ordering, private whole-derived
references/full use and the canonical digest. Independent unchanged application
vectors verify byte-for-byte canonical framing, including UTF-8 derived bodies
and references. Parser success does not prove a source frame is current, an
origin is contiguous, source bytes are visible, or source/final COPY hashes are
true. The native binding owner must prove all those facts against actual
native/public and accepted private rows before any output.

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
An invalid optional projection over legacy-safe rows with current original
authority falls back to original-order owned COPY once. Explicit complete rows
require a valid bound projection; raw complete COPY is not a functional fallback.
A revoked source refuses before output rather than repeating origin work or
ordinary ESI acquisition.

## Receiver handshake and source representation

Before sending the compound JavaScript registration field, the application makes
a plain authenticated capabilities request to each endpoint, without declaration
fields. A successful UltraCache reply advertises
`X-UltraCache-VCL-Public-Selection-JavaScript-Registration-Version: 1` only when
the native build has the same verified internal interface that enables that
field's decoder. The probe does not replace an accepted declaration or retire an
active source frame. Ordinary origin responses cannot supply this metadata.

This static header establishes decoder support only. After validating the normal
authenticated base capabilities reply, the application may send the compound
field for exact version `1`, or deliberately use legacy registration when the
header is absent. A timeout, authentication failure, server error, malformed base
reply or malformed nonempty version is a transport/protocol failure; it must not
trigger a blind legacy retry or replace the accepted declaration. A generic
registration error is not proof of an old decoder.

The static header grants no source ownership, projection or script execution.
A real native build qualified the plain probe during an active prepare without
invalidating its declaration/frame, plus authentication/profile/origin-output
boundaries. A separate build with the same SDK and a deliberately unrecognized
internal-interface receipt advertised no extension and rejected compound
registration while preserving ordinary public ESI. This simulated receipt case
does not qualify another Varnish ABI.

A successful source-context response includes integer `scriptProjectionVersion: 1`
only alongside the actual owning active source frame. Its original prepare
execution must still be live, awaiting receipt and exactly bound to the task,
delivery, scope, request ID and challenge. This is per-execution receiver support,
not global JavaScript capability advertisement. Source-frame export alone on an
older adapter does not prove projection support. The application must keep its
ordinary legacy renderer when this exact integer handshake is absent.

A prepare response containing complete private script families marks the entire
representation independently of the plan:

```
scriptSourceFormat: "complete-private-script-source-v1"
```

This marker is a single string root member, separate from the twelve-field plan.
Unknown or duplicate format markers and malformed/ambiguous JSON fail the
envelope. Policy remains independently bound
in the complete body identity, issued frame and projection. Complete rows can
contain providers already printed in the parent/sibling, so sending raw complete
source can duplicate script execution. A Native substitute can also change the
selected Defer/Delay lane. Neither is an acceptable fallback.

The actual captured prepare owner extracts plan/format before validating its
original strict envelope. Structurally valid but semantically invalid optional
plans are declined. Legacy rows retain the exact original COPY once. Complete
format with a missing, invalid or unbound plan refuses before output, without
rerendering, retries or lane substitution. Standalone old parser entry points
still reject these extensions; browser headers do not negotiate them.

The complete format/body key partition is distinct from legacy. Source-frame
prepares do not capture/publish legacy unprojected whole-page reuse metadata,
even if a producer supplies a candidate. Existing genuine legacy cached reuse
remains unchanged. Projected fast admission/replay still requires its own
current public-context and complete-plan authority.

## Native binding kernel

`delivery_script_projection_try_bind` is internal and has no public VCC entry
or global capability. Its negotiated response owner calls it after the actual prepare
has been captured and accepted and the native original COPY has been sealed,
before output installation. Parser output alone is insufficient. The kernel
requires the exact captured frame/context/entry mode/registered policy/scope/
manifest and complete current original native sources and terminal private rows.

Every source span resolves through the issued unit/occurrence references to the
actual original COPY binding, generation, public/private role, whole-body hash
and exact visible slice hash. Derived origins must walk one contiguous interval
of the original ordered output steps, including native public/private boundaries;
independently valid but disconnected slices do not qualify. Native storage block
boundaries may split a continuous visible interval. Hidden ESI syntax remains
ineligible for output.

The projected state owns immutable source copies, private derived units and the
parsed plan, retaining the entire original binding state as its current-source
and provenance ledger. Omitted source units remain checked. Private derived
authority binds the frame, plan and origin. Both original/final stream hashes
and the canonical plan digest are verified. Final delivery checks the projected
program and original native objects/accepted body pointers again. No derived
bytes receive public cache or legacy whole-page reuse admission.

Failure leaves the original sealed source state intact, with metadata ownership
still at the caller. This is a safe client fallback only for legacy-safe rows;
the explicit complete format must refuse rather than emit it. Success transfers
ownership to the projected state. A private
export-only qualification producer constructed plans from actual owned native
units and accepted terminal rows and round-tripped them through the portable
wire parser. Native identity/gzip delivery and private derived replacement
passed. Re-sealed wrong-frame, noncontiguous-origin, hidden-ESI and wrong-final-
stream plans retained the original output once. Corrupted final COPY was refused.
An actual native ban after binding was caught at final filter initialization:
the native processor refused before any HTTP response bytes and closed the
connection, with unchanged running child/manager IDs and no panic. This late
native refusal is not an HTTP 503 guarantee. Earlier fixture failures remain
separate evidence, not passing qualification.

These are synthetic-application/native-kernel component checks. Actual complete
WordPress script-source fallback, authenticated projection emission/adoption,
full registry insertion origins and browser execution still need end-to-end
qualification. Actual production adoption cases with a synthetic signed
application exercised identity/gzip plans through the real prepare JSON without
native injection hooks; malformed legacy plans retained original output, while
missing/invalid/unbound complete plans refused without a second render. This
does not establish real script execution semantics. Basic behavior is unchanged.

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
