# Completed public-parent publication, contract v1

This additive UltraCache contract imports a completed public source without
rendering the application again. Its source-only storage acknowledgement does
not itself acknowledge a complete guest response or private fragment reuse.
Authenticated public-only Warm can populate the corresponding guest afterwards;
see [the Warm contract](../shared/COMPLETED-WARM-POPULATION.md).
Basic does not use this contract. Older applications keep their existing path.

## Worker contract

Discovery advertises `X-UltraCache-VCL-Completed-Publication-Version: 1` only
for an accepted UltraCache public-source/projection/source-retention scope on
the source-qualified native build. No ordinary caller header grants this mode.
All operations use the existing loopback/site-token authenticated
`PURGE /__ultracache-vcl-contract-v2` owner with `X-UltraCache-Contract: 2`,
the existing site token and `X-UltraCache-Public-Selection-Scope`.
Replies retain the existing authenticated control contract, adapter, auth and
exact operation headers, including after the canonical GET restart. The
adapter restores this response context from native ownership, not caller fields.

The worker supplies actual intended `Host`, `X-Forwarded-Proto` and `Accept`,
plus any other request fields named in the public response's `Vary`. It sends
no visitor Cookie or Authorization. Public Variant inputs are supplied by the
existing projection below. Upload Content-Type/Length/Transfer-Encoding are
control transport fields, absent from the canonical GET.

Common headers, with prefix `X-UltraCache-Completed-Publication-`:

| Suffix | Value |
| --- | --- |
| `Version` | `1` |
| `Id` | 64-hex original collector publication version |
| `URL` | Exact origin-relative path and query, inside the accepted scope |
| `Deadline` | Absolute Unix source expiry in seconds; never a renewed TTL |
| `Projection` | Standard Base64 of the existing resolvedPublic v1 JSON |

Projection has `version:1`, `bucket:"html"`, `locale`, `language` and sorted
`cookieValues:[{name,valueBase64}]`. Only current Variant actions may supply
Cookie values. Request fields have no new plugin size/depth cap; native/admin
HTTP, memory and runtime limits still apply. The actual source lifetime bounds
all metadata and objects. A publisher that cannot establish that deadline must
decline this operation rather than invent a new lease.

### Reserve

`X-UltraCache-Operation: completed-publication-reserve`, with no body. Reserve
precedes confirmation/read of the exact completed WP snapshot. The producer
must then recheck its actual source/purge ownership, settings, publication
identity, processing `done`, body/manifest generation and original freshness.
A reservation alone approves no HTML.

HTTP 200 JSON:

```json
{"schemaVersion":1,"status":"reserved","reservation":"<64hex>","requestId":"<opaque decimal>","deadline":1800000000,"epoch":"<64hex>","nativePolicy":"<64hex>","wordpressPolicy":"<64hex>"}
```

The current same Id/context/deadline returns the same reservation without
extending it. A newer reservation for that representation supersedes earlier
uncommitted owners. An already committed same publication reports `stored`
with its original generation/deadline, not a new cache-retention guarantee.
Its actual stored Vary input bindings must still agree; an earlier store cannot
acknowledge a different language/header representation.

### Commit

`X-UltraCache-Operation: completed-publication-commit`, the same common fields,
`X-UltraCache-Completed-Publication-Reservation: <reservation>` and
`Content-Type: application/json`. Body is the existing projected source-only
envelope, not a new HTML schema:

```text
{schemaVersion:1, requestId:<reserve requestId>, originalUrl:<reserved URL>,
 selectedPublic:{policyDigest, wordpressPolicyDigest, manifest, occurrences,
   publicParent:{generation,bodyBase64,freshRemaining}, headers,
   publicSource:{version:1,role:"parent-v1"}, resolvedPublic:<reserved tuple>,
   cookieDelivery?:true, sourceManifest?:<existing optional descriptor>}}
```

No privateDocument, renderedFragments, cookieUpdates, guest completion, issuer
cookie or private reuse claims are accepted. Public HTML is already complete;
ESI placeholders may remain for their actual later visitor-owned work.

Commit consumes the native HTTP body once, outside the registry lock. It then
rechecks epoch, declaration/policies, public invalidation revision, exact
reservation CAS, scope, URL, projection and expiry. Header digests retain the
reserve observation without storing header values; fields actually named in
public Vary must still match. The existing snapshot backend supplies the bytes
through the real canonical GET/hash/Vary/ESI parse and ordinary object storage.
The control operation intercepts delivery before ESI children or issuer work.
No origin fallback, provider render, Warm, retry or new restart budget occurs.

A stored source remains in the ordinary raw-parent namespace. Its current
receipt enables the existing ordinary-parent fallback for anonymous guests on
that exact URL, as it already does for Shared/Variant callers. This makes the
source reachable by ordinary requests without treating it as COMPLETE guest
HTML or granting private reuse. Other anonymous routes retain their policy.

Only actual positive/cacheable native storage can produce HTTP 200:

```json
{"schemaVersion":1,"status":"stored","reservation":"<64hex>","requestId":"<opaque decimal>","generation":"<body sha256>","deadline":1800000000}
```

Responses may also carry the reserve epoch/policies. The stored deadline is
bounded by the source deadline and the real native TTL. A prior committed
operation is not renewed by another control call. A raw parent is not a COMPLETE
guest object; actual private/session/issuer work retains its existing owner.
JSON deadlines are finite Unix-second numbers and may contain a fractional
part. Clients must preserve that value and its original bound without coercing
numeric strings or rounding a receipt into a renewed lifetime.

### Cancel and failures

`completed-publication-cancel` uses common fields and Reservation, with no body.
A pending operation returns HTTP 200 `status:"cancelled"` with the reservation,
requestId and deadline. It revokes in-flight admission, including a concurrent
store before its final ACK. Cancelling an already acknowledged store returns
409; actual public invalidation continues to use the existing invalidation API.

Malformed input is 400; the existing outer authentication gate returns 403;
expired, changed, superseded or invalidated authority is 409; upload/storage or
native restart-budget failure is 503. Rejections are JSON
`{schemaVersion:1,status:"rejected",reason:<fixed code>}`. All control replies
are private/no-store. Failure never retries the source or changes settings.
TOP teardown frees upload/source bytes and cancels uncommitted active admission.
Expired metadata is pruned using its actual source deadline; registry/scope
replacement also releases it. There is no detached global HTML cache.

## Required native lab qualification

Use the existing synthetic native fixture, without production traffic. Prove:
reserve then commit of one complete parent, actual stored body/vector and a
following ordinary lookup with zero origin source executions; four private
includes are parsed but not executed by the publication control; real later
private/session work retains separate owners. Exercise scoped/public Variant
and actual Vary separation, TTL reduction, expiry during upload/store, real purge
and declaration changes at each boundary, superseded A after B, cancellation
and partial upload/client abort, invalid source/digest/role/private fields,
unavailable storage and exhausted admin restart allowance. Check task/pin/body
cleanup and Basic behavior. A skip because Varnish is unavailable is not a pass.

## Qualification and remaining boundary

Portable production-C checks cover reservation supersession, distinct context
ownership, cancellation, policy/epoch/invalidation changes, absolute expiry and
metadata cleanup. Source checks cover VCL artifact/native identity changes.
The upstream strict VCC parser/code generator accepts the added APIs; its
isolated Windows invocation supplies only Git-version metadata directly because
the upstream metadata subprocess assumes a Unix shell. This is not a native C
compile or VCL runtime qualification.

The initial Windows environment could not complete the existing whole-envelope
C build and skipped native fixtures. Those skips were not qualification. A
subsequently authorized isolated Linux lab supplied Varnish 9.1.0, upstream
revision `ffd36e9db9a1ec2bf6637deda180a87d40a13d0f`, its actual matching SDK,
compiler and zlib. The unmodified build owner compiled the native module with
warnings as errors into private output using an isolated pkg-config vmoddir.
Foreground test daemons loaded that exact artifact; no system module or service
installation was required.

Eleven new native test methods passed, with actual HTTP and native storage:

- Commit returns stored only after native insertion; the following ordinary
  GET returns the exact imported bytes with HIT and zero provider executions.
- Four private ESI includes remain parsed source and execute no renderer or
  provider during control publication.
- Actual Vary siblings, Variant-cookie projections, scoped exact paths and
  native TTL reduction retain their distinct representations and lifetimes.
- Existing real VTC barriers pause the operation after native storage and
  before its ACK. Cancel, purge, supersession, declaration changes and expiry
  all reject the obsolete owner; a newer owner remains independently usable.
- Uncacheable storage and native VCL failure return 503 without origin work.
  The existing configured restart budget is honored without an increase.
- Partial chunked upload cancellation and client EOF revoke the operation and
  release native associations. The test waits for the real 100-continue/body
  boundary rather than inventing a product upload lease.
- Invalid source bindings/private fields are rejected, and Basic retains its
  normal HIT without advertising this capability.

Ten adjacent native compatibility tests also passed: the eight existing raw
source-retention cases, original cold/warm owner delivery, and zero-fragment
native HIT with private downstream delivery. Initial failed evidence was kept
separately: it exposed a VCC shared-selector restriction and a raw-parent versus
COMPLETE-guest namespace mismatch, both corrected before these passes. Fixture
declaration/failure-injection errors were corrected without weakening product
checks.

Real WordPress pairing with UltraCache 3.13.13-dev.1791 also passed through its
normal installation, schema initialization and settings owner on an existing
isolated fixture. Actual capture/SQL/collector/client/export completed one
Reserve/Commit, followed by an ordinary HTTP 200 HIT with identical current
source bytes and independently counted zero source/provider HTTP requests.
The original plugin/files, custom tables/data and journalled configuration were
restored. A focused installed-parser check separately verified numeric deadline
types. This pairing exposed and corrected the client integer-only deadline
assumption and missing authenticated control metadata after the native restart.

The joint proof uses a public body with zero private fragments. The synthetic
four-private-include native test remains separate from real four-private
WordPress request/session acceptance. These results establish neither every ABI
nor a theme-render benchmark or production acceptance. No live traffic, Hestia
panel edit, new checkpoint or public release was involved.

## Webuzo qualification

The Webuzo adapter was exercised with a real isolated WordPress collector,
its signed fragment registry and four private ESI includes, using actual Nginx
and native Varnish. Reserve/Commit acknowledged actual source storage. The
application dispatched its normal nonblocking public-only Warm; two subsequent
independent cookie-free visits returned complete guest HITs with no additional
origin or provider calls. Repeated Warm also needed no additional origin work.
The four providers ran once each for guest compilation, and the theme template
was not executed. No HTTP responses were intercepted or supplied by a mock.

This qualification also exposed the separate Warm resolver/source-frame
boundary: the resolver cannot claim pure-parent frame authority. The matching
upstream correction is included without relaxing application authentication.

These results cover the tested completed-publication guest flow. They do not
qualify every CMS, provider, logged-in composition or browser behavior, and do
not add the separate typed/projected-artifact or native cold-streaming features.
