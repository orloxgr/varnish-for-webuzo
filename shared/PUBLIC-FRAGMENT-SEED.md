# Negotiated public fragment seeding v1

This UltraCache extension transfers already qualified public fragment output
from an existing application execution into the ordinary native public GET
objects. Basic has no application bootstrap, ESI or dependency on this protocol.
It requires the matching application producer; an older application retains its
existing behavior. Native ESI processing is serial unless the separately
qualified optional parallel ESI mode is enabled for the site.

## Negotiation and wire

Authenticated registration adds `X-UltraCache-Fragment-Public-Seed-Version: 1`.
The exact registered installation must also support fragment delivery/reuse,
public source/projection and guest public ESI. Acceptance returns
`X-UltraCache-VCL-Fragment-Public-Seed-Version: 1`. An unknown native engine
interface cannot advertise the extension. The embedded application reader must
provide `ultracache_varnish_fragment_public_seed_supported()` before registration.

The existing compact `backendFeatures1` format appends bit19 for that accepted
backend capability. Bits0–18 keep their meanings. Variable fragment rows remain
in the existing JSON body, without per-fragment HTTP fields.

A negotiated `guestComposition` may add both:

```json
{
  "publicFragmentPlan": {"version": 1, "ticket": "signed-public-ticket"},
  "renderedPublicFragments": [
    {
      "url": "/index.php?ultracache_esi=signed-descriptor",
      "occurrences": 1,
      "bodyBase64": "PGRpdj5wdWJsaWM8L2Rpdj4=",
      "generation": "sha256-of-transmitted-body",
      "freshRemaining": 30,
      "validUntil": 2000000000,
      "headers": ["Content-Type: text/html", "Cache-Control: public, max-age=30"]
    }
  ]
}
```

The illustrative digest/token placeholders above are not valid wire values.
The public-only ticket uses the existing URL/MAC/deflate encoding with payload
`schemaVersion:2`, `scope:"public"`, `sourceUrl`, `context` and `fragments`.
The private ticket remains exact schema1 with its original four fields. Public
is a declared scope; it is never inferred from an anonymous private identity.
The application validates each actual signed registered PUBLIC definition and
the source/context. Native binds the complete plan to the authenticated guest
publication, exact retained include URLs/counts, policy, projection and scope.

The existing fragment-prepare reply remains schema2 with its private
`renderedFragments`/`failedFragments` fields. A public-only operation adds
`publicFragmentsVersion:1`, `renderedPublicFragments` and `failedPublicFragments`.
Its private arrays must be empty. Every selected signed row has exactly one
success or failure; failure fields are `url`, `occurrences`, `status`, `code`.
Duplicate, unknown, mixed-scope and unrequested rows are rejected.

## Cold and hot parents

Cold guest publication piggybacks bytes already rendered and qualified by the
application. Each fill performs an ordinary native lookup before using the
existing request-owned virtual snapshot source. A fresh object keeps its bytes
and actual remaining lifetime. No PHP loopback renders those bytes again.

For a hot guest parent, its publication-bound signed descriptor plan is kept in
the existing registry metadata, bounded by the parent's real lifetime. Native
performs lookup-only probes through the actual public VCL hash and Vary rules.
Busy, stale and missing objects do not dispatch an origin request during a probe.
If everything is fresh there is no application execution. Otherwise the existing
signed subset operation prepares the missing set in one application bootstrap.
Normal serial ESI then consumes the individual public objects.

Public storage uses the canonical GET namespace, host, scheme, policy and actual
representation/Vary inputs. It does not use `X-SCP-Private-Key`, the private
namespace or an anonymous-private alias. All dispatch transitions bind their
expected restart, URI, method and host to the original request. Only the finite
verified sequence receives restart headroom; unrelated restarts remain rejected.

Positive rows require both freshness fields to be positive. Native uses the
minimum of the absolute Unix-second deadline, relative remaining grant and
ordinary HTTP freshness. Neither fills nor aggressive policy restart that
lifetime. `freshRemaining:0` plus `validUntil:0` is current-parent-only replay,
with no durable object and no HIT claim. Errors and Set-Cookie output cannot be
admitted as public successes. Existing source/closure qualification still owns
nested public/private, nonce and form correctness.

## Fragment retention OFF

The effective storage switch controls admission and later reuse, independently
of the authenticated rendering context. OFF still permits the current owner to
consume its already-rendered signed rows. A cold composition uses those bytes
without another child render. A hot pure public skeleton asks the existing
producer for all rows in one batch, skipping cache probes, fills and body storage.
Those rows have zero freshness/deadline and are delivered no-store only within
that TOP request. An external fragment request receives its ordinary origin path.

Retaining the raw skeleton requires positive canonical evidence that its expanded
private closure is empty. The presence of public includes alone is insufficient:
a mixed parent can already contain private or nonce output. Such parents lose
shared freshness while OFF. New lookups also reject previously stored mixed
parents and older guest objects lacking this proof after an ON-to-OFF change.

The captured storage setting is part of the pre-commit authority check. A
concurrent toggle cannot admit a batch under an outdated setting. Once an actual
TOP owner has selected its immutable request-local rows, later storage retirement
does not abort that response or authorize another lookup. Future requests use
the current setting. Existing source, scope, declaration, input and issuer checks
continue to own selection and admission.

## Invalidation and conflict handling

Before application execution, the native owner captures the installation's
public fill revision and current scope/incarnation/policies. Authenticated
host, exact, HTML, public tag and legacy/soft invalidation paths revoke pending
fills under the existing actor lock. Opaque private-tag BEGIN/COMMIT, generation
publication and tag retirement retain their private CAS/revision checks, but do
not revoke public fills or block their admission. Applications invalidate public
content through the public purge path, just as for already committed public
objects. Scope, incarnation and policy changes still fence work in flight.
This does not change which already committed objects a targeted BAN affects.

Final source checks and parent resume use that authority. Metadata-only native
fill receipts also protect the gap between a final source check and actual
engine insertion: revoked/aborted receipts cannot serve as public HITs. No body
is stored in the registry. Receipt metadata expires with the actual admitted
objects; committed unrelated objects retain their normal freshness and purge
semantics.

A rejected receipt expires only the exact invalid native object. It does not
purge the hash head or fresh representation siblings. A lookup-only probe treats
it as a miss; an owned fill may perform one additional ordinary hash/Vary lookup.
A concurrently inserted valid HIT is preserved. Ordinary visitors cannot remain
stuck passing through a retained invalid object until its original TTL expires.
The final original-parent lookup uses the same finite current-route recovery.

A real race discards revoked bytes and enters the existing current original-route
resolver once, retaining the real visitor's issuer handoff. A second invalidation
returns an explicit HTTP409 conflict. Invalid protocol/upstream failures remain
observable errors. There is no unconditional one-bootstrap promise across real
purges, natural expiry, unavailable sources or a declined closure. An application
may omit the optional cold extension entirely and keep validated legacy ESI.

A captured native invalidation also fences an ordinary or declined application
reply that lost its source claim during purge. Retry discards the retired private
document/headers and restores the original guest and negotiated inline permission;
it cannot enable a permission that the original request did not have. A genuine
current TTL0 or private response is not evidence of a purge and keeps its normal
delivery behavior.

## Request storage and supported VCL

Finite dispatch reserves both restart headroom and the matching engine object
reference storage before starting. The exact upstream engine layout is selected
by the installed ABI and header hashes, with a bundled source receipt. Unknown
interfaces cannot guess this layout or raise the restart allowance. Capacity
overflow or allocation failure declines seeding before dispatch; an already
completed private fragment batch keeps request-local results without claiming
native cache admission. A fixed VCL diagnostic records that resource fallback.

Storage belongs to a dedicated frontend TASK, independent of cookie reset and
discard operations. Growth moves all existing engine references without dropping
them. Finalization drains those references once, restores the empty embedded
array, and frees the heap allocation. It does not modify the live object, stale
object, workspace base or workspace snapshots. Fresh keepalive requests clamp
their allowance to their actual embedded capacity before all host/profile early
returns; an active continuation is never reset. These checks do not change Basic
cache policy or enable ESI there.

The same task owns stable copies of each exact dispatched URL, its raw query
and the canonical key already computed by VCL. Repeated probe/fill phases reuse
those copies instead of repeatedly consuming request workspace. The ordinary
normalizer, hash and Vary rules remain authoritative; the issuer's derived-key
normalization remains separate. Queries without any tracking field skip the
unnecessary path/query split. No global workspace parameter is increased.

CMS matching metadata is bound to the exact URI and nullable raw query; browser
negotiation metadata is bound to both collected Accept and Accept-Language.
Their existing VCL normalizers remain authoritative. Changed, removed and empty
inputs cannot reuse another result. Generated VCL still selects routing, policy
and transport values on every dispatch; immutable header bytes are interned in
the same TASK instead of copied into client workspace on every probe and fill.
All these bytes survive TOP cleanup and are freed only by TASK finalization.
Unmanaged requests, ESI children and unsupported interfaces retain ordinary VCL.

This lifetime contract is for the generated managed VCL and its audited
`std`, `purge`, `header` and `cookie_handoff` modules. The local-rule parser cannot
add imports or arbitrary VMOD calls. The explicit native opt-in is not runtime
detection of arbitrary administrator-written VCL: extra VMOD task finalizers or
manual lifecycle edits require their own review and are outside this contract.

## Qualification boundary

Portable C wire tests and isolated native tests use explicit mock producers.
They cover ordinary public key reuse, hot partial misses, TTL0 replay, purge
races, an active writer, finite conflicts and existing header budgets. Actual
isolated native lifecycle cases include 12 public and private descriptors,
same-connection reuse, late rollback followed by a Basic request, VCL failure,
and client abort during a hot batch. A separate simulated C fault harness checks
allocation/overflow ordering and the unsupported-interface refusal; it is not an
actual-engine ABI test. These
are not measurements of actual WordPress bootstrap cost or real user/session
correctness. Separate isolated real WordPress acceptance covers 12 registered
public and private fragments, ordinary warming and HITs, independent sessions,
application state changes/revocation, and real full purges during rendering.
That fixture activates UltraCache alone; it is not a WooCommerce application
benchmark. No live website installation is part of this qualification.
