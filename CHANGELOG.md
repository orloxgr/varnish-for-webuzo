# Changelog

Historical release and implementation notes, moved from the former README.
Entries describe their version's state; later releases can resolve the remaining
work mentioned in an earlier entry. For current behavior and installation, see
[README](README.md).

## 0.13.44 — 2027-01-01

- Import completed public collector sources through authenticated, scoped native
  publication, preserving the original generation, expiry, representation and
  purge authority. Only the operation that actually stores the source reports
  `storedNow`, preventing duplicate application population dispatches.
- Populate a missing complete guest response through authenticated public-only
  Warm even when its imported ESI parent is already cached. Repeated Warm uses
  an existing guest without repeating its producer. Basic behavior is unchanged.
- Preserve Webuzo authentication and operation response headers through native
  publication restarts and the early synthetic response path.
- Adapt the native TTL regression to Webuzo's actual site VCL field; no origin
  lifetime cap or new service is introduced.

## 0.13.43 — 2026-12-29

- Make deterministic preparation failures skip service startup without a rebuild
  loop. Verify the manager, native child and HTTP socket before readiness; catch
  a dead manager even while systemd still reports `start-post`. Bound daemon
  restart frequency to three starts per 300 seconds, ten seconds apart. No new
  compiler or application elapsed-time limit is introduced.
- Add explicit per-site aggregate origin concurrency and an optional standard
  GET cart sub-budget. Keep aliases, private origin work and permitted outage
  reads on the same guarded hop; preserve HIT/static service and refuse write
  replay. Include a preview/compare-and-swap settings-only handover command.
- Cold-build against the installed SDK in an isolated output directory, include
  the installed `vtim.h` in the build identity and prevent package installation
  from startup preparation. See [startup qualification](docs/SERVICE-STARTUP.md).

- Accept a canonical signed comparison selector on public guest includes only
  when it exactly matches the caller-bound original request. Preserve full URL
  identity through standalone, inline and personal selection; PHP still owns
  signature and active-claim authorization. Adapted from Hestia `78520a1`.
  The frozen Webuzo source passed a complete SDK module build and six Linux
  parser methods. See [comparison validation scope](docs/signed-comparison-context.md).

## 0.13.42 — 2026-12-05

- Prevent a native NULL dereference when source-input discovery encounters a
  valid public-fragment ticket with no input recipe. Retain that publication
  and continue looking for a matching recipe, preserving authority and expiry.
- Align the focused correction with Hestia `f42f1c8`. Two compiled production-
  function scenarios cover ticket-only and mixed ticket/recipe publications,
  including the existing shortest-deadline behavior. This is local function
  validation, not a new complete VMOD build or Webuzo HTTP qualification.

## 0.13.41 — 2026-12-05

- Release abandoned source-analysis ownership before verified publication
  reselection creates its new request ID. Preserve the original visitor inputs
  and reselection history; share the same teardown with normal finalization.
- Catch up the committed shared native/VCL implementation through Hestia
  `7b8ac01`, including negotiated retention of approved raw public parents
  during the original inline response, without another application render.
- Integrate prepare-bound source readback and original-order native COPY after
  a genuine private reuse miss under a separately registered JavaScript policy.
  Preserve actual gzip-stored sources and negotiated identity/gzip output.
  Projected whole-page fast reuse remains unfinished; see
  [catchup scope](docs/HESTIA-CATCHUP.md).
- Parse and bind negotiated script projections to actual acquired sources and
  accepted private rows before native adoption. Complete script-source bodies
  require a valid plan; declined optional legacy plans keep original delivery.
- Report static support for compound JavaScript registration on authenticated
  UltraCache capability probes, without changing active declarations or granting
  per-execution projection authority. Strip forged origin response metadata.
- Admit eligible original complete private-source bodies through the same native
  object owner and authenticated application finalizer. Preserve original body
  hashes, lengths, namespaces and provider lifetimes; keep each visit's prepare
  and cookie issuer. This does not enable projected whole-page fast reuse.
- Carry source-manifest metadata independently of private reuse when fragment
  storage is OFF. Invalid optional metadata leaves the original response intact.
- Recognize an already approved public fragment from its actual backend URL
  when PASS occurs before query scratch is available, without making PASS
  responses cacheable or relaxing the application approval contract.
- Synchronize the shared native/VCL protocol with Hestia main `f7375bf`.
- Negotiate original-Cookie inline selection without another application render
  when the optional guest proof differs or is unavailable.
- Separate fragment rendering from retention: OFF consumes current authenticated
  rows without storing children, and does not retain expanded private output.
- Preserve already selected request-local rows through later storage retirement.
- Keep signed failed public fragment rows within their original request, avoiding
  a second execution of the same failed provider. Keep genuine purge reselection.
- Route exact compression diagnostics to their application validator and preserve
  ordinary cache behavior for static diagnostic canaries.
- Add root maintenance for the optional parallel ESI build and its two native
  compatibility scenarios, with matching installed engine/SDK and saved choices.

Validation: the shared catchup through `7b8ac01` was built and exercised against
the installed supported Webuzo SDK in isolated native tests. The later narrow
publication-reselection correction has two passing local ownership checks,
including compiled execution of the production teardown body; it has not been
runtime-qualified in Webuzo. See [qualification scope](docs/HESTIA-CATCHUP.md).
No live installation or global JavaScript feature activation accompanies this
release. Projected whole-page fast reuse is not included.

## 0.13.40 — 2026-12-02

- Reuse request-owned normalization and immutable header bytes during large
  public fragment plans, preventing repeated frontend workspace consumption.
- Preserve the existing VCL normalization rules, exact negotiation/query inputs,
  fresh routing decisions, ordinary object keys and public purge behavior.
- Keep unsupported-engine and allocation-failure fallbacks, request cleanup and
  HTTP connection reuse. No global workspace increase or fragment count cap.

## 0.13.39 — 2026-12-02

- Keep public fragment fills independent of unrelated private-tag bookkeeping.
  Private BEGIN/COMMIT, generation publication and tag retirement retain their
  private authority checks without causing spurious public seed conflicts.
- Preserve actual public purge invalidation, policy and installation bindings,
  current-selection retry, and private fragment writer/revision checks.
- Remove the unused scope-wide private writer counter. Public fragments use the
  same invalidation semantics while filling as after ordinary cache admission.

## 0.13.38 — 2026-12-02

- Fill public fragment cache objects from the compatible UltraCache application's
  original rendering and batch only missing public dependencies on later visits.
  Preserve ordinary public object keys, independent freshness and scoped purges.
- Fence pending publications against real invalidation and retry the current
  selection once; retain explicit conflict reporting for a second invalidation.
- Support finite larger fragment plans with request-owned native storage and
  clean HTTP connection reuse, without raising global Varnish limits.
- Assign the Webuzo origin credential directly to backend requests, avoiding
  repeated frontend workspace copies during fragment dispatch.
- Preserve Basic behavior, private fragment isolation and older application
  negotiation. Negotiate the public seed protocol with compatible UltraCache.

## 0.13.37 — 2026-12-01

- Negotiate typed public ESI guest compositions with compatible UltraCache
  applications. Keep verified public includes as independent native cache
  objects so a child can expire and refresh without re-rendering its HTML parent.
- Preserve source, policy, scope, occurrence coverage and guest-input bindings.
  Embedded private content continues to bound the parent's lifetime; unexpected
  private child work uses the existing observable failure path.
- Keep final composed responses private/no-store, including Shared visitors and
  aggressive mode, while retaining the native parent's selected lifetime and
  independent public child TTLs. Original issuer cookies are never replayed on HIT.
- Preserve strict fully expanded guest publications, older application
  negotiation and Basic behavior. Reuse existing fragment endpoints and append
  the negotiated capability without reordering compact backend feature bits.

## 0.13.36 — 2026-12-01

- Let compatible UltraCache applications complete a first anonymous request in
  one original application execution, returning a bound public source and
  complete guest response together. Keep source generation, policy, scope and
  guest-proof validation, with real issuer cookies delivered only to their owner.
- Compose unfinished publications for their current visitor with zero freshness
  and explicit private/no-store metadata, including in aggressive mode. Do not
  publish unfinished guest objects or repeat the application just to fall back.
- Retain the existing source-selection flow for changed public contexts, older
  application negotiation and existing-cookie requests. Basic behavior and the
  compact backend feature contract are unchanged.

## 0.13.35 — 2026-11-30

- Reuse the existing privileged loopback HTTP listener for authenticated origin
  forwarding, preserving HTTP/HTTPS Apache routing, TLS/SNI, client IPs, methods,
  bodies and scoped cache-control operations. Do not create filesystem origin
  listeners that can block a native Nginx restart after an unclean shutdown.
- Journal overlapping origin transports before activating a changed VCL.
  Rollback verifies the previous listeners before restoring the old policy;
  concurrent configuration edits are rejected. No vendor init, service or
  logrotate files are changed, and no socket cleanup watcher is installed.
- Verify the native Nginx master, executable, configuration and process identity
  before signaling a reload. An empty PID file or an orphan cache manager cannot
  authorize a successful reload. Use a process descriptor where available.
- Exercise actual Nginx/Varnish transitions and rollback with uncached GET/POST
  traffic, connection-port changes, restart/crash recovery, HTTPS origin
  authentication and existing cache-profile behavior in an isolated lab.

## 0.13.34 — 2026-11-30

- Allow the first cold Shared-cookie visit to fill a complete public guest
  object through the application's declared source/projection capabilities.
  Authenticated provider-input equality remains required; a later Shared
  visitor can reuse the complete guest HIT without an origin request.
- Refill an authenticated cold projected snapshot directly instead of looking
  up an older parent after a declined guest attempt. Preserve original-input
  personal fallback, exact source/manifest/owner bindings and the existing
  restart budget. No guest proof is inferred from a Shared classification.
- Cover complete guest reuse, declined guest delivery, legacy publication
  reselection, unavailable capabilities, unsupported provider recipes,
  invalid manifests, public variant keys and concurrent visitor isolation.

## 0.13.33 — 2026-11-30

- Fix the first Shared-cookie visit failing with HTTP 503 after a guest-namespace
  MISS finds an old parent and the application returns a genuine publication
  binding conflict. After verified reselection, refill the ordinary cache key
  directly from the current request-owned snapshot instead of looking up the
  rejected parent again and exhausting the native restart budget.
- Retain `max_restarts=4`, exact site/host/URL/manifest bindings, one-shot
  reselection and existing snapshot recovery checks. No extra application
  rendering or global cache invalidation is added.
- Reproduce the original failure with native Varnish, then verify first-visit
  recovery, subsequent HITs, unrelated site preservation, invalid-conflict
  rejection and concurrent visitor isolation.

## 0.13.32 — 2026-11-30

- Default UltraCache cookies, including unknown names, to shared public HTML.
  Only the three WordPress authentication/password prefixes remain executable
  bundled Private rules. Preserve explicit central/site choices and application
  authentication, private/no-store and route protections. Basic is unchanged.
- Detach Shared response cookies before storage and return their original fields
  only to the client that caused the fetch. Later HITs never replay those values.
  Providers retain their normal cookie/consent behavior.
- Require authenticated `cookieDefaultsMode: shared-public-html` for new applies
  to configured signed WordPress targets. Existing transaction recovery and
  rollback retain their exact legacy snapshots; no mandatory connection is added.
- Refresh/invalidate changed UltraCache policies through the existing transaction
  while preserving Basic's execution fingerprint. Update inherited/reset labels.
- Verify native unknown-cookie HIT reuse, owner-only Set-Cookie delivery,
  explicit variants/privacy, Basic compatibility and signed-target negotiation.

## 0.13.31 — 2026-11-30

- Fix disabling the last enabled site: emit the protocol cookie helper with
  its generated callers, so Varnish accepts the disabled-site policy instead
  of rejecting an unused subroutine and restoring the previous ON setting.
- Verify native policy activation with disabled/unavailable sites and the
  last-site ON/OFF/refresh/ON sequence in Basic and UltraCache.

## 0.13.30 — 2026-11-29

- Reduce owned prepare header pressure by removing redundant internal key and
  Warm discovery carriers, preserving credentials and authenticated bindings.
- Negotiate optional compact backend feature flags through the existing
  authenticated application registration, scoped to the exact site/host/scope.
  Earlier plugins and unnegotiated scopes keep legacy headers.
- Encode only feature flags; preserve separate request, manifest, policy and
  mutation authorization. Strip browser-supplied compact input at ingress.
- Verify the real portable PHP reader, scoped negotiation and native transport
  with unchanged Varnish limits. The qualified compact cold fixture uses at
  most 50 of 59 real backend header slots. Full WordPress Warm/browser and live
  installation acceptance remain separate.

## 0.13.29 — 2026-11-28

- Give PHPSESSID and __Secure-PHPSESSID Shared bundled defaults in Basic and
  UltraCache. A session name alone no longer forces PASS or a public variant.
- Preserve explicit site/central choices and existing application privacy,
  response-cookie admission and authenticated private fragment isolation.
- Review both session names in the catalogue and preserve their decisions when
  regenerating assessments/defaults. The other 2,289 decisions are unchanged.
- Verify public sharing, fetching-visitor-only cookie delivery, ordinary origin
  privacy, explicit overrides and signed private native HITs without producer
  calls. No new issuer, helper, wire protocol or cache lifetime is introduced.

## 0.13.28 — 2026-11-28

- Publish the qualified fragment delivery and native reuse implementation from
  0.13.27-dev.9 as a normal release. Runtime code and cache policy are unchanged.
- Include activated fragment subsets, authenticated private native HITs without
  PHP/SQL/helper work, and independent parent/fragment caching participation.
- Use normal numeric release versions on main for subsequent updates. Preserve
  previously published development tags and assets as historical releases.

## 0.13.27-dev.9 — 2026-11-27

- Negotiate activated fragment subsets while preserving the full signed ticket,
  original occurrence counts and shared ESI/Ajax body identities. Reject invalid
  selectors before preparation without executing inactive fragments.
- Reuse a complete admitted private fragment set entirely through native cache
  objects, without PHP, SQL or an external helper on a qualified HIT. Bind both
  actual identity and complete render inputs, deadlines and mutation generations.
- Learn exact full-ticket acceptance only after authenticated application
  validation. Missing objects, changed inputs, pending writers and revoked
  sessions retain the ordinary selected preparation path without cookie replay.
- Keep parent and fragment participation independent. Optional receipt storage
  failure preserves completed results; storage OFF and teardown revoke reuse.
- Qualify the shared implementation with the normal UltraCache WordPress
  `3.13.13-dev.1431` ZIP on both panel adapters, including real sessions,
  overlapping subsets, zero-PHP private HITs and actual session revocation.

## 0.13.27-dev.8 — 2026-11-27

- Omit the redundant internal cache-key URL from the uncacheable fragment
  prepare request. Keep the owning request, signed original URL, manifest,
  authorization and subsequent native fragment object identities unchanged.
- Verify actual default-Nginx preparation of a larger compressed batch without
  changing request, header or workspace limits.

## 0.13.27-dev.7 — 2026-11-26

- Retain large outbound delivery URL and manifest header lines on their existing
  backend task, freeing them after unsetting their HTTP references on completion,
  retry or abort. Preserve response-receive workspace without changing limits.
- Reproduce the former intermittent large-batch overflow with a coalesced origin
  response; verify the same request succeeds with unchanged protocol values.

## 0.13.27-dev.6 — 2026-11-26

- Support negotiated self-contained compressed fragment batches, using the
  existing registered scope key to authenticate memory admission before inflate.
- Preserve the application's separate signature, exact descriptor URIs, request
  digest, cache keys, authority checks and legacy uncompressed ticket handling.
- Require exact raw length, complete DEFLATE input and checked allocation bounds;
  keep server request/header/workspace settings unchanged.
- Own zlib development/runtime dependencies and include its version and flags
  in the native build receipt. Qualify the shared synthetic wire vector and
  large-plan single-prepare handling with invalid native MAC rejection.

## 0.13.27-dev.5 — 2026-11-26

- Recognize anonymous fragment identity separately from product/content
  dependencies. Tagged anonymous output requires the existing nonempty
  authority closure and current content revision/generation before release.
- Advertise scoped `Fragment-Anonymous-Authority` support only for registered
  fragment delivery. Older native transports retain their previous contract.
- Verify native reuse, rejection of a hot body after a real dependency mutation,
  fresh-generation refill, personal isolation and storage OFF behavior.

## 0.13.27-dev.4 — 2026-11-26

- Add read-only `cacheScope` to successful fragment results: `anonymous`,
  `private` or `none`, after existing native storage and final authority checks.
- Keep producer input, identity, cache policy, cookie handling and failures
  unchanged. Storage OFF reports request-local output rather than retention.
- Verify actual anonymous/private native reads, storage OFF and writer retirement
  without exposing cache keys or authority in browser results.

## 0.13.27-dev.3 — 2026-11-26

- Route canonical fragment GETs through fragment handling instead of document
  public selection, including browser Ajax requests with `Accept: text/html`
  inside an active registered parent scope.
- Preserve origin signature/scope validation, ordinary ingress and cookie
  decisions, fragment-cache OFF, HTTP freshness and exact URL invalidation.
- Verify registered public Ajax MISS/HIT and exact fragment purge without
  retiring sibling fragments or the parent. Native module/ABI is unchanged.

## 0.13.27-dev.2 — 2026-11-26

- Preserve the verified original cookie classification across the cookie-free
  native finalizer return, avoiding repeated full-cookie regex allocations.
- Keep existing site, host, URI, restart and input identity checks. Changed or
  duplicate cookies and client-supplied reuse markers cannot authorize reuse.
- Reproduce the previous workspace exhaustion with ordinary browser headers,
  a 1,678-byte synthetic Cookie and thirteen private placements. Keep native
  workspace defaults, private components and cache policy unchanged.

## 0.13.27-dev.1 — 2026-11-26

- Development candidate for coordinated UltraCache fragment-delivery acceptance;
  this is not a production release.
- Reuse the same individual native fragment objects across ESI and browser
  batches, with authenticated application preparation, current mutation
  authority and sanitized request-local JSON delivery.
- Keep parent delivery and fragment storage independent. Echo the accepted
  parent flag; full connection retirement omits the fragment declaration.
- Admit explicitly declared stateless anonymous fragments under the current
  scope authority, while personal fragments retain their dependency checks.
- Preserve canonical object keys, provider lifetimes and saved cookie choices.
  Normal activation/update or Refresh sites rebuilds the native module and
  reconciles the shipped policy for all existing enabled sites.

## 0.13.26 — 2026-11-26

- Share public HTML across WordPress admin preference cookies (`wp-settings-`,
  `wp-settings-time-`, `wp_lang`) and the Complianz saved bookkeeping snapshots
  (`cmplz_saved_categories`, `cmplz_saved_services`) in both profiles.
- Bundle source-reviewed reasons in the existing catalogue and generator.
  Preserve original cookies, saved site/central choices, authentication and
  actual consent selectors; `cmplz_id` remains Variant.

## 0.13.25 — 2026-11-26

- Use one verified resolver/source capture in authenticated Warm to populate the
  ordinary ESI parent and a genuinely compiled COMPLETE guest as separate native
  objects through the existing request-owned snapshot backend.
- Preserve each object's own source, context, generation and remaining lifetime.
  Personal visitor delivery and anonymous guest claims keep their normal owners.
- Negotiate the public-only Warm opt-in through an advertised capability and a
  v2 canonical HMAC message. Clients using the original signed `parent-v1` request
  retain normal personal delivery and its original verification contract.
- Report genuine guest population separately; the application still verifies
  an ordinary guest GET/HIT and the exact public parent body.

## 0.13.24 — 2026-11-26

- Refill authenticated UltraCache `parent-v1` Warm requests without personal
  composition: cold fills use the verified request-owned public-source snapshot,
  and hot parents require no private prepare or ESI child requests.
- Return the exact public parent bytes with a request-owned
  `X-UltraCache-Warm-Delivery: public-parent-only` marker. Private work is reported
  as not executed; no personal admission or provider cookie replay is inferred.
- Preserve stored ESI capability, ordinary visitor composition, actual public
  contexts, source lifetime, cookie policy and invalidation.

## 0.13.23 — 2026-11-25

- Remove image-codec-specific HTML cache carriers. Unified UltraCache HTML uses
  one native object across image Accept differences; genuine origin Vary remains
  authoritative, including cookie/locale contexts and HTTP compression.
- Pair the unified HTML integration with UltraCache 3.13.13-dev.1384 publications.
- Keep projection v1 with canonical `html` identity, exact Warm authentication,
  private owner bindings and native representation digests unchanged.

## 0.13.22 — 2026-11-25

- Remove the redundant cookie database status panel and its exclusive actions.
- Add source privacy checks in CI and before packaging.
- Reorganize product documentation and retire the unused independent cookie
  recognition downloader. Reviewed cookie data and defaults remain bundled.

## 0.13.21

Records the exact native finalization acceptance or rejection
reason under the existing masked Debug log. A delivered FILL does not by itself
mean a reusable personal admission was published. Cookies, keys, lifetime,
invalidation and the original response behavior are unchanged. This is
diagnostic support for UltraCache #1054, not a claim that its initial browser
failure is fixed.

## 0.13.20

Connects the existing authenticated complete-guest recipe
to discovery for its exact source parent after Warm. An existing valid private
admission and its bodies can then be looked up without a new prepare just to
learn that declaration. Missing owner admission still requires a real fill;
input, authority, body and lifetime checks remain unchanged. This uses the
existing UltraCache guest-input contract, with no new endpoint or setting.

## 0.13.19

Separates private content invalidation from completed-event
ACK bookkeeping. The existing CAS revision still fences delayed retries; the
matching producer can use stable `contentRevision` for private cache namespaces.
Actual writes and changed generations continue to invalidate cached content.

## 0.13.18

Lets the existing authenticated parent Warm fill active
public Variant Cookie contexts. It keeps the same HMAC/request bindings and
ordinary Private/Authorization routing.

## 0.13.17

Extends complete guest publications to active public Variant
tuples through the existing authenticated resolver/source projection. Original
private provider inputs remain separate; literal no-Cookie guest evidence stays
optional. This integration candidate requires the matching UltraCache producer.

## 0.13.16

Reports request-owned private cache HIT/FILL separately from
correct fragment delivery. UltraCache WordPress dev.1365 uses this diagnostic
to verify Warm readiness without changing ordinary cache admission.

## 0.13.15

Preserves the original public lookup tuple when an actual
issuer selects a different publication tuple. Publication and private input
validation retain their original identities.

## 0.13.14

Settles the original private fragment producer after its
authenticated parent snapshot completes. The next complete HIT no longer needs
an extra prepare/finalize cycle solely because its first fill recovered a parent.
Existing publication, owner, input and provider validation remain unchanged.

## 0.13.13

Keeps verified publication reselection on the ordinary
projected public cache key. It separates that lookup namespace from cold
input validation, so a replacement does not require repeated prepare/reselection.
Owner, nonce, policy and original-producer proof checks are unchanged. Runtime
qualification for this change is tracked in UltraCache #1049.

## 0.13.12

, paired with UltraCache WordPress dev.1360, keeps unchanged
private fragment admissions reusable across public HTML rebuilds. The private
input MAC and admission key retain the exact recipe, representation, owner
inputs and policy but omit unrelated public generation. Original fill proofs
still bind their publication; actual tag invalidation and expiry remain in
force. This does not establish completion of the full live acceptance goal.

## 0.13.11

Also permits the existing authenticated `UC-PRIVATE-GET` operation through the normal loopback application connector and uses the adapter's existing site/source gate for private lookups over Unix sockets. This repairs a real WordPress lookup returning 405 and a direct Unix lookup returning 403.

## 0.13.10

Removes whole-application execution holds from private cache reuse. Actual owner/content tag events invalidate only their dependents; valid complete deliveries do not wait for unrelated backend requests. The native/WordPress producer contract uses signed schema 1.

## 0.13.9

Serves existing public source maps through the existing Nginx
static handler. Missing files retain the original dynamic fallback and query
string. This prevents those static responses from entering the WordPress
mutation receipt boundary; it does not retire existing unknown executions or
resolve directory error responses that lack an application receipt.

## 0.13.8

Correlates a missing or rejected native mutation receipt with
its actual backend transaction using an opaque execution ID and fixed failure
reason in the existing VSL error channel. No cookies, credentials or request
proofs are logged. Failure handling and reuse authority are unchanged.

## 0.13.7

Binds provider mutation receipt cleanup to its actual native
execution owner. Unrelated V2 requests no longer delay that cleanup; the
original pending receipt and legacy/unbound callers retain their required
barriers. A stale V2 DIRTY receipt cannot recreate a collected transaction.
Pair with UltraCache WordPress **3.13.13-dev.1348**. This does not resolve missing
producer journals or by itself prove complete zero-PHP personal cache HITs.

## 0.13.6

Offers explicit identity, exact execution/transaction and counted
quiescence observations through the existing authenticated native control path.
Mutation receipts no longer need to transfer a full scope census on every call.
Native readiness, pending writers, invalidation and complete legacy replies remain
unchanged. Pair with UltraCache WordPress **3.13.13-dev.1338**.

## 0.13.5

Preserves the canonical public cookie lookup key across the
existing private-fragment continuation. Returning from prepare rejoins the same
public parent instead of creating a second MISS from cookie-pair ordering.
Cookie choices, public freshness and Basic profile behavior are unchanged.

## 0.13.4

Preserves browser Cache-Control, Pragma and Expires on bound,
application-approved UltraCache public selections and complete guest snapshots.
Their actual remaining publication lifetime controls shared storage through the
existing application approval path. Surrogate privacy, authentication, cookie
and publication-binding checks remain in force; Basic and legacy sources keep
their existing policy.

## 0.13.3

Adds one failure-only VSL diagnostic for an UltraCache prepare
continuation rejection. It reports a fixed stage, role and first parser failure,
without request values, cookies, credentials or body content. Existing acceptance,
fallbacks and protocol remain unchanged.

## 0.13.2

Separates the UltraCache application's storage approval from
the browser's cache headers and aligns the first projected Variant lookup with
publication. The existing serializer produces a request-owned hash input without
rewriting large classification/Vary headers during continuations. Raw Cookie,
saved choices, Basic behavior and native resource limits remain unchanged. Pair
with WordPress UltraCache **3.13.13-dev.1329** for preserved browser cache headers.
See [application policy](docs/application-cache-policy-1022.md) and
[projected lookup](docs/projected-variant-lookup-1023.md).

## 0.13.1

The 0.13 development work also corrects backend header-slot exhaustion and repeated client
workspace copying during covered UltraCache public-selection continuations.
Only four internal storage carriers are omitted from owned, uncacheable prepare
fetches; their representation inputs remain on the original request and native
continuation. Restoring an already identical original header or URL no longer
allocates another copy. Application Cookie, Authorization, form bodies and the
negotiated execution/coverage protocol are preserved. No Varnish limits, cache
lifetimes or saved settings are changed. See [backend header budget](shared/BACKEND-HEADER-BUDGET.md).

It reuses prewarmed complete guest pages across Shared cookies
when the application's declared provider inputs still match the guest context.
Stateful visitors can reuse qualified private fragments through native cache
objects, preserving their actual provider identity and current publication.
Covered work in progress retains its completion requirements; actual changes,
invalidations and natural expiry use the application path.

The reviewed cookie catalogue **2026.11.23.1** exposes
`ultracache_esi_optin` as a normal Shared default in both profiles, with the
existing Shared / Variant / Private controls. Saved choices remain authoritative.
Diagnostic stage records use the existing masked native Debug channel and
remain off by default. The raw Warm/source-capture fix is included.

## 0.12.11

Routes existing UltraCache raw Warm/source-capture GETs to
its application before guest cache lookup. A hot guest object can no longer
replace the fresh render and dependency registry required by normal Warm.
Application runtime authentication remains authoritative; raw responses do not
replace cached guest HTML. Basic and ordinary visitor cache lookup are unchanged.

## 0.12.10

Reduces request-workspace copying in the cookie policy
compiler and reuses its result only for a native-owned continuation with the
same original Cookie. This addresses retained-browser cookie requests failing
during the internal restart. Cookie actions, raw origin cookies and native
Varnish limits remain unchanged. The native module is unchanged, allowing the
normal overlapping VCL activation to retain registrations and existing objects.
See [request workspace](shared/REQUEST-WORKSPACE.md).

## 0.12.9

Releases completed backend-only cookie, routing and Warm
carriers before adding authenticated UltraCache transport headers. This fixes a
returning-browser header-count boundary without dropping application fields or
changing Varnish parameters, cookie choices, lifetimes or saved panel settings.
The authenticated capabilities response now explicitly advertises the existing
publication-reselection protocol. Same-module overlapping VCL activation retains
the registry and cached objects. See [backend header budget](shared/BACKEND-HEADER-BUDGET.md)
and [publication reselection](shared/PUBLICATION-RESELECT.md).

## 0.12.8

Adds complete anonymous HTML publication to the UltraCache
profile. After the normal warm-up, a new visitor with no Cookie or Authorization
header can receive the complete page, empty-cart markup and usable guest nonces
from Varnish without an application request or origin-backed ESI during HTML
delivery. Any required real cookies are issued separately by the application
after page load, independently for each browser.

Normal warm-up also primes the existing private-capable public parent through
an authenticated, request-bound projection. Acquiring a cookie therefore does
not leave that representation cold. Requests carrying cookies keep their saved
Shared, Variant and Private choices and existing private-fragment delivery.
Basic, cache lifetimes and panel settings are unchanged.

Use the coordinated **UltraCache 3.13.13-dev.1324 or newer**. Upgrade both
components, then use UltraCache's normal cache clear and warm-up to replace old
publications and fill both representations. See the [anonymous publication
contract](shared/ANONYMOUS-PUBLICATION.md) and [qualification and update notes](docs/ANONYMOUS-VALIDATION.md).

## 0.12.7

Corrects stale publication conflicts and application
registration after a Varnish restart in the UltraCache profile. An authenticated
early conflict can select the current public publication once within the same
visitor request, before application providers run. It retires only the exact
stale parent and preserves visitor ownership and once-only provider work. The
registration epoch follows the actual registry lifetime, so the normal application
warm-up can restore registration after a same-build restart. Basic and cache
lifetimes are unchanged. See [publication conflict reselection](shared/PUBLICATION-RESELECT.md).
Use the coordinated WordPress companion **UltraCache 3.13.13-dev.1323 or newer**,
then run its normal cache clear and warm-up after upgrading both components.

## 0.12.6

Lets an unrestricted `Accept: */*` document reuse the warmed
original HTML representation. The origin's Accept header, other negotiated
representations and existing public-response/privacy checks are preserved.
See [wildcard document representations](shared/WILDCARD-DOCUMENT-REPRESENTATIONS.md).
For the separate footer-cookie publication correction, use UltraCache
**3.13.13-dev.1322 or newer** and renew older publications through its normal
cache clear and warm-up after upgrading both components.

## 0.12.5

Applies CMS cookie choices through the ordinary scoped
resolver and reports the current request's prepared private fragment outcome
separately from parent cache HIT. The outcome works with WordPress Debug off;
the optional Debug-only VSL diagnostic remains separate. See [CMS choices](shared/CMS-COOKIE-CHOICES.md)
and the [delivery outcome contract](shared/DELIVERY-OUTCOME.md).

UltraCache prepare requests clear completed routing/selection scratch before
adding their authenticated transport fields, retaining ordinary browser headers
and native Vary inputs at the default 64-entry HTTP header limit. Resource
exhaustion and a real repeated prepare now have distinct diagnostics.
See [backend header budget](shared/BACKEND-HEADER-BUDGET.md).

Cookie Policies uses the low-memory native response bridge from the standalone
0.12.3 fix. The complete editor response is delivered without expanding it into
PHP arrays and encoding it again; the panel's PHP memory limit is unchanged.
The editor has separate Basic and UltraCache action filters; when both are
selected, rows must match both profile choices.

The native loader also fixes false VCL-load failures when compilation takes
longer than ten seconds. The addon waits for the native load result, checks the
complete VCLI status frame and verifies the registered generation before the
normal apply can activate it. Real errors retain the working policy and expose
only a safe category/status; original diagnostics remain root-private at
`/var/lib/varnish-for-webuzo/last-vcl-error.json`.
See [load validation and scope](docs/VCL-LOAD-VALIDATION.md).

Registered UltraCache applications now prepare their public representation on
an eligible cold MISS even without resolver-cookie variants. Plain warm HITs
retain zero backend work. See [cold public selection](shared/COLD-PUBLIC-SELECTION.md).

Observed server-cookie publications can negotiate a separate
[cookie-only delivery contract](shared/COOKIE-ONLY-DELIVERY.md). A marked HIT
reuses public HTML and executes its actual application issuer once per visitor,
including its real consent and lifecycle decisions. Original cookie fields stay
request-owned. Unmarked plain pages keep their zero-backend path; Basic keeps
its existing best-effort behavior without ESI. Existing old WordPress publications
need the application's normal capability redetection, cache clear and warm-up
after both compatible components are upgraded. A native addon update does not
rebuild an old local application snapshot. See the [qualification record](shared/COOKIE-WARM-VALIDATION.md).

The UltraCache profile adds request-owned pre-header cookie
delivery, scoped private-fragment TTL, actual application-private documents and
public-fragment TTL/error containment. **Basic stays best effort without ESI.**
Cookie Database remains the sole cookie classification authority. Profiles provide
independent cookie choices and [application-scoped public selection](shared/PUBLIC-SELECTION.md),
including actual provider context before lookup and private streaming/range
delivery. Common bundle `2026.11.21.1` keeps personal commenter, YITH, Recently
Viewed, cart/session and User Switching defaults Private in Basic and Shared in the integrated UC
profile; manual choices still win. The [current qualification record](shared/COOKIE-WARM-VALIDATION.md)
separates native, application and installation checks; [earlier evidence](shared/ESI-VALIDATION.md)
remains the historical record for 0.22.0/0.11.0.
