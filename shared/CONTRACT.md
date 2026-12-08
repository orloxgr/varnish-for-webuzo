# Shared cache policy contract

## Optional parallel ESI delivery

Parallel ESI is an optional UltraCache delivery processor. The per-site
`parallel_esi` choice defaults to false. Basic continues without ESI. Serial ESI
and operation without Varnish remain independent supported application paths.
The optional module does not parallelize PHP callbacks inside a preparation
batch, replace public/private admission, or create a new purge/fragment owner.

`parallel_esi.py` builds only cached, hash-pinned upstream sources for the exact
installed engine/SDK. It generates the required counter header with the real
upstream generator, applies the recorded optional-module portability patch, and
uses the source export's real Autoconf macros. It never replaces Varnish core,
installs system packages, changes administrator settings or downloads inputs
inside the builder. Actual build inputs and the binary hash identify an immutable
addon-owned module. Its VCC module identity includes that build identity so a
previous DSO cannot be reused under a different build's description.

The recorded `serial-error-parity-v1` source patch changes only the pinned
optional module's two source files. The builder verifies the canonical patch
manifest and both original/replacement hashes before replacing either file.
Its complete `modulePatch` provenance is a build input, with a new recipe and
immutable module identity. Earlier receipts and binaries remain preserved;
they do not qualify the corrected build. Core code and administrator feature
flags are unchanged. The executable projection includes all three patch assets.

`parallel_esi_storage.py` publishes only the exact verified DSO and required BSD
notice into the addon-owned readable runtime directory. Build receipts and
qualification evidence stay root-private. Status is read-only; the existing
apply/prestart owner performs publication before compilation. An unavailable or
invalid optional runtime copy selects serial delivery rather than trusting it.
Prestart uses the existing operation lock nonblocking, skips an owning in-flight
transaction, and renders only committed state into the addon-owned active file.

Build/import success is availability, not compatibility qualification. A private
runner witness must contain actual passing evidence for
`parallel-public-siblings-v1` and `prepared-private-owners-v1`, including input and
observation digests. Qualification binds the engine ABI/SDK, both native module
binaries, executable policy/helper manifests and relevant custom VCL/transport
semantics. `parallel_esi_projection.py` uses existing cookie-policy execution
projections. Descriptions, site/account/host identities, secrets, ports, inventory,
switch bits and ordinary TTL values do not create per-site qualification gates.
An unchanged qualified build/configuration remains qualified after restart.

Compatibility and current activation are different facts. The adapter verifies
the complete active generated VCL through its existing authenticated native
control owner. An inactive or mismatching generation cannot report effective
parallel activation merely because a receipt exists on disk. Changed build or
semantic inputs invalidate the optional qualification; serial ESI remains usable.

The existing successful token-authenticated `capabilities` operation alone adds
`X-UltraCache-VCL-Parallel-ESI-` headers: `Version` is `1`; `Installed`, `Available`,
`Enabled`, `Verified` and `Effective` are exact `0`/`1`; `Fingerprint` and
`Qualification` are optional lowercase SHA-256 identities. The application maps
them to additive `parallelESI` metadata with `schemaVersion: 1` and strict boolean
fields. `enabled` means the site's requested choice. `effective` requires that
choice, availability, qualified compatibility and an active UltraCache site.
Unknown optional metadata does not invalidate the ordinary serial contract. This
extension does not change public-selection registration. Ordinary response paths
strip the headers, including before shared synthetic early returns.

The native owner establishes one immutable `PRIV_TOP` delivery mode before any
child tasks are scheduled. Restarted requests and parallel children cannot change
it. The adapter invokes `pesi.activate()` last in every final `vcl_deliver` of that
tree, after existing preparation, privacy, ESI/gzip/Range decisions and cookie
handoff. Terminal synthetic leaves use the include transport without calling a
DELIVER-only method in `vcl_synth`. Fetch-side `esi` parsing remains intact; serial
and parallel **delivery** processors must never be mixed in one tree. Existing
parent finalization, owner isolation, private CAS and public invalidation remain
in force. The runner's private evidence is not published as customer data or as a
claim of WordPress/browser acceptance.

The [request-owned prepared delivery outcome](DELIVERY-OUTCOME.md) is separate
from the cached parent's HIT status and the optional Debug-only fallback log.

`cache-policy.vcl` and its explicit `vcl/*.vcl` source modules are shipped
byte-for-byte in each distribution. `vcl_source.py` expands them into one complete
runtime program before compilation (see `VCL-ARCHITECTURE.md`). They contain
Basic/UltraCache request, privacy, ESI, representation and key policy. They import
nothing from another checkout or network resource. The adapter imports `std`
and `purge`, `header`, and `cookie_handoff` in the complete VCL and defines
host/backend/token isolation. `header` comes from the ABI-matching official
`varnish-modules` package; duplicate Set-Cookie fields are never comma-joined.

## Local cookie catalogue

### Current profile defaults

Revision `2026.11.30.1` makes Shared public HTML the UltraCache fallback for all
unmatched request and response cookie names, including unrecognized providers.
Its executable bundled defaults are only the Private prefixes
`wordpress_logged_in_`, `wordpress_sec_` and `wp-postpass_`. Neutral Shared rows
remain descriptive/editable catalogue data rather than thousands of runtime
selectors. Basic retains its previous reviewed actions and functional remainder.

Explicit site and central rules retain their ordered precedence. Application
privacy/no-store, authentication and private routes remain independent; the
separate Aggressive HTTP override retains its existing semantics. Provider
recognition, changed identifiers and scan proposals do not automatically create
variants or private requests. Cookie consent and issuance remain provider-owned.
The default itself adds no issuer or frontend helper.

### Anonymous aggressive HTML and CMS routing

`aggressive.py`, `cms_routes.py`, `cms_discovery.py`, `cms_metadata.py` and
`cms_cookies.py` are common panel-independent source. The adapter supplies native
document roots and static CMS/cookie descriptors during panel reconciliation.
Aggressive mode is per-site and default OFF. It stores eligible public 200 HTML
despite generic origin Cache-Control/Surrogate-Control/Pragma/Expires restrictions,
using the selected TTL without a lower addon cap. Original browser policy is
restored at delivery. Known private routes/actions and HTTP authentication retain independent
reasons; cookie names use the resolved administrator/default action.

Public HIT performs only Varnish work. There is no CMS helper service, session
database lookup, PHP/HTTP token provider, body inspection or Joomla token ESI.
`PHPSESSID` and `__Secure-PHPSESSID` have Shared bundled defaults in both profiles,
independently of aggressive mode. Their names do not declare private HTML.
Explicit central/site Shared, Variant and Private choices retain precedence.
Other CMS cookies use their resolved choices, without a hidden aggressive-mode
override. The original cookie values still reach the origin on a MISS/PASS.
Tracking affects only the internal key, never the original URL. Functional query values remain
part of the key. CMS discovery/configuration SQL happens only in panel actions.

The opt-in treats allowed HTML as common. Joomla HTML, scripts, forms and token
values are stored and delivered unchanged; the addon does not infer hidden
authentication state inside opaque sessions or generate visitor-specific tokens.
Application-specific problems are addressed with explicit site rules or a future
application integration. No automatic replacement admission gate is introduced.

Original response Set-Cookie fields are detached before shared storage and
returned only to the fetching visitor. A warm HIT does not contact the origin to
issue another visitor's cookie. Existing UltraCache private ESI remains dynamic;
aggressive mode adds no new fragments or requests.

The Shared PHP-session defaults do not override actual application privacy or
response admission. They do not authorize replaying a personal Set-Cookie.
Public main HTML and application-declared private fragments use their existing
separate owners. Signed private claims may bind the real session value for
isolation; it is not a public variant. The editor's Private choice continues to
exclude shared caching, not enable generic private full-page storage. There is
no session lookup helper, new issuer, wire protocol or cache lifetime for this
default change.

### Reviewed database lifecycle

Recognition descriptions, assessments and concrete executable defaults ship
in the same reviewed plugin version. Installed panels do not schedule upstream
recognition downloads or consume downloaded-only snapshots. Existing local
snapshots remain untouched for rollback. Explicit central/site choices retain
precedence when bundled defaults change. The shared recognition downloader is
a development/import helper; raw upstream categories never activate policy.

The shared `cookie-policies.json` is the reviewed execution catalogue, schema 1.
`cookie_catalogue.py` validates it and expands `@@COOKIE_PATTERN_<consumer>@@`
markers for explicit development/metadata consumers. The historical
`varnishPrivate`, `varnishCart`, and `varnishTrackingIgnore` groups do not run
a second request/response classifier in the generated runtime VCL. Their
reviewed proposals describe Basic defaults and editor evidence. UltraCache uses
the Shared fallback and its three auth/password defaults below saved choices.
Exact and prefix cookie names are case-sensitive and escaped as literal PCRE.
No recognition category grants an executable policy or a cookie issuer.

The catalogue distinguishes HTML effect, key role, issuer, independent-delivery
support, consent, and cookie attributes. An unsupported independent issuer does
not disable an existing cookie's request policy. Basic keeps its existing
unknown-cookie HTTP behavior; UltraCache uses Shared for unmatched names.
Removing tracking variation never removes those cookies from
the origin request and never grants permission to replay personal Set-Cookie.

`cookie-recognition/recognition.json` is an attributed, revision-pinned Open
Cookie Database snapshot. Its Apache-2.0 license is shipped alongside it. It is
consumed by the cookie administrator table, together with the per-record
`cookie-assessments.json`. It is not read during a visitor HTTP request. Versioned editorial defaults and validated explicit snapshots become generated
VCL choices; newly downloaded recognition rows cannot change executable defaults. Do
not replace executable rules with a category-derived allowlist. All distributed
copies of the reviewed catalogue and compiler must agree at release time;
installed servers neither import another checkout nor contact a lookup service.

### Explicit administrator choices (dual-profile schema 2)

`cookie_admin.py` is shared unchanged. Settings are
`{"schemaVersion":2,"rules":[{"id":"ocd:source-id|policy:reviewed-id|custom:uuid",
"match":{"kind":"exact|prefix","value":"literal-name"},"description":"plain text",
"actions":{"basic":"private","ultracache":"shared"}}]}`.
Both profile keys are required. Bundled actions are concrete; manual null means
no override for that profile. Reset removes only that column, not the other.
Legacy schema-1 choices are read as the same explicit choice in both columns.
There are exactly three executable actions, with independent central/site priority.
The signed application control protocol stays concrete schema 1; see COOKIE-CONTROL.md.
Names are case-sensitive escaped literals; a prefix is not arbitrary regex.
Legacy literal colon/slash/brackets/Unicode/internal spaces are supported.
Reject empty names, leading/trailing whitespace, controls/DEL and ; = " { }.
These are Cookie/VCL injection boundaries, not limits on work size.
Saved names/choices are snapshots: upstream metadata changes do not rewrite them.
An upstream description is retained by the updater when available. Assessments
are explicitly reviewed or inferred; external categories do not grant execution.

The API is `normalize(value)`, `table(database,catalogue,central=None,site=None)`,
`resolve(central=None,site=None,profile='basic')`,
`executable(central=None,site=None,profile='basic')` and
`compile_vcl(central=None,site=None,profile='basic')`. The table exposes both columns
and their inherited/reset metadata; compilation selects one before precedence. `table` includes the proposal separately
from the actual action, origin/scope, inherited action, local snapshot, confidence
and reason. Recognition rows and their bundled executable choices are versioned together.
In Basic, new names outside the versioned bundle are recognition-only proposals
until a local choice is applied. In UltraCache, unmatched names already follow
the Shared mode default; inherited/reset metadata must report that behavior
without overriding an explicit or inherited Variant/Private choice. All bundled
rows retain concrete paired actions, but neutral UltraCache Shared rows need
no executable selector. Confidence is evidence, not an activation switch.
Reset removes only the local snapshot for the selected column.
Legacy stored `automatic` is accepted for rollback compatibility, but `concrete`
materializes new choices to an identical/covering default or that profile's
fallback (Basic Variant, UltraCache Shared). A prefix never
uses its first child's decision. New editors offer only the three concrete actions.

`cookie_defaults.py` builds the defaults from pinned `cookie-assessments.json`
and the reviewed catalogue. The generated `cookie-defaults.json` is the identical
schema-2 paired-action rule snapshot for independent consumers, with version/sourceRevision
metadata outside the inner settings. `materialize(central,profile)` selects the
column and flattens admin choices above its executable defaults into the existing
concrete schema-1 wire. UltraCache therefore sends three bundled Private rules
plus explicit choices; Basic keeps its prior projection. `active(central,site,profile)`
resolves site above that projection. Within
scope sort exact first, longest UTF-8 byte length first, literal name then ID.
Empty internal pair/variant headers are unset after normalization: an empty
header must not add a hash dimension that an authenticated soft purge cannot
address. Anonymous and Shared-only visitors reuse the same public object.
Prefix coverage uses a trie; bundled exact names compile into disjoint action
groups. Prefix action groups exclude more-specific overlapping selectors of
a different action, preserving selector specificity without per-record blocks. Adapters emit
`defaults_vcl()` once at top level and call `compile_vcl(...,chain_defaults=True)`
for explicit site/admin choices. The latter initializes a working header, consumes
explicit pairs first, calls the common defaults on the remainder, then finalizes
once. After explicit Variant accumulation and Private decisions, UltraCache
discards its unmatched internal remainder as Shared. The real origin Cookie
is unchanged. Thus different overrides never duplicate the entire bundle.
Identical local dispatch bodies can additionally be grouped by site identity.

Native state records `cookie_defaults_version` for display and a metadata-free
`cookie_defaults_digest` from `cookie_defaults.fingerprint()` for execution.
A changed executable bundle synchronizes connected applications and invalidates
site caches transactionally; a text/version-only edit does not. Profile execution
fingerprints keep Basic unchanged when only UltraCache defaults change. The
UltraCache fingerprint includes `shared-public-html` mode semantics.
Keep descriptions/IDs out of the effective digest. Upstream recognition updates
still cannot change this version or activate new category-derived rules.

Site rules precede central choices, which precede bundled defaults; within a scope exact matches precede longest
prefixes. Higher matches consume pairs from an internal copy so a lower broad
prefix cannot undo a specific choice. Contradictory equal matches in one scope
are rejected. Exactly this ordered resolution classifies response cookies too;
no mandatory private/cart prefix or tracking-ignore pass runs afterward. HTTP
authentication, private routes/actions, explicit composition requests and origin
private/no-store have independent reasons, not replacement cookie actions.
Shared response cookies use the request-owned handoff below.

The adapter passes a site-scoped dispatcher body into
`shared_policy(admin_rules='')` / `render_policy(source,catalogue,admin_rules='')`.
It executes in `scp_admin_cookie_rules` after independent HTTP/route checks. Shared removes
matching pairs from internal Cookie variation, never the real origin Cookie.
Variant selects actual cookie pairs, including every matched prefix pair, and
`scp_cookie_hash` adds their values to lookup even without origin Vary. Call that
helper only in `vcl_hash`, not from `scp_key` (also used by authenticated PURGE).
Downstream deliveries advertise Vary: Cookie for configured public variants and
private selectors, including the no-cookie public representation. An outer cache
must not answer a later private-cookie request from the anonymous object before
it reaches the native guard. This signal does not add unrelated cookies to the
internal key. Private returns pass and marks downstream delivery no-store.

`scp_init` rejects forged admin scratch. Backend hooks remove it before origin.
Diagnostics expose rule ID, scope, action and cookie name, never a personal
value. A matching later private rule reports its actual private cause. Adapters
compare the metadata-free executable projection to invalidate changed site scope;
description/ID-only edits do not require cache invalidation. They retain their
native account authorization, CSRF and transactional load/use/rollback.

### Application-owned public Cookie variation

An independent WordPress cache must expose `Vary: Cookie` for its public variants
to generic proxies. Each native profile retains its own cookie projection:
Basic includes its functional remainder, while UltraCache uses Shared fallback
and explicit variants. Proof that an origin owns the complete Cookie Vary
decision still requires a matching explicitly connected contract:

- `cookie_control.cache_contract(configuration,host,aliases,central,site)` returns
  the effective digest for every explicitly connected policy, including
  the materialized defaults and all admin/site choices; disabled connections return empty.
- The native site route assigns that value to `X-SCP-Cookie-Contract` after init.
- The origin emits `X-UltraCache-Cookie-Settings: <effective digest>` and
  `X-UltraCache-Cookie-Vary: policy-only` only when it owns the entire Cookie Vary
  decision. Pre-existing/third-party Cookie Vary must not receive that marker.

For that exact match the internal Cookie Vary dimension is removed: explicit
selected cookie pairs already participate in `scp_cookie_hash`. Downstream
delivery still includes the origin's `Vary: Cookie`. A valid different origin
digest retains literal native `Vary: Cookie`: an older Shared or tracking-ignore
projection cannot describe a newer application policy. These representations
still cache normally. Unknown/mixed provenance retains the existing provenance
checks; Basic without the optional connection keeps its functional Cookie Vary
handling. No connection is required merely to select the native UltraCache
fallback; configured signed targets use the mode capability preflight below.
Origin private/no-store remains authoritative, Shared response fields use the
request-owned handoff, and the
original request Cookie reaches the application unchanged. Incoming browser
copies of all three contract headers are discarded by init. The application
derives its markers from its stored signed policy and source-response provenance,
never from a request header. Static deliveries must preserve the actual source's
provenance; they cannot simply stamp every cached file as policy-only.

## Common cookie handling; provider-owned issuance

All cookie names, including `_fbp`, use the same Shared/Variant/Private rules.
The native proxy does not generate cookie identifiers or turn a cache action
into consent. The former per-site Meta issuer/configuration is retired.
Applications/providers own cookie creation, renewal, deletion and actual consent.
`cookie_admin.response_rules()` uses the same ordered site > central > bundled
choices and exact/prefix resolution as requests, with core authentication/cart
privacy first. An otherwise public, fresh response can cache only if every
Set-Cookie name resolves to Shared. Explicit Private/Variant matches retain the
original uncached response in both profiles. Unmatched response names retain
Basic's existing behavior, but use Shared in UltraCache; an unfamiliar name alone
does not require a variant, private response or continuation. No cookie values
enter generated rules.

The native `detach` function has an optional `default_shared` boolean, false for
existing callers. Adapters enable it only for the UltraCache response profile.
Ordered explicit matches still win; Shared fallback never overrides Private or
Variant. The whole response is retained if any field is ineligible, rather than
partially promoting personal fields into an object.

New applies to configured signed WordPress targets require an authenticated
`capabilities.cookieDefaultsMode` equal to `shared-public-html`. This is not a
mandatory integration for unconnected profiles. Legacy signed digests,
transactions, clear/disconnect and rollback bodies retain their exact meaning;
only a new forward materialization uses the new executable defaults. See
[cookie control](COOKIE-CONTROL.md) for migration and recovery ownership.

The common `cookie_handoff` VMOD binds a backend task to its originating client
MISS using an internal identity removed before the origin request. It copies
complete original fields into that client task’s temporary memory, removes them
before object storage, and appends them only to that client’s response. Task
finalization frees pending fields on delivery or abort; concurrent requests do
not share this state. Background fills discard their non-client Shared fields.
Private ESI children do not promote cookies into a shared parent response.
Deliveries containing original Set-Cookie remain downstream private/no-store;
the stored public HTML retains its public freshness.

Build `shared/native/*.c`/`.vcc` with `native_build.build()` against the installed
native `varnish-dev` ABI, before publishing a VCL that imports it. Build identity
covers both source files and native ABI. Atomic library replacement preserves
running VMOD mappings; source changes get a new generated VMOD identity. Native
startup rebuilds against matching updated headers before loading the durable
VCL. This dependency does not select a newer engine during addon installation.

On warm HITs, actual browser/provider or private application endpoints continue
to own identifier creation and consent. The Meta/WooCommerce provider endpoint
is one existing integration, rather than a special native generator or form.

For an origin-approved shared ESI parent, `Vary: Cookie` uses the internal
same resolved functional remainder, without reclassifying cart carrier names.
An explicit Variant remains a variant even on an approved parent. Original cookies
still reach the origin/private children; ordinary objects retain functional
Vary. `X-UltraCache-ESI-Private-Count` determines downstream privacy: a delivery
containing private fragments is private/no-store, while public-only ESI keeps
normal public caching. The generic private-delivery helper remains available.

Value-free diagnostics are `X-Cache-Cookie-Names`, `X-Cache-Cookie-Role` and
`X-Cache-Cookie-Policy`. They report actual matched rules without cookie values,
session tokens or credentials. There is no native provider-issuance diagnostic.

## Calls and trusted inputs

Existing raw Warm GETs on the UltraCache profile use
`X-UltraCache-Warm-Source: raw-v1`, `X-UltraCache-Internal-Request: 1`,
`X-UltraCache-Warm: 1` and the existing
`X-UltraCache-Runtime-Token: v2:<positive decimal issued-at>:<64 lowercase hex MAC>`.
This complete shape routes PASS before public/guest lookup, preserving the
original URL, cookies, registry-capture and authentication headers. It does not
verify the MAC: the application retains runtime authentication and source
capture validation. A correctly shaped invalid token reaches the origin for
refusal; neither a successful raw response nor a refusal fills/replaces a cached
guest publication. Browser revalidation or partial Warm names alone retain
normal lookup. Basic profile behavior is unchanged.

Private PHP-session source GETs use the existing raw collector transport. When
`X-UltraCache-Warm-Source: raw-v1`, `X-UltraCache-Internal-Request: 1`,
`X-UltraCache-Warm: 1`, `X-UltraCache-Session-Source-Kind: native|observed` and
`X-UltraCache-Session-Source: v1:<64 lowercase hex>:<64 lowercase hex>:<64 lowercase hex>:<64 lowercase hex>`
all match, `scp_recv` returns PASS before profile-specific cookie transport or
cache lookup. The original URL, cookies and source headers reach the origin.
This bounded shape is routing only: it does not authenticate the request, grant
public HTML eligibility or trust a PHP session. UltraCache still verifies its
purpose-bound MAC and one-use observation owner. An invalid MAC of the same shape
also reaches the application for refusal; its response cannot fill a shared object.
Browser `Cache-Control: no-store`, `no-cache`, `max-age=0` and
`Pragma: no-cache` do not decide server-side bypass. Repeated fields retain
normal lookup, including the negotiated public selection path. Real origin
private/no-store remains authoritative. The purpose-bound raw source operation
above stays separate: its full signed/shaped request reaches the application,
which verifies its MAC and one-use owner before returning an uncached source.
Warm/source names or browser revalidation headers alone grant no additional
trust or transport exception.

The additive request-owned public selection contract is documented in
[PUBLIC-SELECTION.md](PUBLIC-SELECTION.md). It uses the existing authenticated
HTTP capabilities channel, independent native and WordPress policy identities,
and a distinct original-route entry. It never rebinds an old prepare manifest to
a different publication. A native public target remains MISS/HIT cacheable while
its final per-request selected delivery is private/no-store downstream.

1. At the start of `vcl_recv`, call `scp_init` before accepting client metadata.
   It removes forged `X-SCP-*` inputs and inherited ESI carrier/approval headers. The private carrier is
   recovered from req_top when needed.
   Authenticate/dispatch the site, validate ESI same-site scope and choose backend
   in the adapter. Set `req.http.X-SCP-Profile` from the trusted site selection
   (`basic` or `ultracache`) before disabled/custom bypasses.
2. Apply explicit administrator bypasses, then call `scp_recv`. It can return PASS. Otherwise the adapter
   returns hash. It does not strip tracking URL arguments or analytics cookies
   from the origin request. UltraCache's opt-in marker-cookie transport is internal ESI protocol,
   not analytics-cookie filtering. Classify marker names before origin cleanup;
   omit only unhandled protocol pairs, never a saved Private/Variant choice.
3. In `vcl_pass`, call `scp_pass` (also for administrator/request bypasses).
4. In `vcl_hash`, call `scp_key`, then hash the adapter cache namespace, immutable
   site scope, host and `req.http.X-SCP-Key-URL`. No profile/scheme hash dimension:
   scheme is `Vary: X-Forwarded-Proto`. Refresh namespace once for this policy.
5. In `vcl_hit`, handle authenticated soft purge first, then call `scp_hit`.
6. In `vcl_backend_fetch`, call `scp_backend_fetch`.
7. In `vcl_backend_response`, apply explicit administrator response rules, assign
   immutable site/host metadata, and set `X-Cache-Object-URL` from
   `bereq.http.X-SCP-Key-URL`. Then call `scp_backend_response`; return deliver.
8. In `vcl_deliver`, call `scp_deliver`; copy `resp.http.X-SCP-Result` and
   `X-SCP-Result-Reason` to panel-specific response headers, then remove both
   scratch outputs and the adapter site/object metadata. The common hook restores
   public Vary and supplies X-Cache/Hits; it removes its other response scratch.

`X-SCP-*` is internal. Site VCL editors must not allow callers to modify it.
Do not expose the internal Cookie/Accept/Accept-Language Vary keys in downstream responses.
The common policy owns all request/response privacy and retention decisions;
remove duplicate panel-specific versions of those rules.

## Keys and invalidation

`scp_key` normalizes a copy only, leaving `req.url` untouched. It removes named
utm_*, gclid/dclid/fbclid/msclkid/gbraid/wbraid/igshid arguments. All functional
arguments, including search, ref, language, currency, duplicate values and their
order remain. Cookie variation omits only resolved Shared pairs; selected
Variant pairs retain their values, and unclassified pairs retain ordinary
HTTP Vary behavior. UltraCache publishes one HTML representation per URL and
actual cookie/locale context. Its selected image main/fallback chain is described
inside that HTML; image codec support does not create a separate native key.
The producer omits image-only `Vary: Accept`. Genuine content negotiation still
uses ordinary Accept Vary; the proxy never removes an application's real Vary
or rewrites its Accept header. Static and dynamic HTML both retain the Cookie
Database projection; no second analytics list can undo an explicit Variant or
Private choice. Projection v1 uses the existing opaque `bucket` value `html`;
locale, language and actual cookie values remain separate. The native private
representation digest still binds the actual parent hash and stored Vary.
For an approved ESI parent's Cookie Vary, both no Cookie and a fully Shared
resolved remainder use an **absent** internal ESI vary carrier. Never assign an
absent source into a present empty header: native Vary distinguishes those
states. Nonempty Variant/unclassified remainders retain their existing values.

Both presets normalize simple `Accept` and `Accept-Language` lists in internal
Vary keys without requiring application metadata or a plugin. Case-insensitive
media/language tokens, insignificant spacing and equivalent q weights share
variants. Absent quality and q=1 are equivalent; fractional trailing zeros and
zero notation are canonicalized. Preference order, different weights, actual
language/media differences and absent versus empty headers remain distinct.
Media parameter values, quoted values and nonstandard syntax are not subjected
to this additional normalization. Original request headers reach the origin,
temporary normalization scratch is removed before the fetch, and downstream
Vary retains the public header names. These rules neither admit private content
nor block a request with different syntax.

For exact URL PURGE, call `scp_key` on the authenticated original purge URL and
BAN within the adapter site scope by `X-Cache-Object-URL == X-SCP-Key-URL`.
Soft PURGE must use the same `vcl_hash`. Exact/batch/regex BAN expressions select
**canonical lookup URLs** in X-Cache-Object-URL, not the original tracking URL of
whichever visitor filled the object. Do not try to normalize arbitrary regex
source with the URL normalizer. The producer can use exact PURGE with any
tracking URL; regex BAN selectors target the documented canonical URL space.
HTTP and HTTPS remain separate Vary representations of one purgeable URL.

Tracking remains visible to browser analytics. Code executed in PHP on every
landing requires its own tracking request/before-cache integration; a HIT does
not execute the cached main-page PHP route. Joomla's private token provider may
separately execute its native core component on a parent HIT. The addon does
not inject or modify application source code.

## Verification

Run the same shared parity fixtures against both native generated adapters.
SHA checks are development/release checks only. They are not runtime or installer
requirements and never require another repository to exist on the server.

The explicit development command `tools/compare-policy.py --other CHECKOUT`
compares the policy, HTTP cases and runner byte-for-byte. Optional
`--left-report JSON --right-report JSON` also verifies that both native runs
used those exact sources and completed every shared case. It is never imported
or invoked by the installed plugin or installer.


## ESI transport revision 2 and negotiated delivery continuation

See `ESI-DELIVERY-DRAFT.md` for the implemented revision-2 cookie transport,
its VCL-owned private-backend version header and required signed capability
observation. Cookie names on this carrier describe possible renderer inputs,
not cookie classification. Public children remain cookie-free; private children
still PASS. The opt-in composition marker requests an origin-approved parent
independently of whether any particular WooCommerce cookie is present.

The same document defines the `wordpress-nonce-adaptive` /
`esi_identity=wordpress` routing contract and backend-owned
`X-UltraCache-ESI-Adaptive-Nonce-Version: 1`. The existing signed private probe
can observe this capability separately from transport revision 2. Public
actions on the legacy carrier use a private PASS child with a WordPress login/Woo session
candidate; explicitly private actions always PASS. Ordinary public children
remain cookie-free. The origin counts adaptive occurrences in the existing
parent privateCount before header delivery, including anonymous source parents.
No parallel counter or visitor identity enters shared parent metadata.

Pre-header cookie delivery uses the released UltraCache-only owned continuation:
`X-UltraCache-Delivery-Prepare` binds a signed private-renderer manifest; an
owned prepare PASS uses the unchanged original URI/query and carries the
decoded-once signed token in backend-only `X-UltraCache-Delivery-Manifest`,
along with the existing per-site Authorization proof. The metadata pointer is
never an application request target. It captures the actual provider body/Set-Cookie before a
pre-header restart, then replays its private fragment results without executing
the provider twice. The complete original Cookie reaches this authenticated
prepare; the older unprepared private carrier still forwards only its existing
WP/Woo/history subset. New personal integrations must use prepared/cold-inline
delivery or an honest application-private fallback when that capability is absent.
Bound publication/request-owned snapshot recovery does not rerun providers or
refresh parent TTL; invalid/unrecoverable continuations fail503. An exclusive
negotiated privateDocument outcome preserves actual status/body/fresh headers.

### Debug-only prepared fallback diagnostic

The application may emit the existing response header
`X-UltraCache-ESI-Error-Contained: 1` on a successful authenticated prepare
response when at least one renderer used a contained fallback, **only while the
existing WordPress Debug control is enabled**. This is an aggregate diagnostic;
it does not change the schema1 envelope, rendering, cacheability or acceptance.
The marker is optional and its absence adds no new logging.

Native accepts exactly one marker with value `1` from an owned protocol capture
and keeps only a boolean in that request's continuation. Client/request copies
are removed before the origin. The captured response marker is consumed and
does not reach the shared parent or visitor response. Only after the complete
body, envelope and owner binding validate and the continuation reaches D_RETURN
or D_DOCUMENT, native emits one transaction-bound VCL_Log message:
`UltraCache prepare degraded: contained renderer fallback`.
It includes no cookie, token, URL or renderer output. A valid public-selection
protocol envelope may carry the same optional marker; a raw/nonprotocol response
cannot use it to claim a prepared fallback.

Absent, zero, malformed or duplicate markers add no diagnostic and do not alter
validation. An HTTP409/500, malformed envelope or incorrect owner binding still
fails through the existing prepare rejection, without a degraded-success log.
An application status inside a valid privateDocument retains its existing
semantics. A later ordinary UltraCache child HTTP failure retains its actual
status and returns a fixed visible error component; it does not become an empty
HTTP200. Its raw backend error page and cookies are not embedded. Load
measurements can correlate the existing VSL event with the request to
distinguish degraded delivery from a parent HTTP200/HIT; no late browser header,
new control, background automation or new envelope field is introduced.

Positive private-fragment TTL is implemented with authenticated application
claims and native scoped objects. The existing signed private probe and live
owned prepare declare Private-Cache-Version1; UC-PRIVATE-GET reads a scoped native
object before the application decides whether a renderer must run. Identity,
mutable-state/context generation and permissible TTL remain application-owned;
native storage partitions by site/host/exact signed URI/opaque key and retains
no stale grace/keep. TTL0 stays request-local. Issuers, mutators, errors and
unproven state cannot acquire an application claim merely from cookie presence.
See `PRIVATE-TTL-DRAFT.md` for the wire and `ESI-VALIDATION.md` for the exact
released native/application qualification and its boundaries. Basic enters
neither ESI nor these continuation/private-document/private-TTL paths.
No new panel controls, reverse policy bridge, provider-specific issuer or live
configuration is introduced.

### Optional registered fragment-only delivery

The separately negotiated [fragment delivery v1](FRAGMENT-DELIVERY.md) operation
uses the same individual native objects as ESI. A qualified per-descriptor native
admission reuses a complete selected set without application work; a real MISS
uses one request-owned authority operation for only the selected rows. Its
schema2 decoder does not relax the
existing parent schema1 contract. Public descriptors retain their canonical GET
cache. Fragment storage, transport choice and cookie delivery are independent;
the old unnegotiated behavior is preserved. Matching WordPress/frontend acceptance
is required separately from native mock transport tests.

### Registered cold public selection

The optional [public fragment seed v1](PUBLIC-FRAGMENT-SEED.md) extension reuses
qualified public output from the cold guest bootstrap and batches missing public
children of a hot guest parent. It fills ordinary public GET objects, with
request-owned TTL0 replay and invalidation-fenced native admission. Existing
private/adaptive operations and unnegotiated applications keep their contracts.

Public `guestComposition` includes may carry the compatible application's
`ultracache_part_measure` comparison selector after the ESI descriptor and
optional `esi_scope=public`. Native requires one canonical selector, at most
8192 bytes, with the same opaque value as the caller-bound original URL. A
comparison parent requires that context on every declared public child; an
ordinary parent cannot introduce it. Unknown child arguments, duplicate selectors
and private scope/identity remain invalid. Attribute escaping is decoded only
for exact retained-body coverage; signed URL bytes remain in include, plan,
rendered-row and cache identities. The PHP owner verifies the signature, active
claim and expiration; native structural acceptance is not claim authorization.
See [native comparison context validation](../docs/signed-comparison-context.md).

Registered non-resolver applications prepare only an eligible actual MISS. Plain
warm HITs retain zero backend work; parents with private slots retain one bound
prepare per visit. See `COLD-PUBLIC-SELECTION.md` for lookup keys, scope and
qualification boundaries. This does not add ESI to Basic or a generic issuer.

### Combined actual-owner selection

An application may register `personalSelectionVersion: 1` with
`X-UltraCache-Public-Selection-Personal-Version: 1`; the native capabilities
reply advertises `X-UltraCache-VCL-Personal-Selection-Version: 1`. An eligible
projected PERSONAL prepare then sends the actual effective visitor Cookie with
`X-UltraCache-Delivery-Personal-Version: 1` (compact feature bit 20). Existing
bit positions and unnegotiated guest/inline operations remain unchanged.

The acknowledged JSON operation contains `personalSelection` with mandatory
`selectedPublic` and at most one optional `guestPublic` or `guestComposition`;
`privateDocument` is an exclusive alternative. The owner result independently
binds to the freshly captured public source. Optional guest admission requires
the existing input recipe to match absence for both original and effective
Cookie inputs and authentic issuer-cookie work. Relevant or ambiguous emitted
cookie names decline only the optional guest. The same captured owner result
and all chronological Set-Cookie fields are retained, without another render.
Guest freshness cannot exceed either owner-result or source freshness.
Genuine undeclared application responses retain their original private streaming
path; malformed declared protocol responses remain errors.

Content-only public invalidation discards old bodies, claims and private reuse
state while retaining valid request-local resolver hints. Declaration, registry
or private-authority changes require resolution again. A new source independently
confirms its expected inputs before admission. Original lookup identity and
finite retry history are preserved, and final cookie handoff follows the final
current-source fence. Basic remains independent of this application protocol.

### Original-Cookie inline selection

The additive `X-UltraCache-Public-Selection-Inline-Cookie-Version: 1`
registration and matching `X-UltraCache-VCL-Public-Selection-Inline-Cookie-Version: 1`
acknowledgement permit operation `X-UltraCache-Delivery-Inline-Selection-Version: 2`
for the existing eligible Shared/Variant projected candidate. It preserves the
original Cookie and uses the actual-owner `personalSelection` grammar above.
The mandatory actual result survives an absent or unequal optional guest proof
with zero shared freshness; it is not replayed through another application render.
Declaration identity, projection, provider and issuer-input checks remain
authoritative. Version 1 keeps its absent-Cookie contract. See
`../docs/inline-selection.md` and `PUBLIC-FRAGMENT-SEED.md` for rendering versus
retention OFF and mixed-parent handling.

### Observed issuer delivery without private fragments

The separate Cookie-Delivery version1 contract permits a signed observed-issuer
publication to prepare actual owner cookies with zero private fragments. See
`COOKIE-ONLY-DELIVERY.md` for strict boolean/header binding, cost, privacy and
capability requirements. Unmarked plain HITs retain zero backend work.
