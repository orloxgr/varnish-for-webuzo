# Cookie policy integration

## Existing execution path

| Responsibility | Webuzo execution point |
| --- | --- |
| Request privacy and cookie roles | `shared/cache-policy.vcl`, called by `src/policy.py` through `scp_recv` |
| Response admission and Set-Cookie | `scp_backend_response`, preserving origin private/no-store decisions |
| URL and representation keys | `scp_key`, called from native `vcl_hash` |
| Private fragments and nonces | UltraCache shared ESI subroutines; Basic remains independent |
| Cookie creation and consent | Owned by the origin application/provider; the common table controls cache variation |
| Concrete bundled defaults | `shared/cookie_defaults.py`, `shared/cookie-assessments.json` and generated `shared/cookie-defaults.json` |
| Core login/cart roles | `shared/cookie-policies.json`, validated by `shared/cookie_catalogue.py` |
| Recognition metadata | Versioned bundled recognition data, shipped with reviewed executable defaults |
| Native site ownership | `src/native.py::collect`, Webuzo users/domains inventory and Unix identity |
| Settings and rollback | `src/engine.py`, root-private settings and transaction journal |
| Deployment | `src/service.py`, complete candidate VCL, native load/use, retained active startup VCL |

Recognition categories alone do not grant a cache rule or a cookie issuer.
Basic retains its concrete bundled Shared, Variant and Private choices.
UltraCache uses Shared as the fallback for every unmatched cookie, including
unknown names. Its only executable bundled rules are the Private prefixes
`wordpress_logged_in_`, `wordpress_sec_` and `wp-postpass_`. Explicit central
and site choices override these defaults within the existing application
privacy checks. Recognition supplies descriptions, not inferred executable
UltraCache variants. Data and defaults ship together in plugin updates.
Existing central and site choices are retained. There is no independent database
download action or updater service in the current addon.

## Native account boundary

The administrator opens the existing Varnish panel. Hosting account users open
**Security → Cookie cache policies**. The native Webuzo session supplies actor
and administrator status; neither field is accepted from an HTTP payload.
The trusted panel-owned IPC remains the only root-worker entry point.

Account requests are restricted to cookie-policy read/save operations. The
backend checks current native site ownership for every requested site. Global
policy and service controls remain administrator operations. Account responses
contain only the account's own sites and its effective policy view, without
credentials, server paths or other accounts' settings.

## Publication model

Shared VCL source modules are composed into one complete candidate by the
Webuzo renderer. This retains the existing single-file native load/use,
startup, rollback and generation cleanup model. No runtime include path or
external metadata lookup is introduced. A source-module change is included in
the complete rendered text before native compilation.

Cookie-policy saves use the existing native transaction and compile the actual
candidate before activation. They preserve site routing/profile, browser cache,
service preferences and bundled data. Cache invalidation is scoped to enabled
sites whose effective executable policy changes.

The sheet displays cookie name, description, independent Basic and UltraCache
Shared/Variant/Private action columns and the source of each choice.
Each profile has its own filter, overrides and inherited/reset behavior.
Internal row identifiers stay in saved snapshots;
they are not a visible column. **Why / precedence** opens a full-width explanation
with the selected action, applied behavior, provider evidence and any overriding
login, session or cart protection. Unsaved edits are labelled until applied.
Reset removes the choice from the current scope and restores its inherited rule.
CSV exports Cookie, Description, Basic and UltraCache columns, which can be pasted back
without exposing internal IDs. Pasting an existing literal match updates its
existing local choice rather than creating conflicting duplicate rules.
A recognition-only row has a **Use this proposal** button to add its choice to
the draft. Recognition descriptions do not independently select cache behavior.

The bundled rule body is emitted once per native VCL, including when sites have
different overrides. Each site's explicit rules consume their matched cookies
before invoking the shared defaults. Identical local snapshots also share one
dispatch body. Host and cache identities remain separate.

## Optional WordPress connection

Each site can explicitly connect its UltraCache cookie-policy endpoint. The
native domain inventory restricts the URL to the site's canonical hostname or
aliases and the fixed `/wp-json/ultracache/v1/cookie-policy-control` path. The
existing site purge token authenticates both request and response. Normal
inventory reads do not contact WordPress; an explicit Save also checks for
application drift when the local snapshot is unchanged.

New UltraCache applies to a configured signed target require its authenticated
`cookieDefaultsMode: shared-public-html` capability. An older scoped-policy
capability alone is insufficient. Basic, disconnects and legacy journal
recovery keep their original protocol. This does not make the optional
policy-sync connection mandatory for native profile selection: Basic
needs no application companion, while the UltraCache profile requires its
compatible WordPress plugin and publication/delivery capabilities.

The application receives the profile's executable defaults plus central/site choices
in the existing signed snapshot schema. Disconnect still sends an empty snapshot
to restore the application baseline. A successful bundled-policy upgrade records
its version, resynchronizes connected targets and invalidates the affected site
caches through the existing transaction.

Old signed snapshots and journal digests are never reinterpreted on read.
The next successful forward transaction supplies the new materialized policy;
explicit native editor choices remain intact. Basic's execution fingerprint
does not change for this UltraCache-only default update.

If the native inventory removes a connection's hostname from the site, that
persisted connection is disabled without contacting its former endpoint. A new
explicit enabled connection is still validated against current site ownership.

The root-private transaction journal records request identity and digests before
remote preparation. The adapter prepares the application, compiles a complete
VCL candidate, commits the application, activates the candidate and invalidates
the affected site before saving its settings. A failed operation restores the
previous native policy and rolls back the same application transaction. A newer
application write is preserved and reported, rather than overwritten during
recovery. The private rollback record contains site IDs and digests, not tokens
or cookie values.

Disabling a connection clears its managed application snapshot before
disconnecting. Changing the endpoint first clears the old endpoint, then obtains
a fresh base digest and prepares the new one; both URLs may belong to the same
WordPress installation. If Varnish setup is disabled, the retained panel performs
the application transaction without starting Varnish or changing routing.

The shared `cache_contract` helper binds every explicitly connected policy,
including Shared-only and empty policies, to the expected application digest.
An origin `Vary: Cookie` marked as coming only
from that matching policy uses the explicit policy internally; unrelated
cookie values do not fragment it. Public responses include downstream `Vary: Cookie`
for private selectors even when the selected cookie is absent, so downstream
caches recheck the cookie before reusing public HTML. Requests with that private
cookie still pass to the application with private/no-store responses. Mixed,
unconnected or unknown origin policies retain their existing handling. A valid
different origin policy digest preserves literal Cookie Vary, so an older
Shared or tracking-ignore rule cannot merge newer application variants. These
responses remain cacheable with ordinary MISS/HIT behavior. Incoming
visitor-supplied contract headers are cleared before native scope is assigned.

## Native WordPress integration verification

The development integration was exercised through authenticated native Webuzo
admin and account-owner sessions, the plugin's registered WordPress control
endpoint, and Nginx → Varnish → Apache/PHP. The WordPress runtime advertised its
actual selected consumers; the fixture did not register a replacement endpoint
or override capabilities. Native LiteSpeed and Nginx HTML caching were not used.

- Central and site Saves produced matching native and signed application snapshots.
- EUR and USD HTML each gave MISS → HIT across different visitor and unrelated
  cookie values. Returning to EUR reused its existing object.
- A private-only selector retained public HIT and downstream `Vary: Cookie` when
  absent; its presence gave PASS with private/no-store delivery.
- The real owner CLI status/reset cleared managed application rules and invalidated
  an already warm native object. Explicit panel Save reapplied unchanged choices.
- A real filesystem permission failure during HTML retirement reported its
  authenticated error code, retained the recovery journal, and kept the previous
  runtime, settings and process. Restoring permissions and saving from a fresh
  native owner session completed the product's recovery and retired the old HTML.
- Native ZIP reinstallation while connected preserved settings, runtime, signed
  application state and the Varnish process. Disconnect cleared the application
  snapshot.

The connected functional and recovery runs passed 21 and 15 checkpoints. They
restored the original application root, settings and active/startup VCL, removed
their temporary database tables and left no pending transaction. No Varnish
restart was needed during these operations.

A further 16-checkpoint native-worker run discarded a real authenticated
WordPress commit reply and verified rollback of that same durable transaction.
It also sent SIGKILL immediately after the actual native `vcl.use` completed:
the application commit and activation intent remained journaled, the candidate
was observable through HTTP, and the previous saved settings remained intact.
A fresh account-owner panel Save recovered the previous VCL and signed
application policy without restarting Varnish. The original application and
all native state were restored afterward with no pending journal.

Tar-only development deployments must invalidate the affected PHP-FPM OPcache
entries: an overlay can change file contents while preserving an archive mtime.
The fixture invalidated its plugin and drop-in files through PHP-FPM before
testing the normal endpoint; it did not modify endpoint or capability behavior.

### Native panel response memory

The root worker serializes the policy table once. The PHP bridge validates its
small receipt and the private response file's identity, permissions and owner,
then sends that JSON document without expanding it into PHP arrays and encoding
it again. Session identity, CSRF, demo restrictions and owner scope are checked
before the worker request. This avoids exhausting the native panel's memory
budget while delivering a complete table; no PHP memory setting is changed.

A constrained native PHP regression retains 64 MiB of framework context and
delivers a 14,166,199-byte response under `memory_limit=128M`. The previous bridge
exhausted that limit at the final `json_encode`; the updated bridge delivered an
identical complete document at a peak of 111,714,304 bytes and removed its IPC
files. The fully loaded administrator panel on the disposable Webuzo lab also
returned valid HTTP 200 JSON containing all 2,300 unique rows, both independent
profile columns and the complete site selector (22,108,233 bytes), with the
native 128 MiB PHP configuration unchanged. These checks cover response delivery
and editor behavior, not application cacheability or Varnish warm-up results.
