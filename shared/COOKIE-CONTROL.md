# Scoped WordPress control protocol 1

This defines the common native-panel/WordPress interface. A build must advertise
`capabilities.scopedCookiePolicies: true` only when its actual PHP, drop-in and
configured static consumers execute the choices. A table, stored option or proxy
hash alone does not provide that capability. Basic remains independent of it.

## Explicit connection and authentication

The account owner explicitly configures this website's endpoint:
`POST /wp-json/ultracache/v1/cookie-policy-control`. Native inventory authorizes
the primary hostname or owned alias; the URL's hostname is the signed host.
Credentials in URLs, other hosts, arbitrary paths, queries and redirects are
refused. Existing HTTP-only sites and valid explicit ports remain supported.
HTTPS uses normal certificate verification. The key is the already configured
per-site Varnish token, never a global administrator credential.

Compact UTF-8 JSON request:

```json
{
  "protocol": 1,
  "operation": "status|prepare|commit|rollback",
  "host": "example.test",
  "requestId": "32 lowercase hexadecimal characters",
  "expires": 1794910000,
  "baseDigest": "previous active digest, or empty for initial status",
  "policy": {
    "schemaVersion": 1,
    "central": {"schemaVersion": 1, "rules": []},
    "site": {"schemaVersion": 1, "rules": []}
  }
}
```

`X-UltraCache-Cookie-Control-Signature` is `v1=` followed by HMAC-SHA256 of
these newline-separated fields (no trailing newline):

```text
ultracache-cookie-control-v1
POST
/wp-json/ultracache/v1/cookie-policy-control
<host>
<requestId>
<expires>
<lowercase SHA256 of exact request body bytes>
```

The short MAC validity protects request authentication/replay. It never expires
a running operation or cancels a staged transaction. Each control request gets
a fresh expiry/MAC; the transaction request ID remains stable across retries.
No visitor cookie values, issuance permission or public-cache approval comes
from this transport. Public browser headers cannot impersonate it.

## Materialized defaults without a wire-schema change

The current `2026.11.30.1` UltraCache mode is `shared-public-html`. All unmatched
request and response cookie names use Shared, whether recognized or not. Its
bundled executable projection has only the three Private authentication/password
prefixes `wordpress_logged_in_`, `wordpress_sec_` and `wp-postpass_`. Explicit
central/site rules remain authoritative. Neutral Shared defaults are omitted
from new UltraCache targets; Basic's paired actions and projection stay unchanged.
Application private/no-store, authentication and route protections remain.

Before a new-mode apply to a configured signed UltraCache target, authenticate
the existing status response and require
`capabilities.cookieDefaultsMode: "shared-public-html"` alongside
`scopedCookiePolicies: true`. Do not add a mandatory WordPress connection to
unconnected native profiles. Basic targets, clear/disconnect and old journal
recovery do not acquire this new-mode requirement.

### Paired upgrade of active sites

Use the currently installed adapter to bypass the affected sites before changing
either component. Upgrade the supporting plugin and native adapter together,
complete native policy activation through that panel's installer/apply path,
then enable the sites again and perform the normal plugin capability and
Clear/Warm checks. Keep sites already bypassed in that state unless explicitly
enabled by the operator.

A new Shared/empty WordPress public projection with an older native Variant
classifier can fail `delivery_public_projection_candidate` validation. This can
surface as HTTP 503 with a generic envelope diagnostic after a valid resolver
response. The remedy is the matching activated native policy, not merely newer
source files. The new-mode capability gate protects configured forward applies;
it does not make an actively mixed old/new pair compatible during deployment.

### Historical bundle context

The `2026.11.20.2` bundle changes only `woocommerce_recently_viewed` from
Private to Shared. This shares the public parent; it does not generate a history
cookie, supply a private widget or grant consent. WordPress owns actual history
tracking, personal fragments and an ordinary-private fallback when ESI cannot
isolate that content. Basic stays best effort without WordPress integrations.
Explicit installed central/site Shared/Variant/Private choices retain precedence;
there is no forced migration of a saved choice or expansion of the legacy carrier.
The new default must be accepted from clean shipped rules, not a fixture override.

Bundle `2026.11.20.9` makes this history default profile-specific: Basic Private,
UltraCache Shared. A real WooCommerce widget without the WP integration can put
personal history in the full HTML. Requests with that cookie therefore go to
the application in Basic; UC keeps its integrated shared-parent/private-widget
behavior. Saved choices still override each column, and reset restores the
selected profile's default. No hidden bypass rule or new transport is involved.

The `2026.11.20.5` native storage and common default bundle use schema 2.
Every rule has one match/description and two equal fields:
`actions: {basic: "private", ultracache: "shared"}`. Every bundled field is
concrete. In that `.5` bundle the two commenter prefixes default to Private in
Basic and Shared in UltraCache; all other paired decisions are identical. There is no exception list
or conditional cookie veto. The application integration supplies personal comments
for UltraCache; Basic does not acquire ESI.

The `.9` profile differences also include the YITH wishlist exact/prefix
(`.8`) and the Recently Viewed exact choice: Basic Private, UC Shared. Currency
and country variants remain separate public representations in both profiles.

Bundle `2026.11.20.10` also made the three WooCommerce cart/session choices Basic
Private: exact `woocommerce_items_in_cart`, exact `woocommerce_cart_hash`,
prefix `wp_woocommerce_session_`. UC/WP stays Shared with its application-owned
private mini-cart. This follows a real native Woo cart counterexample without UC,
not a hidden cookie veto. Manual choices and independent reset remain unchanged.

### Current projection and signed transport

The panel edits both columns independently. Central and website choices use the
same pair. A null manual field means that column has no local override; Reset
removes it. It is not a fourth executable action. Both null fields remove a local
row. A legacy schema-1 choice is read as the same explicit action in both columns;
reading/updating defaults never rewrites the stored choices. Each column resolves
site > central > bundled, with exact/longest-prefix priority inside each scope.

For connected apply, native adapters call
`materialized_snapshot(central,site,profile)` after selecting the domain profile.
The signed protocol remains schema 1: `central` contains only that profile's
executable bundled defaults underneath admin choices, and `site` only its concrete
site choices. New UltraCache materialization includes three bundled Private
rules plus explicit choices; it does not resend neutral Shared rows as generated
central overrides. Basic retains its previous materialization. No dual metadata
crosses the existing signed control wire. The
application executes exactly this frozen managed snapshot. Standalone WordPress
builds its concrete schema-1 defaults from the UltraCache column of the common
schema-2 JSON. The signed schema and digest algorithm are unchanged; the new
mode capability is checked through the existing authenticated status response.
There is no frontend JSON lookup or reverse synchronization protocol.

IDs/descriptions are metadata. Request and response compilers, UI inherited/reset
metadata, native execution digests and targeted invalidation all select the same
column. Changing Basic alone does not alter UltraCache's execution/digest, or vice
versa. Existing journal snapshots and empty disconnect/rollback remain schema 1.
A committed application snapshot remains frozen for signed digest/recovery.
WordPress's upgrade may retire exactly identified historical generated CENTRAL
rows through its existing policy transaction, worker lock and invalidation
publication. Edited/custom central rows and all site rows are retained. The
native panel retains raw explicit choices and publishes a new forward target;
it never silently strips rows from an old signed request or journal on read.
Interrupted WordPress publication resumes its pending invalidation before the
migration is marked complete. No recurring purge-on-read is introduced.

`automatic` remains accepted for old snapshots/recovery. New native targets
materialize it to an identical/covering bundled match or the selected profile's
fallback (Basic Variant, UltraCache Shared), never the first
child of a prefix. New editors offer Shared/Variant/Private only. Unicode match
lengths sort by UTF-8 bytes in all consumers. Literal names must be nonempty,
trimmed and exclude controls/DEL, ; = double quotes and braces; every consumer
escapes literals for its own language (including Apache argument whitespace).

`snapshot()` with no choices still means an actual empty clear/disconnect;
never inject bundled rules into that recovery operation. A genuinely empty signed clear releases managed runtime ownership while
retaining the empty policy and transaction request identity. Standalone bundled
rules resume; the informational runtime digest is separate from the signed
empty activeDigest. Rollback restores the previous ownership and frozen policy.

## Digests and authenticated replies

The effective digest is SHA256 of canonical JSON with sorted keys, compact
separators and ASCII escaping: `{host, rules}`. Rules are the ordered result of
the common resolver, projected to `scope`, `match`, `action`. IDs/descriptions
are metadata and do not change this digest. Site precedes central; exact then
longest prefix applies within a scope. Core application privacy still wins.

A reply identifies `ok`, integer `protocol`, `operation`, `requestId`, `host`,
and the actual `activeDigest`; prepare/commit also identify `targetDigest`.
Errors identify their concrete stage without echoing tokens or private values.
Status capabilities describe actual available consumers. The Shared public HTML
mode is acknowledged only by a supporting plugin; provider recognition or a
browser-supplied header cannot grant this capability.
An authenticated error may include a literal `code` (lowercase letters, digits,
underscores or hyphens, starting with a letter). The native error retains that
specific cause with the stage and HTTP status; it does not echo free-form origin
messages or malformed codes that could contain visitor values or credentials.

The exact response JSON bytes have two authentication headers:

- `X-UltraCache-Cookie-Control-Body-SHA256`: lowercase body SHA256.
- `X-UltraCache-Cookie-Control-Signature`: `v1=` plus HMAC-SHA256 of the following.

```text
ultracache-cookie-control-v1
response
<HTTP status number>
<requestId>
<lowercase response body SHA256>
```

The native client authenticates the declared digest before reading any body,
streams authenticated bytes to a private temporary file, checks the actual
digest, then decodes JSON. An unsigned origin cannot make the root worker buffer
an arbitrary body. There is no new arbitrary output-size or work-duration cap.

## Native transaction and recovery

Status is read-only preflight. Persist the operation identity, base/target digest
and desired snapshot in the existing private native journal before prepare.
Prepare validates/stages, native VCL compiles, the application commits through
its existing settings transaction, native VCL activates, and the affected site
cache is invalidated after both sides apply. Native settings are then committed.
No unrelated purge, media cleanup, hidden warm or website scan is introduced.

Record the optional new-mode requirement only on newly planned UltraCache apply
operations to configured signed targets. Verify it before prepare/commit.
Persisted legacy operations without that marker keep their original snapshots,
digests and rollback meaning; do not infer a new requirement while recovering
them. The capability check does not rewrite the signed body or digest algorithm.

Ordinary inventory reads do not contact WordPress. Explicit cookie Save resyncs
the selected connected site(s), even if the local files look unchanged; archive
restore does the same. Actual signed base/target differences identify app drift
without purging pages for description changes.

Changing endpoints clears the old managed snapshot then applies the new one.
These URLs may reach the same WordPress. Defer preparing the new application
operation until the clear has committed; refresh status/base digest then stage
the new policy. Recovery skips deferred operations that never mutated anything.
Rollback executes in reverse order and covers a lost commit response, not just
operations whose response the native worker received.

Rollback success includes the actual active digest and `rollbackState`:

- `restored`: the previous policy and required local invalidation really finished;
  the active digest must equal the recorded base.
- `not-applied`: this transaction never applied; its stage was canceled without
  overwriting a policy that another writer may have changed.
- `superseded`: a newer writer owns the active state and is preserved.

Only the latter two allow a digest different from the base. Record that actual
disposition. The original job still fails for its original cause; preserving a
newer policy is not a claim that the old application policy was restored. A real
failed rollback/local purge retains the durable identity for retry. Cancellation
before prepare and replay of a closed abort must not resurrect old transactions.

Disabling the explicit connection clears the managed app snapshot before saving
the disconnection. A failure retains the previous native choices with its actual
cause. Removing Varnish itself does not depend on a reachable WordPress site:
the app retains its last valid policy and works independently; its authenticated
admin reset can clear a managed snapshot. A retained native panel may support an
app-only settings transaction while the Varnish service is removed.
