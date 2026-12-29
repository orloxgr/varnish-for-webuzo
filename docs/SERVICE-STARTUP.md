# Service startup and origin containment

The service cold-builds its module for the installed Varnish SDK before starting.
The native translation unit explicitly includes `vtim.h`, and the build receipt
includes that installed header. A qualification build uses a separate output
directory and `force=True`; an installed library or receipt cannot replace it.
Startup preparation verifies dependencies but does not run APT during boot.

Preparation runs as an `ExecCondition`. A compiler/preparation error records
root-private diagnostics and exits 1: the service remains inactive, with no
automatic rebuild retry. A skipped start is not readiness, even when
`systemctl start` itself exits successfully. Daemon failures have an explicit
rate budget of three starts per 300 seconds, with ten seconds between retries.
This limits restart frequency, not visitor traffic or application execution.

`ExecStartPost` verifies the actual live manager identity, native child state and
HTTP response from the owned Unix socket. It uses the policy's existing
unauthenticated PURGE refusal; no credential, invalidation or origin request is
needed. A dead manager is terminal even while systemd still says `start-post`.

There is deliberately no new elapsed compiler/readiness deadline. The one-second
socket timeout is an individual liveness observation. A process that hangs
without an observable exit remains a separate hardening gap; do not describe
this release as having a bounded total startup duration.

## Explicit per-site admission

The root configuration can set `origin_concurrency` to a positive integer and
optionally `origin_cart_concurrency` to a smaller positive integer. `null` leaves
that guard disabled; no capacity is inferred from CPU count or assigned silently.
Choose the aggregate capacity against the site's actual application pool.

The guard runs only at the authenticated Nginx origin hop. All aliases share a
canonical site key. Cache HITs and native static files do not consume its slots.
MISS/PASS and private ESI origin work do. Saturated work receives HTTP 503 before
occupying an application connection; admitted requests finish normally. A cart
sub-budget handles standard GET `add-to-cart` and `remove_item` argument names,
leaving aggregate capacity available for other uncached work. It is not a full
CMS query decoder: encoded names or other expensive routes can miss that
sub-classification. The aggregate guard still applies.

Allowed outage GET/HEAD fallback uses the same authenticated origin hop. Writes
are never replayed. Application HTTP errors are passed through, rather than
being intercepted into a second origin attempt. No private response becomes
cacheable because of admission control.

## Handover from an incident guard

Do not run an ordinary update/reconcile over a manually installed incident guard
until its selected site's capacity is retained in persisted settings. Use the
candidate's explicit `tools/adopt-origin-admission.py` maintenance command before
the first coordinated new render. It previews both generated guards and the
fallback path without writing live configuration. For example:

```sh
clear
clear
python3 tools/adopt-origin-admission.py --site-id SITE_ID \
  --origin-concurrency 16 --cart-concurrency 4
```

Review the before/after capacities and plan fingerprint. Apply with the exact
preview settings SHA256 using `--expect-sha256 HASH --apply`. The command takes
the normal root operation lock, refuses changed settings and writes a verified
root-private backup. It changes only the two selected settings; it does not
reload Nginx, restart Varnish, change routes or remove an incident include.

During this short coordinated handover, do not reconcile using the older addon,
which does not understand these new fields. Activate the qualified candidate,
verify the active generated guards and healthy site responses, then explicitly
retire the incident include. Keep its backup until the new configuration is
verified. Rollback must restore the prior guarded routing/settings together,
not an unguarded default. There is no automatic migration or incident-specific
customer rule in the addon.

## Qualification gate

Use a coordinated disposable Linux stage with the deployment SDK installed.
Run the opt-in `test_startup_runtime.py` and `test_startup_systemd.py` suites,
plus `test_startup.py`, `test_origin_admission.py` and `test_admission_handover.py`.
Skipping native tests is not qualification. Tests use independent loopback
ports, sockets, processes, module output and a uniquely named temporary unit.

The native suite covers cold compilation, complete generated VCL, socket HTTP,
aggregate/alias admission across Nginx workers, another site, HIT/static,
uncached fairness under cart load, guarded outage reads and refused write
replay. The systemd suite injects a real compiler error, verifies zero restarts,
then checks good startup and the restart budget for invalid VCL. Qualification
records must include the exact frozen source/package, SDK/module identities,
negative and positive results, installed-output hashes and cleanup proof.
The privacy CI alone is not a native startup/release gate.
