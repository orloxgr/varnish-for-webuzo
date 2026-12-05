# Internal public source acquisition

Status: this document records the internal acquisition primitives and their
component qualification. The current policy-gated production source readback,
fresh-prepare integration and original COPY fallback are described in
[expanded COPY integration](expanded-copy-prototype.md). Acquisition alone adds
no public VCC entry, global capability, projected private metadata or JavaScript
projection. Existing legacy private reuse and Basic remain unchanged.

## Implemented source components

`delivery_public_inventory.c` owns one request-local node per actual public ESI
placement. Repeated URLs remain separate occurrences with a parent, ordinal,
native vector position and storage offset. Attaching a public source discovers
its own nested placements from its immutable native ESI vector. Private
boundaries require an explicitly authenticated opaque reference; URL patterns
and cookies cannot classify them. They have no source body or acquired subtree.
The original native verbatim/skip extents remain explicit, including omissions
without an include. Hidden fallback bytes such as `esi:remove` content must not
be passed to the application parser as browser-visible executable source.

Every attached public source owns an independent pin, exact stored body/vector
copies, generation, canonical representation, authority identity, encoding and
original freshness deadline. An unresolved, refused, expired or revoked node
cannot produce a completed context. Canonical occurrence numbering makes the
context independent of child acquisition completion order. Entry mode and the
explicit JavaScript policy participate in the domain-separated internal digest.
It is not a wire/MAC format agreed with the application.

`delivery_public_inventory_runtime.c` supplies the dormant selected-object
capture primitive to the existing TOP continuation. It reads the actual
selected object's native digest/Vary, obtains an independent reference through
the existing read-only native lookup and copies the finished object's bytes.
It refuses fetching objects, guest publications, personal/private objects,
issuer fields, expired selections and unavailable authority. Initial root
support is deliberately limited to committed native raw-source receipts;
public children use the existing approved public-fragment response contract.
Other legitimate raw-parent provenance is not yet integrated.

Revalidation uses the actual captured canonical digest and request-header
snapshot for native Vary/BAN lookup, not a reconstruction from the URL or the
private body-key namespace. The request snapshot is private to the pin and is
never serialized into the public inventory. Declaration/registry/public
revision and receipt checks remain separate. The TOP finalizer releases all
pins and snapshots. No original cache object, byte sequence or ESI vector is
modified and there is no fetch or additional application render.

## Internal canonical child dispatcher

The current hot entry in `vmod_delivery_deliver` calls
`delivery_reuse_capture_parent` and then `delivery_reuse_try_hit` before native
ESI child requests exist. The dormant `delivery_public_probe.c` component can
dispatch a separate read-only native child between those operations. It uses
the actual selected parent's ingress snapshot, native ESI depth and VCL, then
runs the real receive/hash/Vary path. Nested and repeated placements remain
separate. Literal include host/URL and actual selected host/URL are retained
separately, so legitimate receive rewrites are not treated as identical source
identities. The existing public-seed continuation's signed URL/count coverage
alone is not a replacement for this occurrence tree.

Canonical child selection must run through the real receive and hash path:
application/site selection, fragment routing, custom receive code, cookie
projection, normalized key, selection epoch, native site/aggressive dimensions
and native Vary. The existing private-object lookup digest cannot substitute
for this. Read-only outcomes distinguish a pinned fresh selection, missing or
busy work, receive policy refusal and unapproved source. A stale GRACE object
is rejected before native lookup can start a background origin fetch. Probes
never wait for busy objects or initiate an application render. A private
no-output transport keeps the selected source object intact. The worker's
interpreter, log, method state and current request are restored on completion.
Only the exact acquisition frame suppresses the adapter's final pESI activation;
the immutable TOP mode and ordinary ESI children are unchanged. Transport
cleanup closes delivery processors without cancelling the selected object.
The engine interpreter layout comes from a bundled upstream header with an
independent pinned Git-blob/hash receipt; unknown engine interfaces do not use
guessed layouts.

`delivery_public_manifest.c` obtains opaque private boundary references from
the existing authenticated selected-publication discovery owner. It does not
look up private bodies or metadata. Each reference binds the exact accepted
host, current longest application scope, declaration, registry epoch,
incarnation/revision, policies, selected publication/representation and recipe
descriptor. Literal descriptor matches on another host are refused; aliases
need explicit accepted ownership before they can qualify. Final context checks
the actual per-descriptor occurrence counts and revalidates every source and
boundary. Unknown placements remain unresolved, rather than receiving public
or private permission from a URL pattern.

## Internal once-only cold acquisition

`delivery_public_fetch.c` is a separate dormant operation for an actual selected
include. It uses the same TOP, real receive/hash/miss/pass/fetch and native
busy-object disembark/reembark lifecycle. It does not change read-only probe
misses into fetches. Admission to a new acquisition checks the authenticated
selected manifest, exact host and longest current application scope, and refuses
declared private boundaries. That authorizes the ordinary include request only;
it does not classify the response body as public.

The child transport snapshots its final response status and individual header
fields after VCL delivery handling, including occurrence-specific issuer fields.
It copies actual selected storage and native ESI metadata after fetch completion.
Each occurrence owns an immutable local result, including uncacheable/no-store
and empty responses. Repeated URLs are not collapsed. Once an occurrence was
attempted, another call returns the same result rather than another producer
invocation, even if public attachment failed. Failed or partial results are not
permission to retry the renderer.

Public attachment additionally requires the actual final native object's
existing approved public-fragment marker, absence of private/personal markers,
the exact selected object/restart binding and current declaration/manifest
authority. A later restart or synthetic response cannot inherit eligibility
from an earlier public response. Synthetic native objects need not contain
packed origin headers and are not treated as public publications. Unclassified
or private bytes stay solely in the same response's local result. Refused vector
attachment does not consume that original byte copy.

Acquired public source units have explicit request-local residency. Their
generation includes actual native VXID and a TOP/occurrence association; their
representation includes real digest/Vary and packed-header evidence. They retain
the original selected-root evidence deadline, not a positive or extended child
cache TTL. Their authority is rechecked against current scope/registry state;
the selected root and retained sources still require native-current lookup.
Returning an existing result is not a fresh readback/reuse grant. Whole-tree
context validation is required again before any future application readback.
The ordinary native fetch may independently retain an eligible child under its
existing HTTP rules. This component grants no additional retention or private
reuse permission and does not change fragment-cache settings.

## Remaining application and output lifecycle

The acquisition and manifest helpers have no production caller. They do not
delay or rekey legacy private reuse. A complete inventory must precede any
future projected-private lookup/commit, and its context must be checked there
again. Missing/busy children cannot be replaced with WordPress source-cache
bytes or a second render. The local acquired bytes still need integration into
original delivery, including when a response cannot be retained in public cache.

That requires response-local provenance and occurrence-aware ownership. A
URL-only retained fragment map cannot replay different uncached outputs or
issuer fields for repeated occurrences of one URL. Request-local delivery
permission must remain separate from any cross-request retention grant. A
future emitter must use a validated bound copy program on the composed logical
stream; it must not patch a cached object's old ESI offsets or publish private
expanded bytes. Parent header/cookie decisions and final negotiated encoding
must be settled before transmit; a body filter cannot discover issuer fields
after the HTTP transport has written headers. An internal
[negotiated COPY prototype](expanded-copy-prototype.md) supplies a separate output
component with identity and a request-owned native gzip stage. Application
readback, complete representation support and production
original-delivery integration remain unfinished.
Original-render execution facts must be bound to the actual source bytes;
another prepare-time application registry cannot fill gaps in cached sources.

None of that integration is enabled here. The future handoff, entry-mode
identity, immutable source readback and separate projected metadata namespace
still require joint application/adapter agreement. No existing useful legacy
record is rekeyed or vetoed by the dormant inventory.

## Coordinate and execution limits

The decoder follows the pinned engine's [ESI vector opcodes](https://github.com/varnish/varnish/blob/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/bin/vinyld/cache/cache_esi.h)
and [native delivery order](https://github.com/varnish/varnish/blob/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/bin/vinyld/cache/cache_esi_deliver.c).
Storage offsets are explicitly not proposed HTML projection spans: gzip vector
positions address compressed storage. The internal `delivery_public_view.c`
component now decodes identity/gzip bytes and maps actual native run boundaries
to decoded authored-byte coordinates. It validates complete gzip termination,
CRC/ISIZE and each native verbatim run's declared decoded length and CRC. It
keeps opaque native generation separate from decoded body/extent hashes and
ordered zero-width insertion events. No tags are parsed or reconstructed.
An application handoff still requires its own agreed ownership contract. An
inline script can cross a private nonce boundary; no assumption is made that a
JavaScript record or family fits in one source unit. Future logical composition
must map ordered, possibly multi-unit spans to those original bytes.
The engine excludes final deflate padding and CRC/ISIZE from its gzip vector.
Actual native `OA_GZIPBITS` start/last/stop evidence bounds that remaining tail;
the decoder retains it as a non-output storage extent. An arbitrary suffix or
an approximate byte allowance cannot close a source. Zero-length native
vector runs are rejected. Current authority lookup also rechecks the longest
application scope for the exact URL, including scopes registered after capture.

## Stored markup versus native insertion events

The reviewed pinned [identity ESI fetch filter](https://github.com/varnish/varnish/blob/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/bin/vinyld/cache/cache_esi_fetch.c#L268)
passes its storage buffer through while the parser records ESI metadata. In the
gzip path the parser sends both skipped and verbatim input bytes through the
compressor. A separate two-case native encoding cycle confirmed exact original
authored bytes in the selected identity object and after full decompression of
the selected `esi_gzip` object. The source contained adjacent repeated includes,
an omitted script inside `esi:remove`, and a private nonce include inside a
script. The delivered response omitted the hidden script and composed the nonce.

This does not make an include's original positive-length tag span available in
the vector. An include opcode carries ordered host/URL data, not a tag length.
The pinned [include emitter](https://github.com/varnish/varnish/blob/ffd36e9db9a1ec2bf6637deda180a87d40a13d0f/bin/vinyld/cache/cache_esi_parse.c#L476)
may defer and merge skipped runs. Original markup still existing is not proof
that a particular run belongs exclusively to a particular include. Preserve
ordered zero-width insertion events separately from actual native skip extents;
do not reconstruct tags from URLs or split merged spans by guesswork. Gzip
storage positions themselves must never be supplied as application coordinates.

The observed repeated includes in this encoding fixture had different storage
cursors. An initial assertion that they must share a cursor was incorrect and
the original failed run was retained. The corrected cycle establishes byte
retention, ordered events and omission behavior, not same-position occurrences
or a general authored-span mapping algorithm.

## Current validation

Two portable real-C cases cover repeated/nested occurrences with reversed
acquisition order, topology/generation/entry-mode identity, a private boundary
inside a script, incomplete/revoked/expired evidence, rejected reattachment,
truncated vectors, gzip coordinate separation and exactly-once pin cleanup.
Object handles, callbacks and vectors in these tests are synthetic. They do not
qualify native object lookup/Vary, the dormant native capture wrapper, a running
Varnish pipeline, WordPress, browser execution or private no-PHP reuse.

Subsequent disposable tests compiled the complete module against the actual
supported Varnish SDK. A fixture-only private entry exercised root acquisition
on a real retained raw object, its native three-occurrence vector and native
current lookup. Actual object retirement then refused the context while the
original response remained intact. A second pair covered a real native
gzip/ESI object with its actual gzip-bit attributes and an application scope
registered more specifically while the original pin was held.

Those entries and barrier instrumentation exist only in private source exports,
not production VCC or code. Boundary classification in those initial fixtures
was synthetic. Those checks alone did not qualify automatic public-child
dispatch, actual nested acquisition or the application handoff. Tests used the ordinary native jail;
owned managers and processes terminated and disposable files were exported then
removed. Installed services, panel and production configuration stayed unchanged.
An initial SDK signature failure and an initially uncompressed gzip fixture
were retained separately; neither is counted as a passing native case.

The decoded-view component subsequently passed two real native encoding cases:
its C-decoded body equaled the original bytes in both identity and gzip, and the
same three decoded event coordinates were recovered across the two different
storage representations. Separate cases changed a copy's gzip trailer CRC and
truncated a copy's trailer; both refused a view and left the selected original
response unchanged. Two portable real-C cases cover exact identity omission
hashes/events and standard gzip decoding with CRC/truncation rejection. The
complete uninstrumented module compiled against the supported SDK as well.
These establish internal decoded transport coordinates for the exercised native
filter chains, not application authorization, a plan/readback wire contract,
cold single-render delivery.

Subsequent private entries invoked the actual canonical dispatcher before the
legacy private lookup: nested/repeated hot selections used their actual native
Vary, legitimate receive URL rewrites retained their selected identity, and a
held busy source did not wait or start another origin request. A cold read-only
miss left the original native response to perform its normal required fetch
once. This is a refusal/unchanged-original check, not cold inventory completion.
Later cases used the real selected-manifest boundary owner: absent manifest
authority, stale GRACE selections, a foreign host with the same descriptor URL,
and an extra actual private occurrence each refused complete context. Correct
original delivery remained intact. Fixture producers were synthetic; these do
not establish WordPress/browser execution, a projected-private cache hit or
parallel-ESI acquisition. Failed fixture/build attempts were preserved apart
from corrected runs. No new VCC entry or capability was published.

Cold-acquisition-only native cases subsequently exercised a normal cold fetch
whose actual object was then a canonical HIT, and repeated uncached occurrences
of the same URL with distinct actual bodies and issuer fields. Further cases
covered an empty public 200 and a real busy-object suspension followed by native
reembark. A late deliver restart selected a final unclassified/private response;
its actual body/cookie remained local without public attachment. A separate
fixture corrupted only an acquired ESI-vector copy and verified that attachment
refusal retained the actual local bytes without another fetch. All use actual
native requests with synthetic producers. The private checkpoints deliberately
stop parent ESI output: these are source-acquisition checks, not proof of correct
composed document delivery, application readback, browser execution or pESI.
Failed controls were retained separately, including fixture diagnostics and
the native synthetic-header/filter-restart defects found before correction.
