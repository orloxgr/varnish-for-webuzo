# One-execution cold UltraCache selection

A compatible UltraCache application can return a verified public source and its
complete guest document from the same original page execution. This removes two
application bootstraps from an eligible cold selection. A subsequent fresh native
guest HIT still needs no application execution.

This applies to the UltraCache profile after authenticated capability
registration. Version 1 accepts an ordinary original request with no Cookie or
Authorization header. The additive version below supports eligible cookie-bearing
requests without removing their cookies. Basic keeps its existing HTTP caching
behavior without ESI or an application dependency.

## Negotiation and outcomes

The application registers `X-UltraCache-Public-Selection-Inline-Version: 1` with
its existing public-source, projection and guest capabilities. The scoped native
reply advertises `X-UltraCache-VCL-Public-Selection-Inline-Version: 1`. An eligible
resolver request and its inline response use the literal
`X-UltraCache-Delivery-Inline-Selection-Version: 1`; compact backend feature bits
are unchanged.

The response retains the existing request ID, original URL and delivery JSON
binding. Its `inlineSelection` contains exactly one of these alternatives:

- `sourcePublic` and `guestPublic`: a pure public source and its complete guest
  publication. Native validation binds source bytes and generation, manifest,
  resolved public tuple, policy, scope, registry epoch and guest input evidence.
  Their common remaining lifetime bounds admission.
- `sourcePublic` and `guestComposition`, with the separately negotiated public
  ESI capability: a verified guest skeleton retaining declared public includes.
  Children use their own native lifetimes; see [public fragment contract](../shared/PUBLIC-FRAGMENT-SEED.md).
- `selectedPublic`: a parent with its rendered private parts and exactly zero
  remaining freshness. Native delivery composes it for this request with explicit
  private/no-store handling. It creates no durable guest input evidence and cannot
  be promoted by aggressive caching.
- `privateDocument`: the actual original request's complete private document,
  returned without another application request or shared-cache admission.

The original application's Set-Cookie fields remain owned by that request, in
their original order. They are never stored in the public snapshot or replayed to
another visitor. Public-source and guest response flags from the legacy protocol
are not used to interpret the new inline outcome.

If the application's resolved public tuple changes during the original route
lifecycle, it returns the existing `resolvedPublic` response. Native selection
continues through the existing pure-source and personal phases. Applications that
do not negotiate inline support retain the previous protocol. Warm and reselection
operations keep their existing owners.

## Original-Cookie inline selection

A compatible application additionally registers
`X-UltraCache-Public-Selection-Inline-Cookie-Version: 1` alongside the existing
inline, public-source, projection and guest declarations. Only the authenticated
accepted declaration receives
`X-UltraCache-VCL-Public-Selection-Inline-Cookie-Version: 1`.

An eligible existing Shared/Variant projected candidate can then use
`X-UltraCache-Delivery-Inline-Selection-Version: 2`. The original Cookie header
reaches the original application route unchanged. Authorization requests remain
outside this shortcut. Version 1 and applications without this declaration retain
their earlier behavior.

Version 2 returns the existing actual-owner `personalSelection` envelope: a
mandatory `selectedPublic`, with an optional guest result, or the exclusive
`privateDocument` alternative. The optional guest must match the captured public
projection, provider input recipe and actual issuer work. It cannot replace a
different visitor result. If guest proof is absent or unequal, the selected owner
result completes with zero shared freshness and no extra render. Chronological
issuer cookies remain attached only to their original visitor.

## First response while application optimization is preparing

The existing `privateDocument` outcome also supports a collector that has already
rendered the complete original visitor document. The application can keep those
natural bytes in request-local memory, store its separate isolated source through
its ordinary collector, and return the natural document to that visitor. Version
1 uses `inlineSelection.privateDocument`; the original-Cookie version uses
`personalSelection.privateDocument`. Neither needs an additional native feature
declaration or a different document schema.

The document object has exactly `status`, `contentType` and `bodyBase64`. Its outer
request ID and original URL retain their ordinary ownership checks. Preparing
state belongs in application metadata or an ordinary response header, not an
extra field in this strict wire object. A private document cannot be combined
with a public selection in the same response.

Native delivery returns this body directly with private/no-store handling and
the original owner's fresh headers and cookies. It does not interpret ESI tags
inside that body or fetch missing parts. The producer must supply complete
visitor HTML; unresolved includes and empty fragment fallbacks cannot stand in
for output that was already rendered. A refused application publication must
also retain a complete visitor response without promoting it into shared cache.

A first-response `PASS` is therefore expected for this outcome. It says nothing
about whether the application's separate collector publication will later become
a reusable public source. That requires its own completed publication and normal
admission checks. The native body handoff alone proves neither successful
optimization nor a subsequent shared HIT.

## Fragment retention OFF

Turning fragment retention OFF disables stored child-body reuse. It does not
require another application execution for bytes already rendered by the current
owner. A positively verified pure public skeleton may retain its independent
HTML lifetime and prepare all its children in one signed batch per visit. The
children remain request-local and no-store. A parent containing expanded private
or nonce output has no such permission, including after an ON-to-OFF transition.
See the [public seed contract](../shared/PUBLIC-FRAGMENT-SEED.md).
