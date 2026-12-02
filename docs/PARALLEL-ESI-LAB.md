# Parallel ESI lab handoff

Status on 2026-12-02: **Webuzo runtime scenarios are UNEXECUTED.**
Guest access has recovered; builds await the corrected shared optional module
and its new actual Hestia qualification.

This is an unreleased source implementation on `main`, retaining version
`0.13.40`. No Webuzo compatibility witness has been created or admitted. It is
not a completed Webuzo runtime qualification or authorization to deploy.

## Source implementation

The per-site **Enable parallel ESI** option defaults to off. The existing
authenticated capabilities owner reports installed, available, requested
(`enabled`), compatibility-verified and effective states separately. Ordinary
visitor responses strip this metadata. Basic retains serial behavior.

The optional builder consumes locally cached, hash-pinned upstream sources and
the matching installed engine SDK. It does not fetch dependencies, install an
engine or run hidden tests. Its build identity includes the builder and tool
inputs and is injected into the VMOD declaration before compilation. Private
receipts stay private; only the verified immutable library and its BSD license
are published into the addon's readable runtime directory.

The earlier pESI build failed a separate actual Hestia nested/gzip/error check:
serial delivery completed while parallel delivery ended with an incomplete
response. A reviewed two-file optional-module patch is now bound into new build
inputs and a new recipe. Source-only patch checks are separate from native
qualification; no corrected Webuzo module has been built or admitted.

Compatibility identifies the engine/SDK, exact modules, executable generator
closure and relevant ESI semantics. Domain/account/token/port identities,
inventory membership, requested switch bits and ordinary lifetimes are not
per-site qualification gates. The complete currently loaded VCL is observed
separately through the existing authenticated native control owner. An unchanged
qualified build does not require new tests merely because a worker restarts.

The existing apply transaction selects the candidate and preserves rollback to
the prior immutable module. The prestart hook can render committed optional
state back to serial operation when the optional module is unavailable. It uses
the existing operation lock nonblocking and leaves in-flight apply/resize
journals to their owner. Fetch-side ESI parsing, public batches, private owner
checks, cookie issuance and CAS/purge ownership retain their existing paths.

## What has been checked

Python and JavaScript syntax, repository privacy checks, configured Gitleaks
scanning and source review passed for the pending source. These are static
checks, not execution of the Webuzo manager, panel or prestart lifecycle.

The coordinator has separate Hestia native and WordPress integration evidence.
That evidence does not substitute for this adapter's own wrapper, permission,
capability and lifecycle checks or authorize a Webuzo witness for a different
configuration.

## Pending Webuzo execution

The next admitted cycle contains these two scenarios; neither ran:

1. Actual Webuzo wrapper and per-site off/on transitions, real authenticated
   capability roundtrips, independent public sibling overlap with ordered HTML,
   complete headers under the default header/workspace budget, ordinary response
   metadata stripping, and unchanged Basic/non-ESI behavior.
2. The owned lifecycle flow: stale compatibility, rejected-candidate rollback,
   optional module absence/removal and return to serial/no-Varnish operation.
   Prepared private-owner assertions belong to the restored qualified path in
   this flow, without expanding it into an unrelated test matrix.

Execution must include the actual unprivileged Webuzo cache manager and its
read access to the published library. Compatibility receipts must refer to the
exact executed source and module inputs; source or import success alone is not
a passing result. There are no permanent tests per site or worker restart.

## Access blocker and resumption

Initially, the disposable VM started and its fresh boot console reached login with the SSH
socket listening. The documented pinned SSH entry nevertheless ended in an OS
TCP connection timeout. The documented authenticated console fallback rejected
the stored credential. The cause inside the guest was not established; no
firewall or network diagnosis is inferred from historical saved rules.

No source was uploaded and no Webuzo build or runtime scenario ran during that
attempt. The VM was shut down cleanly and restored to its initial off state.
Later, the documented pinned guest entry succeeded after the current boot.
Read-only disk and installed tool/SDK inventories completed. The guest has free
space and inodes; the installed SDK matches the pinned revision. Missing build
tools were cached privately on the host without installing them in the guest.
The guest remains on in its current user-confirmed state. Snapshots, guest settings,
credentials, firewall/network policy and production were not changed to force
access or a passing result.

The attributable source export, hashes and access-blocker receipt are retained
outside Git in the coordinator's private handoff. This document deliberately
contains no connection details, credentials, customer identities or local
machine paths. No version bump, push, release or production update is part of
this handoff.
