# Private parallel ESI artifact packaging

`tools/parallel_esi_package.py` creates a deterministic ZIP from explicitly
selected, already qualified lab artifacts. It does not rebuild a module or run
Varnish. It is an offline artifact tool, outside the runtime compatibility code
closure. The package is private lab evidence, not a release or installation.

The ZIP contains the exact cookie-handoff and pESI shared libraries, their build
receipts, the existing qualification record, source attribution and GPL/BSD
notices. It never copies unrelated forensic archive members. Inputs remain
private, including the JSON file used by the two offline tests.

## Build and verify

Use the independently retained SHA-256 of the input archive and explicit member
names. `--build-pointer` is either an empty string for a direct build receipt or
`/nativeBuild/pesiReceipt` for that receipt inside the lab evidence record.
`--source-commit` records the source used by the qualification; it is not the
packager's own commit. `--addon` is attribution, not a runtime selector.

```sh
python3 tools/parallel_esi_package.py build \
  --artifact-archive /private/artifacts.tar.gz \
  --archive-sha256 "$ARCHIVE_SHA256" \
  --build-member evidence.private.json \
  --build-pointer /nativeBuild/pesiReceipt \
  --qualification-member "$QUALIFICATION_MEMBER" \
  --addon hestia --source-commit "$QUALIFIED_SOURCE_COMMIT" \
  --output /private/qualified-pesi.zip

python3 tools/parallel_esi_package.py verify /private/qualified-pesi.zip \
  --sha256 "$PACKAGE_SHA256"
```

Build creates a new file exclusively and refuses to overwrite an existing one.
Retain the reported package SHA-256 separately. Verification checks that external
digest, canonical archive structure, exact member set, regular-file metadata,
payload hashes, receipt schemas and self-identities, pinned sources, ELF ABI and
license notices. It rejects duplicate, linked or traversing members. It reads
selected bytes without extracting archive paths.

ZIP members use sorted names, fixed timestamps and uncompressed bytes. JSON is
canonical. The same input artifacts and attribution therefore produce identical
package bytes. This establishes packaging determinism, not reproducibility of a
compiler build on another host. Verification establishes format and integrity;
it does not authenticate the publisher or prove that a qualification was run.
Those facts require the independently retained lab evidence.

## Runtime and privacy boundaries

The tool does not install modules, change a current pointer, admit a qualification,
activate a VCL, or grant permission to use parallel ESI. A manifest always records
`runtimePermissionGranted: false` and `publicRelease: false`. Existing platform
owners remain responsible for native trust and runtime compatibility.

Receipt fields are explicitly selected and checked for private path/key markers.
That check is not a general secret detector. Native ELF files can retain build
paths in debug data; an earlier qualified pESI artifact did so. A false
`containsEmbeddedBuildPaths` marker does not establish public privacy approval.
Exact bytes are deliberately preserved: stripping would create a different
binary. The resulting package must remain private and
must not be attached to a public release or committed to Git.

## Patched-module provenance

Package schema 2 requires the new build recipe and its exact `modulePatch`
receipt. It includes the reviewed manifest and both replacement source files,
preserving their BSD notices. Source attribution distinguishes the original
upstream archives from this optional-module patch. A new build and actual native
evidence are required; packaging cannot upgrade an earlier binary or witness.

Earlier schema 1 packages stay byte-for-byte unchanged and can be verified with
their retained schema 1 packager and matching shared authority and metadata,
available together in the immutable source export. An old script alone is not
its complete verification context. The current tool does not rewrite or
reinterpret them as corrected builds. This format change does not change the
runtime capability, build-receipt or qualification schema versions.

## Recorded offline checks

Before the module patch, two checks ran against the retained qualified artifacts: an exact-byte,
deterministic roundtrip and malformed payload/receipt/path rejection. Both passed.
The checks also confirmed that packaging left the frozen runtime source files
unchanged. The two schema 2 checks subsequently passed against the actual new
patched Hestia artifact and its separately retained matching lab witness. They
preserved its Hestia source attribution and exact binaries and exercised the
same deterministic roundtrip and malformed-input rejection. No earlier receipt
was rewritten or admitted as proof of the new binary.

These are offline packaging results, not a Webuzo runtime qualification or proof
that the ZIP verifier executed the native scenarios. Actual native execution
remains attributable to the separate lab evidence owner.
Without explicit private inputs these tests skip; a skip is not
qualification evidence. No VM, compiler or native runtime was invoked for them.
