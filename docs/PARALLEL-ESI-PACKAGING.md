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
That check is not a general secret detector. The exact qualified pESI ELF retains
build paths in its debug data. Its bytes are deliberately preserved: stripping
would create a different binary. The resulting package must remain private and
must not be attached to a public release or committed to Git.

## Recorded offline checks

Two checks ran against the actual retained qualified artifacts: an exact-byte,
deterministic roundtrip and malformed payload/receipt/path rejection. Both passed.
The checks also confirmed that packaging left the frozen runtime source files
unchanged. Without explicit private inputs these tests skip; a skip is not
qualification evidence. No VM, compiler or native runtime was invoked for them.
