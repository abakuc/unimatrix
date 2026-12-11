# Portable package integrity

Owner: Unimatrix. This contract refines the externally derived integrity/binding
facts of local-verification.allium without changing its transitions or proof pins.
No mathematical/implementation/evidence reproduction success follows from it.

The deterministic core accepts explicit bytes and expected package identity. It
performs no I/O. A successfully returned IntegrityChecked bundle owns immutable
validated objects behind private fields. It has no Deserialize implementation and
no unchecked public constructor. Exposed manifests are immutable borrows.

Transport profiles are explicit: profile 1 uses magic UMXB/NUL/01 and a 1 MiB
object bound; profile 2 uses UMXB/NUL/02 and a 4 MiB object bound. All other
limits and canonical identity rules are shared. Default constructors use profile 1;
profile-aware constructors validate the requested profile's limits. A checked
bundle retains its profile on encoding. Unknown profiles and oversized records
for the declared profile fail. Transport profile is not part of package identity.

Manifest schema `unimatrix.package.v1` has these required fields, in this order:
dependencies, environment, evidence, licence, name, parents, policy, proofs, schema,
specifications, statements, subjects. Environment has configuration, dependencies,
toolchain. Licence has attribution (ordered strings) and expression (string).
Evidence entries have artifact and subject. All identity arrays and evidence entries
must be sorted and unique; attribution preserves order and duplicates are rejected.
Name and attribution entries are nonempty. Empty licence expression means no public
licence asserted, not permission to redistribute. Licence syntax/compatibility is
not certified. Proofs, statements and specifications must be nonempty. Evidence
subjects must be declared in the same manifest. All metadata is preserved verbatim
through decoding/export; no automatic MIT relicensing.

Every referenced object must be supplied. Dependency and parent package objects
are recursively validated canonical manifests. Repeated dependencies share one
object. Reject absent objects, cycles, depth exhaustion, duplicate records, modified
payloads, wrong types, unsupported algorithms, extra objects and malformed lengths.
The root is carried once as manifest bytes, not again as an object. Parents are
historical content references; they do not confer verification or approval.

Package creation reads an explicit JSON manifest and a local flat object directory.
Object filenames are `<kind>-<hex>` (the supported algorithm is SHA-256). Only names
derived from parsed IDs are opened; reject symlinks and non-regular files. Files
are bounded when opened, not only through a prior metadata observation. The operator
controls the directory; protection against another process replacing a directory
during a read is outside this initial adapter. Validate every byte against its ID.
Creation writes a new bundle using create-new, never replacing an existing file.
Partial write failure may leave an incomplete output, which verification rejects;
the CLI never unlinks a path that another process might have replaced. No global registry,
mutable alias, account, network request or ambient signing identity is involved.

CLI commands:
`unimatrix id KIND FILE` prints the object ID after a bounded read.
`unimatrix id --profile 2 KIND FILE` explicitly permits objects up to 4 MiB.
`unimatrix pack MANIFEST OBJECT_DIRECTORY OUTPUT` creates a canonical bundle and
prints its package ID. The operator supplies identity arrays in canonical order.
`unimatrix pack --profile 2 MANIFEST OBJECT_DIRECTORY OUTPUT` selects profile 2.
`unimatrix inspect BUNDLE` validates internal integrity and prints a JSON report
without asserting an externally expected identity.
Both inspect and verify include the decoded numeric bundle_profile in their report.
`unimatrix verify --offline BUNDLE --expect PACKAGE_ID` validates integrity and the
external identity and prints a multidimensional JSON report. Integrity is passed;
mathematical, specification, implementation and empirical dimensions are
not_evaluated. `--require-mathematical` returns checker_unavailable (exit 3) until a
qualified adapter is supplied. It must never silently accept an integrity-only
result when full proof checking is requested.

Exit codes: 0 for the explicitly requested integrity operation, 2 for invalid
arguments/package/binding, 3 for an unavailable required checker, 4 for local I/O
failure. Errors are JSON with a stable code; no raw payloads are echoed. No
`verified=true` field or universal success tick is emitted.

Required conformance: independent framing/identity vectors, invalid algorithm/type/
hex/Unicode/duplicate/unknown fields, canonical byte rejection, digest substitution,
truncated/oversized/trailing input, missing/extra/duplicate dependency, declared
subject mismatch, parent licence preservation, CLI no-clobber/symlink rejection,
offline round trip, arbitrary-byte parser property testing and native/WASM core
compilation. A real mathematical checker, signatures and publication remain later
increments with their own qualification. Keep actual results separate from this
acceptance list.
