# Merkle transparency verification

Use SHA-256 with the binary history tree defined in RFC 9162 section 2.1
(https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1). This profile reuses tree
hashes and proof relationships, not the TLS certificate protocol or CT signatures.
Knowledge object IDs retain their existing distinct domain framing.

A deterministic core consumes raw leaf bytes, explicit leaf index/tree size,
independently selected roots and bounded sibling paths. It never fetches trust
roots or decides that an included claim is mathematically valid. A caller must
separately establish the checkpoint's signature, log identity and policy.

Use a distinct MerkleHash type to avoid accidental substitution of object IDs.
Public parsing accepts only sha256:<64 lowerhex>. Empty tree root is SHA256(empty).
Leaf and internal node framing follow the standard. No custom cryptographic primitive.
Maximum 1 MiB leaf, 64 inclusion nodes, 65 consistency nodes; tree sizes are u64.
No recursion proportional to untrusted tree size. All conversions checked.

Inclusion rejects empty trees, out-of-range indices, missing/extra nodes, wrong
leaves/roots and unsupported algorithms. Consistency rejects descending sizes,
wrong roots, missing/extra nodes. Equal sizes require equal roots and an empty path.
Zero old size requires the canonical empty old root and empty path; this proves only
the vacuous empty-prefix relationship, not validity of a supplied nonempty new root.
Both empty sizes require both empty roots. Preserve this distinction in results.

Finite Allium admission model: separately validated tree relationship and explicit
root binding required; mathematical evaluation remains not evaluated. Negative
controls remove each admission requirement. This abstract model is conditional on
hash assumptions and adapter checks, not a Rust implementation refinement proof.

Implementation tests should generate all small tree sizes/indices/prefixes using a
recursive independent oracle against iterative production verification; mutate
roots, paths, indices, sizes, truncate and extend proofs. Add exact u64 edge vectors,
independent Go or Node vectors, native/WASM compile and actual offline CLI tests.
Subsequent increments supply append-only storage, checkpoints, signatures and witnesses.

CLI operations (all integers are unsigned decimal, hashes use the spelling above):

```
unimatrix transparency inclusion --leaf FILE --index N --size N --root HASH --path PATH_JSON
unimatrix transparency consistency --first-size N --second-size N --first-root HASH --second-root HASH --path PATH_JSON
```

PATH_JSON is a bounded 8 KiB JSON array of hash strings in proof order. Results
report only the checked relationship and retain checkpoint authenticity and all
engineering verification dimensions as not evaluated. Invalid proofs return exit 2;
local I/O failure returns 4. These commands execute no external checker.
