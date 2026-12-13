# Complete disclosure review coverage

Before a publication adapter can act, it needs a complete review of the exact
package closure. This increment provides a local inventory and deterministic
coverage check only. It does not authenticate a reviewer, establish current
publication authority, infer redistribution rights or publish anything. Supplied
review decisions are claims; labels and file contents do not grant authority.

`disclosure inventory --offline BUNDLE --expect PACKAGE_ID --output NEW_REVIEW`
revalidates the bundle and writes a new private review template containing its root
and every embedded object, including all parent manifests and their dependencies.
Every decision initially reads unreviewed. The inventory contains potentially
sensitive identifiers; keep it inside the same disclosure boundary as the package.
No artifact payloads are copied into the template. Existing files are refused.
The initial private template-output adapter supports Linux only; other platforms
fail before reading the bundle or creating a file. Operator-controlled, quiescent
directory ancestors remain an assumption. The pure coverage checker has no host I/O.

`disclosure check --offline BUNDLE --expect PACKAGE_ID --review REVIEW` revalidates
the bundle and parses strict bounded review JSON. Schema is
unimatrix.disclosure-review.v1, with fields package, records, schema. Each record
contains object and decision; decisions are cleared, restricted or unreviewed.
Records must be uniquely sorted by typed object ID and number at most 257; the
document is at most 64 KiB. Unknown/duplicate fields, invalid IDs and unknown
decisions fail. The selected root and exact object set must match: neither an
omitted ancestor nor an unrelated extra object is accepted as complete coverage.

The result preserves separate restricted and unreviewed counts. Any restricted
record yields restrictions_reported; otherwise any unreviewed record yields
review_incomplete; otherwise no_restrictions_reported. None of these is an
authorisation verdict. The canonical review's EvidenceId binds the submitted
decisions, not proof that a lawful owner made them. A changed fork or evidence
attachment needs a new complete review; its parent's review cannot silently apply.
Canonical review bytes are compact JSON with fields in order package, records,
schema; each record uses object, decision in that order. All values are validated
ASCII identifiers, schema/decision constants or arrays; there are no numbers or
free-form strings. Input whitespace and field order normalize to this fixed profile,
which is not a claim of general JSON canonicalization. Use the existing evidence
object domain/framing to derive the review identity.

Exit 0 means coverage matched with no supplied restrictions, 5 means coverage
matched but restrictions or incomplete review were reported, 2 invalid/mismatched
inputs, 3 unsupported private-output host, 4 local I/O failure. All output reports
authorisation and licensing rights not_evaluated, execution/publication not_performed,
and mathematical verification not_evaluated. Even an empty licence expression may
be inventoried; it must not be interpreted as permission for public redistribution.

Future publication must separately authenticate the exact review packet, recheck
current principal and tenant authority, apply destination/disclosure/licensing
policy and perform the authorised publication atomically where required. The
managed ecosystem's existing authority adapters retain those responsibilities;
this standalone utility neither duplicates nor replaces them. No public service
is enabled by this change.

Allium models integrity, expected binding and complete closure as adapter facts
required for coverage admission. Three removed-guard controls must fail. Admission
never sets publication. The model does not prove Rust traversal, reviewer identity,
legal rights or cryptographic hardness. Independent CLI controls must cover a fork,
restricted dependency, omitted ancestor, extra object, stale review, defaults,
malformed fields and private no-clobber output.
The bounded parser campaign must also exercise arbitrary review bytes against a
validated public fixture, seeded with all three supported decision values. Its
input/time limits remain explicit; it is not exhaustive parser verification.
