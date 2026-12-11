# Local forks and evidence attachment

A contribution is a new integrity-checked package derived from an independently
selected, integrity-checked parent. It does not inherit mathematical verification,
approval, signature provenance or empirical reproduction. This operation performs
no execution, publication, network requests or licensing adjudication.

`fork --offline BUNDLE --expect PACKAGE_ID --name NAME --output NEW_BUNDLE`
creates a root manifest cloned from the parent, with the selected nonempty name
and parents exactly [the previous root ID]. Preserve licence expression and ordered
attribution verbatim, all claim identifiers, subjects, dependencies and evidence.
Retain the original canonical root as a package object and its complete closure.
The borrowed parent cannot be changed. The new bundle retains the transport profile
and all size/depth/count limits. Validation must reject any new prohibited cycle.

`evidence add --offline BUNDLE --expect PACKAGE_ID --subject SUBJECT_ID --file FILE
--output NEW_BUNDLE` creates a child in the same way and adds one evidence object
bound to a subject already declared by that parent. It must not silently introduce
a new subject or rebind existing evidence. Duplicate evidence identities fail.
Arbitrary supplied evidence remains submitted; integrity does not establish its
truth, provenance, reproduction or licence. Parent attribution is preserved, but
this does not license newly attached content. No redistribution is performed.

Both commands require an exact expected parent identity and write through exclusive
create-new with Unix private permissions. Non-Unix contribution output fails
with private_output_unsupported (exit 3) until a private ACL adapter is qualified. No input or existing output may be replaced.
Any I/O failure can leave an incomplete output, which must fail verification.
Concurrent hostile mutation of operator-owned input directories is outside the
current local adapter contract. Core operations are pure and borrow the parent.

`lineage --offline BUNDLE --expect PACKAGE_ID` returns deterministic package nodes
sorted by ID. Each carries direct parents and dependencies as distinct relationships,
plus preserved licensing metadata. No relationship implies correctness, logical
implication, lawful redistribution or upstream acceptance. Include the root and
all package nodes in the already validated dependency closure. All non-integrity
verification dimensions remain not evaluated.

The finite contribution projection requires parent preservation, licence preservation
and child integrity before admitting a contribution and never admits mathematics.
These are adapter assumptions; it is not a proof of SHA-256, Rust borrowing or graph
traversal. Guard-removal controls and implementation conformance are separate.

Conformance must demonstrate exact retained parent bytes and identity, different
child identity, preserved licence including private empty expressions, evidence
subject binding, duplicate rejection, profile preservation, multi-generation lineage,
wrong expected parent, no-clobber and offline operation. Bounds and malformed input
remain covered by the existing package contract. New immutable children require new
checker bindings and attestations; no existing result is silently transferred.
