# Reviewed release controller refresh

Historical initial refresh: release publication required controller
5c5ffd1cf5bbf02978bd988872d3450ee4c03249, replacing
 e547f3628bf43893b7fde6fa23aa50ec70242f6a for new release admission.
This is an explicit release policy pin change, not an independent review claim.

The canonical docs repository merged its assurance-input review while Unimatrix
qualification was running. Immutable Git comparison found no change in the
Unimatrix qualification workflow, shared mandatory model manifest, approval policy
or development procedure. The workflow SHA-256 at both controller commits is
c66d53b38779b8449429ed05fd0999fc2a5af2bb3e9176e5e6e98be3bdb809b0.
The shared manifest remains
c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7.

The controller still checks out evaluator
f01cced84a206cb1085411bfb3b7c5b16690be53 and requires evaluator SHA-256
01052514a188b5915c64f06ef776d47fcd68217c8c3ae872bdf9999ff2f8f126.
Tool/kernel locks, network isolation, required negative controls, source binding,
model count, original receipt inspection and cleanup confirmation remain required.
The release seed/root, main-only environment and owner authority are unchanged.

New negative controls reject the previous controller and an unreviewed controller.
No wildcard or automatic trust of a future docs main revision is introduced.
Historical published signatures remain verifiable under their original manifests;
this update does not rewrite previous receipts or turn old evidence into a new run.
Future source changes require fresh exact-source qualification with the selected
controller. A later canonical controller change requires another explicit review.

## Native release correction controller review

New release admission requires controller 114e14e190b6b3b0299cb6f07f59c841ce495d35.
The canonical repository advanced while the ABI correction was qualifying. Its
changes add proposed allowed-state acceptance criteria to the Go evaluator and
related documentation/tests. Unimatrix's controller workflow still explicitly checks
out f01cced84a206cb1085411bfb3b7c5b16690be53; the new evaluator implementation is
not selected or adopted by this release.

Immutable comparison against 5c5ffd1cf5bbf02978bd988872d3450ee4c03249 confirmed
identical controller workflow SHA-256
c66d53b38779b8449429ed05fd0999fc2a5af2bb3e9176e5e6e98be3bdb809b0
and shared mandatory manifest SHA-256
c45cf5644c9c81d3dc93d962c001887b03a7ccbd3b65bfea02c96ea63a6684f7.
The selected evaluator digest, tool/kernel pins, approval policy, isolation and
negative controls remain unchanged. This is another explicit owner-authorised
bootstrap controller pin review, not approval of the proposed evaluator enhancement.

New controls reject the superseded 5c controller as well as e547 and unknown values.
Historical alpha.3 remains bound to its original 5c receipt; no history is rewritten.
There is no automatic tracking of docs main or relaxation of release admission.

## RC log transport correction controller review

New release admission requires controller 33b566f6a2fc71bca653401a828f53aa920e415a.
Immutable comparison against 114e14e190b6b3b0299cb6f07f59c841ce495d35 found three
changed files: a separate assurance dependency lock, its linked-source test and its
owning specification. No Unimatrix workflow, selected evaluator, required model,
approval policy or development procedure changed. The controller workflow SHA-256
remains c66d53b38779b8449429ed05fd0999fc2a5af2bb3e9176e5e6e98be3bdb809b0.
The selected f01cced evaluator and its digest remain unchanged.

This explicit owner-authorised bootstrap pin review introduces a negative control
rejecting the superseded RC.1 controller. No automatic trust of future controllers
or change to the protected evaluator is introduced. Historical RC.1 remains bound
to its original receipt; changed source requires a fresh RC and consumer replay.

## Post-merge controller review

New release admission requires controller 3533050712600c98f84e9f1be6799d3fdf6cfc61.
The immutable comparison against 33b566f6a2fc71bca653401a828f53aa920e415a changes
only the separate component register and its candidate-review document. It admits
a revised consumer candidate for another qualification path, not the Unimatrix
evaluator or mandatory model set. The Unimatrix controller workflow still hashes to
c66d53b38779b8449429ed05fd0999fc2a5af2bb3e9176e5e6e98be3bdb809b0 and selects
the same f01cced evaluator and digest. Approval policy and procedure are unchanged.

The merged-source run 49165824778 passed all 24 models at this new controller; its
receipt cannot satisfy the superseded source pin and is not relabelled. This explicit
owner-authorised bootstrap pin update adds rejection of the previous controller.
All source, proof, cleanup, security and RC payload requirements remain unchanged;
fresh candidate and merged-source qualification are mandatory. No future controller
is implicitly admitted.
