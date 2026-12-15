# Finance knowledge publication controller binding

The first finance publication attempt, run 49371357729 at source
9c8eeab6cb5cc9da0b3d988784cfd77f9bee044f, passed proof replay but refused publication:
the inherited snapshot adapter expected the superseded docs controller and required
manifest. This failure is retained. No release was created by that attempt.

Finance publication explicitly selects docs controller
805fdc6fa26f3fc0941513c1dc07cfafdf3b2b77 (merged docs PR #281), whose required manifest
adds the registration admission, review and visibility models and eleven negative
controls. Its digest is 4f9fef44e63b2b1734e1f0a6881ef77c3fdf0e244efd5d22d72404eef90611e8.
The workflow comparison against previous controller 3533050 changes only the default
candidate; evaluator f01cced84a206cb1085411bfb3b7c5b16690be53 and its digest are unchanged.
The exact coordinator digest is also bound; at least 28 candidate models must pass.

The finance adapter keeps the existing repository/main/owner identity, exact candidate,
prepare/gate success, absent model error, source manifest digest, full model count,
source commit, network-denied execution and confirmed cleanup requirements. It also
retains all exact-main CI/security checks, disclosure allowlist, frozen package,
source/licence byte comparison and immutable draft/upload verification. The historical
snapshot publication adapter and software release promotion are unchanged.

This is an explicit publication pin update, not permission to ignore a failed gate.
Conformance removes every required receipt field and rejects the former controller,
former mandatory-manifest digest, changed candidate, reduced model count, enabled
network and unknown cleanup. A newly qualified exact-main receipt is required before
retrying publication. The finite model inputs and evaluator are unchanged; actual
GitHub authority/provenance and adapter execution remain implementation obligations.

All publication prerequisites are scheduled for checker-probe adapter changes as
well as knowledge source changes. This preserves exact-source qualification after
a publication-controller fix; it does not substitute older or manual-run evidence
for the required main-push runs.

The subsequent explicit controller alignment (PR #60) pins docs
782488497f31927a47cc54c504400b37ec2badcf. Workflow, required manifest and coordinator
bytes match the historical controller above; exact owner/evaluator/manifest and
source gates remain unchanged. Protected run 49523260029 checked all 28 models
for publication source 3411bde3536bbe2513f955bfa4f5a950bb4d4f99. Hosted publication
49524822958 then released the three frozen mathematics packages.
