# Initial threat model

Status: design candidate, before public submissions. Assets: original artifacts,
statement identity, subject bindings, private metadata, signing keys, trust roots,
verification records, local resources and publication history.

| Adversary/action | Required boundary and expected response | Qualification obligation |
| --- | --- | --- |
| Contributor changes bytes, dependency or registered theorem | Validate exact expected identities; reject mismatches before checking | Modified object/dependency and weakened-statement controls |
| Proof uses sorry, new axioms, unsafe metaprogram or malicious build | Isolated pinned checker; inspect transitive axioms and actual statement | False proof, added axiom, statement substitution, build-script tests |
| Proof steals credentials or exhausts CPU/memory/disk/processes | No credentials, deny egress, read-only toolchain, bounded ephemeral worker | Host secret/network denial, timeout and resource controls, cleanup receipts |
| Parser sends duplicate fields, malformed Unicode, deep/huge bundle or path escape | Explicit bounded format; reject before allocation/extraction beyond limits | Parser fuzzing, duplicate/Unicode/size/traversal/symlink cases |
| Report fabricates success, changes subject, or replays cached result | Revalidate received reports; exact binding; reproduction separately classified | Wrong subject/tool/policy and cached-as-new controls |
| Operator forges independence with many node keys | Explicit approved operator bindings; deduplicate by operator | Duplicate operator and untrusted operator cases |
| Compromised signing key or revoked/expired identity | Signature proves origin only; explicit time/revocation policy; retain history | Wrong signature/key, revocation/rotation and stale trust roots |
| Registry/witness forks history | Inclusion and consistency checks, checkpoint exchange | Split view and conflicting checkpoint controls; limited by witness communication |
| Public package references private object or sensitive hash | Authorised complete disclosure closure before publication/export/indexing | Cross-tenant, restricted dependency, metadata and digest leakage |
| Malicious search result or AI summary gives instructions | Advisory untrusted data, source links and applicability checks | Prompt injection and unsupported summary claims |
| Federation loses licences or retains prohibited content | Preserve licence closure; explicit hosting/replication policy | Fork attribution/removal, restricted replication and missing dependencies |
| Same server replaces page, verifier and trust roots | Independent release artifacts/roots, explicit local verification scope | Browser artifact substitution and native/WASM vectors |
| Infrastructure outage or missing tool is called invalid proof | Typed unavailable/inconclusive results, no success | Offline closure, missing checker/dependency, interrupted retries |
| Common compromised checker fools all nodes | Expose checker TCB, distinguish operator/checker diversity | Independent checker research and conflicting report reproduction |

Integrity trusts the format implementation and hash assumptions, not collision
resistance proven by Bend. Mathematical checking trusts the pinned kernel,
translation where used, dependency closure and approved axioms. Implementation
checking additionally trusts extraction/refinement assumptions. Empirical checking
trusts the execution/observation boundary and only claims what was reproduced.
Publication trusts current disclosure authority independently of every proof result.

The finite model assumes input facts were validated externally. It does not prove
cryptography, semantic correspondence to natural-language requirements, sandbox
containment, operator independence, availability or database atomicity. No service
may accept public hostile proofs until sandbox controls and protected rigs pass.
