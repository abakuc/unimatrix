# Release readiness and adversarial coverage

Status: standalone 0.1 release line with [explicit scope and acceptance criteria](compatibility.md); the full initial-release mandate is incomplete. This inventory describes implemented boundaries and
remaining qualification work. It is not an acceptance policy or a passing receipt.
Exact source, tool digests, outcomes and retained artifact references belong to each
PR and its linked runs. Later source changes require applicable requalification.
An existing test below is evidence only when its exact-source run passes.

The local foundation includes immutable packages, local retrieval/export, native
Lean replay, statement and axiom checks, evidence attachment, forks and lineage,
signed reports, operator-aware provenance, Merkle checks, signed checkpoints and
offline witnessing. Browser verification covers deterministic cryptographic checks,
not mathematics. The Aeneas pilot proves two properties of a translated ledger
function; it does not refine the production protocol implementation.

## Mandatory adversarial scenarios

Numbers correspond to the implementation mandate. Partial means the named boundary
has controls but the broader scenario still needs implementation or qualification.

| # | Scenario and required outcome | Existing controls / remaining gap |
|---|---|---|
| 1 | Incomplete proof cannot pass approved axiom policy | Checker probe incomplete/sorryAx export replay |
| 2 | Unapproved axiom rejected | Checker probe invented-axiom replay |
| 3 | Weakened registered theorem rejected | Comparator statement mismatch; native replay |
| 4 | Substituted dependency rejected | Package exact closure, check-input and installation tests; no arbitrary source build service |
| 5 | Modified published artifact rejected | Bundle tampering and store retrieval revalidation; registry commit/retrieval tamper and policy controls |
| 6 | Fabricated tests cannot become reproduced evidence | Contribution tests retain submitted classification; general evidence reproduction unimplemented |
| 7 | Host credentials inaccessible | Sandbox reviewed canary controls; arbitrary hostile source execution is not enabled |
| 8 | Unrestricted network inaccessible | Sandbox namespace controls and network-disabled replay; no public workers |
| 9 | Memory exhaustion classified as resource failure | Aggregate OOM event and cleanup controls; not mathematical failure |
| 10 | Attestation for another subject rejected | Report binding, signature and portable vectors |
| 11 | One operator cannot satisfy multiple operator slots | Provenance-policy duplicate nodes/keys/operators controls; real-world identity remains external |
| 12 | Incompatible authenticated checkpoints rejected | Persistent witness anchors, conflict retention and native/WASM vectors; network gossip absent |
| 13 | Public package cannot disclose private closure | Standalone registry requires exact signed publisher intent, complete cleared disclosure closure and current operator policy; enterprise tenant authority is not implemented |
| 14 | Changed implementation cannot inherit evidence | Exact subject and report binding; automatic requalification scheduling absent |
| 15 | Compromised key loses policy eligibility | Explicit key revocation/window controls; compromise detection and recovery procedures incomplete |
| 16 | Revocation changes acceptance without rewriting history | Provenance policy effective-time controls; signed network revocation publication absent |
| 17 | Missing dependency fails distinctly | Exact bundle closure, local store and bounded explicit HTTPS retrieval controls; no automatic resolver |
| 18 | Verification works without Abakuc | Network-disabled local CLI and native ledger replay with retained tools; no availability guarantee |
| 19 | Conflicting independent results preserved and surfaced | Authenticated exact-input claim inspection preserves differing outcomes; environment equivalence, network resolution and independently operated nodes unimplemented |
| 20 | Prohibited cyclic dependencies rejected | Bounded ancestry/closure validation; broader secondary relationship indexes absent |
| 21 | Duplicate publication does not conflict | Local pin and registry concurrent duplicate/revoked retry controls |
| 22 | Interrupted verification retries safely | Private durable queue leases, retry/record ownership and controlled recovery; remote scheduling and host-reboot reconciliation remain unqualified |
| 23 | Malicious dependency build config cannot execute | Source/build execution excluded from native export replay; arbitrary source qualification absent |
| 24 | AI summary cannot confer proof authority | No AI summary/discovery surface; future UI and agent integration require controls |
| 25 | Malformed canonical forms rejected | Package, signature, checkpoint and portable parser vectors |
| 26 | Invalid/oversized bundles rejected | Profile limits, framing, truncation, extra-byte and CLI tests |
| 27 | Unsupported algorithms rejected | Typed identifiers and portable negative vectors |
| 28 | Manipulated browser verifier cannot silently establish trust | Artifact hashes recorded; signed release inventories and tampered-release rejection qualified; independent trust-root acquisition remains an operator obligation |
| 29 | Fork preserves licence metadata | Contribution and complete ledger lineage checks; legal compatibility is not established |
| 30 | Cached report cannot claim fresh execution | Native receipts require cached=false and distinct execution IDs; general distributed cache absent |
| 31 | Unsupported translation cannot claim a proof | Aeneas generated-module theorem/axiom checks and fresh-source negative mutation; general evidence admission absent |
| 32 | Deserialization cannot construct qualified state | Private constructors and validation-only transitions; bundle/signature/WASM malformed-input controls; whole-program formal proof absent |

## Wider-mandate gaps and subsequent increments

1. Extend structured/deep parser coverage beyond the initial bounded fuzz campaign.
   [PR 26](https://github.com/abakuc/unimatrix/pull/26) records the campaign, intentional
   panic control, shared-dependency alignment and exact-source receipts. It exercises
   inputs up to 64 KiB, not every protocol maximum or semantic path.
2. Extend the [controlled recovery drill](https://github.com/abakuc/unimatrix/pull/31)
   beyond an incomplete addressed file and fresh restore/replay into a new store.
   Power loss, host crashes, independent storage and long-term toolchain preservation
   remain unqualified. See the [operation guide](operations.md). GitHub
   artifacts expire after 30 days; run URLs and hashes do not preserve the bytes.
3. Published alpha.4 includes signed release inventory, provenance, host/runtime
   inventories, third-party notices and independent download verification. Candidate
   binaries remain distinct from signed release artifacts. Continue qualification of
   reproducibility on independently operated build environments.
4. Preserve qualified publisher-intent and disclosure closure checks while adding
   enterprise tenant authority. Private mirrors never grant public redistribution.
5. Add authenticated remote request admission and scheduling around the private
   durable queue. Existing report conflict inspection does not establish network
   conflict resolution or actual independent operators.
6. Extend selected mirror preservation with peer discovery, attestation exchange
   and explicit republication authority before claiming full federation. Persisted
   local logs/witness anchors are not network log services or gossip.
7. Resolve integration ownership through the shared contracts before changing existing
   ecosystem components. Standalone verification must remain independent of them.

Independent operator reproduction cannot be inferred from multiple keys, sandboxes,
runners or browser engines controlled by one operator. Current demonstrations have
zero independently established operators. No deployment or public hostile-code
execution authority follows from a passing model, test, signature or this inventory.

The [integration plan and sequenced backlog](integration-plan.md) describes proposed
consumer and service increments. Planned controls are not passing evidence.

## Scoped standalone release decision

The wider gaps above are not silently marked complete by a 0.1 release. The compatibility
contract explicitly limits supported local operations and records platform, fuzzing,
recovery and trust assumptions. Experimental network/service surfaces retain their own
qualification obligations and have no 0.1 patch stability promise. SECURITY.md now points
to the confirmed-enabled private reporting channel. Historical regression, exact-source
RC reproduction and unchanged RC payload checks are mandatory for the new final-release
path. A passing receipt, rather than this checklist, establishes each execution result.
