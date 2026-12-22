# Proposed Unimatrix Rules of Evidence Integrity

Read with the [feed contract](evidence-feed.md). The matrix names the adapter
obligation at the implementation boundary, the nearest finite model under
[allium](allium/) or an open proof obligation, and the required
[fault fixtures](../conformance/feed-faults.tsv). **Every row awaits independent
evidence.** A related model can cover only an admission guard. No row is proven,
implemented end to end or independently qualified by this packet.

| Rule | Required adapter behaviour | Model or open obligation | Fixtures |
|---|---|---|---|
| U01 | Derive one identity per exact signed claim and issuer | open identity determinism | F01 F02 F06 |
| U02 | Bind issuer to verified key | report-provenance | F05 |
| U03 | Reject invalid signatures | report-provenance | F04 F06 |
| U04 | Check exact artifact digest | local-verification | F07 F08 |
| U05 | Preserve accepted prefix | local-log | F11 F25 |
| U06 | Require original reference on correction | local-contribution | F06 F41 |
| U07 | Verify signed withdrawal separately | open policy lineage | F28 F41 |
| U08 | Retry without new entry or advancement | open idempotence | F01 F02 F12 F15 |
| U09 | Count each operator once | operator-provenance | F01 F27 |
| U10 | Retain incompatible claims | report-conflicts | F25 F44 |
| U11 | Grant no authority through copying | replica-progress | F05 F40 |
| U12 | Separate authenticity and semantic replay | report-provenance | F39 F45 |
| U13 | Pin exact specification for qualification | local-verification | F38 |
| U14 | Verify retained dependencies offline | portable-verification | F35 F36 F50 |
| U15 | Leave missing evidence incomplete | local-verification | F08 F38 |
| U16 | Check tenant and grants on every access | open tenant isolation | F31 F33 |
| U17 | Compare signed histories and surface conflicts | checkpoint-witness | F24 F25 F44 |
| U18 | Reject stale current claims | open freshness | F26 F42 |
| U19 | Bind decision to policy digest | publication-admission | F41 |
| U20 | Verify bytes regardless of carrier | portable-verification | F40 |
| U21 | Preserve original signed bytes | mirror-preservation | F06 F40 |
| U22 | Bind checkpoint to log, size and recomputed root | signed-checkpoints | F13 F23 F24 |
| U23 | Never reassign sequence | open prefix induction | F02 F03 F17 |
| U24 | Withhold partial receipt | feed-receipt | F09 F10 F11 F12 F13 F49 |
| U25 | Resume from durable verified cursor | replica-progress | F14 F16 F18 F19 F21 |
| U26 | Rebuild every index | open reconstruction | F37 |
| U27 | Keep authority changes auditable | open policy lineage | F27 F41 |
| U28 | Retain historical verification keys | operator-provenance | F27 |
| U29 | Separate compromised and current grants | open policy lineage | F28 |
| U30 | Return independent verification dimensions | portable-verification | F39 F42 F43 |
| U31 | Enumerate decision dependencies | disclosure-coverage | F38 F39 |
| U32 | Reject unsupported schemas | open decoding | F29 |
| U33 | Bound bytes, work, subscribers and storage | persistent-log | F30 F34 F45 F46 F47 |
| U34 | Separate distribution, indexes and metadata | open non-disclosure | F31 F32 F33 |
| U35 | Preserve history through migration | replica-progress | F48 |
| U36 | Keep authority independent of indexes | open reconstruction | F37 |
| U37 | Measure recoverability against retention deadline | open timed recovery | F20 F21 F48 |
| U38 | Distinguish unavailable and invalid | mirror-preservation | F07 F08 F22 |
| U39 | Never qualify on replica success | replica-progress | F15 F39 |
| U40 | Report freshness and revocation limits | open freshness | F26 F28 F42 F50 |

## Reproduction plan

Each row starts fresh. A, B and C are distinct synthetic, complete packages
signed under an eligible test policy. AB denotes ordered appends. Prepare
the smallest valid prefix for the named operation, two leaves for nonempty
sibling paths and distinct private scopes X and Y. Execute listed events in
order. Release simultaneous writers in both orders and preserve both traces.
The integer seed identifies each deterministic schedule. Bind actual package
and policy digests, test keys, clock, quota, tool versions, runtime, scheduler
revision, fault location, expected and observed outputs, cleanup and evaluator
review to a retained receipt per run. Never record private keys in receipts.
These are test inputs, not a runnable scheduler or passing results.

Also reject an unlinked correction, unauthenticated withdrawal and altered
policy ancestry. Repeat endorsement with a second key assigned to one operator.
Compare two authentic opposing claims, including after index loss. Rehearse
restore before the promised deadline and report unavailable bytes and elapsed
time. Repeat with a deadline missed. Preserve missing and skipped outcomes.
For each admission projection enumerate all sixteen input tuples against
a fresh valuation. Only four affirmative facts permit success. Reject each
removed guard with its named invariant. Qualify implementation traces separately,
including crash cuts, live platform limits, independent verification and malicious
checker isolation. Fail the qualification if corruption is accepted.

Residual deductive work includes induction over distinct and duplicate appends,
monotone sequence allocation, state preservation across restart, exact identity
binding, and path verification against reference history trees for all bounded
sizes. Check authority separation, withdrawal and assurance derivation against
independently selected policy snapshots. Treat signature verification and digest
functions as library assumptions. Require reviewed refinement evidence before
attributing any model result to an implementation.
