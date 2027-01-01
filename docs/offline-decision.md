# Comparing a retained decision

Use unimatrix_attestation::decision::compare offline with two independently
populated stores. This restricted profile accepts one package and an extension
of one previously authenticated log. Each new leaf is one existing signed
native replay envelope. Its results commit to the decision context, previous
envelope digest (initially the prior canonical checkpoint digest), outcome
and reproduced result digest. Digest bytes use SHA-256. See the unit fixture
in crates/attestation/src/decision.rs for exact canonical comparison.

Select Pins from the operator's retained log and current policy independently
of both stores. Retain tenant, source, exact artifact, contract, evaluator,
exceptions, validity, scope, target, ordered failures and successes, and
the observation time for the selected tip. Retain both complete inputs and
refusals outside source control. Each attempt must independently meet the
policy threshold with one signer. Multi-signer attempts are unsupported.

The host must run each local checker from clean inputs and retain tool and
specification digests, control results in proposal #100 order, and the exact
reproduction reports. Do not deserialize a claimed outcome into Reproduction.
Use None for absent evidence. The library cannot establish custody, fresh
time, execution, completeness beyond the trusted interval or operator
independence. The synthetic test exercises two copies in one process.
VerifiedHistoricalChain can include failed outcomes and grants no permission.
