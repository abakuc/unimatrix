# Ground derivation replay

The experimental command reads one certificate from standard input.

```
unimatrix verify-derivation --offline --expect sha256:HEX --now EPOCH < envelope.json
```

An independent reviewer must authenticate the current problem snapshot including
all rules, scopes, exclusions, assumptions, fact observations, sources, evidence
digests, validity windows and revocations. Supply its digest and positive decimal
epoch separately. Never accept those arguments from the submitter. Preserve the
exact reviewed problem, underlying evidence, release decision and revocation
history for later inspection. Reselect both arguments on each run. A stale pin
and time can replay old conclusions. There is no online discovery of newer releases.
A signature or digest cannot establish the truth of a premise.

## Version 1 interchange

Every object has exactly the fields listed below in lexicographic order. JSON is
compact ASCII with no escaping or trailing newline. All textual values match
`[a-z0-9][a-z0-9._:/-]{0,127}`. A digest uses `sha256:` and 64 lower-case hex
digits. H hashes the exact canonical JSON. Version, epoch and expires are positive
u32 integers. Lists contain at most 16 items in strictly ascending order except
where specified. Envelope and problem limits are 24 MiB and 8 MiB respectively.

```
envelope   {problem,result}
problem    {context,facts,obligations,registry}
context    {artifact,configuration,epoch,execution,project,repository,specification,technology,tenant}
registry   {rules,version}
rule       {assumptions,conclusion,exclusions,id,premises,reviewed,revoked,source,technology,version}
fact       {atom,context,evidence,expires,id,negative,revoked,source}
obligation {assumptions,claim,criteria,id}
atom       {predicate,strength,subject}
result     {outcomes,pin,steps,verifier}
outcome    {id,status,step}
step       {atom,id,kind,parents}
```

Artifact, configuration, execution, specification and evidence are digests.
Fact context is H(context), including for revoked observations. Result pin is
H(problem), verifier is `por-v1`. Rules, facts and obligations each have a
10,000 entry limit and strict ID order. Reviewed, revoked and negative are
booleans. Assumptions and exclusions list identifiers. Claim, conclusion and each
premise are atoms. Strength is inherited, constructed, formal, empirical or
operational. Only claims may also be human or assumption. No strength conversion
is allowed. One to sixteen premises sort by predicate, subject then strength.
Each must share the conclusion subject unless its predicate is excluded.
Each exclusion needs an empirical excluded premise with that exclusion as subject.

## Reconstruction

1. Reject the entire packet on malformed input, binding mismatch or epoch mismatch.
   Veto every atom with a nonrevoked negative observation expiring after the epoch.
2. Seed nonvetoed active positive atoms in fact order. Each first occurrence adds
   one step of kind fact with the fact ID and empty parents. Ignore later duplicates.
3. Visit appended steps in order. For each newly visited atom consider matching
   reviewed, nonrevoked, technology-compatible rules in ID order. Once all premises
   have been visited, append each unseen nonvetoed conclusion as a rule step with
   rule ID and zero-based parent indexes in premise order. Cycles cannot seed
   themselves. At most 20,000 steps exist.
4. Require one outcome per obligation in input order. Veto yields contradicted.
   A step yields discharged with its index. Otherwise a direct expired or revoked
   fact or revoked rule yields invalidated. Human or assumption claims and direct
   unreviewed or incompatible rules yield blocked. Remaining claims are unresolved.
   Only discharged outcomes have a non-null step.
5. Require byte equality with the complete reconstructed envelope. Return counts
   and pin on success. Exit 2 reports a stable rejection code and exit 4 reports
   local I/O failure. No proof checker, evidence collector or submitted code runs.

Acceptance certifies the trace relative to the selected snapshot. Assumptions
remain disclosed. Even a formal strength label requires external proof evidence.
Controls must reject malformed bytes, wrong pin or time, altered or missing
parents and outcomes, veto bypass, stale evidence, context substitution and
unsupported strengths. Test dormant cycles and duplicate derivations separately.

## Optional detached provenance

Append both `--public-key HEX --signature HEX` to require Ed25519 provenance,
using 32 and 64 bytes in lowercase hex respectively. Verify strictly over
`por-v1`, one LF and the exact expected digest including the algorithm prefix.
Reject partial arguments, weak keys, malformed values and mismatches. The
caller still selects an independently trusted current key for this target.
Require this mode in policy when a detached signature is mandatory. Report
`provenance_signature` as `passed` or `not_evaluated`. This adapter reuses
the existing signature and binding assumptions without expanding authority.
