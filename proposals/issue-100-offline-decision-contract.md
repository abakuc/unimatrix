# Offline decision-chain verification contract proposal

Status: proposal only for unimatrix#100. This document is not an implementation,
approval, qualification, permission, deployment, or release decision.

## Scope

Verify one retained decision chain offline against externally supplied trust roots
and policy. Reuse the existing contracts and versionless single-origin access; add
no endpoint, package format, network dependency, signer, evaluator, or authority.

The proposal is anchored to these current specification objects:

- `specs/package-integrity.md` (blob `9410d8e9f58ce13216cfc7421547cf200430b0be`)
- `specs/signed-checkpoints.md` (blob `a02ce38a309090bbb90288d053a256300f2f0984`)
- `specs/checkpoint-witness.md` (blob `8bb0f578af454d455203041e048b58add2bc2f1e`)
- `specs/provenance-policy.md` (blob `aa328e35ab3a14ddac546c8326ca00cb1c2610d2`)

## Required externally selected inputs

The caller supplies, independently of the export:

1. expected subject, tenant, source-tree digest, artifact digest, contract digest,
   evaluator identity, scope, target, validity interval, exception set, revocation
   view and the selected trust-root set;
2. the ordered attempt log, including every failed and successful attempt;
3. prior and terminal signed checkpoints plus the witnessed consistency path;
4. the exact package identities and schema/predecessor digests;
5. trusted observation time and freshness bounds.

No input may be selected from an asserted result, package status, merge event,
deployment claim, or the implementer's own evidence.

## Verification result

The pure offline verifier returns one of:

- `VerifiedHistoricalChain`: every required byte, signature, checkpoint,
  predecessor, policy predicate, attempt and negative-control expectation matched;
- `Rejected`: a required binding, signature, range, policy predicate, freshness
  or control failed; retain the failing bytes and reason;
- `Unverified`: required trust material, time, revocation view, independent
  reproduction or complete attempt range was unavailable.

A successful result is historical evidence only. It never issues live permission,
deployment approval, release approval, or evidence-reuse authority.

## Mandatory checks

- authenticate package identities and checkpoint signatures against the supplied
  roots and exact canonical bytes;
- verify predecessor continuity, witnessed consistency and the complete ordered
  attempt range, retaining failed attempts;
- bind source, artifact, contract, evaluator, scope, target and validity exactly;
- evaluate provenance and revocation with the existing pure policy;
- compare two clean offline stores and retain identical deterministic reports,
  tool/spec digests, limitations and all refusals.

## Negative controls

The contract must refuse:

- artifact replacement with unchanged source;
- omission of a failed attempt;
- stale terminal checkpoint;
- replacement signer or bundled key against unchanged external roots;
- two distinct successors for one revision;
- missing trusted time or revocation;
- a merge grant presented as deployment approval;
- asserted proof status without a reproduced local check.

## Approval and custody boundary

This is a reviewable decision-contract proposal only. Before implementation or
qualification, an authorised owner must approve this exact scope and immutable
specification set. Independent evaluator and decision custody remain separate from
the implementer. No protected run, external custody, publication, activation,
permission, policy change or deployment is authorised by this document.
