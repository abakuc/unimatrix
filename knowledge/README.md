# Reusable knowledge packages

This directory is the maintained source home for published engineering knowledge.
Packages have their own versions, licences and immutable identities. Consume their
portable bundles through the catalogue, without installing this repository or
requiring an Abakuc account.

| Package | Published version | Scope |
| --- | --- | --- |
| [Receipt allocation and budget arithmetic](finance-allocation/README.md) | 0.1.0 | Conservation, bounded admission and release; application correspondence remains separate |
| [Proportional allocation](finance-proportional/README.md) | 0.1.0 | Bounded floor shares and conditional residual conservation |
| [Whole-invoice rounding](finance-invoice/README.md) | 0.1.0 | Ceiling bounds and supplied-component conservation |
| [Bounded commission](finance-commission/README.md) | 0.1.0 | Conservation under an explicitly bounded rate |
| [Conditional snapshot convergence](snapshot-convergence/README.md) | 0.1.0 | Version monotonicity and convergence after delivery, under explicit assumptions |

Each package contains a behavioural specification, formal proof sources, a
`package.json` descriptor and reproduction/reuse instructions. The descriptor pins
the release, package identity and exact identity-bearing source bytes. It is
descriptive metadata, not a signature or verification result.

The [catalogue](../catalogue/index.json) indexes these packages for discovery.
Its `source` is the historical publication commit; `source_path` is the maintained
path at the catalogue revision. Source hashes bind a relocation to the same files.
Published releases are never rewritten to follow directory moves. Changing a
statement, proof or identity-bearing specification requires a new immutable package
and reviewed knowledge version.

- `knowledge/`: reusable engineering knowledge, with its own publication lifecycle.
- `proofs/` and `specs/allium/`: qualification of Unimatrix's own protocol models.
- `examples/`: tutorials and demonstrations of using or producing knowledge.

A reusable mathematical proof is not automatically a proof of a consuming
application. Each consumer must establish applicability and implementation binding
separately. Public project-run references are scoped observations, not endorsements.
