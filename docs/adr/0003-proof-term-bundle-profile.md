# ADR 0003: Explicit proof-term transport profile

Status: implementation contract, based on measured upstream export sizes. This
does not enable mathematical verification in the native CLI.

Remote [experiment 48787386900](https://github.com/abakuc/unimatrix/actions/runs/48787386900)
at e334ac1472fcf23fd7ce2c51cac902849556c2d3 checked the original ledger theorem
and rejected a weakened statement from exported proof data, in a fresh directory
without project source/cache and with networking disabled. No build, export or
dependency-resolution stage ran during replay. The pinned Lean 4.36.0 solution
export is 3,708,931 bytes, exceeding profile 1's 1,048,576-byte object limit.
The challenge export is 1,038,048 bytes. This is a package-size incompatibility,
not proof invalidity. Full research artifacts remain with the run.

Add bundle profile 2, magic `UMXB\0\x02`, with a 4 MiB per-object limit. Retain the
16 MiB complete-bundle, 64 KiB manifest, 256-object and 32-level ancestry bounds.
Profile 1 remains `UMXB\0\x01` and retains its 1 MiB object limit. Unknown profiles
fail. Do not decompress or extract arbitrary archives. Profile 2 is an explicit
choice for construction; decoding records and preserves the received profile.

Object identity framing (`umx:1:...`), manifest schema and canonicalisation remain
unchanged. The identifier version identifies hashing semantics; the bundle profile
identifies transport limits. Identical canonical manifests have the same package ID
across supported transport profiles. Existing profile-1 readers reject profile 2
instead of accepting larger objects under their previous resource contract.

Preserve existing public constructors and CLI defaults at profile 1. Add explicit
profile-aware hashing, object and bundle construction. `id --profile 2` and
`pack --profile 2` opt into larger inputs. Both inspect and verify report the decoded
bundle profile. Changing the header to profile 1 cannot bypass the smaller bound;
re-encoding a checked bundle preserves its profile.

Qualify boundary sizes, profile downgrade/unknown-profile refusal, stable identity
across profiles, complete encoded-size bounds and CLI opt-in/no-clobber behavior.
The existing Allium admission projection is unchanged: this extends derivation of
its integrity fact, not admission of a mathematical claim. Tests and remote model
proofs remain separate from formal proof of the Rust implementation.
