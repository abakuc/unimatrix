# Selective private preservation from explicit registries

Candidate increment, not unrestricted federation. A mirror subscription selects up
to 16 unique immutable PackageIds and explicit source URLs. Every portable bundle
must contain its entire declared dependency closure. Reuse the existing bounded
HTTPS retrieval and exact-integrity verifier; do not add another HTTP or hashing
implementation. Subscriptions are operator configuration, not instructions imported
from a proof. The mirror never executes proofs, signs attestations or publishes.

The strict 64-KiB JSON subscription is schema=unimatrix.mirror-subscription.v1 and
items=[{package:<typed PackageId>,url:<explicit URL>}]. Reject duplicate identifiers,
unknown/duplicate fields, unsupported schema, invalid targets or an empty/oversized
selection before creating state or contacting sources. HTTPS is default. Literal
loopback HTTP requires an explicit initialisation argument, recorded as a distinct
transport mode in private state. A subscription cannot grant itself that mode.

Initialise a private Linux directory with immutable configuration, an interprocess
lock, retained staging and committed package files. Sync processes the bounded list
in order. It revalidates every existing package before calling it cached. Missing
packages are fetched, checked, fsynced in staging, atomically renamed into the private
package directory and directory-fsynced before reporting preservation. Full valid
staging may recover after revalidation; partial, modified or unexpected state fails
closed and remains available for inspection. No automatic deletion repairs failures.

A failure stops the pass, preserving earlier completed packages. Retry the same
subscription; verified retained packages require no network access and are labelled
cached/revalidated, never newly downloaded or mathematically reproduced. A cached
bundle can be exported to a new private output while the source registry is offline.
Only selected package identities may be exported. Preserve all licence and attribution
bytes. No public redistribution or legal compatibility is inferred from retrieval.

Lock across each sync/status/export operation. Bound each network operation using
the existing 15-second budget, and state to 16 committed plus 16 staged bundle files
of at most 16 MiB each. Use an external filesystem quota for block/metadata overhead.
An interrupted commit can leave valid staged state; an uncommitted partial file is
not silently overwritten. The host, owner and directory ancestors are trusted.
Controlled restart tests do not prove physical power-loss behaviour.

Commands: mirror init DIRECTORY --subscription FILE [--allow-loopback-http],
mirror sync DIRECTORY, mirror status DIRECTORY, mirror export DIRECTORY PACKAGE_ID
--output NEW_BUNDLE. Status revalidates retained bytes and reports missing packages
without declaring missing knowledge false. Signing, publication intent, registry
republication, network discovery, attestation exchange and operator diversity are
separate milestones. This establishes selected pull preservation, not full federation.
