# Local content-addressed preservation

A local store retains complete bounded verification bundles by immutable package
identity. It is an explicitly selected filesystem directory, not a registry, public
publication service, trust root or durable availability promise. No account, network
or checker is required for these integrity operations. The deterministic core
continues to have no filesystem dependency.

`store init DIRECTORY` creates a new private directory. Existing paths fail.
`pin --offline BUNDLE --expect PACKAGE_ID --store DIRECTORY` checks the supplied
bundle against the selected identity before opening a destination. A new file is
created exclusively, written and synchronized. Directory synchronization follows.
Successful existing entries are revalidated against their identity and reused,
never overwritten. A different valid transport profile for the same immutable
package can reuse the existing entry. All dependency objects are already present
in each complete bundle; no external dependency is silently omitted.

`pull PACKAGE_ID --store DIRECTORY --output NEW_BUNDLE` retrieves by content ID.
`export PACKAGE_ID --store DIRECTORY --output NEW_BUNDLE` has identical portable
bundle semantics. Both revalidate persisted bytes and use private exclusive output
creation. The output remains suitable for `verify --offline` and the explicit native
replay adapter with its independent toolchain/trust inputs. No stored qualified Rust
state, cached mathematical verdict or signature authority is deserialized.

Initial adapter: Linux only. The root must be a non-symlink directory owned by the
current user, with no group/other or special permission bits. Stored files must be
regular, single-link, similarly private and owned by that user. Open files using
no-follow and nonblocking semantics, validate the opened file metadata, and bound
reads to the bundle limit. Content-derived filenames use only the validated package
ID's fixed kind and lowercase digest. Ancestor directories and the host are under
operator control; hostile concurrent directory replacement is outside this adapter.

A crash or interrupted write can leave an incomplete addressed file. Future reads
and pins must reject it; never silently repair, replace or declare it valid. A user
may restore it from an independently retained validated backup through a separate
manual recovery process. No automatic deletion or garbage collection is introduced.
A concurrent pin observing an incomplete entry may fail and be retried after the
first writer completes. This is not a transactional multi-user registry.

All reports separate integrity from mathematical, specification, implementation and
empirical verification, which remain not evaluated. `existing_valid` describes
revalidated storage reuse, not fresh proof execution. Local storage errors, permission
failures and missing files are infrastructure failures, not mathematical failures.
Unsupported platforms return exit 3; malformed identity/content/privacy inputs return
2; I/O returns 4. No public disclosure is implied by preserving private artifacts.

The finite store-admission model requires integrity, expected identity and private
boundary facts before recording storage. Those facts must be established by adapters;
model checking does not prove filesystem crash consistency, permissions or Rust code.
Guard-removal controls and real CLI conformance must remain separate evidence.
