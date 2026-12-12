# Bounded local transparency history snapshots

A local log snapshot retains ordered entry bytes for one selected LogId. It can
produce a root, inclusion paths, consistency paths and an unsigned checkpoint claim.
It is not a publication service, persistent global log or proof of record truth.
Entries are opaque bounded bytes; recording a package ID does not publish or validate
that package. No network disclosure or mathematical execution occurs.

The immutable UMLG transport is magic UMLG NUL 0x01, then the exact 68 ASCII bytes
of LogId, u16 big-endian entry count, and each entry's u32 big-endian length followed
by raw bytes. Reject trailing/truncated bytes, invalid log IDs, unsupported transport,
more than 4096 entries, entries over 1 MiB or snapshots over 16 MiB. Roots are always
recomputed; no serialized qualified state or cached root is trusted. The shared bounded
wire reader is used for both package and log transports.

A private LogSnapshot holds validated entries and leaf hashes. append borrows its
parent and requires the parent's independently selected expected root and size. It
returns a new snapshot containing exactly the old ordered entries followed by the new
entry. Failure leaves the borrowed parent unchanged. No replacement/reordering API
exists. An operator can still create conflicting histories independently; signatures,
previous checkpoints and witness observations are needed to detect those conflicts.

Root/path generation uses the established binary history tree. Tree size is bounded;
recursive generator depth is bounded by that size. Verification stays the existing
iterative algorithm and is tested against independent Node generation. Proofs for
empty/equal prefixes retain their existing limited meaning. Inclusion of an empty
snapshot, out-of-range positions and impossible prefix sizes fail.

CLI outputs are new private Linux files; existing paths are never overwritten.
init/append preserve existing source bytes. Crashes may leave a partial new file;
readers reject it and no automatic deletion/repair is performed. The operator controls
parent directories and supplies quiescent source files. Snapshots are local portable
artifacts, not an atomic multiwriter service or durable witness observation store.

```
unimatrix log init --log LOG_ID --output NEW_SNAPSHOT
unimatrix log append SNAPSHOT --expect-root HASH --expect-size N --entry FILE --output NEW_SNAPSHOT
unimatrix log inspect SNAPSHOT
unimatrix log checkpoint SNAPSHOT --output NEW_CHECKPOINT_JSON
unimatrix log inclusion SNAPSHOT --index N --output NEW_PATH_JSON
unimatrix log consistency SNAPSHOT --first-size N --output NEW_PATH_JSON
```

Generated checkpoints are unsigned; the separate checkpoint sign command controls
key access. A consistency proof requires independent previous-root selection when
consumed; the generator's claimed prefix root is not itself a trust anchor. Invalid
input returns 2, unsupported private output host 3, local I/O 4.

Allium admission assumes validated parent binding, prefix preservation and resource
limits. Each guard has a negative control; this is not Rust refinement, cryptographic
proof or filesystem crash/atomicity proof. Native controls must exercise parent byte
preservation, wrong expected roots/sizes, malformed/truncated snapshots, no-clobber,
proof verification and checkpoint/witness composition.
