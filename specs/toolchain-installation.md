# Offline Lean installation binding

This increment refines the `binding` prerequisite in local-verification.allium.
It does not derive the model's checker, statement or axiom facts. The existing
initial valuation and five guard-removal controls remain applicable and unchanged.

`check-toolchain --offline BUNDLE --request REQUEST --installation DIRECTORY`
first checks bundle integrity, all seven expected input identities and the Lean
policy. It then validates the selected toolchain descriptor and hashes a local
installation. No executable is run, installed or downloaded. Success reports an
installation snapshot match, execution not performed and mathematics not evaluated.

The descriptor has exactly schema, version, target, archive_sha256 and tree_sha256.
Schema is `unimatrix.lean-toolchain.v1`; version is `4.36.0`; target is
`x86_64-unknown-linux-gnu`; archive_sha256 is the approved upstream archive digest
`2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb`.
tree_sha256 is 64 lowercase hexadecimal characters. Maximum descriptor size is
4096 bytes; missing, duplicate and unknown fields fail. The archive identity is
an approved provenance reference, not proof that an arbitrary supplied tree was
extracted from that archive. The caller must independently trust the selected
toolchain object; CI derives its tree digest after checking the upstream archive.

Tree identity is SHA-256 over `unimatrix\0toolchain-tree\0v1\0`, a u32 big-endian
entry count, then records sorted by UTF-8 relative path bytes. Each record contains
one ASCII type byte (`d`, `f`, `l`), u32 path byte length, path bytes, u32 mode.
Directory/file modes contain only permission bits 0777; symlink mode is zero.
File records additionally contain u64 byte length and the raw 32-byte SHA-256 of
file contents. Symlink records contain u32 target byte length and target bytes.
Directories, including empty ones, are records. The root itself is not a record.
Ownership, timestamps and storage location are not identity-bearing. Paths use `/`.

Linux x86-64 only for this profile. Require a real directory root, valid UTF-8
paths/targets, no control characters or backslashes, <=4096 bytes per path/target,
<=64 directory levels, <=100000 entries, <=1 GiB per file and <=8 GiB total bytes.
Reject special files, hard-linked regular files and special permission bits.
Symlinks must be relative, resolve successfully inside the installation, and are
never traversed by the inventory walker. Missing files and read errors are I/O
failures; unsupported profiles, structural limits and mismatches are invalid input.
Final-component file opens use Linux O_NOFOLLOW and O_NONBLOCK and recheck type,
size and file identity. Required bin/lean and bin/lake must resolve within the tree
to executable regular files. No shell, version output or contributor status is trusted.

This is a snapshot check of a quiescent operator-controlled tree, not an immutable
execution handle. Concurrent replacement of ancestor directories and writes by
the operator are outside this contract. A future execution adapter must establish
an immutable execution boundary and bind it again; it may not reuse this report as
authority. Symlink safety and hash equality alone do not approve a checker.

Qualify independent Node/Rust tree conformance on the checksum-pinned release;
changed bytes, mode, missing/extra entries, external/broken symlinks, FIFO,
hardlinks, unsupported descriptor, duplicate fields, wrong request binding and
oversized files. Run CLI checks with networking disabled. Full tree bytes and
qualification remain on GitHub. No installed-tree check is a mathematical proof.
