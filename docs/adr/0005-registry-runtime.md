# Registry runtime isolation and initial storage

Status: candidate under remote qualification.

Keep Axum/Tokio/Hyper and filesystem operations in apps/registry, outside the
portable core and attestation crates. Pin Axum 0.8.8, Tokio 1.51.6, Hyper 1.8.1,
hyper-util 0.1.19 and fs2 0.4.3; resolve and audit the complete lock remotely.
Upstream compatibility inputs:
- https://raw.githubusercontent.com/tokio-rs/axum/axum-v0.8.8/axum/Cargo.toml
- https://raw.githubusercontent.com/tokio-rs/tokio/tokio-1.51.6/tokio/Cargo.toml
- https://raw.githubusercontent.com/hyperium/hyper/v1.8.1/Cargo.toml
- https://raw.githubusercontent.com/hyperium/hyper-util/v0.1.19/Cargo.toml
- https://docs.rs/fs2/0.4.3/fs2/

Use bounded immutable record directories, atomic rename and explicit fsync rather
than introduce a database and migrations for the first small registry. The data lock
serializes policy activation and commits across cooperating processes. fs2 supplies
OS locking; first-party code remains safe Rust. These runtime dependencies and the
Linux filesystem are part of the service TCB, not the mathematical checker TCB.
The service never executes proofs or holds publisher signing keys.

Tradeoffs: bounded small stores, advisory locks, one server per store, logical-byte
quotas and operator-controlled ancestors. This is not a hostile-host isolation
boundary or power-loss proof. SQLite and rebuildable richer indexes remain an
extension if measured workload requires them. Source callbacks or arbitrary custom
storage paths cannot be supplied in protocol requests.

The first candidate Tokio 1.49.0 was rejected by the unchanged advisory gate for
RUSTSEC-2026-0386. Use the patched 1.51.6 line (upstream MSRV 1.71) and requalify
the exact lock; no advisory exception or suppression is introduced.
https://rustsec.org/advisories/RUSTSEC-2026-0386
