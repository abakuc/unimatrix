# Bounded parser fuzz qualification

The initial candidate campaign passed in [PR 26](https://github.com/abakuc/unimatrix/pull/26).
Each new candidate needs its own exact-source receipt; this document is not evidence.
Use cargo-fuzz 0.13.2, libfuzzer-sys 0.4.13 and nightly-2026-11-25 on a remote
Linux runner. Production toolchain remains unchanged. The isolated fuzz workspace
does not add a runtime dependency to the CLI or portable verifier.
Shared dependency versions and checksums must match the application lock. The
workflow rejects drift so this campaign cannot silently test newer crypto/parser
dependencies than the application. Extraction/fuzz compiler differences remain
explicit; this does not establish equivalence between Rust compiler versions.

The target feeds arbitrary bytes to the bundle, manifest, checkpoint, history and
portable operation parsers. Successful parses must preserve their identity/root
through round-trip. Panics and AddressSanitizer findings fail the run. Valid public
conformance vectors seed deeper parser paths. No source proof execution, signing,
filesystem or network operations occur in the target.

The initial campaign uses seed 17, 60 seconds, maximum input 65536 bytes, a two-second
per-input timeout and 2 GiB RSS limit, inside a network-disabled namespace. Existing
large-input/resource tests remain required: this campaign cannot reach every maximum
protocol size or prove exhaustive memory safety, correctness or absence of flaws.
The wrapper requires a successful fuzzer exit and nonzero executed inputs, retaining
logs, final corpus, crash artifacts and input/tool/binary hashes for 30 days.
A separate fixed-input canary must report the intentional panic and libFuzzer crash
diagnostic with exit 77 before the real campaign can count as passing. This qualifies
panic detection in the rig; it is not a deliberately weakened production parser.

The libFuzzer C++ runtime and sanitizer are qualification-only trusted dependencies;
their unsafe internals do not relax the first-party protocol crates' unsafe ban.
libfuzzer-sys includes NCSA-licensed runtime source, separate from Unimatrix's MIT
licence. Dependency policy must evaluate the isolated workspace too.

Upstream references: [cargo-fuzz releases](https://github.com/rust-fuzz/cargo-fuzz/releases),
[Rust Fuzz Book](https://rust-fuzz.github.io/book/cargo-fuzz/tutorial.html),
[libfuzzer-sys 0.4.13](https://docs.rs/crate/libfuzzer-sys/0.4.13).
