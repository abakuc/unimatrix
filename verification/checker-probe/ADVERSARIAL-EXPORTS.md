# Bounded adversarial export replay

Extend the aggregate resource experiment with reviewed proof-data controls before
enabling a native mathematical adapter. No source submissions or public execution
endpoint is introduced. The existing admission Allium model still assumes checker,
statement and axiom facts; these experiments evaluate their adapter prerequisites,
not a formal proof of the parser or Rust implementation.

Export the already reviewed incomplete and unapproved-axiom fixture modules. Replay
their data under the same minimal namespace profile and independently supervised
cgroup limits as the valid and weakened controls. Require the exact sorryAx and
invented-axiom rejection reasons with comparator exit 1. A timeout, OOM, signal,
missing checker, unavailable sandbox or generic build failure cannot satisfy them.

Replay a bounded malformed-data corpus: empty export, invalid JSON, invalid UTF-8,
unknown record schema, a one-MiB invalid record and a truncated JSON record. These
are parser/format controls, not claims of mathematically false theorems. Require an
ordinary comparator exit 1, a parser diagnostic (or the expected missing-statement
diagnostic for an empty export), no acceptance message, no build,
export or dependency resolution, and no OOM or timeout. Record bounded diagnostic
excerpts and full logs as run artifacts. If the pinned parser accepts an unexpected
format, retain the failure and investigate rather than changing the gate to pass it.

After every case require quiescence before administrative cleanup and removal of
the owned cgroup. Record exact input file digests, limits, checker/tree identity and
source revision. Retain the previous seven resource controls unchanged.

These finite cases do not establish memory safety of all parser inputs, absence of
kernel vulnerabilities, or exhaustive fuzz coverage. The full upstream checker,
host kernel, systemd and controller remain trusted. Unknown failures remain
inconclusive in a future adapter. Upstream source at the pinned v4.36.0 release,
not master documentation, determines supported flags and result semantics.

The v4.36.0 export reader skips a metadata line before parsing NDJSON records.
Malformed record fixtures therefore include a metadata line so they exercise the
record parser, rather than only the missing-statement path. Empty data must fail
specifically because the registered theorem is absent. Source references:
`src/LeanExport/Parse.lean`, `src/lake/Lake/Check/Compare.lean` and
`src/lake/Lake/CLI/Check.lean` at leanprover/lean4 v4.36.0.
