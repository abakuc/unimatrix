#!/usr/bin/env bash
# Called after successful positive proofs; all execution is on the research runner.
set -euo pipefail
repo="$1"
evidence="$2"
backend="$RUNNER_TEMP/aeneas/backends/lean"
mkdir -p "$evidence/negative/rust/src" "$evidence/negative/generated"
cp "$repo/verification/aeneas/pilot/Cargo.toml" "$repo/verification/aeneas/pilot/Cargo.lock" "$evidence/negative/rust/"
python3 - "$repo/verification/aeneas/pilot/src/lib.rs" "$evidence/negative/rust/src/lib.rs" <<'PY'
import pathlib,sys
text=pathlib.Path(sys.argv[1]).read_text()
old='credit.0.checked_add(amount.0)'
assert text.count(old)==1
pathlib.Path(sys.argv[2]).write_text(text.replace(old,'credit.0.checked_sub(amount.0)'))
PY
export PATH="$RUNNER_TEMP/aeneas:$RUNNER_TEMP/lean-4.36.0-linux/bin:$PATH"
export RUSTUP_TOOLCHAIN=nightly-2026-11-25
export CARGO_TARGET_DIR="$RUNNER_TEMP/aeneas-negative-target"
cd "$evidence/negative/rust"
charon cargo --preset=aeneas --dest-file "$evidence/negative/ledger.llbc" > "$evidence/negative/charon.log" 2>&1
aeneas -backend lean -dest "$evidence/negative/generated" "$evidence/negative/ledger.llbc" > "$evidence/negative/aeneas.log" 2>&1
cd "$backend"
cp "$evidence/negative/generated/Ledger.lean" Ledger.lean
lake env lean -o .lake/build/lib/lean/Ledger.olean Ledger.lean > "$evidence/negative/generated-check.log" 2>&1
if lake env lean PilotProofs.lean > "$evidence/negative/proof.log" 2>&1; then
  echo 'Incorrect debit-both-sides implementation unexpectedly satisfied conservation.' >&2
  exit 1
fi
python3 - "$evidence/negative/proof.log" <<'PY'
import pathlib,sys
text=pathlib.Path(sys.argv[1]).read_text()
if 'omega could not prove the goal' not in text and 'unsolved goals' not in text:
    raise SystemExit('Negative control failed for an unexpected reason')
print('UNIMATRIX_AENEAS_NEGATIVE conservation_mutant_rejected')
PY
sha256sum "$evidence/negative/rust/src/lib.rs" "$evidence/negative/generated/Ledger.lean" > "$evidence/negative/inputs.sha256"
