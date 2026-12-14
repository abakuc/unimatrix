# GitHub report projection

Run this pinned action only from a default-branch `workflow_run: completed`
workflow with `actions: read`, `contents: read`, `issues: write` and
`pull-requests: write`. Do not check out the triggering PR, execute its code,
restore its caches or download its artifacts in this privileged workflow.
The Go host reads authenticated GitHub run/job metadata, not executable reports.

Required inputs: `token: ${{ github.token }}` and `workflow-path` (defaults to
`.github/workflows/ci.yml`). Optional `tracking-issue` selects an existing issue
for current default-branch results. PR results update one bot-owned comment on
their current open PR. Missing PR associations (including some fork events) do
not fall back to attacker-supplied issue numbers; inspect the Actions summary.

The producer job must be named `test`, with steps named
`Project tests (race, offline)` and `Verify reusable convergence knowledge`.
Changing those names makes the presentation inconclusive, not silently passing.
Labels `unimatrix:passed`, `unimatrix:failed`, `unimatrix:inconclusive` concern
configured CI checks, not application correctness or approval. Provision these
labels in the repository before enabling reporting. Other labels are preserved.

Serialize reporting with a repository-wide concurrency group and
`cancel-in-progress: false`. Bound the event to the exact run/attempt and skip
superseded PR heads/default-branch commits. Updates preserve original run history.
The report workflow only becomes active once installed on the default branch.
One small reporting runner remains; tests and expensive verification run once.
No Abakuc token or publication to a catalogue is involved.

Comments are mutable convenience projections. Candidate workflows can themselves
be modified; their success is project-reported CI, not cryptographic evidence of
honest execution. Original bound reports remain in the producer's artifacts.
