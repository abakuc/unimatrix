# Aggregate replay resource and cleanup experiment

Status: research contract; not a production worker or native mathematical adapter.
Only reviewed fixture programs run on an ephemeral GitHub-hosted Linux VM. This
experiment creates uniquely named temporary systemd units on that VM, never on the
local coordinator. It must refuse missing cgroup-v2/systemd prerequisites.

Retain the existing minimal Bubblewrap profile, per-process limits, explicit Lean
worker/stack settings and valid/weakened proof controls. Factor the profile into
one shared module without changing its arguments. Add a dedicated parent slice per
experiment, configured before execution with aggregate memory.max, memory.swap.max=0,
pids.max and cpu.max limits. Inspect the actual cgroup files before any stress
fixture starts; configured unit text alone is not evidence of an enforced bound.

Execute as the unprivileged runner UID/GID in a transient Type=exec service. Delegate
no cgroup authority; set NoNewPrivileges=yes, KillMode=control-group, OOMPolicy=kill,
RuntimeMaxSec and a one-second stop grace with SIGKILL enabled. Clear the execution
environment, retain minimal read-only mounts and expose no cgroup filesystem to
submitted data. The host systemd manager owns the deadline, independently of the
client command timeout. Preserve the parent slice until its kernel counters and
population can be inspected. Remove only the uniquely owned units and unit file.

Required controls:
- Valid exported proof passes under a 1 GiB aggregate memory cap, 64-task limit,
  one-CPU quota and 60-second wall deadline. Weakened theorem fails specifically for
  statement mismatch, not infrastructure refusal.
- A reviewed bounded allocation exceeds a 128 MiB aggregate cap; the run fails and
  the parent memory.events records an OOM kill. It is resource exhaustion, never
  mathematical failure.
- A bounded fork fixture reaches a 32-task group cap with EAGAIN; pids.events in the owned cgroup hierarchy must
  record a maximum-limit event, and the fixture must reap its children.
- Two short busy workers under a 10% CPU quota produce cpu.stat throttling evidence;
  this is limit qualification, not a performance benchmark.
- A parent plus separately sessioned descendant ignore SIGTERM. The fixture must
  report readiness before the two-second service deadline; systemd must report
  timeout and the entire group must become unpopulated. A successful launcher/client
  return or SIGKILL signal alone cannot establish cleanup.

After every case require cgroup.events populated=0 and no descendant cgroup task
entries before stopping the slice; verify its cgroup disappears after cleanup.
Use bounded polling. Failure to observe quiescence or remove resources fails the
experiment. Keep result, effective limits, event counters, supervisor properties,
input/profile/tool identities and scoped logs in run artifacts, including failures.
Never classify a generic nonzero checker exit as proof invalidity. Existing finite
Allium admission assumptions and five model controls remain unchanged; this rig
adds execution evidence, not a Rust implementation proof or protocol-model proof.

Trusted components include the runner VM, kernel, systemd manager, controller,
Bubblewrap, system libraries and selected Lean toolchain. Passing these fixtures
still does not establish hostile parser containment, all crash/reboot scenarios,
installed-toolchain validation, cross-platform support, independent operator
verification or production readiness. Native CLI mathematical execution remains
unavailable until its full adapter contract and qualification are complete.

Retain terminal service properties with RemainAfterExit=yes; the launcher does not
wait for completion. Poll the supervisor, require quiescence before administrative
cleanup, and then remove the owned slice. Run the timeout control both inside the
shared Bubblewrap profile and as a direct, fixed reviewed canary, so SIGKILL of a
TERM-resistant main process is demonstrated independently of namespace teardown.
Only that fixed canary may bypass Bubblewrap; it accepts no submitted code.

Run 48801117765 accepted valid proof, rejected weakened statement and recorded
an aggregate OOM kill, with quiescence and removal in each case. It then failed
the task criterion because only parent pids.events had been inspected. Linux
v6.8 kernel/cgroup/pids.c records a rejected fork on the calling task's cgroup,
including when an ancestor limit rejects it. Sample the owned descendant hierarchy
while the finite fixture remains alive, retaining actual kernel max events. Do not
accept EAGAIN alone or drop the required event evidence. Full failed records remain
with the run. This corrects evidence collection, not the configured task bound.
