# Minimal export sandbox experiment

Status: proposed research qualification, not a production worker profile.
Only reviewed first-party probe inputs run here. No public submission endpoint.

Replay the already bound/configured proof exports with an outer bubblewrap
boundary: new user, PID, IPC, UTS and network namespaces, read-only system software
and pinned toolchain mounts, a read-only project containing data/configuration only,
private bounded /tmp, no host home/workspace mount, no ambient credentials, no
inherited input, a new session and parent-death termination. Explicit per-process
CPU, address-space, file-size and descriptor limits supplement the namespace boundary.
Do not interpret these per-process limits as aggregate process/memory accounting.

The valid fixture must still pass and the weakened theorem must fail specifically
for statement mismatch. A reviewed shell canary must see neither an environment
secret nor a host file secret, must fail writing the project, and must fail reaching
a listener in the host network namespace. The network control must first show that
the host listener is reachable outside the boundary. Any missing prerequisite or
unexpected denial on the positive fixture fails the experiment; never bypass the
sandbox to get a green result.

Record exact bubblewrap, prlimit, toolchain, configuration and export hashes, limits,
command profile and diagnostics in runner artifacts. Keep compact results queryable.
The existing source build experiment remains separate and is not protected by this
new replay-only outer boundary. No claim of complete sandbox qualification follows
from the canaries. Aggregate resource control, descendant cleanup after timeout,
adversarial parser/resource cases, portability and host/kernel/namespace TCB review
remain required before a native hostile-input adapter is enabled.

Initial rebased experiment 48795724093 failed before canary execution because the
Ubuntu 22.04 package lacks --size. Retain the failure. Build Bubblewrap 0.13.1 from
the upstream release archive with SHA-256
0e85c8702248b8dd64144f594147553650cdd0e4c951690345faace79c217c4d
on the runner and record compiler/Meson/version/binary evidence. This changes the
research tool prerequisite, not the required tmpfs bound or expected outcomes.
The runner compiler and system libraries remain trusted; upstream build tests are
not claimed as performed. The inner upstream comparator still uses its packaged
Bubblewrap inside the outer boundary.

Run 48796192247 passed all access canaries but the positive Lean fixture failed
with thread creation unavailable under the explicit 4 GiB address-space bound.
Pinned upstream src/runtime/thread.cpp defaults each 64-bit Lean thread stack to
1 GiB; src/runtime/object.cpp selects hardware concurrency unless LEAN_NUM_THREADS
is set. The replay profile now explicitly uses LEAN_NUM_THREADS=1 and
LEAN_STACK_SIZE_KB=65536 (64 MiB), supported by those pinned runtime sources.
The address-space, process and CPU limits are unchanged. This is a documented
resource configuration adjustment, not a mathematical failure or removed check.

Run 48796719969 passed the stronger access/resource canaries and started Lean,
but upstream checker setup could not resolve Bubblewrap: its whichExe helper
executes `which`, whose distribution symlink traverses the intentionally absent
/etc/alternatives directory. Bind only the resolved software file at /support/which
and put that directory first on PATH. Record its hash. Do not expose host /etc
or remove the upstream sandbox check. The built-in checker also uses nested
namespaces; the outer tmpfs bound is not aggregate disk/memory accounting.

Run 48797287466 passed canaries and reached the built-in kernel, but the inner
Bubblewrap could not create /home after binding its root read-only. Create empty
/home, /root and /run/user mount-point directories in the outer namespace, and
assert they contain no host content. Do not bind host directories or make the
root writable. Preserve the failure as infrastructure setup: the comparator's
"kernel rejected" wrapper message and exit 1 alone do not establish proof invalidity.

Run 48797678926 identified the remaining absent /var mount point. Review of pinned
Lake/CLI/Check.lean's complete buildSandboxArgs and forbiddenPaths lists confirms
that /home, /root, /run/user, /tmp, /dev, /proc, /run and /var are required targets.
Add empty /var and assert it has no host contents; /run already exists as the parent
of /run/user. No host directory is introduced and no required check is removed.
