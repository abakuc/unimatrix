//! Linux exported-proof execution. Received reports never construct CompletedReplay.
use crate::{invalid, io_error, read, toolchain, Failure};
use std::path::Path;
use unimatrix_core::*;

pub struct CompletedReplay {
    report: String,
    exit: u8,
}
impl CompletedReplay {
    pub fn into_output(self) -> (String, u8) {
        (self.report, self.exit)
    }
}
pub fn verify(
    bundle: &str,
    request: &str,
    installation: &str,
    sandbox: &str,
    sandbox_digest: &str,
    evidence: &str,
) -> Result<CompletedReplay, Failure> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::verify(
            bundle,
            request,
            installation,
            sandbox,
            sandbox_digest,
            evidence,
        )
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = (
            bundle,
            request,
            installation,
            sandbox,
            sandbox_digest,
            evidence,
        );
        Err(Failure {
            code: "unsupported_execution_platform",
            exit: 3,
        })
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        collections::BTreeMap,
        fs::{self, File, OpenOptions},
        io::{Read, Write},
        os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        path::PathBuf,
        process::{Command, Stdio},
        thread,
        time::{Duration, Instant},
    };
    const LOG_LIMIT: usize = 8 * 1024 * 1024;
    fn unavailable(code: &'static str) -> Failure {
        Failure { code, exit: 3 }
    }
    fn sha(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }
    fn private_file(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_error)?;
        f.write_all(bytes).map_err(io_error)?;
        f.sync_all().map_err(io_error)
    }
    struct Control {
        dir: PathBuf,
        commands: Vec<serde_json::Value>,
    }
    impl Control {
        fn command(
            &mut self,
            program: &str,
            args: &[String],
            privileged: bool,
        ) -> Result<String, Failure> {
            let stdout = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.dir.join("control.stdout"))
                .map_err(io_error)?;
            let stderr = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(self.dir.join("control.stderr"))
                .map_err(io_error)?;
            let mut command = Command::new("/usr/bin/timeout");
            command.args([
                "--signal=TERM",
                "--kill-after=1s",
                "15s",
                "/usr/bin/prlimit",
                "--fsize=1048576",
                "--",
            ]);
            if privileged {
                command.args(["/usr/bin/sudo", "-n"]);
            }
            let status = command
                .arg(program)
                .args(args)
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("LANG", "C.UTF-8")
                .stdin(Stdio::null())
                .stdout(stdout)
                .stderr(stderr)
                .status()
                .map_err(|_| unavailable("supervisor_unavailable"))?;
            let out = read(&self.dir.join("control.stdout"), 1024 * 1024)?;
            let err = read(&self.dir.join("control.stderr"), 1024 * 1024)?;
            self.commands.push(
                serde_json::json!({"program":program,"args":args,"privileged":privileged,
                "exit":status.code(),"stdout_sha256":sha(&out),"stderr_sha256":sha(&err)}),
            );
            fs::write(
                self.dir.join("commands.json"),
                serde_json::to_vec(&self.commands).map_err(|_| invalid("report_encoding"))?,
            )
            .map_err(io_error)?;
            if !status.success() {
                return Err(unavailable("supervisor_command_failed"));
            }
            String::from_utf8(out)
                .map(|s| s.trim().to_owned())
                .map_err(|_| unavailable("invalid_supervisor_output"))
        }
        fn ctl(&mut self, args: &[&str]) -> Result<String, Failure> {
            self.command(
                "/usr/bin/systemctl",
                &args.iter().map(|s| (*s).into()).collect::<Vec<_>>(),
                true,
            )
        }
    }
    fn kernel(path: &Path, name: &str) -> Result<String, Failure> {
        String::from_utf8(read(&path.join(name), 16384)?)
            .map(|s| s.trim().to_owned())
            .map_err(|_| unavailable("invalid_cgroup_observation"))
    }
    fn pairs(text: &str, delimiter: char) -> Result<BTreeMap<String, String>, Failure> {
        let mut result = BTreeMap::new();
        for line in text.lines() {
            let (k, v) = line
                .split_once(delimiter)
                .ok_or(unavailable("invalid_supervisor_output"))?;
            if result.insert(k.into(), v.into()).is_some() {
                return Err(unavailable("invalid_supervisor_output"));
            }
        }
        Ok(result)
    }
    fn no_tasks(path: &Path, depth: usize) -> Result<bool, Failure> {
        if depth > 8 {
            return Err(unavailable("unexpected_cgroup_hierarchy"));
        }
        if !kernel(path, "cgroup.threads")?.is_empty() {
            return Ok(false);
        }
        let mut count = 0;
        for item in fs::read_dir(path).map_err(io_error)? {
            let item = item.map_err(io_error)?;
            if item.file_type().map_err(io_error)?.is_dir() {
                count += 1;
                if count > 16 || !no_tasks(&item.path(), depth + 1)? {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
    fn quiescent(path: &Path) -> Result<bool, Failure> {
        for _ in 0..50 {
            if pairs(&kernel(path, "cgroup.events")?, ' ')?
                .get("populated")
                .map(String::as_str)
                == Some("0")
                && no_tasks(path, 0)?
            {
                return Ok(true);
            }
            thread::sleep(Duration::from_millis(100));
        }
        Ok(false)
    }
    fn profile(installation: &Path, which: &Path, work: &Path) -> Vec<String> {
        let mut a: Vec<String> = [
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
            "--clearenv",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind",
            "/lib",
            "/lib",
            "--ro-bind",
            "/lib64",
            "/lib64",
            "--dir",
            "/home",
            "--dir",
            "/root",
            "--dir",
            "/run/user",
            "--dir",
            "/var",
            "--symlink",
            "usr/bin",
            "/bin",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--size",
            "67108864",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        a.extend([
            installation.to_string_lossy().into_owned(),
            "/toolchain".into(),
            "--dir".into(),
            "/support".into(),
            "--ro-bind".into(),
            which.to_string_lossy().into_owned(),
            "/support/which".into(),
        ]);
        a.extend(
            [
                "--setenv",
                "PATH",
                "/support:/toolchain/bin:/usr/bin:/bin",
                "--setenv",
                "HOME",
                "/tmp",
                "--setenv",
                "LANG",
                "C.UTF-8",
                "--setenv",
                "LEAN_NUM_THREADS",
                "1",
                "--setenv",
                "LEAN_STACK_SIZE_KB",
                "65536",
                "--ro-bind",
            ]
            .into_iter()
            .map(String::from),
        );
        a.extend([
            work.to_string_lossy().into_owned(),
            "/work".into(),
            "--chdir".into(),
            "/work".into(),
            "--".into(),
        ]);
        a.extend(
            [
                "/toolchain/bin/lake",
                "comparator",
                "--config",
                "config.json",
                "--challenge-from-export",
                "challenge.export",
                "--solution-from-export",
                "solution.export",
            ]
            .into_iter()
            .map(String::from),
        );
        a
    }
    #[derive(Debug)]
    enum Outcome {
        Accepted,
        Nonacceptance,
        Timeout,
        ResourceExhaustion,
    }
    impl Outcome {
        fn name(&self) -> &'static str {
            match self {
                Self::Accepted => "accepted",
                Self::Nonacceptance => "checker_nonacceptance",
                Self::Timeout => "timeout",
                Self::ResourceExhaustion => "resource_exhaustion",
            }
        }
    }
    struct Observed {
        outcome: Outcome,
        supervisor: BTreeMap<String, String>,
        memory: String,
        stdout: Vec<u8>,
        stderr: Vec<u8>,
        limits: BTreeMap<String, String>,
        systemd: String,
    }
    // A diagnostic cannot establish invalidity or change admission.
    fn rejection_reason(result: &Observed) -> &'static str {
        if result.supervisor.get("Result").map(String::as_str) != Some("exit-code")
            || result.supervisor.get("ExecMainStatus").map(String::as_str) != Some("1")
        {
            return "unclassified";
        }
        classify_diagnostic(&result.stdout, &result.stderr)
    }

    fn classify_diagnostic(stdout: &[u8], stderr: &[u8]) -> &'static str {
        let (Ok(out), Ok(err)) = (std::str::from_utf8(stdout), std::str::from_utf8(stderr)) else {
            return "unclassified";
        };
        let Some(line) = err.strip_suffix('\n') else {
            return "unclassified";
        };
        if line.chars().any(char::is_control)
            || out.contains("accepts the solution")
            || out.contains("Your solution is okay!")
        {
            return "unclassified";
        }
        if out.contains("kernel rejected the solution") {
            return if out.ends_with("Lean default kernel rejected the solution\n")
                && line == "error: Lean default exited with 1"
            {
                "kernel_nonacceptance"
            } else {
                "unclassified"
            };
        }
        let named = |prefix: &str| {
            line.strip_prefix(prefix)
                .and_then(|s| s.strip_suffix('\''))
                .is_some_and(|name| !name.is_empty() && !name.contains('\''))
        };
        if named("error: Illegal axiom detected: '") {
            "axiom_policy_rejection"
        } else if named("error: Challenge and solution theorem statement do not match: '") {
            "statement_mismatch"
        } else if line.starts_with("error: Invalid JSON: ") {
            "malformed_export"
        } else {
            "unclassified"
        }
    }

    struct Job {
        slice: String,
        service: String,
        unit_file: String,
        cgroup: PathBuf,
        created: bool,
        launched: bool,
    }
    impl Job {
        fn cleanup(&self, control: &mut Control) -> Result<(), Failure> {
            if !self.created {
                return Ok(());
            }
            let mut failed = false;
            if self.launched {
                failed |= control.ctl(&["stop", &self.service]).is_err();
            }
            // A stopped transient unit can already have been collected by systemd.
            let _ = control.ctl(&["reset-failed", &self.service]);
            failed |= control.ctl(&["stop", &self.slice]).is_err();
            failed |= control
                .command("/usr/bin/rm", &["--".into(), self.unit_file.clone()], true)
                .is_err();
            failed |= control.ctl(&["daemon-reload"]).is_err();
            for _ in 0..50 {
                if !self.cgroup.exists() {
                    break;
                }
                thread::sleep(Duration::from_millis(100));
            }
            if failed || self.cgroup.exists() || Path::new(&self.unit_file).exists() {
                Err(unavailable("cleanup_unconfirmed"))
            } else {
                Ok(())
            }
        }
    }
    fn execute(
        control: &mut Control,
        job: &mut Job,
        installation: &Path,
        sandbox: &Path,
        uid: u32,
        gid: u32,
    ) -> Result<Observed, Failure> {
        let systemd = control.command("/usr/bin/systemd", &["--version".into()], false)?;
        let definition = "[Unit]\nDescription=Unimatrix offline exported proof\n[Slice]\nMemoryAccounting=yes\nMemoryMax=1073741824\nMemorySwapMax=0\nTasksAccounting=yes\nTasksMax=64\nCPUAccounting=yes\nCPUQuota=100%\nCPUQuotaPeriodSec=100ms\n";
        private_file(&control.dir.join("slice.unit"), definition.as_bytes())?;
        if Path::new(&job.unit_file).exists() {
            return Err(unavailable("unit_collision"));
        }
        // Fixed unique runtime destination, never a package-provided unit name.
        job.created = true;
        control.command(
            "/usr/bin/install",
            &[
                "-m".into(),
                "0644".into(),
                control
                    .dir
                    .join("slice.unit")
                    .to_string_lossy()
                    .into_owned(),
                job.unit_file.clone(),
            ],
            true,
        )?;
        control.ctl(&["daemon-reload"])?;
        control.ctl(&["start", &job.slice])?;
        if control.ctl(&["show", &job.slice, "--property=ControlGroup", "--value"])?
            != format!("/{}", job.slice)
        {
            return Err(unavailable("unexpected_cgroup_path"));
        }
        let mut limits = BTreeMap::new();
        for (file, value) in [
            ("memory.max", "1073741824"),
            ("memory.swap.max", "0"),
            ("pids.max", "64"),
            ("cpu.max", "100000 100000"),
        ] {
            let observed = kernel(&job.cgroup, file)?;
            if observed != value {
                return Err(unavailable("aggregate_limit_mismatch"));
            }
            limits.insert(file.into(), observed);
        }
        let work = control.dir.join("inputs");
        let which = fs::canonicalize("/usr/bin/which").map_err(io_error)?;
        let mut args = vec![
            "--quiet".into(),
            format!("--unit={}", job.service),
            format!("--slice={}", job.slice),
            "--service-type=exec".into(),
            "--remain-after-exit".into(),
            format!("--uid={uid}"),
            format!("--gid={gid}"),
        ];
        args.extend(
            [
                "--property=RuntimeMaxSec=60s",
                "--property=TimeoutStopSec=1s",
                "--property=KillMode=control-group",
                "--property=SendSIGKILL=yes",
                "--property=OOMPolicy=kill",
                "--property=Delegate=no",
                "--property=NoNewPrivileges=yes",
            ]
            .into_iter()
            .map(String::from),
        );
        args.extend([
            format!(
                "--property=StandardOutput=file:{}",
                control.dir.join("checker.stdout").display()
            ),
            format!(
                "--property=StandardError=file:{}",
                control.dir.join("checker.stderr").display()
            ),
        ]);
        args.extend(
            [
                "--",
                "/usr/bin/env",
                "-i",
                "PATH=/usr/bin:/bin",
                "HOME=/tmp",
                "LANG=C.UTF-8",
                "/usr/bin/prlimit",
                "--as=4294967296",
                "--cpu=30",
                "--fsize=8388608",
                "--nofile=128",
                "--nproc=256",
                "--",
            ]
            .into_iter()
            .map(String::from),
        );
        args.push(sandbox.to_string_lossy().into_owned());
        args.extend(profile(installation, &which, &work));
        job.launched = true;
        control.command("/usr/bin/systemd-run", &args, true)?;
        let start = Instant::now();
        let supervisor = loop {
            let state=pairs(&control.ctl(&["show",&job.service,"--property=ActiveState,SubState,Result,ExecMainCode,ExecMainStatus,KillMode,SendSIGKILL,OOMPolicy,User,Group,Delegate,NoNewPrivileges"])?,'=')?;
            if state.get("ActiveState").map(String::as_str) == Some("failed")
                || (state.get("ActiveState").map(String::as_str) == Some("active")
                    && state.get("SubState").map(String::as_str) == Some("exited"))
            {
                break state;
            }
            if start.elapsed() > Duration::from_secs(75) {
                return Err(unavailable("supervisor_observation_timeout"));
            }
            thread::sleep(Duration::from_millis(100));
        };
        for (key, value) in [
            ("KillMode", "control-group"),
            ("SendSIGKILL", "yes"),
            ("OOMPolicy", "kill"),
            ("Delegate", "no"),
            ("NoNewPrivileges", "yes"),
        ] {
            if supervisor.get(key).map(String::as_str) != Some(value) {
                return Err(unavailable("supervisor_policy_mismatch"));
            }
        }
        if supervisor.get("User") != Some(&uid.to_string())
            || supervisor.get("Group") != Some(&gid.to_string())
        {
            return Err(unavailable("supervisor_identity_mismatch"));
        }
        let object = format!(
            "/org/freedesktop/systemd1/unit/{}",
            job.service.replace('.', "_2e")
        );
        for (key, value) in [
            ("RuntimeMaxUSec", "t 60000000"),
            ("TimeoutStopUSec", "t 1000000"),
        ] {
            let r = control.command(
                "/usr/bin/busctl",
                &[
                    "get-property".into(),
                    "org.freedesktop.systemd1".into(),
                    object.clone(),
                    "org.freedesktop.systemd1.Service".into(),
                    key.into(),
                ],
                true,
            )?;
            if r != value {
                return Err(unavailable("supervisor_deadline_mismatch"));
            }
        }
        if !quiescent(&job.cgroup)? {
            return Err(unavailable("descendant_cleanup_unconfirmed"));
        }
        let memory = kernel(&job.cgroup, "memory.events")?;
        let oom = pairs(&memory, ' ')?
            .get("oom_kill")
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(unavailable("invalid_cgroup_observation"))?;
        let stdout = read(&control.dir.join("checker.stdout"), LOG_LIMIT)?;
        let stderr = read(&control.dir.join("checker.stderr"), LOG_LIMIT)?;
        let text = String::from_utf8_lossy(&stdout);
        let outcome = if oom > 0 {
            Outcome::ResourceExhaustion
        } else if supervisor.get("Result").map(String::as_str) == Some("timeout") {
            Outcome::Timeout
        } else if supervisor.get("Result").map(String::as_str) == Some("success")
            && supervisor.get("ExecMainStatus").map(String::as_str) == Some("0")
            && text.ends_with("Your solution is okay!\n")
            && text.contains("Lean default kernel accepts the solution")
        {
            Outcome::Accepted
        } else {
            Outcome::Nonacceptance
        };
        Ok(Observed {
            outcome,
            supervisor,
            memory,
            stdout,
            stderr,
            limits,
            systemd,
        })
    }
    pub fn verify(
        bundle: &str,
        request: &str,
        installation: &str,
        sandbox: &str,
        sandbox_digest: &str,
        evidence: &str,
    ) -> Result<CompletedReplay, Failure> {
        let expected =
            ExpectedCheckInputs::from_json(&read(Path::new(request), MAX_CHECK_REQUEST)?)?;
        let bundle = IntegrityChecked::decode(
            &read(Path::new(bundle), MAX_BUNDLE)?,
            Some(expected.package),
        )?;
        let inputs = bundle.bind_check_inputs(expected)?;
        let plan = LeanExportPlan::prepare(&inputs)?;
        let requirement = LeanToolchainRequirement::from_inputs(&inputs)?;
        // Derived independently from the checksum-pinned upstream archive in PR #9.
        // Package authors cannot nominate arbitrary executable trees for this adapter.
        if requirement.tree_sha256()
            != "4e4581f328acbe658d220627e90356a63656a25b356fc218aeb2acfce67e9e61"
        {
            return Err(unavailable("unsupported_runtime_toolchain"));
        }
        let tree = toolchain::digest(Path::new(installation))?;
        if tree != requirement.tree_sha256() {
            return Err(invalid("toolchain_tree_mismatch"));
        }
        if sandbox_digest.len() != 64
            || !sandbox_digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid("invalid_sandbox_digest"));
        }
        let sandbox_bytes = read(Path::new(sandbox), 16 * 1024 * 1024)?;
        if sha(&sandbox_bytes) != sandbox_digest {
            return Err(invalid("sandbox_digest_mismatch"));
        }
        let installation = fs::canonicalize(installation).map_err(io_error)?;
        let sandbox = fs::canonicalize(sandbox).map_err(io_error)?;
        let identity = fs::metadata("/proc/self").map_err(io_error)?;
        let (uid, gid) = (identity.uid(), identity.gid());
        if uid == 0 {
            return Err(unavailable("privileged_checker_refused"));
        }
        if !Path::new("/sys/fs/cgroup/cgroup.controllers").is_file() {
            return Err(unavailable("cgroup_v2_unavailable"));
        }
        fs::DirBuilder::new()
            .mode(0o700)
            .create(evidence)
            .map_err(io_error)?;
        let dir = fs::canonicalize(evidence).map_err(io_error)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.join("inputs"))
            .map_err(io_error)?;
        private_file(&dir.join("inputs/challenge.export"), inputs.statement())?;
        private_file(&dir.join("inputs/solution.export"), inputs.proof())?;
        private_file(
            &dir.join("inputs/config.json"),
            plan.comparator_configuration().as_bytes(),
        )?;
        private_file(&dir.join("checker.stdout"), b"")?;
        private_file(&dir.join("checker.stderr"), b"")?;
        let mut random = [0u8; 16];
        File::open("/dev/urandom")
            .map_err(io_error)?
            .read_exact(&mut random)
            .map_err(io_error)?;
        let token = sha(&random);
        let base = format!("unimatrixreplay{token}");
        let mut job = Job {
            slice: format!("{base}.slice"),
            service: format!("{base}.service"),
            unit_file: format!("/run/systemd/system/{base}.slice"),
            cgroup: PathBuf::from(format!("/sys/fs/cgroup/{base}.slice")),
            created: false,
            launched: false,
        };
        let mut control = Control {
            dir: dir.clone(),
            commands: Vec::new(),
        };
        let observed = execute(&mut control, &mut job, &installation, &sandbox, uid, gid);
        let cleanup = job.cleanup(&mut control);
        let result = match (observed, cleanup) {
            (Ok(observed), Ok(())) => observed,
            (Err(error), cleanup) => {
                private_file(&dir.join("failure.json"),serde_json::json!({"expected":expected,"error":error.code,
                    "cleanup":if cleanup.is_ok(){"confirmed"}else{"unconfirmed"},"mathematical":"not_evaluated"}).to_string().as_bytes())?;
                return Err(error);
            }
            (_, Err(error)) => {
                private_file(
                    &dir.join("failure.json"),
                    serde_json::json!({"expected":expected,"error":error.code,
                    "cleanup":"unconfirmed","mathematical":"not_evaluated"})
                    .to_string()
                    .as_bytes(),
                )?;
                return Err(error);
            }
        };
        let accepted = matches!(result.outcome, Outcome::Accepted);
        let executable = std::env::current_exe().map_err(io_error)?;
        let mut document = serde_json::json!({"schema":"unimatrix.native-lean-replay.v1","expected":expected,"execution":"performed",
            "outcome":result.outcome.name(),"results":{"integrity":"passed","mathematical":if accepted{"passed"}else{"inconclusive"},
                "specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"},
            "toolchain_tree_sha256":tree,"sandbox_sha256":sandbox_digest,"adapter_sha256":sha(include_bytes!("replay.rs")),
            "execution_id":base,"limits":result.limits,"runtime_max_usec":60000000,"stop_grace_usec":1000000,
            "systemd":result.systemd,"kernel":kernel(Path::new("/proc/sys/kernel"),"osrelease")?,
            "verifier_version":env!("CARGO_PKG_VERSION"),"verifier_sha256":sha(&read(&executable,64*1024*1024)?),
            "supervisor":result.supervisor,"memory_events":result.memory,"stdout_sha256":sha(&result.stdout),"stderr_sha256":sha(&result.stderr),
            "cleanup":"confirmed","quiescence_before_cleanup":true,"cached":false,
            "limitations":["trusted host and quiescent operator-controlled installation","official Lean checker only","crash and reboot reconciliation not qualified","not an independent operator attestation"]});
        if matches!(result.outcome, Outcome::Nonacceptance) {
            document["rejection_reason"] = rejection_reason(&result).into();
        }
        let report = document.to_string();
        private_file(&dir.join("result.json"), report.as_bytes())?;
        Ok(CompletedReplay {
            report,
            exit: if accepted { 0 } else { 5 },
        })
    }

    #[test]
    fn diagnostics_need_a_complete_unambiguous_record() {
        let axiom = b"error: Illegal axiom detected: 'sorryAx'\n";
        assert_eq!(classify_diagnostic(b"", axiom), "axiom_policy_rejection");
        for err in [
            b"".as_slice(),
            b"error: Illegal axiom detected: 'sorryAx'",
            b"x error: Illegal axiom detected: 'sorryAx'\n",
            b"error: Illegal axiom detected: 'sorryAx'\nother\n",
            b"error: Lean default exited with 1\n",
            b"\xff\n",
        ] {
            assert_eq!(classify_diagnostic(b"", err), "unclassified");
        }
        assert_eq!(
            classify_diagnostic(b"Your solution is okay!\n", axiom),
            "unclassified"
        );
        assert_eq!(
            classify_diagnostic(
                b"Lean default kernel rejected the solution\n",
                b"error: Lean default exited with 1\n"
            ),
            "kernel_nonacceptance"
        );
    }
}
