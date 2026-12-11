#[path = "../../../crates/core/tests/fixture/mod.rs"]
mod fixture;
use std::{
    fs,
    process::{Command, Output},
    sync::atomic::{AtomicU64, Ordering},
};
use unimatrix_core::*;
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "unimatrix-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn run(dir: &Temp, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_unimatrix"))
        .current_dir(&dir.0)
        .args(args)
        .output()
        .unwrap()
}
#[test]
fn offline_cli_round_trip_and_no_clobber() {
    let dir = Temp::new();
    let (manifest, objects) = fixture::fixture();
    fs::create_dir(dir.0.join("objects")).unwrap();
    fs::write(
        dir.0.join("manifest.json"),
        manifest.canonical_bytes().unwrap(),
    )
    .unwrap();
    for o in &objects {
        fs::write(dir.0.join("objects").join(o.id().filename()), o.bytes()).unwrap();
    }
    let packed = run(&dir, &["pack", "manifest.json", "objects", "proof.bundle"]);
    assert!(packed.status.success(), "{:?}", packed);
    let id = manifest.id().unwrap().to_string();
    assert_eq!(String::from_utf8(packed.stdout).unwrap().trim(), id);
    let verified = run(
        &dir,
        &["verify", "--offline", "proof.bundle", "--expect", &id],
    );
    assert!(verified.status.success());
    let report: serde_json::Value = serde_json::from_slice(&verified.stdout).unwrap();
    assert_eq!(report["results"]["mathematical"], "not_evaluated");
    assert_eq!(report["results"]["integrity"], "passed");
    assert_eq!(report["expected_identity_checked"], true);
    let math = run(
        &dir,
        &[
            "verify",
            "--offline",
            "proof.bundle",
            "--expect",
            &id,
            "--require-mathematical",
        ],
    );
    assert_eq!(math.status.code(), Some(3));
    assert!(
        String::from_utf8(math.stderr)
            .unwrap()
            .contains("checker_unavailable")
    );
    let original = fs::read(dir.0.join("proof.bundle")).unwrap();
    assert_eq!(
        run(&dir, &["pack", "manifest.json", "objects", "proof.bundle"])
            .status
            .code(),
        Some(4)
    );
    assert_eq!(fs::read(dir.0.join("proof.bundle")).unwrap(), original);
    assert_eq!(
        run(
            &dir,
            &[
                "verify",
                "--offline",
                "proof.bundle",
                "--expect",
                &PackageId::of(b"different").unwrap().to_string()
            ]
        )
        .status
        .code(),
        Some(2)
    );
    fs::write(dir.0.join("proof.bundle"), b"truncated").unwrap();
    assert_eq!(
        run(&dir, &["inspect", "proof.bundle"]).status.code(),
        Some(2)
    );
}
#[cfg(unix)]
#[test]
fn symlinks_are_not_input_files() {
    let dir = Temp::new();
    fs::write(dir.0.join("source"), b"source").unwrap();
    std::os::unix::fs::symlink("source", dir.0.join("link")).unwrap();
    let output = run(&dir, &["id", "proof", "link"]);
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("nonregular_file")
    );
}

#[test]
fn large_objects_require_explicit_pack_profile() {
    let dir = Temp::new();
    let (mut manifest, mut objects) = fixture::fixture();
    let large = Object::new_with_profile(
        BundleProfile::ProofTerms,
        Kind::Proof,
        vec![b'x'; MAX_OBJECT + 1],
    )
    .unwrap();
    fs::write(dir.0.join("large.proof"), large.bytes()).unwrap();
    assert_eq!(
        run(&dir, &["id", "proof", "large.proof"]).status.code(),
        Some(2)
    );
    let id = run(&dir, &["id", "--profile", "2", "proof", "large.proof"]);
    assert!(id.status.success());
    assert_eq!(
        String::from_utf8(id.stdout).unwrap().trim(),
        large.id().to_string()
    );
    objects.retain(|o| o.id().kind() != Kind::Proof);
    manifest.proofs = vec![large.id().to_string().parse().unwrap()];
    objects.push(large);
    fs::create_dir(dir.0.join("objects")).unwrap();
    fs::write(
        dir.0.join("manifest.json"),
        manifest.canonical_bytes().unwrap(),
    )
    .unwrap();
    for o in objects {
        fs::write(dir.0.join("objects").join(o.id().filename()), o.bytes()).unwrap();
    }
    assert_eq!(
        run(
            &dir,
            &["pack", "manifest.json", "objects", "default.bundle"]
        )
        .status
        .code(),
        Some(2)
    );
    assert!(!dir.0.join("default.bundle").exists());
    assert!(
        run(
            &dir,
            &[
                "pack",
                "--profile",
                "2",
                "manifest.json",
                "objects",
                "proof.bundle"
            ]
        )
        .status
        .success()
    );
    let report = run(
        &dir,
        &[
            "verify",
            "--offline",
            "proof.bundle",
            "--expect",
            &manifest.id().unwrap().to_string(),
        ],
    );
    assert!(report.status.success());
    let report: serde_json::Value = serde_json::from_slice(&report.stdout).unwrap();
    assert_eq!(report["bundle_profile"], 2);
    assert_eq!(report["results"]["mathematical"], "not_evaluated");
    assert_eq!(
        run(
            &dir,
            &[
                "pack",
                "--profile",
                "2",
                "manifest.json",
                "objects",
                "proof.bundle"
            ]
        )
        .status
        .code(),
        Some(4)
    );
}

#[test]
fn prepare_check_is_bound_and_never_reports_execution() {
    let dir = Temp::new();
    let (mut m, mut objects) = fixture::fixture();
    let policy = br#"{"schema":"unimatrix.lean-export-policy.v1","theorem_names":["transfer"],"permitted_axioms":[]}"#;
    objects.retain(|o| o.id().kind() != Kind::Policy);
    m.policy = PolicyId::of(policy).unwrap();
    objects.push(Object::new(Kind::Policy, policy.to_vec()).unwrap());
    let mut request = ExpectedCheckInputs {
        package: m.id().unwrap(),
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    };
    let b = IntegrityChecked::from_objects(m, objects).unwrap();
    fs::write(dir.0.join("bundle"), b.encode().unwrap()).unwrap();
    fs::write(dir.0.join("request"), serde_json::to_vec(&request).unwrap()).unwrap();
    let args = [
        "prepare-check",
        "--offline",
        "bundle",
        "--request",
        "request",
    ];
    let output = run(&dir, &args);
    assert!(output.status.success(), "{:?}", output);
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["execution"], "not_performed");
    assert_eq!(report["results"]["mathematical"], "not_evaluated");
    assert_eq!(report["expected"], serde_json::to_value(request).unwrap());
    assert_eq!(
        report["comparator_configuration"]["theorem_names"],
        serde_json::json!(["transfer"])
    );
    request.policy = PolicyId::of(b"different").unwrap();
    fs::write(dir.0.join("request"), serde_json::to_vec(&request).unwrap()).unwrap();
    let output = run(&dir, &args);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stderr).unwrap()["error"],
        "policy_mismatch"
    );
    fs::write(dir.0.join("request"), b"{}").unwrap();
    assert_eq!(run(&dir, &args).status.code(), Some(2));
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 2);
}

#[test]
fn offline_contributions_preserve_history_and_do_not_qualify_evidence() {
    let dir = Temp::new();
    let (mut manifest, mut objects) = fixture::fixture();
    let subject = SubjectId::of(b"exact implementation").unwrap();
    manifest.subjects.push(subject);
    objects.push(Object::new(Kind::Subject, b"exact implementation".to_vec()).unwrap());
    let original = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let bytes = original.encode().unwrap();
    fs::write(dir.0.join("parent.bundle"), &bytes).unwrap();
    let expected = original.id().to_string();
    let args = [
        "fork",
        "--offline",
        "parent.bundle",
        "--expect",
        &expected,
        "--name",
        "community fork",
        "--output",
        "fork.bundle",
    ];
    let forked = run(&dir, &args);
    assert!(forked.status.success(), "{forked:?}");
    let report: serde_json::Value = serde_json::from_slice(&forked.stdout).unwrap();
    assert_eq!(report["results"]["mathematical"], "not_evaluated");
    let fork_id = report["package"].as_str().unwrap();
    assert_ne!(fork_id, expected);
    assert_eq!(run(&dir, &args).status.code(), Some(4));
    let fork = IntegrityChecked::decode(
        &fs::read(dir.0.join("fork.bundle")).unwrap(),
        Some(fork_id.parse().unwrap()),
    )
    .unwrap();
    assert_eq!(
        fork.manifest().licence.attribution,
        original.manifest().licence.attribution
    );
    fs::write(dir.0.join("evidence.json"), b"{\"passed\":true}").unwrap();
    let subject_id = subject.to_string();
    let attachment = run(
        &dir,
        &[
            "evidence",
            "add",
            "--offline",
            "fork.bundle",
            "--expect",
            fork_id,
            "--subject",
            &subject_id,
            "--file",
            "evidence.json",
            "--output",
            "child.bundle",
        ],
    );
    assert!(attachment.status.success(), "{attachment:?}");
    let report: serde_json::Value = serde_json::from_slice(&attachment.stdout).unwrap();
    assert_eq!(report["new_evidence"], "submitted");
    assert_eq!(report["results"]["empirical"], "not_evaluated");
    let child_id = report["package"].as_str().unwrap();
    let lineage = run(
        &dir,
        &["lineage", "--offline", "child.bundle", "--expect", child_id],
    );
    assert!(lineage.status.success());
    let graph: serde_json::Value = serde_json::from_slice(&lineage.stdout).unwrap();
    assert_eq!(graph["nodes"].as_array().unwrap().len(), 3);
    assert_eq!(
        run(
            &dir,
            &[
                "lineage",
                "--offline",
                "child.bundle",
                "--expect",
                &expected
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(fs::read(dir.0.join("parent.bundle")).unwrap(), bytes);
    assert_eq!(
        run(
            &dir,
            &[
                "evidence",
                "add",
                "--offline",
                "child.bundle",
                "--expect",
                child_id,
                "--subject",
                &subject_id,
                "--file",
                "evidence.json",
                "--output",
                "duplicate.bundle"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert!(!dir.0.join("duplicate.bundle").exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(dir.0.join("child.bundle"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn content_addressed_preservation_revalidates_bytes_and_never_overwrites() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Temp::new();
    let (manifest, objects) = fixture::fixture();
    let checked = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let id = checked.id().to_string();
    let bytes = checked.encode().unwrap();
    fs::write(dir.0.join("input.bundle"), &bytes).unwrap();
    assert!(run(&dir, &["store", "init", "store"]).status.success());
    assert_eq!(
        run(&dir, &["store", "init", "store"]).status.code(),
        Some(4)
    );
    let args = [
        "pin",
        "--offline",
        "input.bundle",
        "--expect",
        &id,
        "--store",
        "store",
    ];
    for outcome in ["stored", "existing_valid"] {
        let result = run(&dir, &args);
        assert!(result.status.success(), "{result:?}");
        let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["storage"], outcome);
        assert_eq!(report["results"]["mathematical"], "not_evaluated");
    }
    let stored = dir
        .0
        .join("store")
        .join(format!("{}.bundle", checked.id().object_id().filename()));
    assert_eq!(
        fs::metadata(&stored).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(dir.0.join("store"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for command in ["pull", "export"] {
        let output = format!("{command}.bundle");
        let args = [command, &id, "--store", "store", "--output", &output];
        assert!(run(&dir, &args).status.success());
        assert_eq!(run(&dir, &args).status.code(), Some(4));
        assert_eq!(fs::read(dir.0.join(&output)).unwrap(), bytes);
    }
    fs::write(&stored, b"interrupted or tampered storage").unwrap();
    assert_eq!(run(&dir, &args).status.code(), Some(2));
    assert_eq!(
        fs::read(&stored).unwrap(),
        b"interrupted or tampered storage"
    );
    assert_eq!(
        run(
            &dir,
            &[
                "pull",
                &id,
                "--store",
                "store",
                "--output",
                "invalid.bundle"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert!(!dir.0.join("invalid.bundle").exists());
}

#[cfg(target_os = "linux")]
#[test]
fn preservation_rejects_unsafe_boundaries_and_substitution() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = Temp::new();
    let (manifest, objects) = fixture::fixture();
    let checked = IntegrityChecked::from_objects(manifest, objects).unwrap();
    let id = checked.id().to_string();
    let bytes = checked.encode().unwrap();
    fs::write(dir.0.join("input.bundle"), &bytes).unwrap();
    assert!(run(&dir, &["store", "init", "store"]).status.success());
    let wrong = PackageId::of(b"different").unwrap().to_string();
    assert_eq!(
        run(
            &dir,
            &[
                "pin",
                "--offline",
                "input.bundle",
                "--expect",
                &wrong,
                "--store",
                "store"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    assert_eq!(fs::read_dir(dir.0.join("store")).unwrap().count(), 0);
    symlink("store", dir.0.join("store-link")).unwrap();
    assert_eq!(
        run(
            &dir,
            &[
                "pin",
                "--offline",
                "input.bundle",
                "--expect",
                &id,
                "--store",
                "store-link"
            ]
        )
        .status
        .code(),
        Some(2)
    );
    fs::set_permissions(dir.0.join("store"), fs::Permissions::from_mode(0o755)).unwrap();
    let pin = [
        "pin",
        "--offline",
        "input.bundle",
        "--expect",
        &id,
        "--store",
        "store",
    ];
    assert_eq!(run(&dir, &pin).status.code(), Some(2));
    fs::set_permissions(dir.0.join("store"), fs::Permissions::from_mode(0o700)).unwrap();
    let stored = dir
        .0
        .join("store")
        .join(format!("{}.bundle", checked.id().object_id().filename()));
    symlink("../input.bundle", &stored).unwrap();
    assert_eq!(run(&dir, &pin).status.code(), Some(4));
    assert_eq!(fs::read(dir.0.join("input.bundle")).unwrap(), bytes);
    fs::remove_file(&stored).unwrap();
    assert!(run(&dir, &pin).status.success());
    fs::hard_link(&stored, dir.0.join("linked")).unwrap();
    assert_eq!(run(&dir, &pin).status.code(), Some(2));
    fs::remove_file(dir.0.join("linked")).unwrap();
    fs::set_permissions(&stored, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(run(&dir, &pin).status.code(), Some(2));
}
