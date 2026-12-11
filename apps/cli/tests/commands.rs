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
