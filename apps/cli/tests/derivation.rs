use std::io::Write;
use std::process::{Command, Stdio};

const FIXTURE: &[u8] = include_bytes!("../../../conformance/derivation.json");
const PIN: &str = "sha256:44731edb300664b45116ff957237c137e7896edc63c47797d20e662304c4acd3";

fn check(bytes: &[u8], pin: &str, epoch: &str, code: i32) -> serde_json::Value {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unimatrix"))
        .args([
            "verify-derivation",
            "--offline",
            "--expect",
            pin,
            "--now",
            epoch,
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(code), "{out:?}");
    if code == 0 {
        assert!(out.stderr.is_empty());
        serde_json::from_slice(&out.stdout).unwrap()
    } else {
        assert!(out.stdout.is_empty());
        serde_json::from_slice(&out.stderr).unwrap()
    }
}

#[test]
fn offline_interchange() {
    let report = check(FIXTURE, PIN, "7", 0);
    assert_eq!(report["pin"], PIN);
    assert_eq!(report["discharged"], 1);
    assert_eq!(report["obligations"], 1);
    assert_eq!(report["mathematical"], "not_evaluated");
    assert_eq!(report["provenance_signature"], "not_evaluated");
    for (pin, epoch) in [(PIN, "8"), ("invalid", "7"), (PIN, "0"), (PIN, "-1")] {
        assert!(check(FIXTURE, pin, epoch, 2)["error"].is_string());
    }
    assert!(check(&[FIXTURE, b"\n"].concat(), PIN, "7", 2)["error"].is_string());
}
