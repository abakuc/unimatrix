#![cfg(target_os = "linux")]
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
    process::Command,
};
use unimatrix_attestation::{checkpoint, public_key};
use unimatrix_core::{PackageId, PolicyId, log::LogSnapshot};

const KEY: [u8; 32] = [39; 32];
const BUNDLE: &[u8] = include_bytes!("../../../conformance/retrieval.umxb");
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn write(path: PathBuf, bytes: impl AsRef<[u8]>) {
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn invoke(root: &Path, args: &[&str], success: bool) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_unimatrix"))
        .env_clear()
        .current_dir(root)
        .arg("mirror")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.success(), success, "{args:?} {out:?}");
    if !success {
        assert!(out.stdout.is_empty());
    }
    serde_json::from_slice(if success { &out.stdout } else { &out.stderr }).unwrap()
}
fn sign(log: &LogSnapshot) -> Vec<u8> {
    checkpoint::sign(&log.checkpoint().unwrap(), &KEY).unwrap()
}
fn append(log: &LogSnapshot, id: PackageId) -> LogSnapshot {
    log.append(log.root(), log.size(), id.to_string().as_bytes())
        .unwrap()
}
fn controls(dir: &Path, old: &LogSnapshot, end: &LogSnapshot) {
    let target = end.checkpoint().unwrap().id();
    let old_id = old.checkpoint().unwrap().id();
    let path = end
        .consistency(old.size())
        .unwrap()
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    write(
        dir.join("consistency"),
        json!({"old":old_id,"target":target,"path":path}).to_string(),
    );
    write(dir.join("checkpoint"), sign(end));
    for start in (old.size()..end.size()).step_by(16) {
        let entries = (start..(start + 16).min(end.size()))
            .map(|index| {
                let package = std::str::from_utf8(end.entry(index as usize).unwrap()).unwrap();
                let path = end
                    .inclusion(index)
                    .unwrap()
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                json!({"index":index,"package":package,"path":path})
            })
            .collect::<Vec<_>>();
        write(
            dir.join(format!("page-{start}")),
            json!({"target":target,"entries":entries}).to_string(),
        );
    }
}

#[test]
fn mirror_advances_only_after_replaying_original_files() {
    let path = std::env::temp_dir().join(format!("umx-mirror-feed-{}", std::process::id()));
    dir(&path);
    let _scratch = Scratch(path.clone());
    let call = |args: &[&str], ok| invoke(&path, args, ok);
    let selected: PackageId = include_str!("../../../conformance/retrieval.expected")
        .trim()
        .parse()
        .unwrap();
    write(path.join("plan"),json!({"schema":"unimatrix.mirror-subscription.v1","items":[{"package":selected,"url":"https://fixture.invalid/package"}]}).to_string());
    let subscription =
        call(&["init", "store", "--subscription", "plan"], true)["subscription"].clone();
    let base = LogSnapshot::new(format!("log:{:064x}", 7).parse().unwrap());
    let genesis = base.checkpoint().unwrap().id().to_string();
    let registry = format!("registry:{:064x}", 4);
    let policy = PolicyId::of(b"policy").unwrap();
    let signer = public_key(&KEY)
        .iter()
        .fold(String::from("ed25519:"), |mut s, b| {
            use std::fmt::Write;
            write!(s, "{b:02x}").unwrap();
            s
        });
    let pins=json!({"schema":"unimatrix.mirror-feed.v1","boundary":"public","registry":registry,"log":base.log().to_string(),"issuer":"fixture","origin":"https://fixture.invalid","policy":policy,"signer":signer,"genesis":genesis,"subscription":subscription}).to_string();
    write(path.join("genesis"), sign(&base));
    let anchor = |ok| {
        call(
            &[
                "anchor",
                "store",
                "--pins",
                "pins",
                "--checkpoint",
                "genesis",
            ],
            ok,
        )
    };
    write(
        path.join("pins"),
        pins.replacen('{', "{\"boundary\":\"public\",", 1),
    );
    anchor(false);
    assert!(!path.join("store/feed").exists());
    write(path.join("pins"), &pins);
    assert_eq!(anchor(true)["commit"], "committed");
    assert_eq!(anchor(true)["commit"], "unchanged");
    let check = |id: &str, ok| call(&["check", "store", "--pins", "pins", "--expect", id], ok);
    let advance = |from: &str, to: &str, ok| {
        call(
            &[
                "advance",
                "store",
                "--pins",
                "pins",
                "--from",
                from,
                "--target",
                to,
                "--controls",
                "input",
            ],
            ok,
        )
    };
    let input = path.join("input");
    dir(&input);
    let caps = json!({"schema":"unimatrix.registry-capabilities.v1","registry":registry,
        "publication_policy":policy,"log":base.log().to_string(),"page_limit":16,"capacity":128,
        "hints":false,"max_packet_bytes":25165824,"max_bundle_bytes":16777216,"max_packages":128,
        "operations":["retrieve"],"proof_execution":false,"private_tenants":false,
        "registration_schema":"/registrations/schema","registration_enabled":false})
    .to_string();
    write(input.join("capabilities"), &caps);
    let one = append(&base, PackageId::of(b"skipped").unwrap());
    let first = one.checkpoint().unwrap().id().to_string();
    controls(&input, &base, &one);
    assert_eq!(advance(&genesis, &first, true)["consistency"], "bootstrap");
    check(&genesis, false);
    assert_eq!(advance(&first, &first, true)["commit"], "unchanged");
    fs::remove_file(input.join("page-0")).unwrap();
    let mut end = append(&one, selected);
    for n in 0..16u8 {
        end = append(&end, PackageId::of(&[n]).unwrap());
    }
    let target = end.checkpoint().unwrap().id();
    let last = target.to_string();
    controls(&input, &one, &end);
    assert_eq!(
        advance(&first, &last, false)["error"],
        "missing_selected_bundle"
    );
    let bundle = path
        .join("store/packages")
        .join(selected.object_id().filename());
    write(bundle.clone(), BUNDLE);
    let fail = || {
        advance(&first, &last, false);
        assert_eq!(check(&first, true)["current"], first);
    };
    write(input.join("extra"), b"x");
    fail();
    fs::remove_file(input.join("extra")).unwrap();
    write(input.join("capabilities"), vec![0; 262145]);
    fail();
    write(input.join("capabilities"), caps);
    fs::remove_file(input.join("page-17")).unwrap();
    fail();
    controls(&input, &one, &end);
    for (name, field) in [
        ("page-1", "/entries/0/path/0"),
        ("consistency", "/path/0"),
        ("page-17", "/target"),
    ] {
        let mut doc: Value = serde_json::from_slice(&fs::read(input.join(name)).unwrap()).unwrap();
        *doc.pointer_mut(field).unwrap() = if field == "/target" {
            json!(first)
        } else {
            json!(format!("sha256:{:064x}", 0))
        };
        write(input.join(name), doc.to_string());
        fail();
        controls(&input, &one, &end);
    }
    let pending = path.join("store/feed/pending");
    write(pending.clone(), &genesis);
    fail();
    fs::remove_file(&pending).unwrap();
    let installed = advance(&first, &last, true);
    assert_eq!(installed["items"][0]["retention"], "skipped");
    assert_eq!(installed["items"][1]["retention"], "retained_revalidated");
    assert_eq!(installed["consistency"], "extension");
    assert_eq!(installed["controls"].as_array().unwrap().len(), 3);
    let current = path.join("store/feed/current");
    // Restore the pre-rename image. A read-only check cannot adopt pending state.
    write(current.clone(), &first);
    write(pending.clone(), &last);
    check(&last, false);
    check(&first, true);
    assert!(pending.exists());
    // M20. A deliberately incorrect writer skips the persistence check.
    // The independent reader must detect the prematurely advanced pointer.
    fs::remove_file(&bundle).unwrap();
    fail();
    assert_eq!(fs::read_to_string(&current).unwrap(), first);
    write(current.clone(), &last);
    assert_eq!(check(&last, false)["error"], "missing_selected_bundle");
    write(current.clone(), &first);
    write(bundle.clone(), BUNDLE);
    let staged = path
        .join("store/feed/generations")
        .join(target.object_id().filename())
        .join("page-17");
    let original = fs::read(&staged).unwrap();
    fs::remove_file(&staged).unwrap();
    fail();
    assert!(!staged.exists());
    write(staged, original);
    assert_eq!(advance(&first, &last, true)["commit"], "committed");
    assert!(!pending.exists());
    assert_eq!(check(&last, true)["revocation"], "unknown");
    let generation = path
        .join("store/feed/generations")
        .join(target.object_id().filename());
    for name in [
        "snapshot",
        "skipped",
        "page-1",
        "page-17",
        "parent",
        "digests",
        "checkpoint",
    ] {
        let p = generation.join(name);
        let bytes = fs::read(&p).unwrap();
        let mut corrupt = bytes.clone();
        corrupt[0] ^= 1;
        write(p.clone(), corrupt);
        check(&last, false);
        write(p, bytes);
    }
    write(path.join("pins"), format!("{pins} "));
    check(&last, false);
    write(path.join("pins"), pins);
    fs::remove_file(&bundle).unwrap();
    check(&last, false);
    write(bundle, BUNDLE);
    let fork = append(&one, PackageId::of(b"conflict").unwrap());
    let fork = (0..16u8).fold(fork, |log, n| append(&log, PackageId::of(&[n]).unwrap()));
    write(input.join("checkpoint"), sign(&fork));
    assert_eq!(
        advance(&last, &fork.checkpoint().unwrap().id().to_string(), false)["error"],
        "feed_disputed"
    );
    assert_eq!(fs::read_to_string(current).unwrap(), last);
    assert_eq!(
        fs::read(path.join("store/feed/conflict")).unwrap(),
        sign(&fork)
    );
    check(&last, false);
}
