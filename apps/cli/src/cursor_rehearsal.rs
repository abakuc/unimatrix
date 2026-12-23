//! Disposable Linux conformance fixture for ReplicaProgress.Advance.
//! Two leaves, one explicitly skipped and one selected. No public command.
use crate::{Failure, invalid, io_error, mirror, private_state as fs};
use serde_json::json;
use std::{env, path::Path, process::Command};
use unimatrix_attestation::{
    checkpoint,
    feed::CheckedPrefix,
    feed_wire::{CONTROL_LIMIT, Negotiated},
    public_key,
    publication::RegistryId,
};
use unimatrix_core::{CheckpointId, PackageId, PolicyId, log::LogSnapshot};

const KEY: [u8; 32] = [39; 32];
const SELECTED: &str = include_str!("../../../conformance/retrieval.expected");
const BUNDLE: &[u8] = include_bytes!("../../../conformance/retrieval.umxb");

struct Pins {
    base: LogSnapshot,
    end: LogSnapshot,
    skipped: PackageId,
    selected: PackageId,
    registry: RegistryId,
    policy: PolicyId,
}

impl Pins {
    fn fixture() -> Result<Self, Failure> {
        let skipped = PackageId::of(b"explicitly skipped")?;
        let selected = SELECTED.trim().parse::<PackageId>()?;
        let empty = LogSnapshot::new(format!("log:{:064x}", 7).parse()?);
        let base = empty.append(empty.root(), 0, skipped.to_string().as_bytes())?;
        let end = base.append(base.root(), 1, selected.to_string().as_bytes())?;
        Ok(Self {
            base,
            end,
            skipped,
            selected,
            registry: RegistryId::parse(&format!("registry:{:064x}", 4))?,
            policy: PolicyId::of(b"operator pin")?,
        })
    }

    fn controls(&self, dir: &Path) -> Result<(), Failure> {
        let old = self.base.checkpoint()?.id();
        let target = self.end.checkpoint()?.id();
        let caps = json!({
            "schema":"unimatrix.registry-capabilities.v1","registry":self.registry.as_str(),
            "publication_policy":self.policy,"log":self.base.log().to_string(),
            "page_limit":16,"capacity":128,"hints":false,"max_packet_bytes":25165824,
            "max_bundle_bytes":16777216,"max_packages":128,"operations":["retrieve"],
            "proof_execution":false,"private_tenants":false,
            "registration_schema":"/registrations/schema","registration_enabled":false
        });
        let extension = self
            .end
            .consistency(1)?
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let inclusion = self
            .end
            .inclusion(1)?
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        let proof = json!({"old":old,"target":target,"path":extension});
        let page = json!({"target":target,"entries":[{"index":1,"package":self.selected,"path":inclusion}]});
        for (name, value) in [("caps", caps), ("extension", proof), ("page", page)] {
            fs::write_new(&dir.join(name), value.to_string().as_bytes())?;
        }
        fs::write_new(
            &dir.join("target"),
            &checkpoint::sign(&self.end.checkpoint()?, &KEY)?,
        )?;
        fs::sync(dir)
    }

    fn replay(&self, dir: &Path) -> Result<CheckpointId, Failure> {
        fs::directory(dir)?;
        let read = |name: &str| fs::read(&dir.join(name), CONTROL_LIMIT);
        if read("skipped")? != self.skipped.to_string().as_bytes() {
            return Err(invalid("skip_mismatch"));
        }
        let anchor = CheckedPrefix::restore(
            self.base.log(),
            &public_key(&KEY),
            self.base.checkpoint()?.id(),
            &read("base")?,
            &[self.skipped],
        )?;
        let session = Negotiated::open(&anchor, &self.registry, self.policy, &read("caps")?)?;
        let target = self.end.checkpoint()?.id();
        let checked = session
            .begin(target, &read("target")?, &read("extension")?)?
            .accept(1, 1, &read("page")?)?
            .finish()?;
        let saved = LogSnapshot::decode(&read("snapshot")?)?;
        if saved.encode()? != checked.snapshot().encode()? {
            return Err(invalid("snapshot_mismatch"));
        }
        mirror::checked(&dir.join("bundle"), self.selected)?;
        Ok(checked.checkpoint().id())
    }

    fn install(&self, dir: &Path, interrupt: bool) -> Result<(), Failure> {
        let _lock = fs::lock(&dir.join("lock"))?;
        let cursor = dir.join("current");
        let pending = dir.join("pending");
        let expected = self.base.checkpoint()?.id().to_string();
        if fs::read(&cursor, 128)? != expected.as_bytes() {
            return Err(invalid("stale_cursor"));
        }
        let next = self.replay(dir)?.to_string();
        if pending.try_exists().map_err(io_error)? {
            if fs::read(&pending, 128)? != next.as_bytes() {
                return Err(invalid("pending_mismatch"));
            }
        } else {
            fs::write_new(&pending, next.as_bytes())?;
        }
        fs::sync(dir)?;
        if interrupt {
            return Err(invalid("injected_stop"));
        }
        std::fs::rename(&pending, &cursor).map_err(io_error)?;
        fs::sync(dir)
    }
}

fn scenario(dir: &Path) -> Result<(), Failure> {
    let pins = Pins::fixture()?;
    let current = dir.join("current");
    let base = pins.base.checkpoint()?;
    fs::write_new(&dir.join("lock"), b"")?;
    fs::write_new(&current, base.id().to_string().as_bytes())?;
    fs::write_new(&dir.join("base"), &checkpoint::sign(&base, &KEY)?)?;
    fs::write_new(&dir.join("skipped"), pins.skipped.to_string().as_bytes())?;
    pins.controls(dir)?;
    fs::write_new(&dir.join("snapshot"), &pins.end.encode()?)?;
    fs::sync(dir)?;
    assert!(pins.install(dir, false).is_err());
    fs::write_new(&dir.join("bundle"), BUNDLE)?;
    fs::sync(dir)?;
    assert_eq!(
        pins.install(dir, true).err().map(|e| e.code),
        Some("injected_stop")
    );
    for name in [
        "skipped",
        "base",
        "extension",
        "target",
        "page",
        "snapshot",
        "bundle",
        "pending",
    ] {
        let file = dir.join(name);
        let good = fs::read(&file, unimatrix_core::MAX_BUNDLE)?;
        let mut bad = good.clone();
        bad[0] ^= 1;
        std::fs::write(&file, bad).map_err(io_error)?;
        assert!(pins.install(dir, false).is_err(), "{name}");
        assert_eq!(fs::read(&current, 128)?, base.id().to_string().as_bytes());
        std::fs::write(&file, good).map_err(io_error)?;
        fs::sync(&file)?;
    }
    pins.install(dir, false)?;
    assert_eq!(
        pins.install(dir, false).err().map(|e| e.code),
        Some("stale_cursor")
    );
    Ok(())
}

#[test]
fn restart_with_retained_controls() {
    const CHILD: &str = "UNIMATRIX_REHEARSAL_READ_ONLY";
    if let Some(path) = env::var_os(CHILD) {
        let dir = Path::new(&path);
        let pins = Pins::fixture().unwrap_or_else(|e| panic!("{}", e.code));
        let id = pins.replay(dir).unwrap_or_else(|e| panic!("{}", e.code));
        assert_eq!(
            fs::read(&dir.join("current"), 128).unwrap_or_else(|e| panic!("{}", e.code)),
            id.to_string().as_bytes()
        );
        println!("replayed {id}");
        return;
    }
    let dir = env::temp_dir().join(format!("umx-cursor-{}", std::process::id()));
    fs::create_dir(&dir).unwrap_or_else(|e| panic!("{}", e.code));
    let result = scenario(&dir);
    let child = Command::new(env::current_exe().unwrap())
        .env_clear()
        .env(CHILD, &dir)
        .args([
            "--exact",
            "cursor_rehearsal::restart_with_retained_controls",
            "--nocapture",
        ])
        .output();
    std::fs::remove_dir_all(&dir).unwrap();
    result.unwrap_or_else(|e| panic!("{}", e.code));
    let output = child.unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("replayed umx:1:checkpoint:"));
}
