//! Explicit selected pull preservation, never public redistribution or proof execution.
pub(crate) mod feed;
use crate::{Failure, invalid, io_error, private_state as fs, read, retrieval, signatures};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    fs as stdfs,
    path::{Path, PathBuf},
};
use unimatrix_core::*;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Item {
    package: PackageId,
    url: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    items: Vec<Item>,
    schema: String,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    HttpsOnly,
    LiteralLoopback,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    mode: Mode,
    plan: Plan,
}
impl Config {
    fn loopback(&self) -> bool {
        matches!(self.mode, Mode::LiteralLoopback)
    }
    fn validate(&self) -> Result<(), Failure> {
        if self.plan.schema != "unimatrix.mirror-subscription.v1"
            || self.plan.items.is_empty()
            || self.plan.items.len() > 16
        {
            return Err(invalid("invalid_mirror_subscription"));
        }
        let mut ids = BTreeSet::new();
        for item in &self.plan.items {
            if !ids.insert(item.package) {
                return Err(invalid("duplicate_mirror_package"));
            }
            retrieval::validate_target(&item.url, self.loopback())?;
        }
        Ok(())
    }
    fn id(&self) -> Result<EvidenceId, Failure> {
        Ok(EvidenceId::of(
            &serde_json::to_vec(self).map_err(|_| invalid("invalid_mirror_config"))?,
        )?)
    }
}
fn root(directory: &str) -> Result<&Path, Failure> {
    let p = Path::new(directory);
    fs::directory(p)?;
    fs::directory(&p.join("packages"))?;
    fs::directory(&p.join("staging"))?;
    Ok(p)
}
fn file(root: &Path, namespace: &str, id: PackageId) -> PathBuf {
    root.join(namespace).join(id.object_id().filename())
}
fn config(root: &Path) -> Result<Config, Failure> {
    let c: Config = serde_json::from_slice(&fs::read(&root.join("config.json"), 65536)?)
        .map_err(|_| invalid("invalid_mirror_config"))?;
    c.validate()?;
    let names: BTreeSet<_> = c
        .plan
        .items
        .iter()
        .map(|i| i.package.object_id().filename())
        .collect();
    for space in ["packages", "staging"] {
        fs::count(&root.join(space), 16)?;
        for e in stdfs::read_dir(root.join(space)).map_err(io_error)? {
            let entry = e.map_err(io_error)?;
            if entry.metadata().map_err(io_error)?.len() > MAX_BUNDLE as u64 {
                return Err(invalid("mirror_state_limit"));
            }
            let name = entry.file_name();
            if !names.iter().any(|n| name == n.as_str()) {
                return Err(invalid("unexpected_mirror_entry"));
            }
        }
    }
    Ok(c)
}
pub(super) fn checked(path: &Path, id: PackageId) -> Result<Vec<u8>, Failure> {
    let bytes = fs::read(path, MAX_BUNDLE)?;
    IntegrityChecked::decode(&bytes, Some(id))?;
    Ok(bytes)
}
fn result(c: &Config, items: Vec<serde_json::Value>) -> Result<String, Failure> {
    Ok(serde_json::json!({"schema":"unimatrix.mirror-result.v1","subscription":c.id()?,"items":items,"publication":"not_performed","execution":"not_performed","mathematical":"not_evaluated","scope":"private selected preservation; not federation or operator independence"}).to_string())
}
pub fn init(directory: &str, subscription: &str, loopback: bool) -> Result<String, Failure> {
    let plan: Plan = serde_json::from_slice(&read(Path::new(subscription), 65536)?)
        .map_err(|_| invalid("invalid_mirror_subscription"))?;
    let c = Config {
        mode: if loopback {
            Mode::LiteralLoopback
        } else {
            Mode::HttpsOnly
        },
        plan,
    };
    c.validate()?;
    let encoded = serde_json::to_vec(&c).map_err(|_| invalid("invalid_mirror_config"))?;
    if encoded.len() > 65536 {
        return Err(invalid("mirror_state_limit"));
    }
    let root = Path::new(directory);
    fs::create_dir(root)?;
    fs::create_dir(&root.join("packages"))?;
    fs::create_dir(&root.join("staging"))?;
    fs::write_new(&root.join("lock"), b"")?;
    fs::write_new(&root.join("config.json"), &encoded)?;
    fs::sync(root)?;
    result(&c, Vec::new())
}
pub fn status(directory: &str) -> Result<String, Failure> {
    let root = root(directory)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let c = config(root)?;
    let mut items = Vec::new();
    for item in &c.plan.items {
        let path = file(root, "packages", item.package);
        let state = if path.try_exists().map_err(io_error)? {
            checked(&path, item.package)?;
            "retained_revalidated"
        } else {
            "missing"
        };
        items.push(
            serde_json::json!({"package":item.package,"storage":state,"retrieval":"not_performed"}),
        );
    }
    result(&c, items)
}
pub fn sync(directory: &str) -> Result<String, Failure> {
    let root = root(directory)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let c = config(root)?;
    let mut items = Vec::new();
    for item in &c.plan.items {
        let destination = file(root, "packages", item.package);
        let staging = file(root, "staging", item.package);
        let operation = if destination.try_exists().map_err(io_error)? {
            checked(&destination, item.package)?;
            "cached_revalidated"
        } else {
            let operation = if staging.try_exists().map_err(io_error)? {
                checked(&staging, item.package)?;
                "recovered_staging"
            } else {
                let (_, bytes) = retrieval::fetch_checked(&item.url, item.package, c.loopback())?;
                fs::write_new(&staging, &bytes)?;
                fs::sync(&root.join("staging"))?;
                "downloaded_integrity_checked"
            };
            stdfs::rename(staging, destination).map_err(io_error)?;
            fs::sync(&root.join("packages"))?;
            fs::sync(&root.join("staging"))?;
            operation
        };
        items.push(serde_json::json!({"package":item.package,"preservation":operation}));
    }
    result(&c, items)
}
pub fn export(directory: &str, id: &str, output: &str) -> Result<String, Failure> {
    let id: PackageId = id.parse()?;
    let root = root(directory)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let c = config(root)?;
    if !c.plan.items.iter().any(|i| i.package == id) {
        return Err(invalid("package_not_subscribed"));
    }
    let bytes = checked(&file(root, "packages", id), id)?;
    signatures::create(output, &bytes)?;
    result(
        &c,
        vec![serde_json::json!({"package":id,"storage":"exported","retrieval":"not_performed"})],
    )
}
