//! Private persistent UMLG snapshots; signatures and publication authority are separate.
use crate::{Failure, invalid, io_error, private_state as fs, read};
use std::{
    fs as stdfs,
    path::{Path, PathBuf},
};
use unimatrix_core::{log::LogSnapshot, merkle::MerkleHash, *};
const MAX_SNAPSHOT: usize = 9 * 1024 * 1024;
const MAX_ENTRY: usize = 65536;
fn root(directory: &str) -> Result<&Path, Failure> {
    let p = Path::new(directory);
    fs::directory(p)?;
    fs::directory(&p.join("snapshots"))?;
    Ok(p)
}
fn path(root: &Path, id: CheckpointId) -> PathBuf {
    root.join("snapshots").join(id.object_id().filename())
}
fn load_snapshot(root: &Path, id: CheckpointId) -> Result<LogSnapshot, Failure> {
    let snapshot = LogSnapshot::decode(&fs::read(&path(root, id), MAX_SNAPSHOT)?)?;
    if snapshot.size() > 128 || snapshot.checkpoint()?.id() != id {
        return Err(invalid("log_snapshot_binding"));
    }
    for i in 0..snapshot.size() {
        if snapshot
            .entry(i as usize)
            .is_none_or(|e| e.len() > MAX_ENTRY)
        {
            return Err(invalid("log_state_limit"));
        }
    }
    Ok(snapshot)
}
fn pointer(path: &Path) -> Result<CheckpointId, Failure> {
    let bytes = fs::read(path, 256)?;
    std::str::from_utf8(&bytes)
        .map_err(|_| invalid("invalid_log_pointer"))?
        .parse()
        .map_err(Failure::from)
}
fn current(root: &Path) -> Result<LogSnapshot, Failure> {
    let id = pointer(&root.join("current"))?;
    let mut snapshot = load_snapshot(root, id)?;
    let pending = root.join("pending");
    if pending.try_exists().map_err(io_error)? {
        let next = load_snapshot(root, pointer(&pending)?)?;
        if next.log() != snapshot.log() || next.size() != snapshot.size() + 1 {
            return Err(invalid("invalid_pending_log"));
        }
        for i in 0..snapshot.size() {
            if next.entry(i as usize) != snapshot.entry(i as usize) {
                return Err(invalid("log_prefix_changed"));
            }
        }
        stdfs::rename(pending, root.join("current")).map_err(io_error)?;
        fs::sync(root)?;
        snapshot = next;
    }
    Ok(snapshot)
}
fn view(s: &LogSnapshot, operation: &str, index: Option<u64>) -> Result<String, Failure> {
    Ok(serde_json::json!({"schema":"unimatrix.log-state.v1","operation":operation,"log":s.log().to_string(),"checkpoint":s.checkpoint()?.id(),"root":s.root().to_string(),"size":s.size(),"index":index,"signature":"not_evaluated","mathematical":"not_evaluated","publication":"not_performed"}).to_string())
}
pub fn init(directory: &str, log: &str) -> Result<String, Failure> {
    let snapshot = LogSnapshot::new(log.parse()?);
    let id = snapshot.checkpoint()?.id();
    let p = Path::new(directory);
    fs::create_dir(p)?;
    fs::create_dir(&p.join("snapshots"))?;
    fs::write_new(&p.join("lock"), b"")?;
    fs::write_new(&path(p, id), &snapshot.encode()?)?;
    fs::sync(&p.join("snapshots"))?;
    fs::write_new(&p.join("current"), id.to_string().as_bytes())?;
    fs::sync(p)?;
    view(&snapshot, "initialised", None)
}
pub fn status(directory: &str) -> Result<String, Failure> {
    let p = root(directory)?;
    let _lock = fs::lock(&p.join("lock"))?;
    view(&current(p)?, "revalidated", None)
}
pub fn append(
    directory: &str,
    expected_root: &str,
    expected_size: &str,
    entry: &str,
) -> Result<String, Failure> {
    let expected_root: MerkleHash = expected_root.parse()?;
    let expected_size: u64 = expected_size
        .parse()
        .map_err(|_| invalid("invalid_integer"))?;
    let bytes = read(Path::new(entry), MAX_ENTRY)?;
    let p = root(directory)?;
    let _lock = fs::lock(&p.join("lock"))?;
    let old = current(p)?;
    // A retry identifies an already retained event and never appends a second copy.
    for i in 0..old.size() {
        if old.entry(i as usize) == Some(bytes.as_slice()) {
            return view(&old, "previously_recorded", Some(i));
        }
    }
    if old.size() >= 128 {
        return Err(invalid("log_state_limit"));
    }
    let next = old.append(expected_root, expected_size, &bytes)?;
    let id = next.checkpoint()?.id();
    let destination = path(p, id);
    let recovered = destination.try_exists().map_err(io_error)?;
    if recovered {
        if load_snapshot(p, id)?.encode()? != next.encode()? {
            return Err(invalid("log_orphan_conflict"));
        }
    } else {
        if fs::count(&p.join("snapshots"), 129)? >= 129 {
            return Err(invalid("log_state_limit"));
        }
        fs::write_new(&destination, &next.encode()?)?;
        fs::sync(&p.join("snapshots"))?;
    }
    fs::write_new(&p.join("pending"), id.to_string().as_bytes())?;
    stdfs::rename(p.join("pending"), p.join("current")).map_err(io_error)?;
    fs::sync(p)?;
    view(
        &next,
        if recovered {
            "recovered_record"
        } else {
            "appended"
        },
        Some(old.size()),
    )
}
pub fn export(directory: &str, output: &str) -> Result<String, Failure> {
    let p = root(directory)?;
    let _lock = fs::lock(&p.join("lock"))?;
    let snapshot = current(p)?;
    fs::write_new(Path::new(output), &snapshot.encode()?)?;
    view(&snapshot, "exported", None)
}
