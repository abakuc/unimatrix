//! Offline import only. No network discovery, signing, or proof execution.
use super::{Config, checked, config, file, root};
use crate::{Failure, invalid, io_error, private_state as fs, read, retrieval};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs as disk,
    path::{Path, PathBuf},
};
use unimatrix_attestation::{
    checkpoint,
    feed::{CAPACITY, CheckedPrefix, PAGE_LIMIT},
    feed_wire::{CONTROL_LIMIT, Negotiated},
    policy::PublicKey,
    publication::RegistryId,
};
use unimatrix_core::{CheckpointId, EvidenceId, PackageId, PolicyId, checkpoint::LogId};

pub(crate) enum Action<'a> {
    Anchor(&'a str),
    Advance(&'a str, &'a str, &'a str),
    Check(&'a str),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins {
    schema: String,
    boundary: String,
    registry: String,
    log: String,
    issuer: String,
    origin: String,
    policy: PolicyId,
    signer: String,
    genesis: CheckpointId,
    subscription: EvidenceId,
}
struct Mirror<'a> {
    root: &'a Path,
    dir: PathBuf,
    pins: Pins,
    log: LogId,
    key: PublicKey,
    registry: RegistryId,
    selected: BTreeSet<PackageId>,
    binding: EvidenceId,
}
type Files = BTreeMap<String, Vec<u8>>;
type Digests = BTreeMap<String, EvidenceId>;

fn digests(files: &Files) -> Result<Digests, Failure> {
    files
        .iter()
        .map(|(k, v)| Ok((k.clone(), EvidenceId::of(v)?)))
        .collect()
}
fn encode(value: &impl serde::Serialize) -> Result<Vec<u8>, Failure> {
    serde_json::to_vec(value).map_err(|_| invalid("feed_encoding"))
}
fn pointer(path: &Path) -> Result<CheckpointId, Failure> {
    let raw = fs::read(path, 256)?;
    Ok(std::str::from_utf8(&raw)
        .map_err(|_| invalid("invalid_feed_pointer"))?
        .parse()?)
}
fn exists(path: &Path) -> Result<bool, Failure> {
    match disk::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(io_error(e)),
    }
}
fn identical(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    if fs::read(path, bytes.len())? != bytes {
        return Err(invalid("feed_state_mismatch"));
    }
    Ok(())
}
fn immutable(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    if exists(path)? {
        identical(path, bytes)?;
        fs::sync(path)
    } else {
        fs::write_new(path, bytes)
    }
}
fn control(dir: &Path, name: &str) -> Result<Vec<u8>, Failure> {
    fs::read(&dir.join(name), CONTROL_LIMIT)
}
fn leaf(prefix: &CheckedPrefix, i: usize) -> Result<PackageId, Failure> {
    let bytes = prefix.snapshot().entry(i).ok_or(invalid("missing_leaf"))?;
    Ok(std::str::from_utf8(bytes)
        .map_err(|_| invalid("invalid_leaf"))?
        .parse()?)
}

impl<'a> Mirror<'a> {
    fn open(root: &'a Path, config: Config, raw: &[u8]) -> Result<Self, Failure> {
        let err = invalid("invalid_feed_pins");
        if raw.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(err);
        }
        let pins: Pins = serde_json::from_slice(raw).map_err(|_| invalid("invalid_feed_pins"))?;
        retrieval::validate_target(&pins.origin, false)?;
        let authority = pins
            .origin
            .strip_prefix("https://")
            .ok_or(invalid("invalid_feed_origin"))?;
        if pins.schema != "unimatrix.mirror-feed.v1"
            || pins.boundary != "public"
            || !(1..=128).contains(&pins.issuer.len())
            || !pins
                .issuer
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            || authority.contains(['/', '%', '\\'])
            || pins.subscription != config.id()?
        {
            return Err(err);
        }
        Ok(Self {
            root,
            dir: root.join("feed"),
            log: pins.log.parse()?,
            key: PublicKey::parse(&pins.signer)?,
            registry: RegistryId::parse(&pins.registry)?,
            selected: config.plan.items.into_iter().map(|i| i.package).collect(),
            binding: EvidenceId::of(raw)?,
            pins,
        })
    }
    fn generation(&self, id: CheckpointId) -> PathBuf {
        self.dir.join("generations").join(id.object_id().filename())
    }
    fn genesis(&self, bytes: &[u8]) -> Result<CheckedPrefix, Failure> {
        Ok(CheckedPrefix::restore(
            &self.log,
            self.key.bytes(),
            self.pins.genesis,
            bytes,
            &[],
        )?)
    }

    // Use only names computed from the checked prefix and the bounded target.
    fn extend(
        &self,
        prior: &CheckedPrefix,
        target: CheckpointId,
        dir: &Path,
        external: bool,
    ) -> Result<(CheckedPrefix, Files), Failure> {
        let n = fs::count(dir, if external { 11 } else { 15 })?;
        let mut files = Files::new();
        for name in ["capabilities", "checkpoint", "consistency"] {
            files.insert(name.into(), control(dir, name)?);
        }
        let session = Negotiated::open(
            prior,
            &self.registry,
            self.pins.policy,
            &files["capabilities"],
        )?;
        let envelope = &files["checkpoint"];
        let signed = checkpoint::verify(envelope, &self.log, self.key.bytes())?;
        let end = signed.checkpoint();
        if end.id() != target || end.size() > CAPACITY {
            return Err(invalid("feed_target_mismatch"));
        }
        if external
            && end.size() == prior.snapshot().size()
            && end.root() != prior.snapshot().root()
        {
            immutable(&self.dir.join("conflict"), envelope)?;
            fs::sync(&self.dir)?;
            return Err(invalid("feed_disputed"));
        }
        if end.size() <= prior.snapshot().size() {
            return Err(invalid("feed_not_extension"));
        }
        let mut pull = session.begin(target, envelope, &files["consistency"])?;
        while pull.next_index() < end.size() {
            let start = pull.next_index();
            let count = PAGE_LIMIT.min((end.size() - start) as usize);
            let name = format!("page-{start}");
            let bytes = control(dir, &name)?;
            pull = pull.accept(start, count, &bytes)?;
            files.insert(name, bytes);
        }
        if external && n != files.len() {
            return Err(invalid("unexpected_feed_file"));
        }
        Ok((pull.finish()?, files))
    }

    fn generation_files(
        &self,
        prefix: &CheckedPrefix,
        parent: Option<CheckpointId>,
        mut files: Files,
    ) -> Result<(Files, Digests), Failure> {
        let ids = digests(&files)?;
        if let Some(parent) = parent {
            files.insert("parent".into(), parent.to_string().into_bytes());
        }
        let mut skipped = Vec::new();
        for i in 0..prefix.snapshot().size() as usize {
            let package = leaf(prefix, i)?;
            if !self.selected.contains(&package) {
                skipped.push(json!({"index":i,"package":package}));
            }
        }
        let skips = encode(&skipped)?;
        let snapshot = prefix.snapshot().encode()?;
        if skips.len() > 32768 || snapshot.len() > CONTROL_LIMIT {
            return Err(invalid("feed_state_limit"));
        }
        files.insert("skipped".into(), skips);
        files.insert("snapshot".into(), snapshot);
        files.insert("digests".into(), encode(&ids)?);
        Ok((files, ids))
    }
    fn verify_files(&self, id: CheckpointId, files: &Files) -> Result<(), Failure> {
        let dir = self.generation(id);
        if fs::count(&dir, 15)? != files.len() {
            return Err(invalid("feed_file_count"));
        }
        for (name, bytes) in files {
            identical(&dir.join(name), bytes)?;
        }
        Ok(())
    }

    fn store(&self, id: CheckpointId, files: &Files) -> Result<(), Failure> {
        let dir = self.generation(id);
        if exists(&dir)? {
            // Preserve truncated or conflicting generations for inspection.
            self.verify_files(id, files)?;
        } else {
            fs::create_dir(&dir)?;
        }
        fs::directory(&dir)?;
        for (name, bytes) in files {
            immutable(&dir.join(name), bytes)?;
        }
        fs::sync(&dir)?;
        fs::sync(&self.dir.join("generations"))?;
        self.verify_files(id, files)
    }

    // Traverse backwards using typed IDs, then authenticate every link forwards.
    fn replay(&self, head: CheckpointId) -> Result<(CheckedPrefix, Vec<Digests>), Failure> {
        let mut chain = Vec::new();
        let mut id = head;
        while id != self.pins.genesis {
            if chain.len() >= CAPACITY as usize || chain.contains(&id) {
                return Err(invalid("feed_chain_limit"));
            }
            chain.push(id);
            let dir = self.generation(id);
            fs::directory(&dir)?;
            id = pointer(&dir.join("parent"))?;
        }
        let base = self.generation(id);
        fs::directory(&base)?;
        let envelope = control(&base, "checkpoint")?;
        let mut prefix = self.genesis(&envelope)?;
        let (files, ids) = self.generation_files(
            &prefix,
            None,
            Files::from([("checkpoint".into(), envelope)]),
        )?;
        self.verify_files(id, &files)?;
        let mut inputs = vec![ids];
        for next in chain.into_iter().rev() {
            let (checked, raw) = self.extend(&prefix, next, &self.generation(next), false)?;
            let (files, ids) = self.generation_files(&checked, Some(id), raw)?;
            self.verify_files(next, &files)?;
            inputs.push(ids);
            prefix = checked;
            id = next;
        }
        Ok((prefix, inputs))
    }
    fn packages(&self, prefix: &CheckedPrefix, sync: bool) -> Result<Vec<Value>, Failure> {
        let mut items = Vec::new();
        let mut outside = self.selected.clone();
        for i in 0..prefix.snapshot().size() as usize {
            let package = leaf(prefix, i)?;
            let state = if outside.remove(&package) {
                let path = file(self.root, "packages", package);
                if !exists(&path)? {
                    return Err(invalid("missing_selected_bundle"));
                }
                checked(&path, package)?;
                if sync {
                    fs::sync(&path)?;
                }
                "retained_revalidated"
            } else {
                "skipped"
            };
            items.push(
                json!({"index":i,"package":package,"inclusion":"verified","retention":state}),
            );
        }
        if sync {
            fs::sync(&self.root.join("packages"))?;
        }
        for package in outside {
            items.push(
                json!({"package":package,"inclusion":"outside_prefix","retention":"not_checked"}),
            );
        }
        Ok(items)
    }
}

impl Mirror<'_> {
    fn inventory(
        &self,
        current: CheckpointId,
        target: Option<CheckpointId>,
    ) -> Result<(), Failure> {
        let mut allowed = BTreeSet::new();
        let mut id = current;
        loop {
            if !allowed.insert(id.object_id().filename()) || allowed.len() > 129 {
                return Err(invalid("feed_chain_limit"));
            }
            if id == self.pins.genesis {
                break;
            }
            let dir = self.generation(id);
            fs::directory(&dir)?;
            id = pointer(&dir.join("parent"))?;
        }
        if let Some(next) = target {
            allowed.insert(next.object_id().filename());
        }
        for entry in disk::read_dir(self.dir.join("generations")).map_err(io_error)? {
            let entry = entry.map_err(io_error)?;
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| invalid("feed_directory"))?;
            if !allowed.remove(&name) {
                return Err(invalid("unresolved_feed_generation"));
            }
            fs::directory(&entry.path())?;
        }
        Ok(())
    }
    fn publish(&self, target: CheckpointId) -> Result<(), Failure> {
        let pending = self.dir.join("pending");
        immutable(&pending, target.to_string().as_bytes())?;
        replace_pointer(&self.dir, fs::sync)
    }
    fn output(
        &self,
        op: &str,
        outcome: &str,
        prefix: &CheckedPrefix,
        inputs: Vec<Digests>,
        items: Vec<Value>,
    ) -> String {
        let id = prefix.checkpoint().id();
        let scope = match inputs.len() {
            1 => "genesis",
            2 => "bootstrap",
            _ => "extension",
        };
        json!({
            "schema":"unimatrix.mirror-feed-result.v1","operation":op,"commit":outcome,
            "current":id,"requested":id,"size":prefix.snapshot().size(),"pins":self.binding,
            "subscription":self.pins.subscription,"signer":self.pins.signer,"log":self.pins.log,
            "registry":self.pins.registry,"policy":self.pins.policy,"issuer":self.pins.issuer,
            "boundary":self.pins.boundary,"origin":self.pins.origin,"controls":inputs,
            "consistency":scope,"items":items,"missing_selected":[],
            "transport":"unverified","freshness":"unknown","revocation":"unknown",
            "signature":"verified","authority":"not_evaluated","proof_execution":"not_performed",
            "qualification":"not_evaluated"
        })
        .to_string()
    }
}

fn replace_pointer(
    dir: &Path,
    mut sync: impl FnMut(&Path) -> Result<(), Failure>,
) -> Result<(), Failure> {
    sync(dir)?;
    disk::rename(dir.join("pending"), dir.join("current")).map_err(io_error)?;
    sync(dir).map_err(|_| Failure {
        code: "feed_commit_uncertain",
        exit: 4,
    })
}

pub(crate) fn run(directory: &str, pins: &str, action: Action<'_>) -> Result<String, Failure> {
    let root = root(directory)?;
    let _lock = fs::lock(&root.join("lock"))?;
    let raw = read(Path::new(pins), 4096)?;
    let m = Mirror::open(root, config(root)?, &raw)?;
    let generations = m.dir.join("generations");
    let current = m.dir.join("current");
    let pending = m.dir.join("pending");
    let binding = m.dir.join("pins");
    if let Action::Anchor(path) = action {
        let envelope = read(Path::new(path), CONTROL_LIMIT)?;
        let prefix = m.genesis(&envelope)?;
        let id = m.pins.genesis;
        if !exists(&m.dir)? {
            fs::create_dir(&m.dir)?;
            fs::create_dir(&generations)?;
            fs::write_new(&binding, &raw)?;
            fs::sync(&m.dir)?;
            fs::sync(root)?;
        }
        fs::directory(&m.dir)?;
        fs::directory(&generations)?;
        identical(&binding, &raw)?;
        if exists(&m.dir.join("conflict"))? {
            return Err(invalid("feed_disputed"));
        }
        m.inventory(id, None)?;
        let (files, ids) = m.generation_files(
            &prefix,
            None,
            Files::from([("checkpoint".into(), envelope)]),
        )?;
        let outcome = if exists(&current)? {
            identical(&current, id.to_string().as_bytes())?;
            m.verify_files(id, &files)?;
            fs::sync(&m.dir)?;
            "unchanged"
        } else {
            m.store(id, &files)?;
            m.publish(id)?;
            "committed"
        };
        return Ok(m.output(
            "anchor",
            outcome,
            &prefix,
            vec![ids],
            m.packages(&prefix, false)?,
        ));
    }
    fs::directory(&m.dir)?;
    fs::directory(&generations)?;
    identical(&binding, &raw)?;
    if exists(&m.dir.join("conflict"))? {
        return Err(invalid("feed_disputed"));
    }
    let (expected, advance) = match action {
        Action::Check(id) => (id.parse::<CheckpointId>()?, None),
        Action::Advance(from, to, dir) => (
            from.parse()?,
            Some((to.parse::<CheckpointId>()?, Path::new(dir))),
        ),
        Action::Anchor(_) => return Err(invalid("invalid_arguments")),
    };
    let id = pointer(&current)?;
    if id != expected {
        return Err(invalid("stale_feed_cursor"));
    }
    let (prior, inputs) = m.replay(id)?;
    let items = m.packages(&prior, false)?;
    let Some((target, dir)) = advance else {
        return Ok(m.output("check", "read_only", &prior, inputs, items));
    };
    if exists(&pending)? && (pointer(&pending)? != target || !exists(&m.generation(target))?) {
        return Err(invalid("pending_mismatch"));
    }
    m.inventory(id, Some(target))?;
    if target == id {
        if exists(&pending)? {
            return Err(invalid("pending_mismatch"));
        }
        let controls = inputs.last().ok_or(invalid("missing_feed_controls"))?;
        if fs::count(dir, 11)? != controls.len() {
            return Err(invalid("unexpected_feed_file"));
        }
        for (name, digest) in controls {
            if EvidenceId::of(&control(dir, name)?)? != *digest {
                return Err(invalid("changed_feed_retry"));
            }
        }
        fs::sync(&m.dir)?;
        return Ok(m.output("advance", "unchanged", &prior, inputs, items));
    }
    let (next, originals) = m.extend(&prior, target, dir, true)?;
    m.packages(&next, true)?;
    let (files, _) = m.generation_files(&next, Some(id), originals)?;
    m.store(target, &files)?;
    let (installed, inputs) = m.replay(target)?;
    let items = m.packages(&installed, true)?;
    identical(&current, id.to_string().as_bytes())?;
    m.publish(target)?;
    Ok(m.output("advance", "committed", &installed, inputs, items))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sync_failure_before_and_after_pointer_rename() {
        let dir = std::env::temp_dir().join(format!("umx-pointer-{}", std::process::id()));
        fs::create_dir(&dir).unwrap_or_else(|e| panic!("{}", e.code));
        let current = dir.join("current");
        let pending = dir.join("pending");
        fs::write_new(&current, b"old").unwrap_or_else(|e| panic!("{}", e.code));
        fs::write_new(&pending, b"new").unwrap_or_else(|e| panic!("{}", e.code));
        for failed in [1, 2] {
            let mut calls = 0;
            let result = replace_pointer(&dir, |path| {
                calls += 1;
                if calls == failed {
                    Err(invalid("injected_sync_failure"))
                } else {
                    fs::sync(path)
                }
            });
            let (expected, code) = if failed == 1 {
                ("old", "injected_sync_failure")
            } else {
                ("new", "feed_commit_uncertain")
            };
            assert_eq!(calls, failed);
            assert_eq!(result.err().map(|e| e.code), Some(code));
            assert_eq!(disk::read_to_string(&current).unwrap(), expected);
            assert_eq!(pending.exists(), failed == 1);
        }
        disk::remove_dir_all(dir).unwrap();
    }
}
