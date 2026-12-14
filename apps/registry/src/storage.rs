use crate::{Error, MAX_PACKET, Packet};
use base64::{Engine, engine::general_purpose::STANDARD};
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use unimatrix_attestation::{
    MAX_ENVELOPE,
    policy::PublicKey,
    publication::{MAX_POLICY, PublicationPolicy, authorise},
};
use unimatrix_core::{IntegrityChecked, MAX_BUNDLE, PackageId, PolicyId, disclosure::MAX_REVIEW};
const MAX_RECORD: usize = MAX_PACKET + 4096;
const MAX_CONFIG: usize = 65536;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    current: PolicyId,
    history: Vec<PolicyId>,
    max_packages: usize,
    quota_bytes: u64,
    registry: String,
    schema: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    at: u64,
    packet: Packet,
    policy: PolicyId,
    schema: String,
}
#[derive(Clone)]
pub struct Store {
    root: PathBuf,
}
fn owner() -> Result<u32, Error> {
    Ok(fs::metadata("/proc/self")?.uid())
}
fn private(m: &fs::Metadata) -> Result<(), Error> {
    if m.uid() != owner()? || m.mode() & 0o7077 != 0 {
        return Err(Error("unsafe_store_permissions"));
    }
    Ok(())
}
fn directory(path: &Path) -> Result<(), Error> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_dir() {
        return Err(Error("unsafe_store_directory"));
    }
    private(&m)
}
fn open(path: &Path) -> Result<File, Error> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(Error("unsafe_store_file"));
    }
    private(&m)?;
    Ok(f)
}
pub fn read_input(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)?;
    if !f.metadata()?.is_file() || f.metadata()?.len() > limit as u64 {
        return Err(Error("input_limit"));
    }
    let mut b = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut b)?;
    if b.len() > limit {
        return Err(Error("input_limit"));
    }
    Ok(b)
}
fn read_private(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    let f = open(path)?;
    if f.metadata()?.len() > limit as u64 {
        return Err(Error("record_limit"));
    }
    let mut b = Vec::new();
    f.take(limit as u64 + 1).read_to_end(&mut b)?;
    if b.len() > limit {
        return Err(Error("record_limit"));
    }
    Ok(b)
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}
fn sync(path: &Path) -> Result<(), Error> {
    File::open(path)?.sync_all()?;
    Ok(())
}
fn json<T: Serialize>(value: &T) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error("invalid_record"))
}
fn decode(text: &str, limit: usize) -> Result<Vec<u8>, Error> {
    if text.len() > limit.div_ceil(3) * 4 {
        return Err(Error("encoded_limit"));
    }
    let b = STANDARD.decode(text).map_err(|_| Error("invalid_base64"))?;
    if b.len() > limit || STANDARD.encode(&b) != text {
        return Err(Error("invalid_base64"));
    }
    Ok(b)
}
pub fn now() -> Result<u64, Error> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error("invalid_clock"))?
        .as_secs())
}
impl Store {
    pub fn init(
        root: &Path,
        policy_bytes: &[u8],
        quota: u64,
        max_packages: usize,
    ) -> Result<Self, Error> {
        if quota == 0 || quota > 64 * 1024 * 1024 * 1024 || max_packages == 0 || max_packages > 128
        {
            return Err(Error("invalid_store_limits"));
        }
        let p = PublicationPolicy::from_json(policy_bytes)?;
        fs::DirBuilder::new().mode(0o700).create(root)?;
        for name in ["policies", "committed", "staging"] {
            fs::DirBuilder::new().mode(0o700).create(root.join(name))?;
        }
        for name in ["data.lock", "server.lock"] {
            write_new(&root.join(name), b"")?;
        }
        write_new(
            &root.join("policies").join(p.id().object_id().filename()),
            p.canonical(),
        )?;
        sync(&root.join("policies"))?;
        let config = Config {
            current: p.id(),
            history: vec![p.id()],
            max_packages,
            quota_bytes: quota,
            registry: p.registry().as_str().into(),
            schema: "unimatrix.registry-config.v1".into(),
        };
        write_new(&root.join("config.json"), &json(&config)?)?;
        sync(root)?;
        Self::open(root)
    }
    pub fn open(root: &Path) -> Result<Self, Error> {
        directory(root)?;
        for name in ["policies", "committed", "staging"] {
            directory(&root.join(name))?;
        }
        let s = Self {
            root: root.to_owned(),
        };
        s.config()?;
        Ok(s)
    }
    fn config(&self) -> Result<Config, Error> {
        let c: Config =
            serde_json::from_slice(&read_private(&self.root.join("config.json"), MAX_CONFIG)?)
                .map_err(|_| Error("invalid_store_config"))?;
        if c.schema != "unimatrix.registry-config.v1"
            || c.history.is_empty()
            || c.history.len() > 64
            || c.history.windows(2).any(|w| w[0] >= w[1])
            || !c.history.contains(&c.current)
            || c.max_packages == 0
            || c.max_packages > 128
            || c.quota_bytes == 0
            || c.quota_bytes > 64 * 1024 * 1024 * 1024
        {
            return Err(Error("invalid_store_config"));
        }
        self.policy(&c, c.current)?;
        Ok(c)
    }
    fn policy(&self, c: &Config, id: PolicyId) -> Result<PublicationPolicy, Error> {
        if !c.history.contains(&id) {
            return Err(Error("untrusted_historical_policy"));
        }
        let p = PublicationPolicy::from_json(&read_private(
            &self.root.join("policies").join(id.object_id().filename()),
            MAX_POLICY,
        )?)?;
        if p.id() != id || p.registry().as_str() != c.registry {
            return Err(Error("policy_binding_mismatch"));
        }
        Ok(p)
    }
    fn lock(&self, name: &str) -> Result<File, Error> {
        let f = open(&self.root.join(name))?;
        f.try_lock_exclusive().map_err(|_| Error("store_busy"))?;
        Ok(f)
    }
    pub fn server_lock(&self) -> Result<File, Error> {
        self.lock("server.lock")
    }
    pub fn activate(&self, bytes: &[u8]) -> Result<PolicyId, Error> {
        let _lock = self.lock("data.lock")?;
        let mut c = self.config()?;
        let p = PublicationPolicy::from_json(bytes)?;
        if p.registry().as_str() != c.registry {
            return Err(Error("registry_mismatch"));
        }
        if !c.history.contains(&p.id()) {
            if c.history.len() == 64 {
                return Err(Error("policy_history_limit"));
            }
            write_new(
                &self
                    .root
                    .join("policies")
                    .join(p.id().object_id().filename()),
                p.canonical(),
            )?;
            sync(&self.root.join("policies"))?;
            c.history.push(p.id());
            c.history.sort();
        }
        c.current = p.id();
        let temp = self.root.join("config.pending");
        write_new(&temp, &json(&c)?)?;
        fs::rename(temp, self.root.join("config.json"))?;
        sync(&self.root)?;
        Ok(p.id())
    }
    fn checked(&self, c: &Config, r: &Record) -> Result<(IntegrityChecked, Vec<u8>), Error> {
        if r.schema != "unimatrix.publication-record.v1"
            || r.packet.schema != "unimatrix.publication-packet.v1"
        {
            return Err(Error("invalid_record"));
        }
        let p = self.policy(c, r.policy)?;
        let bytes = decode(&r.packet.bundle, MAX_BUNDLE)?;
        let b = IntegrityChecked::decode(&bytes, Some(r.packet.package))?;
        authorise(
            &b,
            &decode(&r.packet.review, MAX_REVIEW)?,
            &decode(&r.packet.intent, MAX_ENVELOPE)?,
            PublicKey::parse(&r.packet.publisher)?,
            &p,
            r.at,
        )?;
        Ok((b, bytes))
    }
    fn record(&self, id: PackageId) -> Result<Record, Error> {
        let dir = self.root.join("committed").join(id.object_id().filename());
        directory(&dir)?;
        let r: Record =
            serde_json::from_slice(&read_private(&dir.join("record.json"), MAX_RECORD)?)
                .map_err(|_| Error("invalid_record"))?;
        if r.packet.package != id {
            return Err(Error("record_binding_mismatch"));
        }
        Ok(r)
    }
    fn entries(&self, namespace: &str, limit: usize) -> Result<Vec<PathBuf>, Error> {
        let mut paths = Vec::new();
        for e in fs::read_dir(self.root.join(namespace))? {
            let p = e?.path();
            directory(&p)?;
            paths.push(p);
            if paths.len() > limit {
                return Err(Error("store_entry_limit"));
            }
        }
        Ok(paths)
    }
    fn usage(&self) -> Result<(u64, usize), Error> {
        let committed = self.entries("committed", 128)?;
        let staged = self.entries("staging", 16)?;
        let mut total = 0u64;
        for path in committed.iter().chain(staged.iter()) {
            let mut count = 0;
            for e in fs::read_dir(path)? {
                let p = e?.path();
                let f = open(&p)?;
                count += 1;
                if count > 1 || f.metadata()?.len() > MAX_RECORD as u64 {
                    return Err(Error("unexpected_store_entry"));
                }
                total = total
                    .checked_add(f.metadata()?.len())
                    .ok_or(Error("quota_exhausted"))?;
            }
        }
        Ok((total, committed.len()))
    }
    fn current(
        &self,
        config: &Config,
        record: &Record,
        bundle: &IntegrityChecked,
    ) -> Result<(), Error> {
        let policy = self.policy(config, config.current)?;
        authorise(
            bundle,
            &decode(&record.packet.review, MAX_REVIEW)?,
            &decode(&record.packet.intent, MAX_ENVELOPE)?,
            PublicKey::parse(&record.packet.publisher)?,
            &policy,
            now()?,
        )?;
        Ok(())
    }
    pub fn publish(&self, packet: Packet) -> Result<serde_json::Value, Error> {
        let _lock = self.lock("data.lock")?;
        let c = self.config()?;
        let r = Record {
            at: now()?,
            packet,
            policy: c.current,
            schema: "unimatrix.publication-record.v1".into(),
        };
        let (bundle, _) = self.checked(&c, &r)?;
        let id = bundle.id();
        let target = self.root.join("committed").join(id.object_id().filename());
        if fs::symlink_metadata(&target).is_ok() {
            self.checked(&c, &self.record(id)?)?;
            self.current(&c, &r, &bundle)?;
            return Ok(
                serde_json::json!({"package":id,"publication":"existing","mathematical":"not_evaluated"}),
            );
        }
        let bytes = json(&r)?;
        if bytes.len() > MAX_RECORD {
            return Err(Error("record_limit"));
        }
        let (used, count) = self.usage()?;
        if count >= c.max_packages
            || used
                .checked_add(bytes.len() as u64)
                .is_none_or(|n| n > c.quota_bytes)
        {
            return Err(Error("quota_exhausted"));
        }
        if self.entries("staging", 16)?.len() >= 16 {
            return Err(Error("staging_limit"));
        }
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error("invalid_clock"))?
            .as_nanos();
        let staging = self
            .root
            .join("staging")
            .join(format!("{}-{unique}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
        write_new(&staging.join("record.json"), &bytes)?;
        sync(&staging)?;
        self.current(&c, &r, &bundle)?;
        fs::rename(&staging, target)?;
        sync(&self.root.join("committed"))?;
        sync(&self.root.join("staging"))?;
        Ok(serde_json::json!({"package":id,"publication":"created","mathematical":"not_evaluated"}))
    }
    pub fn get(&self, id: PackageId) -> Result<Vec<u8>, Error> {
        let _lock = self.lock("data.lock")?;
        let c = self.config()?;
        let path = self.root.join("committed").join(id.object_id().filename());
        if !path.try_exists()? {
            return Err(Error("package_not_found"));
        }
        Ok(self.checked(&c, &self.record(id)?)?.1)
    }
    pub fn discovery(&self, after: Option<PackageId>) -> Result<Vec<PackageId>, Error> {
        let _lock = self.lock("data.lock")?;
        let c = self.config()?;
        let mut ids = Vec::new();
        for dir in self.entries("committed", 128)? {
            let name = dir
                .file_name()
                .and_then(|s| s.to_str())
                .ok_or(Error("invalid_store_entry"))?;
            let digest = name
                .strip_prefix("package-")
                .ok_or(Error("invalid_store_entry"))?;
            let id: PackageId = format!("umx:1:package:sha256:{digest}").parse()?;
            if after.is_none_or(|a| id > a) {
                ids.push(id);
            }
        }
        ids.sort();
        ids.truncate(16);
        for id in &ids {
            self.checked(&c, &self.record(*id)?)?;
        }
        Ok(ids)
    }
    pub fn activate_registration(&self, bytes: &[u8]) -> Result<(), Error> {
        use unimatrix_attestation::registration::Policy;
        let _lock = self.lock("data.lock")?;
        let policy = Policy::parse(bytes)?;
        if policy.registry() != self.config()?.registry {
            return Err(Error("registry_mismatch"));
        }
        self.replace_registration_file("registration-policy.json", &policy.canonical()?)
    }
    fn replace_registration_file(&self, name: &str, bytes: &[u8]) -> Result<(), Error> {
        let target = self.root.join(name);
        if fs::symlink_metadata(&target).is_ok() {
            let file = open(&target)?;
            drop(file);
        }
        let pending = self.root.join(format!("{name}.pending"));
        // A prior interrupted write is never treated as committed. Validate before removing it.
        if fs::symlink_metadata(&pending).is_ok() {
            let file = open(&pending)?;
            drop(file);
            fs::remove_file(&pending)?;
        }
        write_new(&pending, bytes)?;
        fs::rename(pending, self.root.join(name))?;
        sync(&self.root)
    }
    pub fn registration(
        &self,
        packet: unimatrix_attestation::registration::Packet,
        route: &str,
    ) -> Result<unimatrix_attestation::registration::View, Error> {
        use unimatrix_attestation::registration::{MAX_STATE, Policy, State};
        let _lock = self.lock("data.lock")?;
        let policy_path = self.root.join("registration-policy.json");
        if !policy_path.try_exists()? {
            return Err(Error("registration_disabled"));
        }
        let policy = Policy::parse(&read_private(&policy_path, 65536)?)?;
        if policy.registry() != self.config()?.registry {
            return Err(Error("registry_mismatch"));
        }
        let state_path = self.root.join("registrations.json");
        let mut state = if state_path.try_exists()? {
            State::parse(&read_private(&state_path, MAX_STATE)?)?
        } else {
            State::default()
        };
        let before = state.canonical()?;
        let view = state.apply(&policy, packet, route, now()?)?;
        let after = state.canonical()?;
        if before != after {
            self.replace_registration_file("registrations.json", &after)?;
        }
        Ok(view)
    }

    pub fn capabilities(&self) -> Result<serde_json::Value, Error> {
        let _lock = self.lock("data.lock")?;
        let c = self.config()?;
        Ok(
            serde_json::json!({"schema":"unimatrix.registry-capabilities.v1","registry":c.registry,"publication_policy":c.current,"max_packet_bytes":MAX_PACKET,"max_bundle_bytes":MAX_BUNDLE,"max_packages":c.max_packages,"operations":["publish","retrieve","discovery"],"proof_execution":false,"private_tenants":false,"registration_schema":"/registrations/schema","registration_enabled":self.root.join("registration-policy.json").try_exists()?}),
        )
    }
}
