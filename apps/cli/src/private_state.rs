//! Bounded owner-controlled Linux state primitives; not a hostile-host sandbox.
use crate::{Failure, invalid, io_error};
use fs2::FileExt;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
fn private(m: &fs::Metadata) -> Result<(), Failure> {
    let owner = fs::metadata("/proc/self").map_err(io_error)?.uid();
    if m.uid() != owner || m.mode() & 0o7077 != 0 {
        return Err(invalid("unsafe_state_permissions"));
    }
    Ok(())
}
pub fn directory(path: &Path) -> Result<(), Failure> {
    let m = fs::symlink_metadata(path).map_err(io_error)?;
    if !m.is_dir() {
        return Err(invalid("unsafe_state_directory"));
    }
    private(&m)
}
pub fn create_dir(path: &Path) -> Result<(), Failure> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(io_error)
}
fn open(path: &Path) -> Result<File, Failure> {
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(0o400000 | 0o4000)
        .open(path)
        .map_err(io_error)?;
    let m = f.metadata().map_err(io_error)?;
    if !m.is_file() || m.nlink() != 1 {
        return Err(invalid("unsafe_state_file"));
    }
    private(&m)?;
    Ok(f)
}
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>, Failure> {
    let f = open(path)?;
    if f.metadata().map_err(io_error)?.len() > limit as u64 {
        return Err(invalid("state_limit"));
    }
    let mut b = Vec::new();
    f.take(limit as u64 + 1)
        .read_to_end(&mut b)
        .map_err(io_error)?;
    if b.len() > limit {
        return Err(invalid("state_limit"));
    }
    Ok(b)
}
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(io_error)?;
    f.write_all(bytes).map_err(io_error)?;
    f.sync_all().map_err(io_error)
}
pub fn sync(path: &Path) -> Result<(), Failure> {
    File::open(path)
        .map_err(io_error)?
        .sync_all()
        .map_err(io_error)
}
pub fn lock(path: &Path) -> Result<File, Failure> {
    let f = open(path)?;
    f.try_lock_exclusive().map_err(|_| invalid("state_busy"))?;
    Ok(f)
}
pub fn count(path: &Path, limit: usize) -> Result<usize, Failure> {
    directory(path)?;
    let mut n = 0;
    for e in fs::read_dir(path).map_err(io_error)? {
        let e = e.map_err(io_error)?;
        open(&e.path())?;
        n += 1;
        if n > limit {
            return Err(invalid("state_entry_limit"));
        }
    }
    Ok(n)
}
