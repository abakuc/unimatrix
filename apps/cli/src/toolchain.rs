use crate::{Failure, invalid, io_error};
use std::path::Path;

pub fn digest(root: &Path) -> Result<String, Failure> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        linux::digest(root)
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        let _ = root;
        Err(invalid("unsupported_installation_platform"))
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::{
        fs,
        io::Read,
        os::unix::fs::{MetadataExt, OpenOptionsExt},
        path::PathBuf,
    };

    const MAX_ENTRIES: usize = 100_000;
    const MAX_FILE: u64 = 1024 * 1024 * 1024;
    const MAX_TOTAL: u64 = 8 * MAX_FILE;

    struct Entry {
        name: String,
        path: PathBuf,
    }
    fn text(path: &Path) -> Result<&str, Failure> {
        let s = path.to_str().ok_or(invalid("invalid_installation_path"))?;
        if s.is_empty() || s.len() > 4096 || s.chars().any(|c| c.is_control() || c == '\\') {
            return Err(invalid("invalid_installation_path"));
        }
        Ok(s)
    }
    fn walk(
        root: &Path,
        dir: &Path,
        depth: usize,
        entries: &mut Vec<Entry>,
    ) -> Result<(), Failure> {
        if depth > 64 {
            return Err(invalid("installation_depth_limit"));
        }
        for child in fs::read_dir(dir).map_err(io_error)? {
            let path = child.map_err(io_error)?.path();
            if entries.len() >= MAX_ENTRIES {
                return Err(invalid("installation_entry_limit"));
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|_| invalid("invalid_installation_path"))?;
            let name = text(relative)?.to_owned();
            let metadata = fs::symlink_metadata(&path).map_err(io_error)?;
            entries.push(Entry {
                name,
                path: path.clone(),
            });
            if metadata.is_dir() {
                walk(root, &path, depth + 1, entries)?;
            }
        }
        Ok(())
    }
    fn sized(hash: &mut Sha256, bytes: &[u8]) -> Result<(), Failure> {
        let len = u32::try_from(bytes.len()).map_err(|_| invalid("installation_entry_limit"))?;
        hash.update(len.to_be_bytes());
        hash.update(bytes);
        Ok(())
    }
    fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
        a.dev() == b.dev()
            && a.ino() == b.ino()
            && a.len() == b.len()
            && a.mode() == b.mode()
            && a.mtime() == b.mtime()
            && a.mtime_nsec() == b.mtime_nsec()
            && a.ctime() == b.ctime()
            && a.ctime_nsec() == b.ctime_nsec()
    }
    pub fn digest(root: &Path) -> Result<String, Failure> {
        if !fs::symlink_metadata(root).map_err(io_error)?.is_dir() {
            return Err(invalid("invalid_installation_root"));
        }
        let root = fs::canonicalize(root).map_err(io_error)?;
        for executable in ["bin/lean", "bin/lake"] {
            let path = fs::canonicalize(root.join(executable)).map_err(io_error)?;
            let metadata = fs::metadata(&path).map_err(io_error)?;
            if !path.starts_with(&root) || !metadata.is_file() || metadata.mode() & 0o111 == 0 {
                return Err(invalid("invalid_toolchain_executable"));
            }
        }
        let mut entries = Vec::new();
        walk(&root, &root, 0, &mut entries)?;
        entries.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
        let mut hash = Sha256::new();
        hash.update(b"unimatrix\0toolchain-tree\0v1\0");
        hash.update(
            u32::try_from(entries.len())
                .map_err(|_| invalid("installation_entry_limit"))?
                .to_be_bytes(),
        );
        let mut total = 0u64;
        for entry in entries {
            let metadata = fs::symlink_metadata(&entry.path).map_err(io_error)?;
            let kind = metadata.file_type();
            let tag = if kind.is_symlink() {
                b'l'
            } else if kind.is_dir() {
                b'd'
            } else if kind.is_file() {
                b'f'
            } else {
                return Err(invalid("nonregular_installation_entry"));
            };
            if !kind.is_symlink() && metadata.mode() & 0o7000 != 0 {
                return Err(invalid("special_installation_permissions"));
            }
            hash.update([tag]);
            sized(&mut hash, entry.name.as_bytes())?;
            hash.update(
                (if kind.is_symlink() {
                    0
                } else {
                    metadata.mode() & 0o777
                })
                .to_be_bytes(),
            );
            if kind.is_symlink() {
                let target = fs::read_link(&entry.path).map_err(io_error)?;
                if target.is_absolute()
                    || !fs::canonicalize(&entry.path)
                        .map_err(io_error)?
                        .starts_with(&root)
                {
                    return Err(invalid("external_installation_symlink"));
                }
                sized(&mut hash, text(&target)?.as_bytes())?;
            } else if kind.is_file() {
                if metadata.nlink() != 1 {
                    return Err(invalid("hardlinked_installation_entry"));
                }
                total = total
                    .checked_add(metadata.len())
                    .ok_or(invalid("installation_byte_limit"))?;
                if metadata.len() > MAX_FILE || total > MAX_TOTAL {
                    return Err(invalid("installation_byte_limit"));
                }
                // Linux UAPI: O_NOFOLLOW | O_NONBLOCK. A raced final symlink or FIFO
                // cannot redirect/block this open. Ancestor mutation is excluded by contract.
                let mut file = fs::OpenOptions::new()
                    .read(true)
                    .custom_flags(0x20000 | 0x800)
                    .open(&entry.path)
                    .map_err(io_error)?;
                let opened = file.metadata().map_err(io_error)?;
                if !opened.is_file() || !same_file(&metadata, &opened) {
                    return Err(invalid("installation_changed"));
                }
                let mut file_hash = Sha256::new();
                let mut bytes = [0u8; 65536];
                let mut length = 0u64;
                loop {
                    let n = file.read(&mut bytes).map_err(io_error)?;
                    if n == 0 {
                        break;
                    }
                    length += n as u64;
                    if length > metadata.len() {
                        return Err(invalid("installation_changed"));
                    }
                    file_hash.update(&bytes[..n]);
                }
                if length != metadata.len()
                    || !same_file(&metadata, &file.metadata().map_err(io_error)?)
                {
                    return Err(invalid("installation_changed"));
                }
                hash.update(length.to_be_bytes());
                hash.update(file_hash.finalize());
            }
        }
        Ok(format!("{:x}", hash.finalize()))
    }
}
