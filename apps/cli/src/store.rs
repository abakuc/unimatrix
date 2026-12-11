use super::*;

#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    fn owner() -> Result<u32, Failure> {
        Ok(fs::metadata("/proc/self").map_err(io_error)?.uid())
    }
    fn private(metadata: &fs::Metadata) -> Result<(), Failure> {
        if metadata.uid() != owner()? || metadata.mode() & 0o7077 != 0 {
            return Err(invalid("unsafe_store_permissions"));
        }
        Ok(())
    }
    fn root(directory: &str) -> Result<&Path, Failure> {
        let path = Path::new(directory);
        let metadata = fs::symlink_metadata(path).map_err(io_error)?;
        if !metadata.is_dir() {
            return Err(invalid("invalid_store_directory"));
        }
        private(&metadata)?;
        Ok(path)
    }
    fn stored(path: &Path, expected: PackageId) -> Result<(IntegrityChecked, Vec<u8>), Failure> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(0o400000 | 0o4000)
            .open(path)
            .map_err(io_error)?;
        let metadata = file.metadata().map_err(io_error)?;
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(invalid("nonregular_store_file"));
        }
        private(&metadata)?;
        if metadata.len() > MAX_BUNDLE as u64 {
            return Err(invalid("file_limit"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BUNDLE as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(io_error)?;
        let checked = IntegrityChecked::decode(&bytes, Some(expected))?;
        Ok((checked, bytes))
    }
    fn output(path: &Path, bytes: &[u8]) -> Result<(), Failure> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(io_error)?;
        file.write_all(bytes).map_err(io_error)?;
        file.sync_all().map_err(io_error)
    }
    fn report(id: PackageId, outcome: &str) -> String {
        serde_json::json!({"schema":"unimatrix.local-preservation.v1","package":id,"storage":outcome,
            "execution":"not_performed","results":{"integrity":"passed","mathematical":"not_evaluated",
            "specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string()
    }
    pub fn run(args: &[&str]) -> Result<String, Failure> {
        match args {
            ["store", "init", directory] => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(directory)
                    .map_err(io_error)?;
                root(directory)?;
                Ok(serde_json::json!({"schema":"unimatrix.local-store.v1","storage":"initialized_private","execution":"not_performed"}).to_string())
            }
            [
                "pin",
                "--offline",
                source,
                "--expect",
                expected,
                "--store",
                directory,
            ] => {
                let id: PackageId = expected.parse()?;
                let bytes = read(Path::new(source), MAX_BUNDLE)?;
                IntegrityChecked::decode(&bytes, Some(id))?;
                let directory = root(directory)?;
                let path = directory.join(format!("{}.bundle", id.object_id().filename()));
                let open = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&path);
                match open {
                    Ok(mut file) => {
                        file.write_all(&bytes).map_err(io_error)?;
                        file.sync_all().map_err(io_error)?;
                        File::open(directory)
                            .map_err(io_error)?
                            .sync_all()
                            .map_err(io_error)?;
                        Ok(report(id, "stored"))
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                        stored(&path, id)?;
                        Ok(report(id, "existing_valid"))
                    }
                    Err(e) => Err(io_error(e)),
                }
            }
            [
                command,
                expected,
                "--store",
                directory,
                "--output",
                destination,
            ] if *command == "pull" || *command == "export" => {
                let id: PackageId = expected.parse()?;
                let directory = root(directory)?;
                let (_, bytes) = stored(
                    &directory.join(format!("{}.bundle", id.object_id().filename())),
                    id,
                )?;
                output(Path::new(destination), &bytes)?;
                Ok(report(id, "exported"))
            }
            _ => Err(invalid("invalid_arguments")),
        }
    }
}
pub fn run(args: &[&str]) -> Result<String, Failure> {
    #[cfg(target_os = "linux")]
    {
        platform::run(args)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = args;
        Err(Failure {
            code: "private_store_unsupported",
            exit: 3,
        })
    }
}
