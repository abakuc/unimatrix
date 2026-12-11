use super::*;

fn load(path: &str, expected: &str) -> Result<IntegrityChecked, Failure> {
    Ok(IntegrityChecked::decode(
        &read(Path::new(path), MAX_BUNDLE)?,
        Some(expected.parse()?),
    )?)
}
fn write_child(
    parent: PackageId,
    child: IntegrityChecked,
    output: &str,
    evidence: bool,
) -> Result<String, Failure> {
    if !cfg!(unix) {
        return Err(Failure {
            code: "private_output_unsupported",
            exit: 3,
        });
    }
    let bytes = child.encode()?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(output).map_err(io_error)?;
    file.write_all(&bytes).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    Ok(serde_json::json!({"schema":"unimatrix.local-contribution.v1", "parent":parent,
        "package":child.id(), "bundle_profile":child.profile().number(),
        "new_evidence":if evidence {"submitted"} else {"none"}, "execution":"not_performed",
        "results":{"integrity":"passed","mathematical":"not_evaluated","specification":"not_evaluated",
        "implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
pub fn fork(path: &str, expected: &str, name: &str, output: &str) -> Result<String, Failure> {
    let parent = load(path, expected)?;
    write_child(parent.id(), parent.fork(name.into())?, output, false)
}
pub fn evidence(
    path: &str,
    expected: &str,
    subject: &str,
    source: &str,
    output: &str,
) -> Result<String, Failure> {
    let parent = load(path, expected)?;
    let child = parent.attach_evidence(
        subject.parse()?,
        read(Path::new(source), parent.profile().object_limit())?,
    )?;
    write_child(parent.id(), child, output, true)
}
pub fn lineage(path: &str, expected: &str) -> Result<String, Failure> {
    let parent = load(path, expected)?;
    Ok(serde_json::json!({"schema":"unimatrix.local-lineage.v1","package":parent.id(),
        "nodes":parent.lineage()?, "results":{"integrity":"passed","mathematical":"not_evaluated",
        "specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
