use crate::{Failure, invalid, read};
use std::path::Path;
use unimatrix_core::{
    MAX_OBJECT,
    log::{LogSnapshot, MAX_LOG},
};
fn load(path: &str) -> Result<LogSnapshot, Failure> {
    Ok(LogSnapshot::decode(&read(Path::new(path), MAX_LOG)?)?)
}
fn output(path: &str, bytes: &[u8]) -> Result<(), Failure> {
    if !cfg!(target_os = "linux") {
        return Err(Failure {
            code: "private_output_unsupported",
            exit: 3,
        });
    }
    crate::signatures::create(path, bytes)
}
fn number(value: &str) -> Result<u64, Failure> {
    value.parse().map_err(|_| invalid("invalid_tree_integer"))
}
pub fn run(args: &[&str]) -> Result<String, Failure> {
    let (snapshot, operation, detail) = match args {
        ["log", "init", "--log", log, "--output", path] => {
            let snapshot = LogSnapshot::new(log.parse()?);
            output(path, &snapshot.encode()?)?;
            (snapshot, "created", serde_json::json!({}))
        }
        [
            "log",
            "append",
            path,
            "--expect-root",
            root,
            "--expect-size",
            size,
            "--entry",
            entry,
            "--output",
            dest,
        ] => {
            let parent = load(path)?;
            let child = parent.append(
                root.parse()?,
                number(size)?,
                &read(Path::new(entry), MAX_OBJECT)?,
            )?;
            output(dest, &child.encode()?)?;
            (
                child,
                "appended_new_snapshot",
                serde_json::json!({"previous_root":parent.root().to_string(),"previous_size":parent.size()}),
            )
        }
        ["log", "inspect", path] => (load(path)?, "inspected", serde_json::json!({})),
        ["log", "checkpoint", path, "--output", dest] => {
            let snapshot = load(path)?;
            let checkpoint = snapshot.checkpoint()?;
            output(dest, checkpoint.canonical())?;
            let detail = serde_json::json!({"checkpoint":checkpoint.id().to_string(),"signature":"not_evaluated"});
            (snapshot, "checkpoint_created", detail)
        }
        ["log", "inclusion", path, "--index", index, "--output", dest] => {
            let snapshot = load(path)?;
            let index = number(index)?;
            let proof = snapshot.inclusion(index)?;
            output(
                dest,
                &serde_json::to_vec(&proof.iter().map(ToString::to_string).collect::<Vec<_>>())
                    .map_err(|_| invalid("invalid_merkle_path"))?,
            )?;
            (
                snapshot,
                "inclusion_created",
                serde_json::json!({"index":index}),
            )
        }
        [
            "log",
            "consistency",
            path,
            "--first-size",
            first,
            "--output",
            dest,
        ] => {
            let snapshot = load(path)?;
            let first = number(first)?;
            let proof = snapshot.consistency(first)?;
            output(
                dest,
                &serde_json::to_vec(&proof.iter().map(ToString::to_string).collect::<Vec<_>>())
                    .map_err(|_| invalid("invalid_merkle_path"))?,
            )?;
            let detail = serde_json::json!({"first_size":first,"first_root":snapshot.prefix_root(first)?.to_string()});
            (snapshot, "consistency_created", detail)
        }
        _ => return Err(invalid("invalid_arguments")),
    };
    Ok(serde_json::json!({"schema":"unimatrix.local-log.v1","operation":operation,"log":snapshot.log().to_string(),"size":snapshot.size(),"root":snapshot.root().to_string(),"detail":detail,"publication":"not_performed","checkpoint_authenticity":"not_evaluated","execution":"not_performed","results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
