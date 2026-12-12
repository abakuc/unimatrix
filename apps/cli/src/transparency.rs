use crate::{Failure, invalid, read};
use std::path::Path;
use unimatrix_core::{
    MAX_OBJECT,
    merkle::{ConsistencyScope, MerkleHash, verify_consistency, verify_inclusion},
};
fn path(file: &str) -> Result<Vec<MerkleHash>, Failure> {
    let strings: Vec<String> = serde_json::from_slice(&read(Path::new(file), 8192)?)
        .map_err(|_| invalid("invalid_merkle_path"))?;
    if strings.len() > 65 {
        return Err(invalid("merkle_path_limit"));
    }
    strings
        .iter()
        .map(|s| s.parse().map_err(Failure::from))
        .collect()
}
fn number(s: &str) -> Result<u64, Failure> {
    s.parse().map_err(|_| invalid("invalid_tree_integer"))
}
pub fn run(args: &[&str]) -> Result<String, Failure> {
    let relationship = match args {
        [
            "transparency",
            "inclusion",
            "--leaf",
            leaf,
            "--index",
            index,
            "--size",
            size,
            "--root",
            root,
            "--path",
            proof,
        ] => {
            let leaf = MerkleHash::leaf(&read(Path::new(leaf), MAX_OBJECT)?)?;
            let c = verify_inclusion(
                leaf,
                number(index)?,
                number(size)?,
                root.parse()?,
                &path(proof)?,
            )?;
            serde_json::json!({"kind":"inclusion","root":c.root().to_string(),"size":c.size(),"index":c.index(),"leaf":c.leaf().to_string()})
        }
        [
            "transparency",
            "consistency",
            "--first-size",
            old,
            "--second-size",
            new,
            "--first-root",
            first,
            "--second-root",
            second,
            "--path",
            proof,
        ] => {
            let c = verify_consistency(
                number(old)?,
                number(new)?,
                first.parse()?,
                second.parse()?,
                &path(proof)?,
            )?;
            let scope = match c.scope() {
                ConsistencyScope::EmptyPrefix => "empty_prefix_only",
                ConsistencyScope::EqualTree => "equal_tree",
                ConsistencyScope::Extension => "append_only_relationship",
            };
            serde_json::json!({"kind":"consistency","first_root":c.roots().0.to_string(),"second_root":c.roots().1.to_string(),"first_size":c.sizes().0,"second_size":c.sizes().1,"scope":scope})
        }
        _ => return Err(invalid("invalid_arguments")),
    };
    Ok(serde_json::json!({"schema":"unimatrix.merkle-verification.v1","relationship":relationship,"merkle":"passed","checkpoint_authenticity":"not_evaluated","execution":"not_performed","results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string())
}
