use crate::{BoundCheckInputs, Error};
use serde::Deserialize;

pub const MAX_TOOLCHAIN_DESCRIPTOR: usize = 4096;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Descriptor {
    schema: String,
    version: String,
    target: String,
    archive_sha256: String,
    tree_sha256: String,
}

/// Validated requirements, never an installation or mathematical verdict.
#[derive(Debug)]
pub struct LeanToolchainRequirement {
    tree_sha256: String,
}
impl LeanToolchainRequirement {
    pub fn from_inputs(inputs: &BoundCheckInputs<'_>) -> Result<Self, Error> {
        let bytes = inputs.toolchain();
        if bytes.len() > MAX_TOOLCHAIN_DESCRIPTOR {
            return Err(Error("toolchain_descriptor_limit"));
        }
        let d: Descriptor =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_toolchain_descriptor"))?;
        if d.schema != "unimatrix.lean-toolchain.v1"
            || d.version != "4.36.0"
            || d.target != "x86_64-unknown-linux-gnu"
            || d.archive_sha256
                != "2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb"
        {
            return Err(Error("unsupported_toolchain"));
        }
        if d.tree_sha256.len() != 64
            || !d
                .tree_sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(Error("invalid_toolchain_tree_digest"));
        }
        Ok(Self {
            tree_sha256: d.tree_sha256,
        })
    }
    pub fn tree_sha256(&self) -> &str {
        &self.tree_sha256
    }
}
