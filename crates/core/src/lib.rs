//! Deterministic integrity checking. No mathematical or implementation verdicts.
#![forbid(unsafe_code)]

mod bundle;
mod check_inputs;
pub mod checkpoint;
mod contribution;
pub mod derivation;
pub mod disclosure;
mod id;
pub mod jobs;
mod lean_plan;
pub mod log;
mod manifest;
pub mod merkle;
mod toolchain;
mod wire;

pub use bundle::{IntegrityChecked, Object};
pub use check_inputs::{BoundCheckInputs, ExpectedCheckInputs, MAX_CHECK_REQUEST};
pub use contribution::LineageNode;
pub use id::*;
pub use lean_plan::{LeanExportPlan, MAX_LEAN_POLICY};
pub use manifest::{Environment, EvidenceBinding, Licence, Manifest};
pub use toolchain::{LeanToolchainRequirement, MAX_TOOLCHAIN_DESCRIPTOR};

pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
pub const MAX_OBJECT: usize = 1024 * 1024;
pub const MAX_PROOF_TERM_OBJECT: usize = 4 * 1024 * 1024;
pub const MAX_MANIFEST: usize = 64 * 1024;
pub const MAX_OBJECTS: usize = 256;

/// Transport limits are separate from content identity and mathematical validity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BundleProfile {
    Compact,
    ProofTerms,
}
impl BundleProfile {
    pub fn number(self) -> u8 {
        match self {
            Self::Compact => 1,
            Self::ProofTerms => 2,
        }
    }
    pub fn object_limit(self) -> usize {
        match self {
            Self::Compact => MAX_OBJECT,
            Self::ProofTerms => MAX_PROOF_TERM_OBJECT,
        }
    }
    pub(crate) fn magic(self) -> &'static [u8; 6] {
        match self {
            Self::Compact => b"UMXB\0\x01",
            Self::ProofTerms => b"UMXB\0\x02",
        }
    }
}

/// Stable diagnostic code. Untrusted bytes are never included in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error(pub(crate) &'static str);

impl Error {
    pub fn code(self) -> &'static str {
        self.0
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Error {}
