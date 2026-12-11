//! Deterministic integrity checking. No mathematical or implementation verdicts.
#![forbid(unsafe_code)]

mod bundle;
mod id;
mod manifest;

pub use bundle::{IntegrityChecked, Object};
pub use id::*;
pub use manifest::{Environment, EvidenceBinding, Licence, Manifest};

pub const MAX_BUNDLE: usize = 16 * 1024 * 1024;
pub const MAX_OBJECT: usize = 1024 * 1024;
pub const MAX_MANIFEST: usize = 64 * 1024;
pub const MAX_OBJECTS: usize = 256;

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
