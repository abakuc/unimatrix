#![forbid(unsafe_code)]
pub mod feed;
#[cfg(target_os = "linux")]
pub mod http;
#[cfg(target_os = "linux")]
pub mod storage;
use serde::{Deserialize, Serialize};
use unimatrix_core::PackageId;
pub const MAX_PACKET: usize = 24 * 1024 * 1024;
#[derive(Debug, Clone, Copy)]
pub struct Error(pub &'static str);
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self("storage_io")
    }
}
impl From<unimatrix_core::Error> for Error {
    fn from(e: unimatrix_core::Error) -> Self {
        Self(e.code())
    }
}
impl From<unimatrix_attestation::Error> for Error {
    fn from(e: unimatrix_attestation::Error) -> Self {
        Self(e.code())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Packet {
    pub bundle: String,
    pub intent: String,
    pub package: PackageId,
    pub publisher: String,
    pub review: String,
    pub schema: String,
}
impl Packet {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_PACKET {
            return Err(Error("packet_limit"));
        }
        let packet: Self = serde_json::from_slice(bytes).map_err(|_| Error("invalid_packet"))?;
        if packet.schema != "unimatrix.publication-packet.v1" {
            return Err(Error("unsupported_packet"));
        }
        Ok(packet)
    }
}
