use crate::{BundleProfile, Error};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fmt, str::FromStr};

// Variant order equals ASCII name order, which is the wire record ordering.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Kind {
    Attestation,
    Checkpoint,
    Configuration,
    Dependency,
    Evidence,
    Package,
    Policy,
    Proof,
    Specification,
    Statement,
    Subject,
    Toolchain,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Attestation => "attestation",
            Kind::Checkpoint => "checkpoint",
            Self::Configuration => "configuration",
            Self::Dependency => "dependency",
            Self::Evidence => "evidence",
            Self::Package => "package",
            Self::Policy => "policy",
            Self::Proof => "proof",
            Self::Specification => "specification",
            Self::Statement => "statement",
            Self::Subject => "subject",
            Self::Toolchain => "toolchain",
        }
    }
}
impl FromStr for Kind {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        match s {
            "attestation" => Ok(Self::Attestation),
            "checkpoint" => Ok(Self::Checkpoint),
            "configuration" => Ok(Self::Configuration),
            "dependency" => Ok(Self::Dependency),
            "evidence" => Ok(Self::Evidence),
            "package" => Ok(Self::Package),
            "policy" => Ok(Self::Policy),
            "proof" => Ok(Self::Proof),
            "specification" => Ok(Self::Specification),
            "statement" => Ok(Self::Statement),
            "subject" => Ok(Self::Subject),
            "toolchain" => Ok(Self::Toolchain),
            _ => Err(Error("unsupported_kind")),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ObjectId {
    kind: Kind,
    digest: [u8; 32],
}

impl ObjectId {
    pub fn of(kind: Kind, bytes: &[u8]) -> Result<Self, Error> {
        Self::of_with_profile(BundleProfile::Compact, kind, bytes)
    }
    pub fn of_with_profile(
        profile: BundleProfile,
        kind: Kind,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        if bytes.len() > profile.object_limit() {
            return Err(Error("object_limit"));
        }
        let name = kind.as_str().as_bytes();
        let n = u16::try_from(name.len()).map_err(|_| Error("kind_limit"))?;
        let size = u64::try_from(bytes.len()).map_err(|_| Error("object_limit"))?;
        let mut hash = Sha256::new();
        hash.update(b"unimatrix\0v1\0");
        hash.update(n.to_be_bytes());
        hash.update(name);
        hash.update(size.to_be_bytes());
        hash.update(bytes);
        Ok(Self {
            kind,
            digest: hash.finalize().into(),
        })
    }
    pub fn kind(self) -> Kind {
        self.kind
    }
    pub fn filename(self) -> String {
        let mut s = format!("{}-", self.kind.as_str());
        for b in self.digest {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
        }
        s
    }
}
impl fmt::Display for ObjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "umx:1:{}:sha256:", self.kind.as_str())?;
        for b in self.digest {
            write!(f, "{b:02x}")?;
        }
        Ok(())
    }
}
impl FromStr for ObjectId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self, Error> {
        if s.len() > 128 {
            return Err(Error("invalid_identifier"));
        }
        let mut p = s.split(':');
        if p.next() != Some("umx") || p.next() != Some("1") {
            return Err(Error("unsupported_identifier"));
        }
        let kind = p.next().ok_or(Error("invalid_identifier"))?.parse()?;
        if p.next() != Some("sha256") {
            return Err(Error("unsupported_algorithm"));
        }
        let hex = p.next().ok_or(Error("invalid_identifier"))?;
        if p.next().is_some() || hex.len() != 64 {
            return Err(Error("invalid_digest"));
        }
        fn nibble(b: u8) -> Result<u8, Error> {
            match b {
                b'0'..=b'9' => Ok(b - b'0'),
                b'a'..=b'f' => Ok(b - b'a' + 10),
                _ => Err(Error("invalid_digest")),
            }
        }
        let mut digest = [0; 32];
        for (out, pair) in digest.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
            *out = nibble(pair[0])? * 16 + nibble(pair[1])?;
        }
        Ok(Self { kind, digest })
    }
}
impl TryFrom<String> for ObjectId {
    type Error = Error;
    fn try_from(s: String) -> Result<Self, Error> {
        s.parse()
    }
}
impl From<ObjectId> for String {
    fn from(id: ObjectId) -> Self {
        id.to_string()
    }
}

macro_rules! typed_id {
    ($name:ident, $kind:ident) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(ObjectId);
        impl $name {
            pub fn of(bytes: &[u8]) -> Result<Self, Error> {
                Ok(Self(ObjectId::of(Kind::$kind, bytes)?))
            }
            pub fn of_with_profile(profile: BundleProfile, bytes: &[u8]) -> Result<Self, Error> {
                Ok(Self(ObjectId::of_with_profile(
                    profile,
                    Kind::$kind,
                    bytes,
                )?))
            }
            pub fn object_id(self) -> ObjectId {
                self.0
            }
        }
        impl FromStr for $name {
            type Err = Error;
            fn from_str(s: &str) -> Result<Self, Error> {
                let id: ObjectId = s.parse()?;
                if id.kind() != Kind::$kind {
                    return Err(Error("wrong_object_type"));
                }
                Ok(Self(id))
            }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }
        impl TryFrom<String> for $name {
            type Error = Error;
            fn try_from(s: String) -> Result<Self, Error> {
                s.parse()
            }
        }
        impl From<$name> for String {
            fn from(id: $name) -> Self {
                id.to_string()
            }
        }
    };
}
typed_id!(AttestationId, Attestation);
typed_id!(CheckpointId, Checkpoint);
typed_id!(ConfigurationId, Configuration);
typed_id!(DependencyId, Dependency);
typed_id!(EvidenceId, Evidence);
typed_id!(PackageId, Package);
typed_id!(PolicyId, Policy);
typed_id!(ProofId, Proof);
typed_id!(SpecificationId, Specification);
typed_id!(StatementId, Statement);
typed_id!(SubjectId, Subject);
typed_id!(ToolchainId, Toolchain);
