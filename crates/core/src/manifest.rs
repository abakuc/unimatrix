use crate::*;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

// Field order is wire format. No Value/maps/numbers/optional fields in this profile.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Environment {
    pub configuration: ConfigurationId,
    pub dependencies: DependencyId,
    pub toolchain: ToolchainId,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceBinding {
    pub artifact: EvidenceId,
    pub subject: SubjectId,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Licence {
    pub attribution: Vec<String>,
    pub expression: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub dependencies: Vec<PackageId>,
    pub environment: Environment,
    pub evidence: Vec<EvidenceBinding>,
    pub licence: Licence,
    pub name: String,
    pub parents: Vec<PackageId>,
    pub policy: PolicyId,
    pub proofs: Vec<ProofId>,
    pub schema: String,
    pub specifications: Vec<SpecificationId>,
    pub statements: Vec<StatementId>,
    pub subjects: Vec<SubjectId>,
}

fn ordered<T: Ord>(items: &[T]) -> Result<(), Error> {
    if items.len() > MAX_OBJECTS || items.windows(2).any(|p| p[0] >= p[1]) {
        return Err(Error("noncanonical_collection"));
    }
    Ok(())
}
impl Manifest {
    /// Parse human input. This does not create a checked package.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_MANIFEST {
            return Err(Error("manifest_limit"));
        }
        let manifest: Self =
            serde_json::from_slice(bytes).map_err(|_| Error("invalid_manifest"))?;
        manifest.validate()?;
        Ok(manifest)
    }
    pub fn from_canonical(bytes: &[u8]) -> Result<Self, Error> {
        let manifest = Self::from_json(bytes)?;
        if manifest.canonical_bytes()? != bytes {
            return Err(Error("noncanonical_manifest"));
        }
        Ok(manifest)
    }
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let bytes = serde_json::to_vec(self).map_err(|_| Error("invalid_manifest"))?;
        if bytes.len() > MAX_MANIFEST {
            return Err(Error("manifest_limit"));
        }
        Ok(bytes)
    }
    pub fn id(&self) -> Result<PackageId, Error> {
        PackageId::of(&self.canonical_bytes()?)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.schema != "unimatrix.package.v1" {
            return Err(Error("unsupported_schema"));
        }
        if self.name.is_empty() || self.name.len() > 4096 || self.licence.expression.len() > 4096 {
            return Err(Error("invalid_metadata"));
        }
        if self.licence.attribution.is_empty()
            || self.licence.attribution.len() > MAX_OBJECTS
            || self
                .licence
                .attribution
                .iter()
                .any(|s| s.is_empty() || s.len() > 4096)
            || self
                .licence
                .attribution
                .iter()
                .collect::<BTreeSet<_>>()
                .len()
                != self.licence.attribution.len()
        {
            return Err(Error("invalid_attribution"));
        }
        ordered(&self.dependencies)?;
        ordered(&self.parents)?;
        ordered(&self.proofs)?;
        ordered(&self.specifications)?;
        ordered(&self.statements)?;
        ordered(&self.subjects)?;
        ordered(&self.evidence.iter().map(|e| e.artifact).collect::<Vec<_>>())?;
        if self.proofs.is_empty() || self.statements.is_empty() || self.specifications.is_empty() {
            return Err(Error("missing_claim_artifacts"));
        }
        if self
            .evidence
            .iter()
            .any(|e| !self.subjects.contains(&e.subject))
        {
            return Err(Error("evidence_subject_mismatch"));
        }
        Ok(())
    }
    pub fn references(&self) -> Vec<ObjectId> {
        let mut ids = vec![
            self.environment.configuration.object_id(),
            self.environment.dependencies.object_id(),
            self.environment.toolchain.object_id(),
            self.policy.object_id(),
        ];
        ids.extend(
            self.dependencies
                .iter()
                .chain(self.parents.iter())
                .map(|i| i.object_id()),
        );
        ids.extend(self.proofs.iter().map(|i| i.object_id()));
        ids.extend(self.statements.iter().map(|i| i.object_id()));
        ids.extend(self.specifications.iter().map(|i| i.object_id()));
        ids.extend(self.subjects.iter().map(|i| i.object_id()));
        ids.extend(self.evidence.iter().map(|e| e.artifact.object_id()));
        ids
    }
}
