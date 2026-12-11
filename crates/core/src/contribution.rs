use crate::*;
use serde::Serialize;
use std::collections::BTreeMap;

/// A validated graph projection; relationships do not confer verification.
#[derive(Debug, Serialize)]
pub struct LineageNode {
    pub package: PackageId,
    pub parents: Vec<PackageId>,
    pub dependencies: Vec<PackageId>,
    pub licence: Licence,
}
impl IntegrityChecked {
    /// Creates a new child while preserving the borrowed parent and its closure.
    pub fn fork(&self, name: String) -> Result<Self, Error> {
        let mut manifest = self.manifest().clone();
        manifest.name = name;
        self.contribute(manifest, None)
    }
    /// Attaches submitted bytes, not reproduced evidence, to an existing subject.
    pub fn attach_evidence(&self, subject: SubjectId, bytes: Vec<u8>) -> Result<Self, Error> {
        if !self.manifest().subjects.contains(&subject) {
            return Err(Error("evidence_subject_mismatch"));
        }
        let evidence = Object::new_with_profile(self.profile(), Kind::Evidence, bytes)?;
        let artifact: EvidenceId = evidence.id().to_string().parse()?;
        if self
            .manifest()
            .evidence
            .iter()
            .any(|e| e.artifact == artifact)
        {
            return Err(Error("duplicate_evidence"));
        }
        let mut manifest = self.manifest().clone();
        manifest
            .evidence
            .push(EvidenceBinding { artifact, subject });
        manifest.evidence.sort_by_key(|e| e.artifact);
        self.contribute(manifest, Some(evidence))
    }
    fn contribute(&self, mut manifest: Manifest, evidence: Option<Object>) -> Result<Self, Error> {
        manifest.parents = vec![self.id()];
        let mut objects: BTreeMap<_, _> = self.objects().map(|o| (o.id(), o.clone())).collect();
        let parent = Object::new_with_profile(
            self.profile(),
            Kind::Package,
            self.manifest().canonical_bytes()?,
        )?;
        objects.insert(parent.id(), parent);
        if let Some(object) = evidence {
            objects.insert(object.id(), object);
        }
        let child = Self::from_objects_with_profile(
            self.profile(),
            manifest,
            objects.into_values().collect(),
        )?;
        if child.id() == self.id() {
            return Err(Error("unchanged_contribution"));
        }
        Ok(child)
    }
    pub fn lineage(&self) -> Result<Vec<LineageNode>, Error> {
        let mut nodes = vec![lineage_node(self.id(), self.manifest())];
        for object in self.objects().filter(|o| o.id().kind() == Kind::Package) {
            let manifest = Manifest::from_canonical(object.bytes())?;
            nodes.push(lineage_node(manifest.id()?, &manifest));
        }
        nodes.sort_by_key(|n| n.package);
        Ok(nodes)
    }
}
fn lineage_node(package: PackageId, manifest: &Manifest) -> LineageNode {
    LineageNode {
        package,
        parents: manifest.parents.clone(),
        dependencies: manifest.dependencies.clone(),
        licence: manifest.licence.clone(),
    }
}
