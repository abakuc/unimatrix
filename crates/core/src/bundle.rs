use crate::*;
use std::collections::{BTreeMap, BTreeSet};

const MAGIC_LEN: usize = 6;

/// Content identity does not confer verification, provenance or publication rights.
#[derive(Clone, Debug)]
pub struct Object {
    id: ObjectId,
    bytes: Vec<u8>,
}
impl Object {
    pub fn new(kind: Kind, bytes: Vec<u8>) -> Result<Self, Error> {
        Self::new_with_profile(BundleProfile::Compact, kind, bytes)
    }
    pub fn new_with_profile(
        profile: BundleProfile,
        kind: Kind,
        bytes: Vec<u8>,
    ) -> Result<Self, Error> {
        Ok(Self {
            id: ObjectId::of_with_profile(profile, kind, &bytes)?,
            bytes,
        })
    }
    pub fn id(&self) -> ObjectId {
        self.id
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// Only integrity is checked. Cannot be deserialised or constructed unchecked.
///
/// Persisted claims must be checked again, not deserialised into this state:
/// ```compile_fail
/// let state: unimatrix_core::IntegrityChecked = serde_json::from_str("{}").unwrap();
/// ```
#[derive(Debug)]
pub struct IntegrityChecked {
    profile: BundleProfile,
    id: PackageId,
    manifest: Manifest,
    objects: BTreeMap<ObjectId, Object>,
}
impl IntegrityChecked {
    pub fn from_objects(manifest: Manifest, objects: Vec<Object>) -> Result<Self, Error> {
        Self::from_objects_with_profile(BundleProfile::Compact, manifest, objects)
    }
    pub fn from_objects_with_profile(
        profile: BundleProfile,
        manifest: Manifest,
        objects: Vec<Object>,
    ) -> Result<Self, Error> {
        let id = manifest.id()?;
        if objects.len() > MAX_OBJECTS {
            return Err(Error("object_count_limit"));
        }
        let mut map = BTreeMap::new();
        let mut size = 0usize;
        for object in objects {
            if object.bytes.len() > profile.object_limit() {
                return Err(Error("object_limit"));
            }
            size = size
                .checked_add(object.bytes.len())
                .ok_or(Error("bundle_limit"))?;
            if size > MAX_BUNDLE {
                return Err(Error("bundle_limit"));
            }
            if map.insert(object.id, object).is_some() {
                return Err(Error("duplicate_object"));
            }
        }
        let mut heights = BTreeMap::new();
        let mut visiting = BTreeSet::from([id.object_id()]);
        let mut used = BTreeSet::new();
        validate_closure(&manifest, &map, &mut visiting, &mut heights, &mut used, 0)?;
        if used.len() != map.len() {
            return Err(Error("unused_object"));
        }
        let checked = Self {
            profile,
            id,
            manifest,
            objects: map,
        };
        checked.encoded_size()?;
        Ok(checked)
    }
    pub fn decode(bytes: &[u8], expected: Option<PackageId>) -> Result<Self, Error> {
        if bytes.len() > MAX_BUNDLE {
            return Err(Error("bundle_limit"));
        }
        let mut r = Reader { bytes, offset: 0 };
        let profile = match r.take(MAGIC_LEN)? {
            b"UMXB\0\x01" => BundleProfile::Compact,
            b"UMXB\0\x02" => BundleProfile::ProofTerms,
            _ => return Err(Error("unsupported_bundle")),
        };
        let manifest_len = r.u32()?;
        if manifest_len > MAX_MANIFEST {
            return Err(Error("manifest_limit"));
        }
        let manifest = Manifest::from_canonical(r.take(manifest_len)?)?;
        let actual = manifest.id()?;
        if expected.is_some_and(|e| e != actual) {
            return Err(Error("package_mismatch"));
        }
        let count = r.u16()?;
        if count > MAX_OBJECTS {
            return Err(Error("object_count_limit"));
        }
        let mut objects = Vec::with_capacity(count);
        let mut previous = None;
        for _ in 0..count {
            let id_len = r.u16()?;
            if id_len > 128 {
                return Err(Error("invalid_identifier"));
            }
            let id: ObjectId = std::str::from_utf8(r.take(id_len)?)
                .map_err(|_| Error("invalid_identifier"))?
                .parse()?;
            if previous.is_some_and(|p| p >= id) {
                return Err(Error("noncanonical_objects"));
            }
            previous = Some(id);
            let len = r.u32()?;
            if len > profile.object_limit() {
                return Err(Error("object_limit"));
            }
            let object = Object::new_with_profile(profile, id.kind(), r.take(len)?.to_vec())?;
            if object.id != id {
                return Err(Error("object_digest_mismatch"));
            }
            objects.push(object);
        }
        if r.offset != bytes.len() {
            return Err(Error("trailing_bytes"));
        }
        Self::from_objects_with_profile(profile, manifest, objects)
    }
    pub fn profile(&self) -> BundleProfile {
        self.profile
    }
    pub fn id(&self) -> PackageId {
        self.id
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn objects(&self) -> impl Iterator<Item = &Object> {
        self.objects.values()
    }
    pub fn object(&self, id: ObjectId) -> Option<&Object> {
        self.objects.get(&id)
    }
    fn encoded_size(&self) -> Result<usize, Error> {
        let mut size = MAGIC_LEN + 4 + self.manifest.canonical_bytes()?.len() + 2;
        for o in self.objects.values() {
            size = size
                .checked_add(2 + o.id.to_string().len() + 4 + o.bytes.len())
                .ok_or(Error("bundle_limit"))?;
            if size > MAX_BUNDLE {
                return Err(Error("bundle_limit"));
            }
        }
        Ok(size)
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut bytes = Vec::with_capacity(self.encoded_size()?);
        bytes.extend_from_slice(self.profile.magic());
        let manifest = self.manifest.canonical_bytes()?;
        bytes.extend_from_slice(
            &u32::try_from(manifest.len())
                .map_err(|_| Error("manifest_limit"))?
                .to_be_bytes(),
        );
        bytes.extend_from_slice(&manifest);
        bytes.extend_from_slice(
            &u16::try_from(self.objects.len())
                .map_err(|_| Error("object_count_limit"))?
                .to_be_bytes(),
        );
        for object in self.objects.values() {
            let id = object.id.to_string();
            bytes.extend_from_slice(
                &u16::try_from(id.len())
                    .map_err(|_| Error("invalid_identifier"))?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(id.as_bytes());
            bytes.extend_from_slice(
                &u32::try_from(object.bytes.len())
                    .map_err(|_| Error("object_limit"))?
                    .to_be_bytes(),
            );
            bytes.extend_from_slice(&object.bytes);
        }
        Ok(bytes)
    }
}

fn validate_closure(
    manifest: &Manifest,
    objects: &BTreeMap<ObjectId, Object>,
    visiting: &mut BTreeSet<ObjectId>,
    heights: &mut BTreeMap<ObjectId, usize>,
    used: &mut BTreeSet<ObjectId>,
    depth: usize,
) -> Result<usize, Error> {
    if depth > 32 {
        return Err(Error("dependency_depth_limit"));
    }
    let mut height = 0;
    for id in manifest.references() {
        if visiting.contains(&id) {
            return Err(Error("dependency_cycle"));
        }
        let object = objects.get(&id).ok_or(Error("missing_object"))?;
        used.insert(id);
        if id.kind() == Kind::Package {
            let child_height = if let Some(h) = heights.get(&id) {
                *h
            } else {
                let child = Manifest::from_canonical(&object.bytes)?;
                visiting.insert(id);
                let h = validate_closure(&child, objects, visiting, heights, used, depth + 1)?;
                visiting.remove(&id);
                heights.insert(id, h);
                h
            };
            height = height.max(child_height + 1);
            if depth + height > 32 {
                return Err(Error("dependency_depth_limit"));
            }
        }
    }
    Ok(height)
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self
            .offset
            .checked_add(len)
            .ok_or(Error("truncated_bundle"))?;
        let result = self
            .bytes
            .get(self.offset..end)
            .ok_or(Error("truncated_bundle"))?;
        self.offset = end;
        Ok(result)
    }
    fn u16(&mut self) -> Result<usize, Error> {
        let b = self.take(2)?;
        Ok(usize::from(u16::from_be_bytes([b[0], b[1]])))
    }
    fn u32(&mut self) -> Result<usize, Error> {
        let b = self.take(4)?;
        usize::try_from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
            .map_err(|_| Error("bundle_limit"))
    }
}
