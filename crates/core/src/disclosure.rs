//! Coverage of supplied review claims; never publication authority.
use crate::{Error, EvidenceId, IntegrityChecked, MAX_OBJECTS, ObjectId, PackageId};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub const MAX_REVIEW: usize = 64 * 1024;
const SCHEMA: &str = "unimatrix.disclosure-review.v1";

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Cleared,
    Restricted,
    Unreviewed,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    object: ObjectId,
    decision: Decision,
}
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    package: PackageId,
    records: Vec<Record>,
    schema: String,
}

fn closure(bundle: &IntegrityChecked) -> BTreeSet<ObjectId> {
    std::iter::once(bundle.id().object_id())
        .chain(bundle.objects().map(|o| o.id()))
        .collect()
}

/// A template has no cleared records and confers no authority.
pub fn inventory(bundle: &IntegrityChecked) -> Result<Vec<u8>, Error> {
    let document = Document {
        package: bundle.id(),
        records: closure(bundle)
            .into_iter()
            .map(|object| Record {
                object,
                decision: Decision::Unreviewed,
            })
            .collect(),
        schema: SCHEMA.into(),
    };
    serde_json::to_vec(&document).map_err(|_| Error("invalid_disclosure_review"))
}

#[derive(Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Finding {
    NoRestrictionsReported,
    RestrictionsReported,
    ReviewIncomplete,
}
/// This is a comparison result, not a publishable/authorised typestate.
#[derive(Debug, Serialize)]
pub struct Assessment {
    pub finding: Finding,
    review: EvidenceId,
    package: PackageId,
    object_count: usize,
    restricted: usize,
    unreviewed: usize,
}
impl Assessment {
    pub fn review_id(&self) -> EvidenceId {
        self.review
    }
}
pub fn assess(bundle: &IntegrityChecked, bytes: &[u8]) -> Result<Assessment, Error> {
    if bytes.len() > MAX_REVIEW {
        return Err(Error("disclosure_review_limit"));
    }
    let document: Document =
        serde_json::from_slice(bytes).map_err(|_| Error("invalid_disclosure_review"))?;
    if document.schema != SCHEMA {
        return Err(Error("unsupported_disclosure_review"));
    }
    if document.package != bundle.id() {
        return Err(Error("disclosure_package_mismatch"));
    }
    if document.records.len() > MAX_OBJECTS + 1 {
        return Err(Error("disclosure_record_limit"));
    }
    if document
        .records
        .windows(2)
        .any(|w| w[0].object >= w[1].object)
    {
        return Err(Error("disclosure_records_not_unique_sorted"));
    }
    let objects: BTreeSet<_> = document.records.iter().map(|r| r.object).collect();
    if objects != closure(bundle) {
        return Err(Error("disclosure_closure_mismatch"));
    }
    let restricted = document
        .records
        .iter()
        .filter(|r| r.decision == Decision::Restricted)
        .count();
    let unreviewed = document
        .records
        .iter()
        .filter(|r| r.decision == Decision::Unreviewed)
        .count();
    let finding = if restricted > 0 {
        Finding::RestrictionsReported
    } else if unreviewed > 0 {
        Finding::ReviewIncomplete
    } else {
        Finding::NoRestrictionsReported
    };
    let canonical =
        serde_json::to_vec(&document).map_err(|_| Error("invalid_disclosure_review"))?;
    Ok(Assessment {
        finding,
        review: EvidenceId::of(&canonical)?,
        package: bundle.id(),
        object_count: objects.len(),
        restricted,
        unreviewed,
    })
}
