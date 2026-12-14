//! Bounded portable verification interface, shared by native and WebAssembly rigs.
#![forbid(unsafe_code)]
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::Deserialize;
use serde_json::{Value, json};
use unimatrix_attestation::{
    policy::{ProvenancePolicy, PublicKey, check_report_transport},
    verify_report,
};
use unimatrix_core::{
    merkle::{ConsistencyScope, MerkleHash, verify_consistency, verify_inclusion},
    *,
};

pub const MAX_INPUT: usize = 24 * 1024 * 1024;

/// Trusted managed-gateway adapter, not a public authentication or verification API.
/// The gateway must derive actor facts, enforce input limits, and atomically persist
/// returned state. A caller running this pure function has no service authority.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn managed_registration(input: &[u8]) -> String {
    use unimatrix_attestation::registration::{Action, ManagedActor, ManagedState};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Call {
        tenant: String,
        actor: ManagedActor,
        now: u64,
        state: String,
        action: Option<Action>,
    }
    fn call(input: &[u8]) -> Result<Value, &'static str> {
        if input.len() > MAX_INPUT {
            return Err("registration_limit");
        }
        let c: Call = serde_json::from_slice(input).map_err(|_| "invalid_registration_request")?;
        let mut state = ManagedState::parse(&c.tenant, c.state.as_bytes()).map_err(|e| e.code())?;
        let listing = c.action.is_none();
        let views = state
            .execute(&c.actor, c.action, c.now)
            .map_err(|e| e.code())?;
        let views = if listing {
            Value::Array(views.iter().map(|v| json!({"id":v.id,"name":v.proposal.name,"submitter":v.submitter,"status":v.status,"review_sequence":v.review_sequence,"successor":v.successor})).collect())
        } else {
            serde_json::to_value(views).map_err(|_| "invalid_registration")?
        };
        Ok(
            json!({"state":String::from_utf8(state.canonical().map_err(|e| e.code())?).map_err(|_| "invalid_registration")?,"views":views,"provenance":"managed_identity_gateway","mathematical":"not_evaluated","publication":"not_performed"}),
        )
    }
    match call(input) {
        Ok(result) => json!({"ok":true,"result":result}).to_string(),
        Err(code) => json!({"ok":false,"error":code}).to_string(),
    }
}
#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Disclosure {
        bundle_base64: String,
        expected: PackageId,
        review: String,
    },
    Witness {
        request: String,
        envelope_base64: String,
        key: String,
    },
    Checkpoint {
        envelope_base64: String,
        log: String,
        key: String,
    },
    Identity {
        kind: String,
        bytes_base64: String,
        profile: u8,
    },
    Bundle {
        bundle_base64: String,
        expected: PackageId,
    },
    Signature {
        envelope_base64: String,
        expected: ExpectedCheckInputs,
        key: String,
    },
    Provenance {
        policy: String,
        reports: String,
        expected: ExpectedCheckInputs,
        at: String,
    },
    Inclusion {
        leaf_base64: String,
        index: String,
        size: String,
        root: String,
        path: Vec<String>,
    },
    Consistency {
        first_size: String,
        second_size: String,
        first_root: String,
        second_root: String,
        path: Vec<String>,
    },
}
fn bytes(text: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    if text.len() > limit.div_ceil(3) * 4 {
        return Err("portable_payload_limit");
    }
    let decoded = STANDARD.decode(text).map_err(|_| "invalid_base64")?;
    if decoded.len() > limit {
        return Err("portable_payload_limit");
    }
    Ok(decoded)
}
fn number(text: &str) -> Result<u64, &'static str> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_portable_integer");
    }
    text.parse().map_err(|_| "invalid_portable_integer")
}
fn hashes(path: Vec<String>) -> Result<Vec<MerkleHash>, &'static str> {
    if path.len() > 65 {
        return Err("merkle_path_limit");
    }
    path.iter()
        .map(|s| s.parse::<MerkleHash>().map_err(|e| e.code()))
        .collect()
}
fn hash(text: &str) -> Result<MerkleHash, &'static str> {
    text.parse::<MerkleHash>().map_err(|e| e.code())
}
fn evaluate(input: &[u8]) -> Result<Value, &'static str> {
    if input.len() > MAX_INPUT {
        return Err("portable_input_limit");
    }
    let request: Request = serde_json::from_slice(input).map_err(|_| "invalid_portable_request")?;
    match request {
        Request::Disclosure {
            bundle_base64,
            expected,
            review,
        } => {
            let bundle =
                IntegrityChecked::decode(&bytes(&bundle_base64, MAX_BUNDLE)?, Some(expected))
                    .map_err(|e| e.code())?;
            let evaluation =
                disclosure::assess(&bundle, review.as_bytes()).map_err(|e| e.code())?;
            Ok(
                json!({"operation":"disclosure","scope":"supplied_review_coverage","evaluation":evaluation,
                "reviewer_authentication":"not_evaluated","authorisation":"not_evaluated",
                "licensing_rights":"not_evaluated","publication":"not_performed"}),
            )
        }

        Request::Witness {
            request,
            envelope_base64,
            key,
        } => {
            let ready =
                unimatrix_attestation::witness::WitnessReady::from_request(request.as_bytes())
                    .map_err(|e| e.code())?;
            let key = PublicKey::parse(&key).map_err(|e| e.code())?;
            let envelope = unimatrix_attestation::decode_envelope_transport(&envelope_base64)
                .map_err(|e| e.code())?;
            let checked = unimatrix_attestation::witness::verify(&envelope, &ready, key.bytes())
                .map_err(|e| e.code())?;
            let scope = match ready.scope() {
                ConsistencyScope::EmptyPrefix => "empty_prefix_only",
                ConsistencyScope::EqualTree => "equal_tree",
                ConsistencyScope::Extension => "append_only_relationship",
            };
            Ok(
                json!({"operation":"witness","attestation":checked.id().to_string(),"witness_signature":"passed","consistency":"reproduced_locally","scope":scope,"operator_independence":"not_established","freshness":"not_established"}),
            )
        }
        Request::Checkpoint {
            envelope_base64,
            log,
            key,
        } => {
            let log = log
                .parse::<unimatrix_core::checkpoint::LogId>()
                .map_err(|e| e.code())?;
            let key = PublicKey::parse(&key).map_err(|e| e.code())?;
            let envelope = unimatrix_attestation::decode_envelope_transport(&envelope_base64)
                .map_err(|e| e.code())?;
            let checked = unimatrix_attestation::checkpoint::verify(&envelope, &log, key.bytes())
                .map_err(|e| e.code())?;
            let c = checked.checkpoint();
            Ok(
                json!({"operation":"checkpoint","checkpoint":c.id().to_string(),"log":c.log().to_string(),"root":c.root().to_string(),"size":c.size().to_string(),"provenance_signature":"passed","consistency":"not_evaluated"}),
            )
        }
        Request::Identity {
            kind,
            bytes_base64,
            profile,
        } => {
            let profile = match profile {
                1 => BundleProfile::Compact,
                2 => BundleProfile::ProofTerms,
                _ => return Err("unsupported_bundle_profile"),
            };
            let id = ObjectId::of_with_profile(
                profile,
                kind.parse::<Kind>().map_err(|e| e.code())?,
                &bytes(&bytes_base64, profile.object_limit())?,
            )
            .map_err(|e| e.code())?;
            Ok(json!({"operation":"identity","identity":id.to_string()}))
        }
        Request::Bundle {
            bundle_base64,
            expected,
        } => {
            let package =
                IntegrityChecked::decode(&bytes(&bundle_base64, MAX_BUNDLE)?, Some(expected))
                    .map_err(|e| e.code())?;
            Ok(
                json!({"operation":"bundle","package":package.id().to_string(),"integrity":"passed","bundle_profile":package.profile().number()}),
            )
        }
        Request::Signature {
            envelope_base64,
            expected,
            key,
        } => {
            let key = PublicKey::parse(&key).map_err(|e| e.code())?;
            let envelope = unimatrix_attestation::decode_envelope_transport(&envelope_base64)
                .map_err(|e| e.code())?;
            let report = verify_report(&envelope, expected, key.bytes()).map_err(|e| e.code())?;
            Ok(
                json!({"operation":"signature","expected":expected,"provenance_signature":"passed","report_sha256":report.report_sha256()}),
            )
        }
        Request::Provenance {
            policy,
            reports,
            expected,
            at,
        } => {
            let policy = ProvenancePolicy::from_json(policy.as_bytes()).map_err(|e| e.code())?;
            let reports =
                check_report_transport(reports.as_bytes(), expected).map_err(|e| e.code())?;
            let evaluation = policy
                .evaluate(expected, &reports, number(&at)?)
                .map_err(|e| e.code())?;
            let mut evaluation =
                serde_json::to_value(evaluation).map_err(|_| "invalid_portable_result")?;
            evaluation["evaluated_at"] = json!(number(&at)?.to_string());
            Ok(
                json!({"operation":"provenance","expected":expected,"evaluation":evaluation,"operator_independence":"policy_assumption","signature_time":"not_established"}),
            )
        }
        Request::Inclusion {
            leaf_base64,
            index,
            size,
            root,
            path,
        } => {
            let leaf = MerkleHash::leaf(&bytes(&leaf_base64, MAX_OBJECT)?).map_err(|e| e.code())?;
            let result = verify_inclusion(
                leaf,
                number(&index)?,
                number(&size)?,
                hash(&root)?,
                &hashes(path)?,
            )
            .map_err(|e| e.code())?;
            Ok(
                json!({"operation":"inclusion","merkle":"passed","root":result.root().to_string(),"size":result.size().to_string(),"index":result.index().to_string(),"checkpoint_authenticity":"not_evaluated"}),
            )
        }
        Request::Consistency {
            first_size,
            second_size,
            first_root,
            second_root,
            path,
        } => {
            let result = verify_consistency(
                number(&first_size)?,
                number(&second_size)?,
                hash(&first_root)?,
                hash(&second_root)?,
                &hashes(path)?,
            )
            .map_err(|e| e.code())?;
            let scope = match result.scope() {
                ConsistencyScope::EmptyPrefix => "empty_prefix_only",
                ConsistencyScope::EqualTree => "equal_tree",
                ConsistencyScope::Extension => "append_only_relationship",
            };
            Ok(
                json!({"operation":"consistency","merkle":"passed","scope":scope,"first_size":result.sizes().0.to_string(),"second_size":result.sizes().1.to_string(),"first_root":result.roots().0.to_string(),"second_root":result.roots().1.to_string(),"checkpoint_authenticity":"not_evaluated"}),
            )
        }
    }
}
/// Exact JSON bytes in; stable JSON result out. No ambient roots, clock, network or signing.
#[cfg_attr(target_arch = "wasm32", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify(input: &[u8]) -> String {
    let outcome = match evaluate(input) {
        Ok(value) => json!({"status":"checked","result":value}),
        Err(code) => json!({"status":"rejected","error":code}),
    };
    json!({"schema":"unimatrix.portable-verification.v1","verifier_version":env!("CARGO_PKG_VERSION"),"outcome":outcome,"execution":"not_performed","results":{"mathematical":"not_evaluated","specification":"not_evaluated","implementation":"not_evaluated","empirical":"not_evaluated"}}).to_string()
}
