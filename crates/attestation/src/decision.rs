//! Pure, historical comparison for one decision. No permission or live reuse.
//! The host independently selects Pins, reproduces every attempt in clean stores
//! and retains both inputs even on refusal. Never populate Pins from an export.
use crate::{
    checkpoint,
    policy::{ProvenancePolicy, Verdict},
    verify_report, witness,
};
use serde::Serialize;
use sha2::{Digest, Sha256};
use unimatrix_core::{
    CheckpointId, ExpectedCheckInputs, IntegrityChecked, PolicyId, checkpoint::LogId,
    log::LogSnapshot,
};

pub type Hash = [u8; 32];
fn hash(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// Exact operator context included in each signed report. The exception set is
/// committed by digest (including for the empty set).
#[derive(Clone, Serialize)]
pub struct Context<'a> {
    pub subject: &'a str,
    pub tenant: &'a str,
    pub source: Hash,
    pub artifact: Hash,
    pub contract: Hash,
    pub evaluator: Hash,
    pub scope: &'a str,
    pub target: &'a str,
    pub from: u64,
    pub until: u64,
    pub exceptions: Hash,
}
#[derive(Clone)]
pub struct Attempt {
    pub predecessor: Hash,
    pub envelope: Hash,
    pub signer: Hash,
    pub passed: bool,
}
#[derive(Clone)]
pub struct Pins<'a> {
    pub expected: ExpectedCheckInputs,
    pub context: Context<'a>,
    pub log: &'a LogId,
    pub signer: Hash,
    pub witness: Hash,
    pub prior: CheckpointId,
    pub tip: CheckpointId,
    /// Timestamp retained independently for this exact tip.
    pub observed: u64,
    pub max_age: u64,
    pub now: Option<u64>,
    pub attempts: &'a [Attempt],
    pub revocation_view: Option<&'a ProvenancePolicy>,
    pub policy: PolicyId,
}
#[derive(Clone, Copy)]
pub struct Store<'a> {
    pub bundle: &'a [u8],
    pub snapshot: &'a [u8],
    pub prior: &'a [u8],
    pub tip: &'a [u8],
    pub witness: &'a [u8],
    pub artifact: &'a [u8],
}
/// Produced by the independent host, never decoded from the log. One digest
/// per locally reproduced result, including failures. Missing controls deny.
pub struct Reproduction {
    pub results: Vec<(bool, Hash)>,
    pub controls: [bool; 8],
}
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    VerifiedHistoricalChain(Vec<Hash>),
    Rejected(&'static str),
    Unverified(&'static str),
}
use Outcome::*;
type ResultOf<T> = Result<T, Outcome>;

impl From<crate::Error> for Outcome {
    fn from(e: crate::Error) -> Self {
        Rejected(e.code())
    }
}
impl From<unimatrix_core::Error> for Outcome {
    fn from(e: unimatrix_core::Error) -> Self {
        Rejected(e.code())
    }
}
fn check(p: &Pins<'_>, s: Store<'_>, local: &Reproduction) -> ResultOf<Vec<Hash>> {
    let now = p.now.ok_or(Unverified("time"))?;
    let policy = p.revocation_view.ok_or(Unverified("revocations"))?;
    let c = &p.context;
    if policy.id() != p.policy
        || now < c.from
        || now >= c.until
        || p.observed < c.from
        || now
            .checked_sub(p.observed)
            .is_none_or(|age| age >= p.max_age)
    {
        return Err(Rejected("window_or_policy"));
    }
    if [c.subject, c.tenant, c.scope, c.target]
        .iter()
        .any(|v| v.trim().is_empty())
        || hash(s.artifact) != c.artifact
    {
        return Err(Rejected("context"));
    }
    if p.signer == p.witness {
        return Err(Rejected("shared_witness"));
    }
    let package = IntegrityChecked::decode(s.bundle, Some(p.expected.package))?;
    package.bind_check_inputs(p.expected)?;
    let log = LogSnapshot::decode(s.snapshot)?;
    let a = checkpoint::verify(s.prior, p.log, &p.signer)?;
    let b = checkpoint::verify(s.tip, p.log, &p.signer)?;
    let start = a.checkpoint().size();
    if b.checkpoint().id() != p.tip
        || log.checkpoint()?.id() != p.tip
        || log.prefix_root(start)? != a.checkpoint().root()
    {
        return Err(Rejected("checkpoint"));
    }
    let relation = witness::WitnessReady::prepare(&a, &b, p.prior, &log.consistency(start)?)?;
    witness::verify(s.witness, &relation, &p.witness)?;
    if p.attempts.is_empty() || log.size().checked_sub(start) != Some(p.attempts.len() as u64) {
        return Err(Unverified("range"));
    }
    if local.results.len() != p.attempts.len() {
        return Err(Unverified("reproduction"));
    }
    if !local.controls.iter().all(|ok| *ok) {
        return Err(Rejected("control"));
    }
    let mut previous = hash(a.checkpoint().canonical());
    let mut reports = Vec::new();
    for (i, t) in p.attempts.iter().enumerate() {
        let bytes = log.entry(start as usize + i).ok_or(Unverified("entry"))?;
        if t.predecessor != previous || t.envelope != hash(bytes) {
            return Err(Rejected("attempt_continuity"));
        }
        if [p.signer, p.witness].contains(&t.signer) {
            return Err(Rejected("shared_report_key"));
        }
        let report = verify_report(bytes, p.expected, &t.signer)?;
        let (passed, digest) = local.results[i];
        if passed != t.passed {
            return Err(Rejected("replay_outcome"));
        }
        let expected = payload(p.expected, c, previous, passed, digest)?;
        if report.payload() != expected {
            return Err(Rejected("replay_binding"));
        }
        let assessment = policy.evaluate(p.expected, &[report], now)?;
        if assessment.verdict != Verdict::Satisfied {
            return Err(Rejected("provenance"));
        }
        previous = t.envelope;
        reports.push(previous);
    }
    Ok(reports)
}

// Compare the exact canonical bytes. Restrict this profile to a single
// independently eligible signer per attempt. Never combine different results
// or lower the policy threshold to manufacture a quorum.
fn payload(
    expected: ExpectedCheckInputs,
    context: &Context<'_>,
    predecessor: Hash,
    passed: bool,
    result: Hash,
) -> ResultOf<Vec<u8>> {
    serde_json::to_vec(
        &serde_json::json!({"schema":"unimatrix.native-lean-replay.v1","expected":expected,
 "results":{"context":context,"predecessor":predecessor,"passed":passed,"result":result}}),
    )
    .map_err(|_| Rejected("encoding"))
}

/// Two independent host runs must agree. A verified history can end in failure.
/// Store origins, control execution and custody cannot be established in-process.
pub fn compare(p: Option<&Pins<'_>>, stores: [(Store<'_>, Option<&Reproduction>); 2]) -> Outcome {
    let Some(p) = p else {
        return Unverified("pins");
    };
    let [a, b] = stores.map(|(s, r)| {
        r.ok_or(Unverified("reproduction"))
            .and_then(|r| check(p, s, r))
    });
    match (a, b) {
        (Err(e @ Rejected(_)), _) | (_, Err(e @ Rejected(_))) => e,
        (Err(e), _) | (_, Err(e)) => e,
        (Ok(x), Ok(y)) if x == y => VerifiedHistoricalChain(x),
        _ => Rejected("store_disagreement"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::key_text, public_key, sign_report};
    use serde_json::json;

    #[test]
    fn compare_clean_copies_and_refuse_incomplete_or_changed_inputs() {
        let bundle = include_bytes!("../../../conformance/retrieval.umxb");
        let package = IntegrityChecked::decode(bundle, None).unwrap();
        let m = package.manifest();
        let expected = ExpectedCheckInputs {
            package: package.id(),
            proof: m.proofs[0],
            statement: m.statements[0],
            policy: m.policy,
            configuration: m.environment.configuration,
            dependencies: m.environment.dependencies,
            toolchain: m.environment.toolchain,
        };
        let context = Context {
            subject: "release",
            tenant: "demo",
            source: hash(b"source"),
            artifact: hash(b"artifact"),
            contract: hash(b"contract"),
            evaluator: hash(b"tool"),
            scope: "merge",
            target: "demo",
            from: 1,
            until: 50,
            exceptions: hash(b"[]"),
        };
        let signer = public_key(&[1; 32]);
        let witness = public_key(&[2; 32]);
        let reporter = public_key(&[3; 32]);
        let key = key_text(&reporter);
        let mut policy = json!({"schema":"unimatrix.report-provenance-policy.v1","keys":[{"key":key,"operator":format!("operator:{:064x}",1),"valid_from":1,"valid_until":50}],"minimum_operators":1,"revocations":[],"valid_from":1,"valid_until":50});
        let view = ProvenancePolicy::from_json(policy.to_string().as_bytes()).unwrap();
        let log: LogId = format!("log:{:064x}", 1).parse().unwrap();
        let mut snapshot = LogSnapshot::new(log.clone());
        snapshot = snapshot.append(snapshot.root(), 0, b"prefix").unwrap();
        let a = snapshot.checkpoint().unwrap();
        let mut predecessor = hash(a.canonical());
        let mut attempts = vec![];
        let results = vec![(false, hash(b"first")), (true, hash(b"second"))];
        for &(passed, result) in &results {
            let report = payload(expected, &context, predecessor, passed, result).unwrap();
            let bytes = sign_report(&report, expected, &[3; 32]).unwrap();
            snapshot = snapshot
                .append(snapshot.root(), snapshot.size(), &bytes)
                .unwrap();
            attempts.push(Attempt {
                predecessor,
                envelope: hash(&bytes),
                signer: reporter,
                passed,
            });
            predecessor = hash(&bytes);
        }
        let b = snapshot.checkpoint().unwrap();
        let prior = checkpoint::sign(&a, &[1; 32]).unwrap();
        let tip = checkpoint::sign(&b, &[1; 32]).unwrap();
        let checked = |bytes: &[u8]| checkpoint::verify(bytes, &log, &signer).unwrap();
        let ready = witness::WitnessReady::prepare(
            &checked(&prior),
            &checked(&tip),
            a.id(),
            &snapshot.consistency(1).unwrap(),
        )
        .unwrap();
        let signed = witness::sign(&ready, &[2; 32]).unwrap();
        let bytes = snapshot.encode().unwrap();
        let store = Store {
            bundle,
            snapshot: &bytes,
            prior: &prior,
            tip: &tip,
            witness: &signed,
            artifact: b"artifact",
        };
        let second = bytes.clone();
        let copy = Store {
            snapshot: &second,
            ..store
        };
        let pins = Pins {
            expected,
            context,
            log: &log,
            signer,
            witness,
            prior: a.id(),
            tip: b.id(),
            observed: 19,
            max_age: 5,
            now: Some(20),
            attempts: &attempts,
            revocation_view: Some(&view),
            policy: view.id(),
        };
        let local = Reproduction {
            results,
            controls: [true; 8],
        };
        let run = |p: &Pins<'_>, s: Store<'_>| {
            compare(Some(p), [(store, Some(&local)), (s, Some(&local))])
        };
        assert_eq!(
            run(&pins, copy),
            VerifiedHistoricalChain(attempts.iter().map(|t| t.envelope).collect())
        );
        assert_eq!(
            run(
                &pins,
                Store {
                    artifact: b"swap",
                    ..copy
                }
            ),
            Rejected("context")
        );
        assert_eq!(
            run(
                &Pins {
                    attempts: &attempts[1..],
                    ..pins.clone()
                },
                copy
            ),
            Unverified("range")
        );
        assert_eq!(
            run(
                &Pins {
                    now: Some(24),
                    ..pins.clone()
                },
                copy
            ),
            Rejected("window_or_policy")
        );
        assert!(matches!(
            run(
                &Pins {
                    signer: public_key(&[4; 32]),
                    ..pins.clone()
                },
                copy
            ),
            Rejected(_)
        ));
        let mut fork = attempts.clone();
        fork[1].predecessor = fork[0].predecessor;
        assert_eq!(
            run(
                &Pins {
                    attempts: &fork,
                    ..pins.clone()
                },
                copy
            ),
            Rejected("attempt_continuity")
        );
        assert_eq!(
            run(
                &Pins {
                    now: None,
                    ..pins.clone()
                },
                copy
            ),
            Unverified("time")
        );
        assert_eq!(
            run(
                &Pins {
                    revocation_view: None,
                    ..pins.clone()
                },
                copy
            ),
            Unverified("revocations")
        );
        let mut changed = pins.clone();
        changed.context.scope = "deploy";
        assert_eq!(run(&changed, copy), Rejected("replay_binding"));
        assert_eq!(
            compare(Some(&pins), [(store, Some(&local)), (copy, None)]),
            Unverified("reproduction")
        );
        policy["revocations"] = json!([{"key":key,"effective_at":20}]);
        let revoked = ProvenancePolicy::from_json(policy.to_string().as_bytes()).unwrap();
        assert_eq!(
            run(
                &Pins {
                    revocation_view: Some(&revoked),
                    policy: revoked.id(),
                    ..pins.clone()
                },
                copy
            ),
            Rejected("provenance")
        );
        let mut wrong = Reproduction {
            results: local.results.clone(),
            controls: [true; 8],
        };
        wrong.results[0].0 = true;
        assert_eq!(
            compare(Some(&pins), [(store, Some(&local)), (copy, Some(&wrong))]),
            Rejected("replay_outcome")
        );
        for i in 0..8 {
            let mut missing = Reproduction {
                results: local.results.clone(),
                controls: [true; 8],
            };
            missing.controls[i] = false;
            assert_eq!(
                compare(Some(&pins), [(store, Some(&local)), (copy, Some(&missing))]),
                Rejected("control")
            );
        }
    }
}
