mod fixture;
use serde_json::json;
use unimatrix_core::{jobs::*, *};
fn request() -> JobRequest {
    let (m, _) = fixture::fixture();
    let expected = ExpectedCheckInputs {
        package: m.id().unwrap(),
        proof: m.proofs[0],
        statement: m.statements[0],
        policy: m.policy,
        configuration: m.environment.configuration,
        dependencies: m.environment.dependencies,
        toolchain: m.environment.toolchain,
    };
    JobRequest::from_json(&serde_json::to_vec(&json!({"expected":expected,"lease_seconds":180,"max_attempts":3,"nonce":"a".repeat(32),"profile":"native_lean_export_v1","schema":"unimatrix.verification-job.v1"})).unwrap()).unwrap()
}
fn token(n: u8) -> LeaseToken {
    LeaseToken::from_bytes([n; 32]).unwrap()
}
#[test]
fn only_the_current_unexpired_attempt_can_record() {
    let report = EvidenceId::of(b"supplied result claim").unwrap();
    let q = Journal::new(request());
    assert!(
        q.append(Event::Record {
            at: 1,
            token: token(1),
            attempt: 1,
            report
        })
        .is_err()
    );
    let leased = q
        .append(Event::Claim {
            at: 10,
            token: token(1),
        })
        .unwrap();
    for at in 10..=191 {
        for owner in 1..=3 {
            for attempt in 0..=4 {
                let result = leased.append(Event::Record {
                    at,
                    token: token(owner),
                    attempt,
                    report,
                });
                assert_eq!(result.is_ok(), owner == 1 && attempt == 1 && at < 190);
            }
        }
    }
    assert!(
        leased
            .append(Event::Claim {
                at: 189,
                token: token(2)
            })
            .is_err()
    );
    let retried = leased
        .append(Event::Claim {
            at: 190,
            token: token(2),
        })
        .unwrap();
    assert!(
        retried
            .append(Event::Record {
                at: 191,
                token: token(1),
                attempt: 1,
                report
            })
            .is_err()
    );
    let complete = retried
        .append(Event::Record {
            at: 191,
            token: token(2),
            attempt: 2,
            report,
        })
        .unwrap();
    assert!(
        complete
            .append(Event::Claim {
                at: 1000,
                token: token(3)
            })
            .is_err()
    );
    assert!(complete.append(Event::Cancel { at: 1000 }).is_err());
    assert_eq!(
        Journal::from_json(&complete.encode().unwrap())
            .unwrap()
            .state(),
        complete.state()
    );
}
#[test]
fn bounded_attempts_fresh_tokens_and_time() {
    let first = Journal::new(request())
        .append(Event::Claim {
            at: 1,
            token: token(1),
        })
        .unwrap();
    assert!(
        first
            .append(Event::Claim {
                at: 181,
                token: token(1)
            })
            .is_err()
    );
    let second = first
        .append(Event::Claim {
            at: 181,
            token: token(2),
        })
        .unwrap();
    let third = second
        .append(Event::Claim {
            at: 361,
            token: token(3),
        })
        .unwrap();
    assert!(
        third
            .append(Event::Claim {
                at: 541,
                token: token(4)
            })
            .is_err()
    );
    assert!(third.append(Event::Cancel { at: 360 }).is_err());
    let cancelled = third.append(Event::Cancel { at: 362 }).unwrap();
    assert_eq!(cancelled.state(), &State::Cancelled);
    assert!(
        cancelled
            .append(Event::Claim {
                at: 1000,
                token: token(4)
            })
            .is_err()
    );
    assert!(
        Journal::new(request())
            .append(Event::Claim {
                at: u64::MAX,
                token: token(1)
            })
            .is_err()
    );
    assert!(LeaseToken::from_bytes([0; 32]).is_err());
    assert_eq!(format!("{:?}", token(1)), "LeaseToken(REDACTED)");
}
#[test]
fn untrusted_journals_must_replay_every_transition() {
    let initial = Journal::new(request());
    let mut d: serde_json::Value = serde_json::from_slice(&initial.encode().unwrap()).unwrap();
    d["events"] = json!([{"event":"record","at":10,"token":"01".repeat(32),"attempt":1,"report":EvidenceId::of(b"fabricated").unwrap()}]);
    assert!(Journal::from_json(&serde_json::to_vec(&d).unwrap()).is_err());
    assert!(Journal::from_json(&vec![b' '; MAX_JOB + 1]).is_err());
    let mut req: serde_json::Value = serde_json::from_slice(request().canonical()).unwrap();
    req["max_attempts"] = json!(4);
    assert!(JobRequest::from_json(&serde_json::to_vec(&req).unwrap()).is_err());
}

#[test]
fn recovery_accepts_only_one_valid_extension_of_the_same_request() {
    let initial = Journal::new(request());
    let claimed = initial
        .append(Event::Claim {
            at: 1,
            token: token(1),
        })
        .unwrap();
    let cancelled = claimed.append(Event::Cancel { at: 2 }).unwrap();
    assert!(claimed.extends_one(&initial));
    assert!(cancelled.extends_one(&claimed));
    assert!(!cancelled.extends_one(&initial));
    assert!(!initial.extends_one(&claimed));
    assert!(!claimed.extends_one(&claimed));
    let other_claim = initial
        .append(Event::Claim {
            at: 1,
            token: token(2),
        })
        .unwrap();
    assert!(!cancelled.extends_one(&other_claim));
    let mut different: serde_json::Value = serde_json::from_slice(request().canonical()).unwrap();
    different["nonce"] = json!("b".repeat(32));
    let other =
        Journal::new(JobRequest::from_json(&serde_json::to_vec(&different).unwrap()).unwrap());
    assert!(!claimed.extends_one(&other));
}
