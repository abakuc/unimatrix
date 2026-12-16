//! Offline, conditional ground derivation replay. The operator separately authenticates
//! a complete problem digest and epoch. No producer-supplied status becomes trusted.
use crate::Error;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

const MAX_PROBLEM: usize = 8 * 1024 * 1024;
pub const MAX_ENVELOPE: usize = 24 * 1024 * 1024;
const INVALID: Error = Error("invalid_derivation_problem");

// Declaration order is canonical wire order. Atom ordering for premises differs.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Problem {
    context: Context,
    facts: Vec<Fact>,
    obligations: Vec<Obligation>,
    registry: Registry,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    artifact: String,
    configuration: String,
    epoch: NonZeroU32,
    execution: String,
    project: String,
    repository: String,
    specification: String,
    technology: String,
    tenant: String,
}

#[derive(Serialize, Deserialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(deny_unknown_fields)]
struct Atom {
    predicate: String,
    strength: String,
    subject: String,
}
impl Atom {
    fn key(&self) -> (&str, &str, &str) {
        (&self.predicate, &self.subject, &self.strength)
    }
    fn residual(&self) -> bool {
        matches!(self.strength.as_str(), "human" | "assumption")
    }
    fn valid(&self, claim: bool) -> bool {
        id(&self.predicate)
            && id(&self.subject)
            && ((claim && self.residual())
                || matches!(
                    self.strength.as_str(),
                    "inherited" | "constructed" | "formal" | "empirical" | "operational"
                ))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fact {
    atom: Atom,
    context: String,
    evidence: String,
    expires: NonZeroU32,
    id: String,
    negative: bool,
    revoked: bool,
    source: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Obligation {
    assumptions: Vec<String>,
    claim: Atom,
    criteria: String,
    id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    rules: Vec<Rule>,
    version: NonZeroU32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    assumptions: Vec<String>,
    conclusion: Atom,
    exclusions: Vec<String>,
    id: String,
    premises: Vec<Atom>,
    reviewed: bool,
    revoked: bool,
    source: String,
    technology: String,
    version: NonZeroU32,
}

fn id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"._:/-".contains(&b))
}
fn digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(|d| {
        d.len() == 64
            && d.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}
fn ids(xs: &[String]) -> bool {
    xs.len() <= 16 && xs.iter().all(|s| id(s)) && xs.windows(2).all(|p| p[0] < p[1])
}
fn ordered<T>(xs: &[T], name: fn(&T) -> &str) -> bool {
    xs.len() <= 10_000
        && xs.iter().all(|x| id(name(x)))
        && xs.windows(2).all(|p| name(&p[0]) < name(&p[1]))
}
fn hash(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

impl Rule {
    fn valid(&self) -> bool {
        self.conclusion.valid(false)
            && ids(&self.assumptions)
            && ids(&self.exclusions)
            && id(&self.source)
            && id(&self.technology)
            && (1..=16).contains(&self.premises.len())
            && self.premises.windows(2).all(|p| p[0].key() < p[1].key())
            && self.premises.iter().all(|p| {
                p.valid(false)
                    && (p.subject == self.conclusion.subject || p.predicate == "excluded")
            })
            && self.exclusions.iter().all(|x| {
                self.premises
                    .iter()
                    .any(|p| p.key() == ("excluded", x.as_str(), "empirical"))
            })
    }
}

impl Problem {
    fn validate(&self) -> Result<(), Error> {
        let c = &self.context;
        let scope = hash(&serde_json::to_vec(c).map_err(|_| INVALID)?);
        if [
            &c.artifact,
            &c.configuration,
            &c.execution,
            &c.specification,
        ]
        .into_iter()
        .all(|s| digest(s))
            && [&c.project, &c.repository, &c.technology, &c.tenant]
                .into_iter()
                .all(|s| id(s))
            && ordered(&self.facts, |f| &f.id)
            && ordered(&self.obligations, |o| &o.id)
            && ordered(&self.registry.rules, |r| &r.id)
            && self.facts.iter().all(|f| {
                f.atom.valid(false) && f.context == scope && digest(&f.evidence) && id(&f.source)
            })
            && self
                .obligations
                .iter()
                .all(|o| o.claim.valid(true) && ids(&o.assumptions) && id(&o.criteria))
            && self.registry.rules.iter().all(Rule::valid)
        {
            Ok(())
        } else {
            Err(INVALID)
        }
    }
}

#[derive(Serialize)]
struct Trace<'a> {
    outcomes: Vec<Outcome<'a>>,
    pin: &'a str,
    steps: Vec<Step<'a>>,
    verifier: &'static str,
}

#[derive(Serialize)]
struct Outcome<'a> {
    id: &'a str,
    status: &'static str,
    step: Option<usize>,
}

#[derive(Serialize)]
struct Step<'a> {
    atom: &'a Atom,
    id: &'a str,
    kind: &'static str,
    parents: Vec<usize>,
}

fn reconstruct<'a>(p: &'a Problem, pin: &'a str) -> Trace<'a> {
    let mut invalid = BTreeSet::new();
    let mut blocked = BTreeSet::new();
    let mut veto = BTreeSet::new();
    let active = |f: &Fact| !f.revoked && f.expires > p.context.epoch;
    for f in &p.facts {
        if !active(f) {
            invalid.insert(&f.atom);
        } else if f.negative {
            veto.insert(&f.atom);
        }
    }

    let mut index = BTreeMap::new();
    let mut steps = Vec::new();
    for f in &p.facts {
        if active(f) && !f.negative && !veto.contains(&f.atom) && !index.contains_key(&f.atom) {
            index.insert(&f.atom, steps.len());
            steps.push(Step {
                atom: &f.atom,
                id: &f.id,
                kind: "fact",
                parents: vec![],
            });
        }
    }

    let mut uses: BTreeMap<&Atom, Vec<&Rule>> = BTreeMap::new();
    for r in &p.registry.rules {
        if r.revoked {
            invalid.insert(&r.conclusion);
        } else if !r.reviewed || r.technology != p.context.technology {
            blocked.insert(&r.conclusion);
        } else {
            for atom in &r.premises {
                uses.entry(atom).or_default().push(r);
            }
        }
    }
    // A step may exist before it becomes eligible as a parent. Require the
    // greatest parent index to be the current position, without trusting a
    // producer's counters or execution history. At most 16 lookups per edge.
    let mut pos = 0;
    while pos < steps.len() {
        if let Some(candidates) = uses.get(steps[pos].atom) {
            for r in candidates {
                if veto.contains(&r.conclusion) || index.contains_key(&r.conclusion) {
                    continue;
                }
                let parents: Option<Vec<usize>> =
                    r.premises.iter().map(|a| index.get(a).copied()).collect();
                if let Some(parents) = parents.filter(|v| v.iter().max() == Some(&pos)) {
                    index.insert(&r.conclusion, steps.len());
                    steps.push(Step {
                        atom: &r.conclusion,
                        id: &r.id,
                        kind: "rule",
                        parents,
                    });
                }
            }
        }
        pos += 1;
    }
    let outcomes = p
        .obligations
        .iter()
        .map(|o| {
            let step = index.get(&o.claim).copied();
            let status = if veto.contains(&o.claim) {
                "contradicted"
            } else if step.is_some() {
                "discharged"
            } else if invalid.contains(&o.claim) {
                "invalidated"
            } else if o.claim.residual() || blocked.contains(&o.claim) {
                "blocked"
            } else {
                "unresolved"
            };
            Outcome {
                id: &o.id,
                status,
                step,
            }
        })
        .collect();
    Trace {
        outcomes,
        pin,
        steps,
        verifier: "por-v1",
    }
}

/// Produced only after local reconstruction and full byte comparison.
#[derive(Debug, Serialize)]
pub struct Replay {
    pin: String,
    epoch: u32,
    obligations: usize,
    discharged: usize,
    steps: usize,
    mathematical: &'static str,
    replay: &'static str,
}

/// Both arguments must come from a current authenticated snapshot selected
/// independently of the transport. The replay itself executes no external tools.
pub fn verify(bytes: &[u8], expect: &str, epoch: u32) -> Result<Replay, Error> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error("derivation_limit"));
    }
    // The canonical alphabet excludes escaped quotes. Locate the sole boundary
    // and check the independent pin before allocating any problem structures.
    // The untrusted result never enters a parser.
    let body = bytes
        .strip_prefix(b"{\"problem\":")
        .and_then(|b| b.strip_suffix(b"}"))
        .ok_or(INVALID)?;
    let boundary = b",\"result\":";
    let n = body
        .windows(boundary.len())
        .position(|s| s == boundary)
        .ok_or(INVALID)?;
    let raw = &body[..n];
    if n > MAX_PROBLEM || hash(raw) != expect {
        return Err(Error("derivation_pin"));
    }
    let p: Problem = serde_json::from_slice(raw).map_err(|_| INVALID)?;
    if p.context.epoch.get() != epoch {
        return Err(Error("derivation_epoch"));
    }
    p.validate()?;
    if serde_json::to_vec(&p).map_err(|_| INVALID)? != raw {
        return Err(INVALID);
    }
    let trace = reconstruct(&p, expect);
    if serde_json::to_vec(&trace).map_err(|_| INVALID)?.as_slice() != &body[n + boundary.len()..] {
        return Err(Error("derivation_mismatch"));
    }
    Ok(Replay {
        pin: expect.into(),
        epoch,
        obligations: p.obligations.len(),
        discharged: trace.outcomes.iter().filter(|o| o.step.is_some()).count(),
        steps: trace.steps.len(),
        mathematical: "not_evaluated",
        replay: "matched",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::{Value, json};

    const VECTOR: &[u8] = include_bytes!("../../../conformance/derivation.json");
    fn fixture() -> Value {
        serde_json::from_slice(VECTOR).unwrap()
    }
    // Only synthetic vectors may select their own pin.
    fn evaluate(mut v: Value) -> Result<Replay, Error> {
        let pin = hash(&serde_json::to_vec(&v["problem"]).unwrap());
        v["result"]["pin"] = json!(pin);
        verify(&serde_json::to_vec(&v).unwrap(), &pin, 7)
    }

    #[test]
    fn wrong_scope_even_with_new_pin() {
        for field in ["tenant", "project", "repository", "technology"] {
            let mut v = fixture();
            v["problem"]["context"][field] = json!("other");
            assert_eq!(evaluate(v).unwrap_err(), INVALID);
        }
        for (path, bad) in [
            ("/problem/facts/0/atom/strength", json!("human")),
            ("/problem/registry/rules/0/premises", json!([])),
            (
                "/problem/registry/rules/0/premises/0/subject",
                json!("other"),
            ),
            ("/problem/registry/rules/0/exclusions", json!(["unchecked"])),
            ("/problem/facts/0/evidence", json!("sha256:123")),
            ("/problem/obligations/0/id", json!("Upper")),
            ("/problem/registry/version", json!(0)),
        ] {
            let mut v = fixture();
            *v.pointer_mut(path).unwrap() = bad;
            assert_eq!(evaluate(v).unwrap_err(), INVALID);
        }
    }

    #[test]
    fn detects_missing_claim_and_false_support() {
        for (path, bad) in [
            ("/problem/facts/0/expires", json!(7)),
            ("/problem/facts/0/negative", json!(true)),
            ("/problem/facts/0/revoked", json!(true)),
            ("/problem/registry/rules/0/reviewed", json!(false)),
            ("/problem/registry/rules/0/revoked", json!(true)),
            ("/problem/registry/rules/0/technology", json!("other")),
            ("/result/steps/1/parents", json!([1])),
            ("/result/steps/0/id", json!("forged")),
            ("/result/outcomes", json!([])),
            ("/result/outcomes/0/step", json!(0)),
            ("/result/verifier", json!("other")),
        ] {
            let mut v = fixture();
            *v.pointer_mut(path).unwrap() = bad;
            assert_eq!(evaluate(v).unwrap_err(), Error("derivation_mismatch"));
        }
        assert!(verify(&vec![0; MAX_ENVELOPE + 1], "", 7).is_err());
    }

    #[test]
    fn cycles_and_vetoes() {
        let mut v = fixture();
        let target = v["problem"]["obligations"][0]["claim"].clone();
        v["problem"]["registry"]["rules"][0]["premises"] = json!([target]);
        v["result"]["steps"].as_array_mut().unwrap().truncate(1);
        v["result"]["outcomes"][0] = json!({"id":"o","status":"unresolved","step":null});
        assert_eq!(evaluate(v).unwrap().discharged, 0);

        let mut v = fixture();
        let mut fact = v["problem"]["facts"][0].clone();
        fact["atom"] = target;
        fact["id"] = json!("g");
        fact["negative"] = json!(true);
        v["problem"]["facts"].as_array_mut().unwrap().push(fact);
        v["result"]["steps"].as_array_mut().unwrap().truncate(1);
        v["result"]["outcomes"][0] = json!({"id":"o","status":"contradicted","step":null});
        assert_eq!(evaluate(v).unwrap().discharged, 0);
    }

    #[test]
    fn alternative_after_revocation() {
        let mut v = fixture();
        let mut second = v["problem"]["registry"]["rules"][0].clone();
        second["id"] = json!("s");
        v["problem"]["registry"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(second);
        assert_eq!(evaluate(v.clone()).unwrap().discharged, 1);
        v["problem"]["registry"]["rules"][0]["revoked"] = json!(true);
        assert!(evaluate(v.clone()).is_err());
        v["result"]["steps"][1]["id"] = json!("s");
        assert_eq!(evaluate(v).unwrap().discharged, 1);
    }

    #[test]
    fn exhaustive_one_edge_oracle() {
        // Odd stride permutes all 256 cases. The seed and case identify a
        // failing synthetic packet without retaining source or runtime data.
        const SEED: u8 = 0x53;
        for ordinal in 0..=u8::MAX {
            let case = ordinal.wrapping_mul(137).wrapping_add(SEED);
            let flag = |mask: u8| case & mask != 0;
            let mut v = fixture();
            let fact = &mut v["problem"]["facts"][0];
            fact["revoked"] = json!(flag(1));
            fact["negative"] = json!(flag(2));
            if flag(4) {
                fact["expires"] = json!(7);
            }
            let rule = &mut v["problem"]["registry"]["rules"][0];
            rule["reviewed"] = json!(!flag(8));
            rule["revoked"] = json!(flag(16));
            if flag(32) {
                rule["technology"] = json!("rust-1.86.0");
            }
            if flag(64) {
                v["problem"]["obligations"][0]["claim"]["strength"] = json!("human");
            }
            if flag(128) {
                let mut veto = v["problem"]["facts"][0].clone();
                veto["atom"] = v["problem"]["registry"]["rules"][0]["conclusion"].clone();
                veto["expires"] = json!(9);
                veto["id"] = json!("veto");
                veto["negative"] = json!(true);
                veto["revoked"] = json!(false);
                v["problem"]["facts"].as_array_mut().unwrap().push(veto);
            }

            // Closed form for a single edge. No traversal or producer result.
            let source = case & 7 == 0;
            let target = source && case & 0b1011_1000 == 0;
            let expected = if flag(64) {
                "blocked"
            } else if flag(128) {
                "contradicted"
            } else if flag(16) {
                "invalidated"
            } else if flag(8) || flag(32) {
                "blocked"
            } else if !source {
                "unresolved"
            } else {
                "discharged"
            };
            let count = usize::from(source) + usize::from(target);
            v["result"]["steps"].as_array_mut().unwrap().truncate(count);
            v["result"]["outcomes"][0]["status"] = json!(expected);
            if expected != "discharged" {
                v["result"]["outcomes"][0]["step"] = Value::Null;
            }
            assert!(evaluate(v.clone()).is_ok(), "seed {SEED} case {case}");
            v["result"]["outcomes"][0]["status"] = json!(if expected == "discharged" {
                "blocked"
            } else {
                "discharged"
            });
            assert!(evaluate(v).is_err(), "seed {SEED} case {case} forged");
        }
    }

    proptest! {
        #[test]
        fn every_byte_is_bound(offset in 0..VECTOR.len(), delta in 1..=255u8) {
            let mut v=VECTOR.to_vec();
            v[offset]^=delta;
            let original=fixture();
            prop_assert!(verify(&v, original["result"]["pin"].as_str().unwrap(), 7).is_err());
        }
    }
}
