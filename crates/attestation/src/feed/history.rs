//! Replay externally pinned signed policy revisions. No clock, discovery,
//! persistence or grant of witness credit. Retain every original separately.
use super::observation::{Assignment, Grant, Interval, Withdrawal};
use crate::{
    Error,
    policy::{PublicKey, identifier},
    publication::RegistryId,
    verify_payload,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use unimatrix_core::{PolicyId, checkpoint::LogId};

pub const PAYLOAD_TYPE: &str = "application/vnd.unimatrix.observation-policy.v1+json";
const SCHEMA: &str = "unimatrix.observation-policy.v1";

pub struct Pins<'a> {
    pub root: PublicKey,
    pub registry: &'a RegistryId,
    pub log: &'a LogId,
    pub genesis: PolicyId,
    pub tip: PolicyId,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Document {
    grants: Vec<Row>,
    log: String,
    previous: Option<PolicyId>,
    registry: String,
    revision: u64,
    schema: String,
    valid_from: u64,
    valid_until: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Row {
    key: String,
    operator: String,
    role: Role,
    valid_from: u64,
    valid_until: u64,
    withdrawal: Status,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Role {
    Log,
    Witness,
}

#[derive(Deserialize, Serialize)]
#[serde(untagged)]
enum Status {
    Word(String),
    At(u64),
}

type Roles = BTreeMap<PublicKey, (Role, Grant)>;
struct Revision {
    id: PolicyId,
    previous: Option<PolicyId>,
    from: u64,
    until: u64,
    roles: Roles,
}

pub struct History {
    log: LogId,
    revisions: Vec<Revision>,
}
pub enum Replay {
    Checked(History),
    Disputed { first: PolicyId, second: PolicyId },
}

impl Pins<'_> {
    fn revision(&self, envelope: &[u8]) -> Result<(usize, Revision), Error> {
        if envelope.len() > 96 * 1024 {
            return Err(Error("history_limit"));
        }
        let bytes = verify_payload(envelope, PAYLOAD_TYPE, self.root.bytes())?;
        if bytes.len() > 48 * 1024 {
            return Err(Error("history_limit"));
        }
        let invalid = Error("invalid_policy_revision");
        let d: Document = serde_json::from_slice(&bytes).map_err(|_| invalid)?;
        if d.schema != SCHEMA
            || d.registry != self.registry.as_str()
            || d.log != self.log.to_string()
            || d.valid_from >= d.valid_until
            || d.revision >= 128
            || !(1..=128).contains(&d.grants.len())
            || d.grants.windows(2).any(|p| p[0].key >= p[1].key)
            || serde_json::to_vec(&d).map_err(|_| invalid)? != bytes
        {
            return Err(invalid);
        }
        let mut roles = Roles::new();
        for row in d.grants {
            let key = PublicKey::parse(&row.key)?;
            if key == self.root || row.valid_from >= row.valid_until {
                return Err(invalid);
            }
            let withdrawal = match row.withdrawal {
                Status::Word(w) if w == "clear" => Withdrawal::Clear,
                Status::Word(w) if w == "unknown" => Withdrawal::Unknown,
                Status::At(t) => Withdrawal::Effective(t),
                _ => return Err(invalid),
            };
            roles.insert(
                key,
                (
                    row.role,
                    Grant {
                        key,
                        operator: identifier(&row.operator, "operator:")?,
                        from: row.valid_from,
                        until: row.valid_until,
                        withdrawal,
                    },
                ),
            );
        }
        Ok((
            d.revision as usize,
            Revision {
                id: PolicyId::of(&bytes).map_err(|_| invalid)?,
                previous: d.previous,
                from: d.valid_from,
                until: d.valid_until,
                roles,
            },
        ))
    }

    /// Supply the complete history to the independently selected tip. Check
    /// all signatures before reporting any conflicting signed successors.
    pub fn replay(&self, envelopes: &[&[u8]]) -> Result<Replay, Error> {
        let mut budget = 12 * 1024 * 1024usize;
        let mut by_height = BTreeMap::<usize, BTreeMap<PolicyId, Revision>>::new();
        let mut count = 0;
        for bytes in envelopes {
            budget = budget
                .checked_sub(bytes.len())
                .ok_or(Error("history_limit"))?;
            let (height, rev) = self.revision(bytes)?;
            if by_height
                .entry(height)
                .or_default()
                .insert(rev.id, rev)
                .is_none()
            {
                count += 1;
                if count > 128 {
                    return Err(Error("history_limit"));
                }
            }
        }
        let mut revisions = Vec::new();
        let mut prior = None;
        let mut start = None;
        let mut seen = Roles::new();
        for (height, group) in by_height {
            if height != revisions.len() {
                return Err(Error("history_gap"));
            }
            for rev in group.values() {
                if rev.previous != prior
                    || start.is_some_and(|s| s >= rev.from)
                    || (height == 0 && rev.id != self.genesis)
                {
                    return Err(Error("history_binding"));
                }
                compatible(&seen, &rev.roles)?;
            }
            let mut alternatives = group.into_values();
            let rev = alternatives.next().ok_or(Error("history_gap"))?;
            if let Some(other) = alternatives.next() {
                return Ok(Replay::Disputed {
                    first: rev.id,
                    second: other.id,
                });
            }
            prior = Some(rev.id);
            start = Some(rev.from);
            seen.extend(rev.roles.iter().map(|(k, v)| (*k, *v)));
            revisions.push(rev);
        }
        if prior != Some(self.tip) {
            return Err(Error("history_tip"));
        }
        Ok(Replay::Checked(History {
            log: self.log.clone(),
            revisions,
        }))
    }
}

fn compatible(seen: &Roles, next: &Roles) -> Result<(), Error> {
    for (key, (role, old)) in seen {
        let invalid = Error("history_grant_change");
        let Some((new_role, new)) = next.get(key) else {
            if matches!(old.withdrawal, Withdrawal::Clear) {
                continue;
            }
            return Err(invalid);
        };
        if role != new_role
            || old.operator != new.operator
            || old.from != new.from
            || old.until != new.until
        {
            return Err(invalid);
        }
        match (old.withdrawal, new.withdrawal) {
            (Withdrawal::Clear, _) | (Withdrawal::Unknown, Withdrawal::Unknown) => {}
            (Withdrawal::Effective(a), Withdrawal::Effective(b)) if b <= a => {}
            _ => return Err(invalid),
        }
    }
    Ok(())
}

impl History {
    /// Select the exact historical revision. Later grants cannot supply an
    /// earlier missing role. Reassessment may only add withdrawal constraints.
    /// The caller separately establishes trusted time and snapshot freshness.
    pub fn assignment(
        &self,
        id: PolicyId,
        time: Interval,
        signer: PublicKey,
        observer: PublicKey,
        reassess: bool,
    ) -> Option<Assignment> {
        let i = self.revisions.iter().position(|r| r.id == id)?;
        let rev = &self.revisions[i];
        let until = self
            .revisions
            .get(i + 1)
            .map_or(rev.until, |r| rev.until.min(r.from));
        if time.earliest > time.latest || time.earliest < rev.from || time.latest >= until {
            return None;
        }
        let grant = |key, role| {
            let &(actual, mut grant) = rev.roles.get(&key)?;
            if actual != role {
                return None;
            }
            grant.from = grant.from.max(rev.from);
            grant.until = grant.until.min(until);
            if reassess {
                if let Some((_, latest)) = self.revisions.last()?.roles.get(&key) {
                    grant.withdrawal = latest.withdrawal;
                }
            }
            Some(grant)
        };
        Some(Assignment {
            policy: id,
            log: self.log.clone(),
            signer: grant(signer, Role::Log)?,
            observer: grant(observer, Role::Witness)?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{policy::key_text, public_key, sign_payload};
    use serde_json::{Value, json};

    const ROOT: [u8; 32] = [13; 32];
    fn key(n: u8) -> PublicKey {
        PublicKey::from_bytes(public_key(&[n; 32])).unwrap()
    }
    fn document(previous: Option<PolicyId>, rev: u64, withdrawal: Value) -> Value {
        let mut grants = vec![
            json!({"key":key_text(key(1).bytes()),"operator":format!("operator:{:064x}",1),"role":"log","valid_from":0,"valid_until":100,"withdrawal":"clear"}),
            json!({"key":key_text(key(2).bytes()),"operator":format!("operator:{:064x}",2),"role":"witness","valid_from":0,"valid_until":100,"withdrawal":withdrawal}),
        ];
        grants.sort_by_key(|g| g["key"].as_str().unwrap().to_owned());
        json!({"grants":grants,"log":format!("log:{:064x}",5),"previous":previous,"registry":format!("registry:{:064x}",4),"revision":rev,"schema":SCHEMA,"valid_from":rev*20,"valid_until":100})
    }
    fn signed(d: &Value) -> (PolicyId, Vec<u8>) {
        let bytes = serde_json::to_vec(d).unwrap();
        (
            PolicyId::of(&bytes).unwrap(),
            sign_payload(&bytes, PAYLOAD_TYPE, &ROOT).unwrap(),
        )
    }
    fn check(first: PolicyId, tip: PolicyId, chain: &[&[u8]]) -> Result<Replay, Error> {
        Pins {
            root: key(13),
            registry: &RegistryId::parse(&format!("registry:{:064x}", 4)).unwrap(),
            log: &format!("log:{:064x}", 5).parse().unwrap(),
            genesis: first,
            tip,
        }
        .replay(chain)
    }
    #[test]
    fn signed_replay_preserves_as_recorded_and_later_withdrawal() {
        let (a, first) = signed(&document(None, 0, json!("clear")));
        let (b, last) = signed(&document(Some(a), 1, json!(18)));
        let Replay::Checked(h) = check(a, b, &[&last, &first, &last]).unwrap() else {
            panic!()
        };
        let at = Interval {
            earliest: 19,
            latest: 19,
        };
        let old = h.assignment(a, at, key(1), key(2), false).unwrap();
        assert!(matches!(old.observer.withdrawal, Withdrawal::Clear));
        assert_eq!(old.signer.until, 20);
        let revised = h.assignment(a, at, key(1), key(2), true).unwrap();
        assert!(matches!(
            revised.observer.withdrawal,
            Withdrawal::Effective(18)
        ));
        assert!(
            h.assignment(
                a,
                Interval {
                    earliest: 19,
                    latest: 20
                },
                key(1),
                key(2),
                false
            )
            .is_none()
        );
        assert!(h.assignment(b, at, key(1), key(2), false).is_none());
        assert!(h.assignment(a, at, key(2), key(1), false).is_none());
        assert!(check(a, b, &[&first]).is_err());
        assert!(check(a, b, &[&last]).is_err());
        assert!(check(b, b, &[&first, &last]).is_err());
        let (c, skipped) = signed(&document(Some(a), 2, json!("clear")));
        assert!(check(a, c, &[&first, &last, &skipped]).is_err());
    }
    #[test]
    fn distinguish_conflicting_successors_from_bad_signatures() {
        let (a, first) = signed(&document(None, 0, json!("clear")));
        let (b, next) = signed(&document(Some(a), 1, json!("unknown")));
        let (c, other) = signed(&document(Some(a), 1, json!(18)));
        let Replay::Disputed {
            first: x,
            second: y,
        } = check(a, b, &[&first, &next, &other]).unwrap()
        else {
            panic!()
        };
        assert_eq!((x, y), (b.min(c), b.max(c)));
        let forged = sign_payload(
            &serde_json::to_vec(&document(Some(a), 1, json!(19))).unwrap(),
            PAYLOAD_TYPE,
            &[14; 32],
        )
        .unwrap();
        assert!(check(a, b, &[&first, &next, &forged]).is_err());
        assert!(check(a, b, &[&first, &next, &other, &forged]).is_err());
    }
    #[test]
    fn reject_erasure_postponement_role_reuse_and_untrusted_input() {
        let (a, first) = signed(&document(None, 0, json!(20)));
        for w in [json!("clear"), json!(21), json!(1.0), json!(-1)] {
            let (b, second) = signed(&document(Some(a), 1, w));
            assert!(check(a, b, &[&first, &second]).is_err());
        }
        let mut missing = document(Some(a), 1, json!(20));
        missing["grants"]
            .as_array_mut()
            .unwrap()
            .retain(|g| g["role"] == "log");
        let (b, second) = signed(&missing);
        assert!(check(a, b, &[&first, &second]).is_err());
        let (u, unknown) = signed(&document(None, 0, json!("unknown")));
        let (v, clear) = signed(&document(Some(u), 1, json!("clear")));
        assert!(check(u, v, &[&unknown, &clear]).is_err());
        let mut changed = document(Some(a), 1, json!(20));
        changed["grants"][0]["operator"] = json!(format!("operator:{:064x}", 3));
        let (b, second) = signed(&changed);
        assert!(check(a, b, &[&first, &second]).is_err());
        for (field, value) in [
            ("schema", json!("unknown")),
            ("revision", json!(128)),
            ("log", json!(format!("log:{:064x}", 6))),
            ("registry", json!(format!("registry:{:064x}", 6))),
        ] {
            let mut bad = document(None, 0, json!("clear"));
            bad[field] = value;
            let (id, env) = signed(&bad);
            assert!(check(id, id, &[&env]).is_err());
        }
        let mut bad = document(None, 0, json!("clear"));
        bad["grants"][0]["key"] = json!(key_text(key(13).bytes()));
        let (id, env) = signed(&bad);
        assert!(check(id, id, &[&env]).is_err());
        assert!(check(a, a, &[&vec![0; 96 * 1024 + 1]]).is_err());
        let mut bytes = serde_json::to_vec(&document(None, 0, json!(20))).unwrap();
        bytes.push(b' ');
        let id = PolicyId::of(&bytes).unwrap();
        let env = sign_payload(&bytes, PAYLOAD_TYPE, &ROOT).unwrap();
        assert!(check(id, id, &[&env]).is_err());
    }
}
