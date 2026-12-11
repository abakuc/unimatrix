use crate::{BoundCheckInputs, Error, ExpectedCheckInputs};
use serde::{Deserialize, Serialize};

pub const MAX_LEAN_POLICY: usize = 16 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    theorem_names: Vec<String>,
    permitted_axioms: Vec<String>,
}
#[derive(Serialize)]
struct ComparatorConfig {
    challenge_module: &'static str,
    solution_module: &'static str,
    theorem_names: Vec<String>,
    permitted_axioms: Vec<String>,
}

/// Validated configuration preparation, not a mathematical verdict.
/// No installation, executable or proof-term validity is established here.
#[derive(Debug)]
pub struct LeanExportPlan {
    expected: ExpectedCheckInputs,
    configuration: String,
}
impl LeanExportPlan {
    pub fn prepare(inputs: &BoundCheckInputs<'_>) -> Result<Self, Error> {
        if inputs.policy().len() > MAX_LEAN_POLICY {
            return Err(Error("policy_limit"));
        }
        let policy: Policy =
            serde_json::from_slice(inputs.policy()).map_err(|_| Error("invalid_lean_policy"))?;
        if policy.schema != "unimatrix.lean-export-policy.v1" {
            return Err(Error("unsupported_lean_policy"));
        }
        if policy.theorem_names.is_empty()
            || policy.theorem_names.len() > 64
            || !strictly_ordered(&policy.theorem_names)
            || policy.theorem_names.iter().any(|n| !valid_name(n))
        {
            return Err(Error("invalid_theorem_requirements"));
        }
        if policy.permitted_axioms.len() > 3
            || !strictly_ordered(&policy.permitted_axioms)
            || policy
                .permitted_axioms
                .iter()
                .any(|n| !matches!(n.as_str(), "Classical.choice" | "Quot.sound" | "propext"))
        {
            return Err(Error("unsupported_axiom_policy"));
        }
        let configuration = serde_json::to_string(&ComparatorConfig {
            challenge_module: "Challenge",
            solution_module: "Solution",
            theorem_names: policy.theorem_names,
            permitted_axioms: policy.permitted_axioms,
        })
        .map_err(|_| Error("invalid_lean_policy"))?;
        Ok(Self {
            expected: inputs.expected(),
            configuration,
        })
    }
    pub fn expected(&self) -> ExpectedCheckInputs {
        self.expected
    }
    pub fn comparator_configuration(&self) -> &str {
        &self.configuration
    }
}
fn strictly_ordered(names: &[String]) -> bool {
    names.windows(2).all(|p| p[0] < p[1])
}
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && name.split('.').all(|part| {
            let mut bytes = part.bytes();
            matches!(bytes.next(), Some(b) if b.is_ascii_alphabetic() || b == b'_')
                && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'\'')
        })
}
