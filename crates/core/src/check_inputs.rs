use crate::*;
use serde::{Deserialize, Serialize};

pub const MAX_CHECK_REQUEST: usize = 4096;

/// Caller-selected requirements. These identifiers confer no trust by themselves.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedCheckInputs {
    pub package: PackageId,
    pub proof: ProofId,
    pub statement: StatementId,
    pub policy: PolicyId,
    pub configuration: ConfigurationId,
    pub dependencies: DependencyId,
    pub toolchain: ToolchainId,
}

/// Exact immutable inputs, not a checker verdict or an approved executable.
/// Only `IntegrityChecked::bind_check_inputs` constructs this value.
/// ```compile_fail
/// use unimatrix_core::{BoundCheckInputs, ExpectedCheckInputs};
/// fn forge(expected: ExpectedCheckInputs) {
///     let _ = BoundCheckInputs { expected, proof: &[], statement: &[],
///         policy: &[], configuration: &[], dependencies: &[], toolchain: &[] };
/// }
/// ```
#[derive(Debug)]
pub struct BoundCheckInputs<'a> {
    expected: ExpectedCheckInputs,
    proof: &'a [u8],
    statement: &'a [u8],
    policy: &'a [u8],
    configuration: &'a [u8],
    dependencies: &'a [u8],
    toolchain: &'a [u8],
}
impl BoundCheckInputs<'_> {
    pub fn expected(&self) -> ExpectedCheckInputs {
        self.expected
    }
    pub fn proof(&self) -> &[u8] {
        self.proof
    }
    pub fn statement(&self) -> &[u8] {
        self.statement
    }
    pub fn policy(&self) -> &[u8] {
        self.policy
    }
    pub fn configuration(&self) -> &[u8] {
        self.configuration
    }
    pub fn dependencies(&self) -> &[u8] {
        self.dependencies
    }
    pub fn toolchain(&self) -> &[u8] {
        self.toolchain
    }
}
impl IntegrityChecked {
    /// Select root inputs against independently provided requirements.
    /// Does not execute a checker, approve policy semantics or validate a toolchain installation.
    pub fn bind_check_inputs(
        &self,
        expected: ExpectedCheckInputs,
    ) -> Result<BoundCheckInputs<'_>, Error> {
        let m = self.manifest();
        if self.id() != expected.package {
            return Err(Error("package_mismatch"));
        }
        if !m.proofs.contains(&expected.proof) {
            return Err(Error("proof_mismatch"));
        }
        if !m.statements.contains(&expected.statement) {
            return Err(Error("statement_mismatch"));
        }
        if m.policy != expected.policy {
            return Err(Error("policy_mismatch"));
        }
        if m.environment.configuration != expected.configuration {
            return Err(Error("configuration_mismatch"));
        }
        if m.environment.dependencies != expected.dependencies {
            return Err(Error("dependencies_mismatch"));
        }
        if m.environment.toolchain != expected.toolchain {
            return Err(Error("toolchain_mismatch"));
        }
        let bytes = |id| {
            self.object(id)
                .map(Object::bytes)
                .ok_or(Error("missing_object"))
        };
        Ok(BoundCheckInputs {
            expected,
            proof: bytes(expected.proof.object_id())?,
            statement: bytes(expected.statement.object_id())?,
            policy: bytes(expected.policy.object_id())?,
            configuration: bytes(expected.configuration.object_id())?,
            dependencies: bytes(expected.dependencies.object_id())?,
            toolchain: bytes(expected.toolchain.object_id())?,
        })
    }
}

impl ExpectedCheckInputs {
    /// Parse requirements only; the result carries no verification authority.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_CHECK_REQUEST {
            return Err(Error("request_limit"));
        }
        serde_json::from_slice(bytes).map_err(|_| Error("invalid_check_request"))
    }
}
