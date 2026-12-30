// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod access;
mod agent;
mod bootstrap;
mod controller;
pub(in crate::k3s) mod converge;
pub(in crate::k3s) mod deletion;
pub(in crate::k3s) mod history;
mod join;
mod leaf;
mod network;
mod provenance;
pub(in crate::k3s) mod provision;
mod recipe;
pub(in crate::k3s) mod recreate;
mod report;
pub(in crate::k3s) mod reset;
mod schema;
mod server;
mod session;
mod store;
pub(in crate::k3s) use agent::wave_plan;
pub use bootstrap::prepare_hosts;
pub use server::create_first_server;

#[doc(hidden)]
pub async fn reconcile_network(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
) -> ExecutionResult<Snapshot> {
    network::reconcile(project, policy, target).await
}

pub(super) fn duplicate(policy: &super::Policy) -> Result<super::Policy> {
    Ok(super::Policy {
        environment: policy.environment.clone(),
        cwd: policy.cwd.clone(),
        environment_snapshot: policy.environment_snapshot.clone(),
        credentials: policy
            .credentials
            .try_duplicate()
            .map_err(|_| Failure::Credential)?,
        non_interactive: policy.non_interactive,
        deadline: policy.deadline,
        cancellation: policy.cancellation.clone(),
    })
}

pub async fn join_server(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
    destination: &str,
    _source: &str,
) -> ExecutionResult<Snapshot> {
    Box::pin(join::server_join(
        project,
        policy,
        target,
        destination,
        false,
    ))
    .await
}

pub async fn join_agent(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
    destination: &str,
    _source: &str,
) -> ExecutionResult<Snapshot> {
    Box::pin(agent::agent_join(
        project,
        policy,
        target,
        destination,
        None,
    ))
    .await
}

pub async fn join_agents(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
    source: &str,
    destinations: &[String],
    width: u8,
) -> ExecutionResult<Snapshot> {
    agent::join_agents(project, policy, target, source, destinations, width).await
}

pub async fn prepare_initial_input(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
    destination: &str,
) -> ExecutionResult<Snapshot> {
    Box::pin(server::prepare_initial(
        project,
        policy,
        target,
        destination,
    ))
    .await
}

#[doc(hidden)]
pub async fn prepare_server_inputs(
    project: &broil_config::LoadedProject,
    policy: super::Policy,
    target: &str,
    destination: &str,
    _source: &str,
) -> ExecutionResult<Snapshot> {
    Box::pin(join::server_join(
        project,
        policy,
        target,
        destination,
        true,
    ))
    .await
}

pub(super) use report::{
    CONVERGENCE_BOUND, listed as listed_report, render, render_within, report as recorded_report,
};
pub use store::{Publication, Snapshot, Store};

use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Configuration,
    Capability,
    Credential,
    Authentication,
    Trust,
    Ownership,
    Integrity,
    Storage,
    Transport,
    Readiness,
    Timeout,
    Cancelled,
    Bound,
    UnsupportedVersion,
    Busy,
}

pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Debug)]
pub struct ExecutionFailure {
    pub failure: Failure,
    pub snapshot: Option<Box<Snapshot>>,
    pub detail: Option<&'static str>,
    pub subject: Option<String>,
}

pub type ExecutionResult<T> = std::result::Result<T, ExecutionFailure>;

impl From<Failure> for ExecutionFailure {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            snapshot: None,
            detail: None,
            subject: None,
        }
    }
}

impl PartialEq<Failure> for ExecutionFailure {
    fn eq(&self, other: &Failure) -> bool {
        self.failure == *other
    }
}

impl ExecutionFailure {
    pub(super) fn report(&self, scope: &Value, view: &str) -> Result<Value> {
        let mut value = report::failed(scope, view, self.snapshot.as_deref(), self.failure)?;
        if let Some(detail) = self.detail {
            value["detail"] = serde_json::json!(detail);
        }
        Ok(value)
    }
}

impl Failure {
    pub fn name(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Capability => "capability",
            Self::Credential => "credential",
            Self::Authentication => "authentication",
            Self::Trust => "trust",
            Self::Ownership => "ownership",
            Self::Integrity => "integrity",
            Self::Storage => "storage",
            Self::Transport => "transport",
            Self::Readiness => "readiness",
            Self::Timeout => "timeout",
            Self::Cancelled => "cancelled",
            Self::Bound => "bound",
            Self::UnsupportedVersion => "unsupported-version",
            Self::Busy => "busy",
        }
    }
}

impl From<crate::images::Failure> for Failure {
    fn from(value: crate::images::Failure) -> Self {
        use crate::images::Failure as F;
        match value {
            F::Storage => Self::Storage,
            F::Limit => Self::Bound,
            F::Timeout => Self::Timeout,
            F::Cancellation => Self::Cancelled,
            F::Capacity => Self::Busy,
            F::Authentication => Self::Authentication,
            F::Trust => Self::Trust,
            _ => Self::Integrity,
        }
    }
}

pub(super) fn require(value: bool, failure: Failure) -> Result<()> {
    if value { Ok(()) } else { Err(failure) }
}

pub fn nonce(value: &str) -> bool {
    hex(value, 32)
}
pub(super) fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|v| v.is_ascii_digit() || (b'a'..=b'f').contains(&v))
}
pub fn operation_id(value: &str) -> bool {
    value.strip_prefix("infra-operation-").is_some_and(nonce)
}

pub fn canonical(value: &Value) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| Failure::Integrity)
}

pub fn join_source(owner: &Value, destination: &str) -> Result<String> {
    first_published(&survivors(owner)?, destination)
        .and_then(|m| m["machine"].as_str().map(str::to_owned))
        .ok_or(Failure::Ownership)
}

pub(super) fn acting_server(owner: &Value) -> Result<Value> {
    first_published(&survivors(owner)?, "")
        .cloned()
        .ok_or(Failure::Integrity)
}

fn first_published<'m>(survivors: &'m [Value], except: &str) -> Option<&'m Value> {
    let servers = || survivors.iter().filter(|m| m["role"] != "agent");
    let any = servers().any(|m| m["node_uid"].is_string());
    servers().find(|m| (!any || m["node_uid"].is_string()) && m["machine"] != except)
}

pub(super) fn survivors(owner: &Value) -> Result<Vec<Value>> {
    let removed = match &owner["removed"] {
        Value::Null => Vec::new(),
        removed => removed.as_array().ok_or(Failure::Integrity)?.clone(),
    };
    Ok(owner["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .filter(|m| !removed.iter().any(|r| r["member"] == m["member"]))
        .cloned()
        .collect())
}

pub(super) fn derived_recipe(
    original: &Value,
    request: &Value,
    _assets: &[Value],
) -> Result<(Value, Value)> {
    require(request["action"] == "reconcile-network", Failure::Integrity)?;
    let members = request["members"].as_array().ok_or(Failure::Integrity)?;
    require(
        original["members"] == request["members"]
            || members.iter().all(|m| m["node_uid"].is_string()),
        Failure::Readiness,
    )?;
    let mut recipe = original.clone();
    recipe["members"] = Value::Array(members.clone());
    recipe["first_server"] = members.first().ok_or(Failure::Integrity)?.clone();
    if recipe == *original {
        return Ok((recipe, Value::Null));
    }
    Ok((
        recipe,
        Value::String(hash("broil-k3s-network-recipe-v1", original)?),
    ))
}

pub(super) fn component_assets(snapshot: &Snapshot) -> Vec<Value> {
    snapshot
        .observations
        .iter()
        .find(|o| o["event"]["type"] == "component-assets")
        .and_then(|o| o["event"]["entries"].as_array().cloned())
        .unwrap_or_default()
}

pub fn participants(members: &Value) -> Result<String> {
    let mut projection = Vec::new();
    for member in members.as_array().ok_or(Failure::Integrity)? {
        let mut member = member.clone();
        let fields = member.as_object_mut().ok_or(Failure::Integrity)?;
        fields.insert("node_uid".into(), Value::Null);
        projection.push(member);
    }
    hash("broil-infra-participants-v1", &Value::Array(projection))
}

pub fn hash(label: &str, value: &Value) -> Result<String> {
    let mut bytes = label.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes.extend(canonical(value)?);
    Ok(super::protocol::digest(&bytes))
}

pub fn scope(project: &std::path::Path, environment: &str, target: &str) -> Result<Value> {
    let project = project.to_str().ok_or(Failure::Configuration)?;
    let value = serde_json::json!({"project":project,"environment":environment,"target":target,
        "hash":hash("broil-infra-scope-v1", &serde_json::json!([project,environment,target]))?});
    schema::validate(&canonical(&value)?, "Scope", 65536)?;
    Ok(value)
}
