// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::session::Local;
use super::{Failure, Result, Snapshot, controller, require};
use crate::k3s::release;
use serde_json::{Value, json};

const RECORD_LIMIT: usize = 16_384;
const WARNING: usize = 14_746;

#[derive(Debug)]
pub struct Refused {
    pub failure: Failure,
    pub boundary: Option<&'static str>,
    pub detail: Option<String>,
}

impl From<Failure> for Refused {
    fn from(failure: Failure) -> Self {
        Self {
            failure,
            boundary: None,
            detail: None,
        }
    }
}

impl From<super::ExecutionFailure> for Refused {
    fn from(failure: super::ExecutionFailure) -> Self {
        Self {
            failure: failure.failure,
            boundary: None,
            detail: failure.detail.map(str::to_owned),
        }
    }
}

impl From<release::Refusal> for Refused {
    fn from(refusal: release::Refusal) -> Self {
        Self {
            failure: failure_of(refusal.failure),
            boundary: Some(refusal.boundary),
            detail: Some(refusal.detail),
        }
    }
}

fn failure_of(name: &str) -> Failure {
    match name {
        "configuration" => Failure::Configuration,
        "readiness" => Failure::Readiness,
        "ownership" => Failure::Ownership,
        "bound" => Failure::Bound,
        "busy" => Failure::Busy,
        "storage" => Failure::Storage,
        "credential" => Failure::Credential,
        "timeout" => Failure::Timeout,
        _ => Failure::Integrity,
    }
}

pub(super) type Leaf<T> = std::result::Result<T, Refused>;

pub(super) fn refused(failure: Failure, boundary: &'static str, detail: String) -> Refused {
    Refused {
        failure,
        boundary: Some(boundary),
        detail: Some(detail),
    }
}

pub(super) fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

pub(super) fn release_store(context: &controller::Context<'_>) -> Result<std::path::PathBuf> {
    crate::k3s::shared::release_store(
        &context.project.broil_root,
        &context.scope,
        context.selected.environment,
        &context.policy.environment,
    )
}

pub(super) fn releases(context: &controller::Context<'_>) -> Leaf<Vec<Value>> {
    let store = release_store(context)?;
    if matches!(std::fs::symlink_metadata(&store), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(Vec::new());
    }
    Ok(release::store::enumerate(&store)?)
}

pub(super) fn owned(context: &controller::Context<'_>, owner: &Value) -> Result<Vec<Value>> {
    require(
        !owner["cluster"].is_null() && owner["fingerprints"] == context.owner_fingerprints,
        Failure::Ownership,
    )?;
    let members = super::survivors(owner)?;
    require(
        !members.is_empty()
            && owner["participants_sha256"] == super::participants(&Value::Array(members.clone()))?,
        Failure::Ownership,
    )?;
    require(
        members.iter().all(|m| m["node_uid"].is_string()),
        Failure::Readiness,
    )?;
    Ok(members)
}

pub(super) fn store_usage(
    previous: &[Snapshot],
    extra: Option<&Snapshot>,
    releases: usize,
) -> Value {
    let operations = previous.len() + usize::from(extra.is_some());
    json!({"operations":operations,"limit":RECORD_LIMIT,"releases":releases,
        "release_limit":RECORD_LIMIT,"warning":operations >= WARNING || releases >= WARNING})
}

pub(super) async fn records(local: &mut Local) -> Result<(Vec<Snapshot>, Value)> {
    let previous = local
        .work(|store| store.inspect(None).map_err(|e| e.failure))
        .await?;
    let owner = previous.first().ok_or(Failure::Ownership)?.owner.clone();
    Ok((previous, owner))
}

pub type Reported = (Value, bool);

fn envelope(context: &controller::Context<'_>, view: &str, store: Value) -> Value {
    json!({"format_version":1,"scope":context.scope,"view":view,"outcome":"complete",
        "failure":null,"detail":null,"truncated":false,"operations":[],"store":store,
        "recovery":{"choice":"none","reason":null}})
}

pub(super) fn operation_summary(snapshot: &Snapshot) -> Value {
    super::report::summary(snapshot)
}

pub(super) fn lifecycle_envelope(
    context: &controller::Context<'_>,
    view: &str,
    store: Value,
) -> Value {
    let mut report = envelope(context, view, store);
    report["recovery"] = json!({"choice":"none","operation":null,"subject":null});
    report
}
