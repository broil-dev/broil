// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller::Context;
use super::leaf::{Leaf, Refused};
use super::{Failure, Result, deletion};
use crate::k3s::host::procedures::{
    self, Asset, index_assets,
    inspect::{self, HostFacts, InspectInput},
    provision::ProvisionInput,
};
use crate::k3s::host::status::{FailureClass, HostFailure, Outcome};
use crate::k3s::host::tools::{self, Tool};
use crate::k3s::provision::{self as rules, EFFECTS};
use crate::k3s::{PROFILE, protocol};
use broil_config::LoadedProject;
use serde_json::{Value, json};
use std::fs::File;
use std::time::Duration;

const EXECUTABLE: &str = "/usr/local/libexec/broil-k3s";
const PROFILE_PATH: &str = "/var/lib/broil/k3s/action-profile.json";

pub(super) fn refused(failure: Failure, boundary: &'static str, detail: String) -> Refused {
    Refused {
        failure,
        boundary: Some(boundary),
        detail: Some(detail),
    }
}

pub(super) struct TargetLock {
    file: File,
}

impl TargetLock {
    pub(super) fn file(&self) -> &File {
        &self.file
    }
}

pub(super) fn target_lock(
    root: &std::path::Path,
    scope: &Value,
    create: bool,
    again: &str,
) -> Leaf<Option<TargetLock>> {
    let target = deletion::target_directory(root, scope)?;
    if create {
        let mut path = root.to_path_buf();
        for part in ["state", "infrastructure", "targets"] {
            path = path.join(part);
            private_directory(&path)?;
        }
        private_directory(&target)?;
    } else if std::fs::symlink_metadata(&target)
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(None);
    }
    let flags = rustix::fs::OFlags::RDWR
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC
        | if create {
            rustix::fs::OFlags::CREATE
        } else {
            rustix::fs::OFlags::empty()
        };
    let file = File::from(
        rustix::fs::open(
            target.join("mutation.lock"),
            flags,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .map_err(|_| Failure::Storage)?,
    );
    let metadata = file.metadata().map_err(|_| Failure::Storage)?;
    super::require(metadata.is_file(), Failure::Integrity)?;
    match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(TargetLock { file })),
        Err(rustix::io::Errno::WOULDBLOCK) => {
            let name = scope["target"].as_str().unwrap_or("");
            Err(refused(
                Failure::Busy,
                "lock",
                format!(
                    "the target lock of {name} is held by another broil process, so let it finish, then run {again} again"
                ),
            ))
        }
        Err(_) => Err(Failure::Storage.into()),
    }
}

pub(in crate::k3s) struct HeldTarget {
    _lent: Option<super::store::Lent>,
    _lock: Option<TargetLock>,
}

pub(in crate::k3s) fn hold_target(
    root: &std::path::Path,
    scope: &Value,
    create: bool,
    command: &str,
) -> Leaf<HeldTarget> {
    let lock = target_lock(root, scope, create, command)?;
    let lent = match &lock {
        Some(lock) => Some(super::store::Lent::lend(scope, lock.file())?),
        None => None,
    };
    Ok(HeldTarget {
        _lent: lent,
        _lock: lock,
    })
}

fn private_directory(path: &std::path::Path) -> Leaf<()> {
    use std::os::unix::fs::DirBuilderExt;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(()),
        Ok(_) => Err(Failure::Integrity.into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => std::fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .map_err(|_| Failure::Storage.into()),
        Err(_) => Err(Failure::Storage.into()),
    }
}

pub(super) fn deleting(context: &Context<'_>) -> Leaf<()> {
    if let Some(marker) = deletion::marker(&context.project.broil_root, &context.scope)? {
        let target = context.scope["target"].as_str().unwrap_or("");
        return Err(refused(
            Failure::Busy,
            "deletion",
            deletion::busy_detail(&marker, target),
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub(super) struct Member {
    pub name: String,
    pub machine: String,
    pub role: &'static str,
}

pub(super) fn members(context: &Context<'_>, removed: &[Value]) -> Vec<Member> {
    context
        .selected
        .declaration
        .members
        .iter()
        .filter(|m| !removed.iter().any(|r| r["member"] == m.name.as_str()))
        .map(|m| Member {
            name: m.name.clone(),
            machine: m.machine.clone(),
            role: if m.role == broil_core::k3s::Role::Server {
                "server"
            } else {
                "agent"
            },
        })
        .collect()
}

pub(super) fn failure(class: FailureClass) -> Failure {
    match class {
        FailureClass::Transport => Failure::Transport,
        FailureClass::Authentication => Failure::Authentication,
        FailureClass::Trust => Failure::Trust,
        FailureClass::Credential => Failure::Credential,
        FailureClass::Readiness => Failure::Readiness,
        FailureClass::Integrity | FailureClass::Asset => Failure::Integrity,
        FailureClass::Bound => Failure::Bound,
        FailureClass::Timeout => Failure::Timeout,
        FailureClass::Cancelled => Failure::Cancelled,
        FailureClass::Busy => Failure::Busy,
        FailureClass::Ownership | FailureClass::Refused => Failure::Ownership,
        FailureClass::Configuration => Failure::Configuration,
    }
}

fn named(name: Option<&str>) -> Failure {
    match name {
        Some("ownership") => Failure::Ownership,
        Some("busy") => Failure::Busy,
        Some("bound") => Failure::Bound,
        Some("configuration") => Failure::Configuration,
        Some("credential") => Failure::Credential,
        Some("authentication") => Failure::Authentication,
        Some("trust") => Failure::Trust,
        Some("transport") => Failure::Transport,
        Some("timeout") => Failure::Timeout,
        Some("cancelled") => Failure::Cancelled,
        Some("readiness") => Failure::Readiness,
        _ => Failure::Integrity,
    }
}

fn architecture(kernel: &str) -> &str {
    match kernel {
        "x86_64" => "amd64",
        other => other,
    }
}

pub(super) fn sudo_route(context: &Context<'_>, machine: &str) -> bool {
    context
        .inventory
        .machines
        .iter()
        .find(|m| m.name == machine)
        .is_some_and(|m| m.canonical_user != "root")
}

struct Pins {
    version: String,
    assets: Vec<Asset>,
    nerdctl_sha256: String,
}

fn pins() -> Result<Pins> {
    let profile: Value = serde_json::from_slice(PROFILE).map_err(|_| Failure::Configuration)?;
    let embedded = crate::k3s::hosts::index::embedded()?;
    let assets = index_assets();
    let k3s = assets
        .iter()
        .find(|a| a.id == "k3s")
        .ok_or(Failure::Integrity)?;
    let nerdctl = assets
        .iter()
        .find(|a| a.id == "nerdctl")
        .ok_or(Failure::Integrity)?;
    super::require(
        profile["k3s_sha256"] == k3s.sha256.as_str()
            && profile["nerdctl"]["sha256"] == nerdctl.sha256.as_str()
            && profile["nerdctl"]["size"] == nerdctl.size
            && profile["k3s_version"] == embedded.index.version.as_str(),
        Failure::Integrity,
    )?;
    let nerdctl_sha256 = nerdctl.sha256.clone();
    Ok(Pins {
        version: embedded.index.version.clone(),
        assets,
        nerdctl_sha256,
    })
}

pub(super) fn inspect_input(
    context: &Context<'_>,
    machine: &str,
    storage_paths: Vec<String>,
) -> Result<InspectInput> {
    let pins = pins()?;
    Ok(InspectInput {
        scope: context.scope.clone(),
        version: pins.version,
        assets: pins.assets,
        profile: PROFILE.to_vec(),
        nerdctl_sha256: pins.nerdctl_sha256,
        storage_paths,
        sudo_route: sudo_route(context, machine),
    })
}

pub(in crate::k3s) fn host_fact(facts: &HostFacts, missing: &[Tool]) -> Value {
    let file = |f: &inspect::FileFact| json!({"state":f.state.name(),"sha256":f.sha256});
    let entries: Vec<Value> = facts
        .cache
        .entries
        .iter()
        .map(|e| json!({"id":e.id,"path":e.path,"status":e.status.name()}))
        .collect();
    json!({"os":facts.os,"release":facts.release,"architecture":architecture(&facts.architecture),
        "init":facts.init,"installation":facts.installation.name(),
        "claim":facts.claim.as_ref().map_or(Value::Null, inspect::ClaimFact::public),
        "executable":file(&facts.executable),"profile":file(&facts.profile),
        "nerdctl":facts.nerdctl.name(),"buildkit":facts.buildkit.name(),
        "cache":{"available_bytes":facts.cache.available_bytes,"directory":facts.cache.directory,
            "entries":entries},
        "units":facts.units,"paths":facts.paths,"mounted":facts.mounted,"replicas":facts.replicas,
        "storage":facts.storage,"lock":facts.lock.name(),
        "missing_tools":tools::missing_tools_fact(missing)})
}

fn preflight_fact(preflight: &inspect::Preflight) -> Value {
    let (os, release, arch, init) = preflight.profile.clone().unwrap_or_default();
    json!({"os":os,"release":release,"architecture":architecture(&arch),"init":init,
        "installation":null,"claim":null,"executable":null,"profile":null,"nerdctl":null,
        "buildkit":null,"cache":null,"units":[],"paths":[],"mounted":[],"replicas":[],
        "storage":[],"lock":null,"missing_tools":tools::missing_tools_fact(&preflight.missing_tools)})
}

fn host_row(host: &Value) -> Value {
    if host.is_object() {
        json!({"architecture":host["architecture"],"init":host["init"],"os":host["os"],
            "release":host["release"]})
    } else {
        Value::Null
    }
}

fn effects(outcome: &str) -> Vec<Value> {
    EFFECTS
        .iter()
        .map(|e| json!({"effect":e,"outcome":outcome}))
        .collect()
}

fn asset_rows(outcome: &str) -> Vec<Value> {
    rules::cache_paths()
        .unwrap_or_default()
        .iter()
        .map(|(id, origin, path)| {
            json!({"id":id,"origin":origin,"outcome":outcome,"path":path,
                "reason":null,"source":null})
        })
        .collect()
}

fn row(
    member: &Member,
    host: &Value,
    effects: Vec<Value>,
    assets: Vec<Value>,
    outcome: &str,
) -> Value {
    json!({"assets":assets,"effects":effects,"host":host_row(host),"installation":host["installation"],
        "machine":member.machine,"member":member.name,"outcome":outcome})
}

pub(super) fn privilege_refusal(context: &Context<'_>, machine: &str) -> Refused {
    let found = rules::admission(&json!({"target":"","members":[{"machine":machine,
        "host":{"os":"ubuntu","release":"24.04","architecture":"amd64","init":"systemd"},
        "privilege":privilege(context, machine)}]}));
    admission_refusal(&found)
}

pub(super) fn host_profile_refusal(machine: &str, host: &Value) -> Refused {
    refused(
        Failure::Readiness,
        "host-profile",
        format!(
            "{machine} runs {} {} on {}, and K3s members need Ubuntu 24.04 on amd64 with systemd",
            host["os"].as_str().unwrap_or("unknown"),
            host["release"].as_str().unwrap_or("unknown"),
            host["architecture"].as_str().unwrap_or("unknown"),
        ),
    )
}

pub(super) fn tools_refusal(machine: &str, target: &str, host: &Value) -> Refused {
    let found = rules::admission(&json!({"target":target,"members":[{"machine":machine,
        "host":{"os":"ubuntu","release":"24.04","architecture":"amd64","init":"systemd",
            "missing_tools":host["missing_tools"]}}]}));
    admission_refusal(&found)
}

fn privilege(context: &Context<'_>, machine: &str) -> Value {
    let profile = context
        .selected
        .declaration
        .privilege
        .clone()
        .or_else(|| {
            context
                .inventory
                .machines
                .iter()
                .find(|m| m.name == machine)
                .and_then(|m| m.privilege_profile.clone())
        })
        .unwrap_or_default();
    let account = context
        .inventory
        .machines
        .iter()
        .find(|m| m.name == machine)
        .map(|m| m.canonical_user.clone())
        .unwrap_or_default();
    json!({"profile":profile,"account":account})
}

pub(super) struct Observed {
    pub host: Value,
    pub facts: Option<HostFacts>,
    pub privilege: Value,
}

impl Observed {
    pub(super) fn unprivileged(&self) -> bool {
        !self.privilege.is_null()
    }
}

fn silent(failure: &HostFailure) -> bool {
    matches!(
        failure.failure,
        FailureClass::Transport
            | FailureClass::Authentication
            | FailureClass::Trust
            | FailureClass::Timeout
    )
}

pub(super) fn host_refusal(failure: &HostFailure) -> Refused {
    Refused {
        failure: self::failure(failure.failure),
        boundary: None,
        detail: None,
    }
}

pub(super) async fn observe(
    context: &Context<'_>,
    member: &Member,
    storage_paths: Vec<String>,
    busy: Option<&str>,
) -> Leaf<Option<Observed>> {
    context.check()?;
    let target = context.scope["target"].as_str().unwrap_or("");
    let input = inspect_input(context, &member.machine, storage_paths)?;
    let mut host = context.host(&member.machine, context.procedure_deadline())?;
    let preflight = match inspect::preflight(&mut host, input.sudo_route).await {
        Ok(preflight) => preflight,
        Err(failure) if failure.failure == FailureClass::Cancelled => {
            return Err(Failure::Cancelled.into());
        }
        Err(failure) if silent(&failure) => return Ok(None),
        Err(failure) => return Err(host_refusal(&failure)),
    };
    let partial = preflight_fact(&preflight);
    if preflight.profile.is_none() {
        return Err(tools_refusal(&member.machine, target, &partial));
    }
    if !rules::admission(&json!({"target":target,
        "members":[{"machine":member.machine,"host":partial}]}))
    .is_null()
    {
        return Ok(Some(Observed {
            host: partial,
            facts: None,
            privilege: Value::Null,
        }));
    }
    let mut host = context.host(&member.machine, context.procedure_deadline())?;
    let facts = match inspect::inspect_host(&mut host, &input).await {
        Ok(facts) => facts,
        Err(failure) if failure.failure == FailureClass::Cancelled => {
            return Err(Failure::Cancelled.into());
        }
        Err(failure)
            if failure.failure == FailureClass::Readiness
                && failure.detail.as_deref() == Some("privilege") =>
        {
            return Ok(Some(Observed {
                host: partial,
                facts: None,
                privilege: privilege(context, &member.machine),
            }));
        }
        Err(failure)
            if failure.failure == FailureClass::Readiness
                && failure.detail.as_deref() == Some("tools") =>
        {
            let mut host = partial;
            host["missing_tools"] = tools::missing_tools_fact(&failure.missing_tools);
            return Err(tools_refusal(&member.machine, target, &host));
        }
        Err(failure) if silent(&failure) => return Ok(None),
        Err(failure) => return Err(host_refusal(&failure)),
    };
    if let Some(leaf) = busy {
        if facts.lock == inspect::LockFact::Held {
            return Err(refused(
                Failure::Busy,
                "writer",
                crate::k3s::shared::busy_writer_for(leaf, target, None, &member.machine),
            ));
        }
    }
    Ok(Some(Observed {
        host: host_fact(&facts, &preflight.missing_tools),
        facts: Some(facts),
        privilege: Value::Null,
    }))
}

pub(super) fn admitted(context: &Context<'_>, member: &Member, observed: &Observed) -> Leaf<()> {
    let target = context.scope["target"].as_str().unwrap_or("");
    let found = rules::admission(&json!({"target":target,
        "members":[{"machine":member.machine,"host":observed.host,"privilege":observed.privilege}]}));
    if found.is_null() {
        super::require(observed.facts.is_some(), Failure::Integrity)?;
        return Ok(());
    }
    Err(admission_refusal(&found))
}

pub(super) fn admission_refusal(found: &Value) -> Refused {
    let boundary = match found["boundary"].as_str() {
        Some("host-profile") => "host-profile",
        Some("tools") => "tools",
        Some("privilege") => "privilege",
        Some("claimed") => "claimed",
        Some("writer") => "writer",
        Some("cache") => "cache",
        Some("capacity") => "capacity",
        _ => return Failure::Integrity.into(),
    };
    refused(
        named(found["failure"].as_str()),
        boundary,
        found["detail"].as_str().unwrap_or("").to_owned(),
    )
}

pub(super) struct Provisioned {
    pub row: Value,
    pub outcome: &'static str,
    pub failure: Option<Failure>,
    pub detail: Option<&'static str>,
}

fn report_detail(failure: &HostFailure) -> Option<&'static str> {
    match failure.detail.as_deref() {
        Some("asset") => Some("asset"),
        Some("download") => Some("download"),
        _ => None,
    }
}

pub(super) async fn provision_member(
    context: &Context<'_>,
    member: &Member,
    host: &Value,
) -> Provisioned {
    let failed = |failure: Failure| Provisioned {
        row: row(
            member,
            host,
            effects("not-run"),
            asset_rows("not-run"),
            "failed",
        ),
        outcome: "failed",
        failure: Some(failure),
        detail: None,
    };
    let pins = match pins() {
        Ok(pins) => pins,
        Err(failure) => return failed(failure),
    };
    let selected = &context.selected;
    let input = ProvisionInput {
        version: pins.version,
        assets: pins.assets,
        profile: PROFILE.to_vec(),
        step_timeout: Duration::from_secs(selected.step_timeout.seconds),
        step_timeout_text: selected.step_timeout.source.clone(),
        operation_deadline: context.clock.deadline(),
        operation_timeout_text: selected.operation_timeout.source.clone(),
        machine: member.machine.clone(),
        target: context.scope["target"].as_str().unwrap_or("").to_owned(),
    };
    let mut session_host = match context.host(&member.machine, context.clock.deadline()) {
        Ok(session_host) => session_host,
        Err(failure) => return failed(failure),
    };
    let result = procedures::provision::provision_host(&mut session_host, &input).await;
    let effect_rows: Vec<Value> = result
        .effects
        .iter()
        .map(|e| json!({"effect":e.effect.name(),"outcome":e.outcome.name()}))
        .collect();
    let assets: Vec<Value> = result
        .assets
        .iter()
        .map(|a| {
            json!({"id":a.id,"origin":a.origin,"outcome":a.outcome.name(),"path":a.path,
                "reason":a.reason,"source":a.source.map(|s| s.name())})
        })
        .collect();
    match &result.failure {
        None => Provisioned {
            row: row(member, host, effect_rows, assets, "succeeded"),
            outcome: "succeeded",
            failure: None,
            detail: None,
        },
        Some(cut) => {
            let outcome = if cut.outcome == Outcome::Interrupted {
                "interrupted"
            } else {
                "failed"
            };
            Provisioned {
                row: row(member, host, effect_rows, assets, outcome),
                outcome,
                failure: Some(failure(cut.failure)),
                detail: if outcome == "failed" {
                    report_detail(cut)
                } else {
                    None
                },
            }
        }
    }
}

pub(in crate::k3s) async fn run(
    project: &LoadedProject,
    policy: crate::k3s::Policy,
    target: &str,
) -> Leaf<(Value, bool)> {
    let context = Context::new(project, policy, target)?;
    rules::cache_paths().ok_or(Failure::Integrity)?;
    pins()?;
    deleting(&context)?;
    let owner = deletion::owner(&project.broil_root, &context.scope)?;
    let removed = owner
        .as_ref()
        .and_then(|o| o["removed"].as_array().cloned())
        .unwrap_or_default();
    let again = format!("k3s provision {target}");
    let _lock = target_lock(&project.broil_root, &context.scope, false, &again)?;
    let selected = members(&context, &removed);
    let mut hosts = Vec::new();
    for member in &selected {
        let observed = observe(&context, member, Vec::new(), None).await?;
        if let Some(observed) = &observed {
            admitted(&context, member, observed)?;
        }
        hosts.push(observed.map(|o| o.host));
    }
    let mut rows = Vec::new();
    let mut first: Option<(Failure, Option<&'static str>)> = None;
    let mut cancelled = false;
    for (member, host) in selected.iter().zip(&hosts) {
        cancelled |= context.policy.cancellation.is_cancelled()
            || tokio::time::Instant::now() >= context.clock.deadline();
        let Some(host) = host.as_ref().filter(|_| !cancelled) else {
            let outcome = if cancelled { "not-run" } else { "failed" };
            if !cancelled {
                first.get_or_insert((Failure::Transport, None));
            }
            rows.push(row(
                member,
                &Value::Null,
                effects("not-run"),
                asset_rows("not-run"),
                outcome,
            ));
            continue;
        };
        let done = provision_member(&context, member, host).await;
        if let Some(failure) = done.failure {
            first.get_or_insert((failure, done.detail));
        }
        rows.push(done.row);
    }
    let leaf = rules::outcome(&json!({"cancelled":cancelled,"members":rows}));
    let profile: Value = serde_json::from_slice(PROFILE).map_err(|_| Failure::Configuration)?;
    let complete = leaf["outcome"] == "succeeded";
    let (failure, detail) = match first.filter(|_| !complete) {
        Some((failure, detail)) => (json!(failure.name()), json!(detail)),
        None if cancelled => (json!("cancelled"), Value::Null),
        None => (Value::Null, Value::Null),
    };
    let report = json!({"format_version":1,"scope":context.scope,"view":"provision",
        "outcome":leaf["outcome"],"failure":failure,"detail":detail,
        "truncated":false,
        "recovery":leaf["recovery"],
        "k3s":{"path":EXECUTABLE,"sha256":profile["k3s_sha256"],"version":profile["k3s_version"]},
        "profile":{"path":PROFILE_PATH,"sha256":protocol::digest(PROFILE)},
        "members":rows});
    Ok((report, complete))
}
