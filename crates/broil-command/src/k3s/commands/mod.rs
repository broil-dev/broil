// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

mod grammar;
pub use grammar::{Verb, group, help};

use super::{config_json, state, subtree};
use broil_config::{LoadedProject, k3s::select};
use broil_core::secret::environment::CredentialInputs;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    ffi::{OsStr, OsString},
    path::Path,
    sync::{Arc, atomic::AtomicBool},
};

pub struct Invocation {
    pub verb: Verb,
    pub operands: Vec<String>,
    pub options: BTreeMap<String, String>,
}

pub struct Inputs<'a> {
    pub cwd: &'a Path,
    pub environment: Option<&'a OsStr>,
    pub env_snapshot: &'a [(OsString, OsString)],
    pub credentials: CredentialInputs,
}

pub struct Output {
    pub payload: Vec<u8>,
    pub status: i32,
}

#[derive(Debug)]
pub struct Refusal {
    pub failure: state::Failure,
    pub boundary: Option<&'static str>,
    pub detail: Option<String>,
}

impl From<state::Failure> for Refusal {
    fn from(failure: state::Failure) -> Self {
        Self {
            failure,
            boundary: None,
            detail: None,
        }
    }
}

impl From<state::ExecutionFailure> for Refusal {
    fn from(failure: state::ExecutionFailure) -> Self {
        Self {
            failure: failure.failure,
            boundary: None,
            detail: failure.detail.map(str::to_owned),
        }
    }
}

impl PartialEq<state::Failure> for Refusal {
    fn eq(&self, failure: &state::Failure) -> bool {
        self.failure == *failure
    }
}

pub fn run(
    project: &LoadedProject,
    invocation: Invocation,
    inputs: Inputs<'_>,
) -> std::result::Result<Output, Refusal> {
    let environment = inputs
        .environment
        .and_then(OsStr::to_str)
        .filter(|v| !v.is_empty())
        .ok_or(state::Failure::Configuration)?;
    let env = project
        .config
        .environments
        .get(environment)
        .ok_or(state::Failure::Configuration)?;
    let verb = invocation.verb.name();
    let table = invocation
        .options
        .get("--format")
        .is_none_or(|v| v == "table");
    if verb == "list" {
        let targets: Vec<_> = env
            .k3s
            .iter()
            .map(|(name, target)| {
                json!({"target":name,"members":target.members.len(),"version":target.version,
            "origin":project.config.origins.target(environment, name)})
            })
            .collect();
        let mut uncreated = false;
        for name in env.k3s.keys() {
            let origin = project.config.origins.target(environment, name);
            let scope = state::scope(&project.broil_root, origin, name)?;
            uncreated |= state::deletion::owner(&project.broil_root, &scope)?
                .is_none_or(|owner| owner["cluster"].is_null());
        }
        let value = json!({"format_version":1,"environment":environment,"targets":targets,
            "recovery":recovery(uncreated)});
        return Ok(Output {
            payload: state::render(&value, table)?,
            status: 0,
        });
    }
    let target = invocation
        .operands
        .first()
        .ok_or(state::Failure::Configuration)?;
    let selected = select::select(project, inputs.environment, target)
        .map_err(|_| state::Failure::Configuration)?;
    let active = environment;
    let origin = selected.environment;
    let action = invocation
        .options
        .get("--action")
        .map(String::as_str)
        .unwrap_or(verb);
    if active != origin && origin_only(verb, action, invocation.options.contains_key("--observe")) {
        return Err(Refusal {
            failure: state::Failure::Configuration,
            boundary: Some("origin"),
            detail: Some(super::shared::origin_refusal(target, origin, active)),
        });
    }
    if verb == "show" {
        let declaration = config_json(
            subtree(
                &project.config.normalized,
                &["environments", origin, "k3s", target],
            )
            .map_err(|_| state::Failure::Configuration)?,
        );
        let scope = state::scope(&project.broil_root, origin, target)?;
        let owner = state::deletion::owner(&project.broil_root, &scope)?;
        let recreated = owner
            .as_ref()
            .map_or(Value::Null, |owner| owner["recreated"].clone());
        let uncreated = owner.is_none_or(|owner| owner["cluster"].is_null());
        return Ok(Output {
            payload: state::render(
                &json!({"format_version":1,"scope":scope,"environment":environment,"target":target,
                    "origin":origin,"declaration":declaration,"recreated":recreated,
                    "recovery":recovery(uncreated)}),
                table,
            )?,
            status: 0,
        });
    }
    let observe = invocation.options.contains_key("--observe");
    let recreating = verb == "create" && invocation.options.contains_key("--recreate");
    let marker = {
        let scope = state::scope(&project.broil_root, origin, target)?;
        state::deletion::marker(&project.broil_root, &scope)?
    };
    if let Some(marker) = &marker {
        let lifecycle = matches!(verb, "create" | "reset" | "node join" | "node join-agents")
            || verb == "plan" && observe && action != "recreate";
        if lifecycle && !recreating {
            return Err(Refusal {
                failure: state::Failure::Busy,
                boundary: Some("deletion"),
                detail: Some(state::deletion::busy_detail(marker, target)),
            });
        }
    }
    let read = matches!(verb, "operation list" | "operation show")
        || verb == "plan" && (!observe || action == "recreate");
    if marker.is_none() && !read && !recreating {
        let scope = state::scope(&project.broil_root, origin, target)?;
        state::history::unfinished(&project.broil_root, &scope, target)?;
    }
    if verb == "provision"
        || recreating
        || verb == "reset"
        || verb == "plan" && matches!(action, "recreate" | "reset")
    {
        let policy = super::Policy {
            environment: origin.into(),
            cwd: inputs.cwd.to_path_buf(),
            environment_snapshot: inputs.env_snapshot.to_vec(),
            credentials: inputs.credentials,
            non_interactive: invocation.options.contains_key("--non-interactive"),
            deadline: tokio::time::Instant::now()
                + std::time::Duration::from_secs(selected.operation_timeout.seconds),
            cancellation: broil_remote::scheduler::CancellationToken::default(),
        };
        return lifecycle(project, &invocation, policy, target, table);
    }
    if let Some(member) = invocation
        .operands
        .get(1)
        .filter(|_| verb.starts_with("node "))
    {
        state::require(
            selected
                .declaration
                .members
                .iter()
                .any(|m| m.name == *member),
            state::Failure::Configuration,
        )?;
    }
    {
        let scope = state::scope(&project.broil_root, origin, target)?;
        if let Some(operation) = invocation
            .operands
            .get(1)
            .filter(|_| verb == "operation show")
        {
            let recorded = project
                .broil_root
                .join("state/infrastructure/targets")
                .join(scope["hash"].as_str().ok_or(state::Failure::Integrity)?)
                .join("operations")
                .join(operation);
            if state::operation_id(operation) && std::fs::symlink_metadata(&recorded).is_err() {
                let n =
                    state::history::pruned_operations(&project.broil_root, &scope)?.unwrap_or(0);
                return Err(Refusal {
                    failure: state::Failure::Configuration,
                    boundary: Some("operation"),
                    detail: Some(format!(
                        "{operation} is not recorded for target {target}; history cleanups removed {n} operation records"
                    )),
                });
            }
        }
    }
    let access_command = state::access::supported(verb);
    if !access_command
        && !matches!(
            verb,
            "operation list"
                | "operation show"
                | "node join"
                | "node join-agents"
                | "plan"
                | "create"
        )
    {
        return Err(Refusal {
            failure: state::Failure::Capability,
            boundary: Some("not implemented in this version"),
            detail: None,
        });
    }
    let scope = state::scope(&project.broil_root, origin, target)?;
    let operation = invocation.operands.get(1).map(String::as_str);
    if let (Some(id), true) = (operation, verb == "operation show" && marker.is_some()) {
        return Err(Refusal {
            failure: state::Failure::Configuration,
            boundary: Some("operation"),
            detail: Some(format!(
                "{id} is not recorded for target {target}; history cleanups removed 0 operation records"
            )),
        });
    }
    if verb == "operation list"
        && (marker.is_some() || state::deletion::uncreated(&project.broil_root, &scope)?)
    {
        let mut value = state::listed_report(&scope, &[], &[])?;
        state::history::attach_store(&project.broil_root, &scope, &mut value);
        return Ok(Output {
            payload: state::render(&value, table)?,
            status: 0,
        });
    }
    if matches!(verb, "operation list" | "operation show") {
        let mut store = state::Store::new(
            project.broil_root.clone(),
            scope.clone(),
            30_000,
            Arc::new(AtomicBool::new(false)),
        )?;
        let read = match operation {
            Some(_) => store.read_operations(operation).map(|s| (s, Vec::new())),
            None => store.read_listed(),
        };
        let (snapshots, unlisted) = match read {
            Ok(read) => read,
            Err(failure) => {
                let mut value =
                    failure.report(&scope, if operation.is_some() { "show" } else { "list" })?;
                state::history::attach_store(&project.broil_root, &scope, &mut value);
                return Ok(Output {
                    payload: state::render(&value, table)?,
                    status: 1,
                });
            }
        };
        let mut value = if operation.is_some() {
            state::recorded_report(&scope, "show", &snapshots)?
        } else {
            state::listed_report(&scope, &snapshots, &unlisted)?
        };
        state::history::attach_store(&project.broil_root, &scope, &mut value);
        return Ok(Output {
            payload: state::render(&value, table)?,
            status: 0,
        });
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| state::Failure::Bound)?;
    let cancelled = broil_remote::scheduler::CancellationToken::default();
    let policy = super::Policy {
        environment: origin.into(),
        cwd: inputs.cwd.to_path_buf(),
        environment_snapshot: inputs.env_snapshot.to_vec(),
        credentials: inputs.credentials,
        non_interactive: invocation.options.contains_key("--non-interactive"),
        deadline: tokio::time::Instant::now()
            + std::time::Duration::from_secs(selected.operation_timeout.seconds),
        cancellation: cancelled.clone(),
    };
    let convergence = matches!(verb, "plan" | "create");
    let prepared = if convergence {
        Some(state::converge::Prepared::new(
            project, &policy, target, action,
        )?)
    } else {
        None
    };
    let access_prepared = if access_command {
        Some(state::access::Prepared::new(
            project,
            &policy,
            target,
            verb,
            None,
            invocation.options.get("--output").map(String::as_str),
        )?)
    } else {
        None
    };
    let plan = if verb == "plan" {
        Some(prepared.as_ref().ok_or(state::Failure::Integrity)?.plan(
            action,
            invocation.options.get("--member").map(String::as_str),
        )?)
    } else {
        None
    };
    if verb == "plan" && !invocation.options.contains_key("--observe") {
        return Ok(Output {
            payload: state::render(plan.as_ref().ok_or(state::Failure::Integrity)?, table)?,
            status: 0,
        });
    }
    let _target = if matches!(verb, "create" | "node join" | "node join-agents") {
        let command = match (verb, operation) {
            ("node join", Some(member)) => format!("k3s node join {target} {member}"),
            _ => format!("k3s {verb} {target}"),
        };
        Some(
            state::provision::hold_target(&project.broil_root, &scope, verb == "create", &command)
                .map_err(|refused| Refusal {
                    failure: refused.failure,
                    boundary: refused.boundary,
                    detail: refused.detail,
                })?,
        )
    } else {
        None
    };
    if matches!(verb, "node join" | "node join-agents") {
        let members = &selected.declaration.members;
        let width = usize::from(selected.agent_wave_size).max(1);
        state::history::workflow_room(&project.broil_root, &scope, verb, |owner, waves| {
            if verb == "node join-agents" {
                return state::wave_plan(owner, waves, width);
            }
            let member = members
                .iter()
                .find(|m| Some(m.name.as_str()) == operation)
                .ok_or(state::Failure::Configuration)?;
            let source = state::join_source(owner, &member.machine)?;
            let action = if member.role == broil_core::k3s::Role::Agent {
                "join-agent"
            } else {
                "join-server"
            };
            Ok(serde_json::json!({"waves": [[{"action": action,
                "hosts": [source, member.machine]}]]}))
        })?;
    }
    if let Some(prepared) = prepared.as_ref().filter(|_| verb != "plan") {
        if let Some(detail) = runtime.block_on(prepared.declaration(verb))? {
            return Err(Refusal {
                failure: state::Failure::Configuration,
                boundary: Some("declaration"),
                detail: Some(detail),
            });
        }
    }
    let stop = broil_remote::scheduler::CancellationToken::default();
    let result = runtime.block_on(async {
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|_| state::Failure::Bound)?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|_| state::Failure::Bound)?;
        let work = async {
            if let Some(prepared) = access_prepared {
                return prepared.run(None, stop.clone()).await;
            }
            if let Some(prepared) = prepared {
                return prepared.run(action, plan, stop.clone()).await;
            }
            if verb == "node join" {
                let member = operation.ok_or(state::Failure::Configuration)?;
                let selected_member = selected
                    .declaration
                    .members
                    .iter()
                    .find(|m| m.name == member)
                    .ok_or(state::Failure::Configuration)?;
                let source = selected
                    .declaration
                    .members
                    .first()
                    .ok_or(state::Failure::Configuration)?;
                let snapshot = if selected_member.role == broil_core::k3s::Role::Agent {
                    state::join_agent(
                        project,
                        policy,
                        target,
                        &selected_member.machine,
                        &source.machine,
                    )
                    .await?
                } else {
                    state::join_server(
                        project,
                        policy,
                        target,
                        &selected_member.machine,
                        &source.machine,
                    )
                    .await?
                };
                return Ok((state::recorded_report(&scope, "show", &[snapshot])?, true));
            }
            if verb == "node join-agents" {
                let source = selected
                    .declaration
                    .members
                    .first()
                    .ok_or(state::Failure::Configuration)?;
                let agents: Vec<_> = selected
                    .declaration
                    .members
                    .iter()
                    .filter(|member| member.role == broil_core::k3s::Role::Agent)
                    .map(|member| member.machine.clone())
                    .collect();
                let snapshot = state::join_agents(
                    project,
                    policy,
                    target,
                    &source.machine,
                    &agents,
                    selected.agent_wave_size,
                )
                .await?;
                return Ok((state::recorded_report(&scope, "show", &[snapshot])?, true));
            }
            Err(state::Failure::Capability.into())
        };
        tokio::pin!(work);
        loop {
            tokio::select! {
                result=&mut work=>break result,
                _=interrupt.recv()=>{},
                _=terminate.recv()=>{},
            }
            if signal(verb, None, &stop, &cancelled) {
                eprintln!("broil: k3s {verb}: stopping after the work in progress. Interrupt again to cancel it");
            }
        }
    });
    runtime.shutdown_background();
    let (mut value, complete) = match result {
        Ok(value) => value,
        Err(failure)
            if access_command
                && failure.failure == state::Failure::Busy
                && failure.detail == Some("writer") =>
        {
            let machine = &selected
                .declaration
                .members
                .first()
                .ok_or(state::Failure::Configuration)?
                .machine;
            return Err(Refusal {
                failure: state::Failure::Busy,
                boundary: Some("writer"),
                detail: Some(crate::k3s::shared::busy_writer_for(
                    verb, target, None, machine,
                )),
            });
        }
        Err(failure) if convergence || access_command => {
            return Err(failure.into());
        }
        Err(failure) => (failure.report(&scope, "join")?, false),
    };
    state::history::attach_store(&project.broil_root, &scope, &mut value);
    Ok(Output {
        payload: if verb == "create" {
            state::render_within(&value, table, state::CONVERGENCE_BOUND)?
        } else {
            state::render(&value, table)?
        },
        status: if complete { 0 } else { 1 },
    })
}

fn lifecycle(
    project: &LoadedProject,
    invocation: &Invocation,
    policy: super::Policy,
    target: &str,
    table: bool,
) -> std::result::Result<Output, Refusal> {
    let verb = invocation.verb.name();
    let action = invocation.options.get("--action").map(String::as_str);
    let observe = invocation.options.contains_key("--observe");
    let approve = invocation.options.get("--approve").cloned();
    let cancellation = policy.cancellation.clone();
    let _target = if verb == "reset" {
        let scope = state::scope(&project.broil_root, &policy.environment, target)?;
        Some(
            state::provision::hold_target(
                &project.broil_root,
                &scope,
                false,
                &format!("k3s plan {target} --action reset --observe"),
            )
            .map_err(|refused| Refusal {
                failure: refused.failure,
                boundary: refused.boundary,
                detail: refused.detail,
            })?,
        )
    } else {
        None
    };
    let stop = broil_remote::scheduler::CancellationToken::default();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| state::Failure::Bound)?;
    let result = runtime.block_on(async {
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
                .map_err(|_| state::Failure::Bound)?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .map_err(|_| state::Failure::Bound)?;
        let work = async {
            let approve = || approve.clone().ok_or(state::Failure::Configuration);
            match (verb, action) {
                ("provision", _) => state::provision::run(project, policy, target)
                    .await
                    .map(|(report, complete)| (report, complete, false)),
                ("create", _) => {
                    state::recreate::run(project, policy, target, &approve()?, stop.clone())
                        .await
                        .map(|(report, complete)| (report, complete, false))
                }
                ("reset", _) => state::reset::reset(project, policy, target, &approve()?)
                    .await
                    .map(|(report, complete)| (report, complete, true)),
                (_, Some("recreate")) => state::recreate::plan(project, policy, target, observe)
                    .await
                    .map(|plan| (plan, true, false)),
                _ => state::reset::plan(project, policy, target, observe)
                    .await
                    .map(|plan| (plan, true, false)),
            }
        };
        tokio::pin!(work);
        loop {
            tokio::select! {
                result = &mut work => break result,
                _ = interrupt.recv() => {},
                _ = terminate.recv() => {},
            }
            if signal(verb, None, &stop, &cancellation) {
                eprintln!("broil: k3s {verb}: stopping after the work in progress. Interrupt again to cancel it");
            }
        }
    });
    runtime.shutdown_background();
    let (mut value, complete, view) = result.map_err(|refused| Refusal {
        failure: refused.failure,
        boundary: refused.boundary,
        detail: refused.detail,
    })?;
    if verb == "create" {
        let scope = value["scope"].clone();
        state::history::attach_store(&project.broil_root, &scope, &mut value);
    }
    let payload = if view {
        let format = if table {
            super::report::Format::Table
        } else {
            super::report::Format::Json
        };
        super::report::encode(&value, format).map_err(|refusal| Refusal {
            failure: state::Failure::Bound,
            boundary: Some(refusal.boundary),
            detail: Some(refusal.detail),
        })?
    } else if verb == "create" {
        state::render_within(&value, table, state::CONVERGENCE_BOUND)?
    } else {
        state::render(&value, table)?
    };
    Ok(Output {
        payload,
        status: if complete { 0 } else { 1 },
    })
}

fn origin_only(verb: &str, action: &str, observe: bool) -> bool {
    matches!(
        verb,
        "provision" | "create" | "reset" | "node join" | "node join-agents"
    ) || verb == "plan"
        && observe
        && matches!(
            action,
            "create" | "recreate" | "reset" | "node-join" | "node-join-agents"
        )
}

fn recovery(uncreated: bool) -> Value {
    json!({"choice":if uncreated {"create"} else {"none"},"operation":null,"subject":null})
}

fn signal(
    verb: &str,
    _consumer: Option<&str>,
    stop: &broil_remote::scheduler::CancellationToken,
    active: &broil_remote::scheduler::CancellationToken,
) -> bool {
    if verb == "create" {
        state::converge::interrupt(stop, active)
    } else {
        active.cancel();
        false
    }
}

