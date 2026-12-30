// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::provenance::recipe_identity;
use super::session::fresh;
use super::store::WaveRecord;
use super::{Failure, Result, Snapshot, Store, canonical, hash, require, schema, server};
use crate::k3s::protocol;
use serde_json::{Value, json};
use std::{
    sync::{Arc, atomic::AtomicBool},
    time::Duration,
};

pub(super) async fn join_agents(
    project: &broil_config::LoadedProject,
    policy: super::super::Policy,
    target: &str,
    source: &str,
    destinations: &[String],
    width: u8,
) -> super::ExecutionResult<Snapshot> {
    require(
        !destinations.is_empty() && (1..=16).contains(&width),
        Failure::Configuration,
    )?;
    require(!policy.cancellation.is_cancelled(), Failure::Cancelled)?;
    let scope = super::scope(&project.broil_root, &policy.environment, target)?;
    let remaining = policy
        .deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_millis()
        .min(30_000) as u64;
    require(remaining > 0, Failure::Timeout)?;
    let mut store = Store::new(
        project.broil_root.clone(),
        scope,
        remaining,
        Arc::new(AtomicBool::new(false)),
    )?;
    let (previous, records) = store.agent_context()?;
    let owner = &previous.first().ok_or(Failure::Ownership)?.owner;
    let all: Vec<_> = owner["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .filter(|member| member["role"] == "agent")
        .collect();
    require(
        all.len() == destinations.len()
            && all
                .iter()
                .zip(destinations)
                .all(|(member, machine)| member["machine"] == *machine),
        Failure::Ownership,
    )?;
    let _ = source;
    super::join_source(owner, "")?;
    let (agents, start) = wave_start(owner, &records)?;
    let destinations: Vec<String> = agents
        .iter()
        .filter_map(|member| member["machine"].as_str().map(str::to_owned))
        .collect();
    store.release(
        policy
            .deadline
            .min(tokio::time::Instant::now() + Duration::from_secs(5)),
    )?;
    let batch = fresh()?;
    let mut last = None;
    for machine in &destinations[start..] {
        let credentials = policy
            .credentials
            .try_duplicate()
            .map_err(|_| Failure::Credential)?;
        let next_policy = super::super::Policy {
            environment: policy.environment.clone(),
            cwd: policy.cwd.clone(),
            environment_snapshot: policy.environment_snapshot.clone(),
            credentials,
            non_interactive: policy.non_interactive,
            deadline: policy.deadline,
            cancellation: policy.cancellation.clone(),
        };
        let snapshot = agent_join(
            project,
            next_policy,
            target,
            machine,
            Some((&batch, usize::from(width))),
        )
        .await?;
        last = Some(snapshot);
    }
    last.ok_or(Failure::Configuration.into())
}

pub(super) fn wave_start<'o>(
    owner: &'o Value,
    records: &[WaveRecord],
) -> Result<(Vec<&'o Value>, usize)> {
    let survivors = super::survivors(owner)?;
    let agents: Vec<&Value> = owner["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .filter(|member| member["role"] == "agent")
        .filter(|member| survivors.iter().any(|s| s == *member))
        .collect();
    require(!agents.is_empty(), Failure::Configuration)?;
    let pending = agents
        .iter()
        .position(|member| member["node_uid"].is_null());
    let start = if let Some(record) = records.last().filter(|record| record.gate.is_none()) {
        let selected = record.boundary["selected"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        let name = selected
            .iter()
            .find(|name| {
                agents
                    .iter()
                    .any(|member| member["member"] == **name && member["node_uid"].is_null())
            })
            .or_else(|| selected.last())
            .ok_or(Failure::Integrity)?;
        agents
            .iter()
            .position(|member| member["member"] == *name)
            .ok_or(Failure::Ownership)?
    } else if let Some(index) = pending {
        index
    } else {
        agents.len() - 1
    };
    Ok((agents, start))
}

pub(in crate::k3s) fn wave_plan(
    owner: &Value,
    records: &[WaveRecord],
    width: usize,
) -> Result<Value> {
    let source = super::join_source(owner, "")?;
    let (agents, start) = wave_start(owner, records)?;
    let waves: Vec<Vec<Value>> = agents[start..]
        .chunks(width.max(1))
        .map(|wave| {
            wave.iter()
                .map(|m| json!({"action":"join-agent","hosts":[source, m["machine"]]}))
                .collect()
        })
        .collect();
    Ok(json!({"waves": waves}))
}

pub(super) fn join_selection(members: &[Value], destination: &str) -> Result<bool> {
    let servers: Vec<_> = members.iter().filter(|m| m["role"] == "server").collect();
    let agents: Vec<_> = members.iter().filter(|m| m["role"] == "agent").collect();
    require(
        matches!(servers.len(), 1 | 3)
            && servers.iter().all(|m| m["node_uid"].is_string())
            && !agents.is_empty(),
        Failure::Configuration,
    )?;
    let selected = agents
        .iter()
        .position(|m| m["machine"] == destination)
        .ok_or(Failure::Configuration)?;
    let pending = agents
        .iter()
        .position(|m| m["node_uid"].is_null())
        .unwrap_or(agents.len());
    require(
        agents[..pending].iter().all(|m| m["node_uid"].is_string())
            && agents[pending..].iter().all(|m| m["node_uid"].is_null())
            && (selected < pending || selected == pending && pending < agents.len()),
        Failure::Configuration,
    )?;
    Ok(selected < pending)
}

pub(super) fn unit_text(owner: &str) -> Result<String> {
    Ok(crate::k3s::host::guard::unit(
        broil_core::k3s::Role::Agent,
        owner,
    ))
}


use super::controller::Context;
use super::join::{
    Observer, class_name, completed, host_records, installation, installation_event,
    installed_recipe, membership_round, owned_members, owner_with_uid, published_records,
    readiness_of, reconstructed, recorded_identity, server_recipes,
};
use super::session::{Local, Opening, Recorder};
use crate::k3s::host::procedures::{membership as host_membership, server as host_server, tokens};
use broil_core::k3s::Role;

#[allow(clippy::too_many_arguments)]
fn declared_agent_recipe(
    context: &Context<'_>,
    owner: &Value,
    creation: &Value,
    members: &[Value],
    selected: &Value,
    installed: &[Value],
    wave: &Value,
    operation: &str,
    attempt: &str,
) -> Result<Value> {
    let owner_id = owner["owner"].as_str().ok_or(Failure::Integrity)?;
    let declared = context
        .selected
        .declaration
        .members
        .iter()
        .find(|m| m.machine == selected["machine"])
        .ok_or(Failure::Configuration)?;
    let origin = crate::k3s::origin(&context.selected.declaration.registration_endpoint);
    let node_ip = declared.node_ip.to_string();
    let labels: Vec<(&str, &str)> = declared
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let taints: Vec<(&str, &str, &str)> = declared
        .taints
        .iter()
        .map(|t| (t.key.as_str(), t.value.as_str(), server::effect(t.effect)))
        .collect();
    let bytes = crate::k3s::host::layout::agent_config(&crate::k3s::host::layout::AgentConfig {
        owner: owner_id,
        server: &origin,
        name: &declared.name,
        node_ip: &node_ip,
        labels: &labels,
        taints: &taints,
    });
    let config: Value = serde_json::from_slice(&bytes).map_err(|_| Failure::Integrity)?;
    let list = crate::k3s::host::guard::checksum_list(Role::Agent, owner_id, &bytes);
    let unit = unit_text(owner_id)?;
    let recipe = json!({"schema":4,"scope":context.scope,"owner":owner_id,
        "operation":operation,"attempt":attempt,"source":members[0],"member":selected,
        "members":members,"cluster":owner["cluster"],"installed":installed,"wave":wave,
        "version":creation["version"],"executable":creation["executable"],
        "archive":creation["archive"],
        "guard_sha256":crate::k3s::host::guard::guard_sha256(&list),
        "unit_sha256":protocol::digest(unit.as_bytes()),
        "config":config,"api_endpoint":creation["api_endpoint"]});
    schema::validate(&canonical(&recipe)?, "AgentJoinRecipe", 65_536)?;
    Ok(recipe)
}

#[allow(clippy::too_many_arguments)]
fn agent_wave(
    context: &Context<'_>,
    history: &[Snapshot],
    waves: &[WaveRecord],
    owner: &Value,
    members: &[Value],
    selected: &Value,
    repeat: bool,
    batch: (&str, usize, bool),
) -> Result<(Value, bool, bool)> {
    let name = &selected["member"];
    let matching: Vec<_> = waves
        .iter()
        .filter(|r| {
            r.boundary["selected"]
                .as_array()
                .is_some_and(|s| s.contains(name))
        })
        .collect();
    require(matching.len() <= 1, Failure::Ownership)?;
    if let Some(record) = matching.first() {
        let original = record.boundary["members"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        let unpublished = |m: &Value| {
            let mut m = m.clone();
            m["node_uid"] = Value::Null;
            m
        };
        require(
            record.boundary["owner"] == owner["owner"]
                && record.boundary["cluster"] == owner["cluster"]
                && original.len() == members.len()
                && original
                    .iter()
                    .zip(members)
                    .all(|(a, b)| unpublished(a) == unpublished(b)),
            Failure::Ownership,
        )?;
        return Ok((record.boundary.clone(), false, record.gate.is_some()));
    }
    let (batch_id, width, single) = batch;
    require(
        !repeat && waves.last().is_none_or(|r| r.gate.is_some()),
        Failure::Readiness,
    )?;
    let pending = members
        .iter()
        .position(|m| m["node_uid"].is_null())
        .ok_or(Failure::Configuration)?;
    require(
        members[pending]["machine"] == selected["machine"],
        Failure::Configuration,
    )?;
    let mut installed = Vec::new();
    for member in &members[..pending] {
        let (recipe, _) = installed_recipe(history, member)?;
        installed.push(json!({"member":member,"recipe_identity_sha256":recipe_identity(&recipe)?}));
    }
    let chosen: Vec<Value> = members[pending..]
        .iter()
        .take(width.min(usize::from(context.selected.agent_wave_size)))
        .take_while(|m| m["role"] == "agent" && m["node_uid"].is_null())
        .map(|m| m["member"].clone())
        .collect();
    let previous_gate = match waves.last() {
        Some(record) => {
            let gate = record.gate.as_ref().ok_or(Failure::Readiness)?;
            json!({"id":record.boundary["id"],"gate_sha256":hash("broil-k3s-agent-wave-gate-v1",gate)?})
        }
        None => Value::Null,
    };
    let boundary = json!({"schema":1,"kind":"agent-wave-boundary","scope":context.scope,
        "owner":owner["owner"],"id":if single { batch_id.to_owned() } else { fresh()? },
        "batch_id":batch_id,"ordinal":waves.len() + 1,"previous_gate":previous_gate,
        "cluster":owner["cluster"],"members":members,"installed":installed,"selected":chosen,
        "agent_wave_size":context.selected.agent_wave_size});
    schema::validate(&canonical(&boundary)?, "AgentWaveBoundary", 65_536)?;
    Ok((boundary, true, false))
}

fn check_view(
    context: &Context<'_>,
    owner: &Value,
    members: &[Value],
    view: &Value,
    selected: &Value,
    started: bool,
) -> Result<()> {
    require(
        view["cluster"] == owner["cluster"]
            && view["observer"] == members[0]
            && view["foreign"].as_array().is_some_and(Vec::is_empty)
            && view["members"]
                .as_array()
                .is_some_and(|e| e.len() == members.len()),
        Failure::Ownership,
    )?;
    for (index, member) in members.iter().enumerate() {
        let entry = &view["members"][index];
        require(entry["member"] == *member, Failure::Integrity)?;
        let is_selected = member["machine"] == selected["machine"];
        if member["node_uid"].is_string() || is_selected && started {
            require(entry["present"] == true, Failure::Readiness)?;
            if member["node_uid"].is_string() {
                require(entry["uid"] == member["node_uid"], Failure::Ownership)?;
            }
            require(
                entry["roles"] == json!([member["role"]]),
                Failure::Ownership,
            )?;
            let (labels, taints) = super::network::declared(context, member)?;
            require(entry["labels"] == labels, Failure::Ownership)?;
            match super::network::taint_difference(&entry["taints"], &taints) {
                super::network::TaintDifference::None => {}
                super::network::TaintDifference::Condition => return Err(Failure::Readiness),
                super::network::TaintDifference::Other => return Err(Failure::Ownership),
            }
            require(entry["ready"] == true, Failure::Readiness)?;
        } else {
            require(entry["present"] == false, Failure::Ownership)?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn source_view(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    owner: &Value,
    history: &[Snapshot],
    members: &[Value],
    selected: &Value,
    started: bool,
) -> Result<(Value, Value)> {
    let first = &members[0];
    let records = published_records(context, owner, history, first)?;
    let version = context.selected.declaration.version.clone();
    let index = members
        .iter()
        .position(|m| m["machine"] == selected["machine"])
        .ok_or(Failure::Integrity)?;
    let required: Vec<(usize, Value)> = members
        .iter()
        .enumerate()
        .filter(|(i, m)| m["node_uid"].is_string() || started && *i == index)
        .map(|(i, m)| Ok((i, super::network::declared(context, m)?.1)))
        .collect::<Result<_>>()?;
    let (step, view) = op
        .procedure(context, first, "observe-agent-membership", async |host| {
            loop {
                let view = host_membership::observe_agent_membership(
                    host, &records, first, members, &version,
                )
                .await?;
                let waiting = required.iter().any(|(i, declared)| {
                    let entry = &view["members"][*i];
                    entry["present"] != true
                        || entry["ready"] != true
                        || super::network::taint_difference(&entry["taints"], declared)
                            == super::network::TaintDifference::Condition
                });
                let next = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
                if !waiting || next >= host.deadline() {
                    return Ok(view);
                }
                tokio::time::sleep_until(next).await;
            }
        })
        .await?;
    op.observe(&step, first, json!({"type":"agent-membership","view":view}))
        .await?;
    let sequence = super::join::last_sequence(op)?;
    check_view(context, owner, members, &view, selected, started)?;
    Ok((view, sequence))
}

struct AgentSelection {
    owner: Value,
    history: Vec<Snapshot>,
    members: Vec<Value>,
    index: usize,
    repeat: bool,
    boundary: Value,
    gate_needed: bool,
}

pub(super) async fn agent_join(
    project: &broil_config::LoadedProject,
    policy: super::super::Policy,
    target: &str,
    destination: &str,
    batch: Option<(&str, usize)>,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let mut local = Local::open(&context)?;
    let result = async {
        context.check()?;
        let (history, waves) = local.work(|store| store.agent_context()).await?;
        let owner = Recorder::owner(&mut local)
            .await?
            .ok_or(Failure::Readiness)?;
        let members = owned_members(&context, &owner)?;
        let repeat = join_selection(&members, destination)?;
        let index = members
            .iter()
            .position(|m| m["machine"] == destination)
            .ok_or(Failure::Configuration)?;
        let single = fresh()?;
        let (batch_id, width, single) = match batch {
            Some((id, width)) => (id.to_owned(), width, false),
            None => (single, 1, true),
        };
        let (boundary, new, gated) = agent_wave(
            &context,
            &history,
            &waves,
            &owner,
            &members,
            &members[index],
            repeat,
            (&batch_id, width, single),
        )?;
        let selected = boundary["selected"].as_array().ok_or(Failure::Integrity)?;
        let position = selected
            .iter()
            .position(|n| *n == members[index]["member"])
            .ok_or(Failure::Ownership)?;
        for name in &selected[..position] {
            require(
                members
                    .iter()
                    .any(|m| m["member"] == *name && m["node_uid"].is_string()),
                Failure::Readiness,
            )?;
        }
        if new {
            let record = boundary.clone();
            local.work(move |store| store.wave_boundary(record)).await?;
        }
        let name = members[index]["member"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let selection = AgentSelection {
            owner: owner.clone(),
            history,
            members: members.clone(),
            index,
            repeat,
            gate_needed: !gated && position + 1 == selected.len(),
            boundary,
        };
        let opening = Opening {
            action: "join-agent",
            members: json!(members),
            cluster: owner["cluster"].clone(),
            resources: json!([]),
            rerun: if single {
                format!("k3s node join {target} {name}")
            } else {
                format!("k3s node join-agents {target}")
            },
        };
        let mut op = Recorder::begin(&context, &mut local, &owner, opening).await?;
        let run = Box::pin(agent_steps(&context, &mut op, &selection, position)).await;
        op.end(&run).await?;
        let refs = run?;
        let snapshot = local.snapshot()?.clone();
        if let Some((view, servers)) = refs {
            let operation = snapshot.request["operation"]
                .as_str()
                .ok_or(Failure::Integrity)?;
            let mut operations = Vec::new();
            for name in &selection.boundary["selected"]
                .as_array()
                .ok_or(Failure::Integrity)?[..position]
            {
                operations.push(json!(wave_joiner(
                    &selection.history,
                    &selection.boundary,
                    name
                )?));
            }
            operations.push(json!(if repeat {
                wave_joiner(&selection.history, &selection.boundary, &json!(name))?
            } else {
                operation.to_owned()
            }));
            let gate = json!({"schema":1,"kind":"agent-wave-gate","scope":context.scope,
                "owner":owner["owner"],"id":selection.boundary["id"],
                "boundary_sha256":hash("broil-k3s-agent-wave-boundary-v1", &selection.boundary)?,
                "operations":operations,"observer_operation":operation,
                "agent_view_ref":{"operation":operation,"sequence":view},
                "server_membership_refs":servers.into_iter().map(|sequence|
                    json!({"operation":operation,"sequence":sequence})).collect::<Vec<_>>()});
            schema::validate(&canonical(&gate)?, "AgentWaveGate", 65_536)?;
            local.work(move |store| store.wave_gate(gate)).await?;
        }
        Ok(snapshot)
    }
    .await;
    local.complete(result, &context.clock).await
}

fn wave_joiner(history: &[Snapshot], boundary: &Value, name: &Value) -> Result<String> {
    let boundary_sha256 = hash("broil-k3s-agent-wave-boundary-v1", boundary)?;
    history
        .iter()
        .filter(|s| s.request["action"] == "join-agent" && completed(s))
        .filter(|s| {
            s.observations.iter().any(|o| {
                let recipe = &o["event"]["recipe"];
                o["event"]["type"] == "agent-join-recipe"
                    && recipe["wave"]["id"] == boundary["id"]
                    && recipe["wave"]["boundary_sha256"] == boundary_sha256
                    && recipe["member"]["member"] == *name
                    && recipe["member"]["node_uid"].is_null()
            })
        })
        .max_by_key(|s| s.request["sequence"].as_u64())
        .and_then(|s| s.request["operation"].as_str().map(str::to_owned))
        .ok_or(Failure::Ownership)
}

async fn agent_steps(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    selection: &AgentSelection,
    position: usize,
) -> Result<Option<(Value, Vec<Value>)>> {
    use host_server::Class;
    let AgentSelection {
        owner,
        history,
        members,
        index,
        repeat,
        boundary,
        gate_needed,
    } = selection;
    let (index, repeat) = (*index, *repeat);
    let operation = op.operation().to_owned();
    let attempt = op.local.snapshot()?.attempts[0]["attempt"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let selected = members[index].clone();
    let servers: Vec<Value> = members
        .iter()
        .filter(|m| m["role"] == "server")
        .cloned()
        .collect();
    let (events, _) = server_recipes(history, &servers, members, &operation, &attempt)?;
    let mut installed = Vec::new();
    for member in members[..index].iter() {
        let (recipe, _) = installed_recipe(history, member)?;
        installed.push(json!({"member":member,"recipe_identity_sha256":recipe_identity(&recipe)?}));
    }
    let wave = json!({"id":boundary["id"],"index":position,
        "boundary_sha256":hash("broil-k3s-agent-wave-boundary-v1", boundary)?});
    let (creation, _) = installed_recipe(history, &servers[0])?;
    let declared = declared_agent_recipe(
        context, owner, &creation, members, &selected, &installed, &wave, &operation, &attempt,
    )?;
    let recipe = if repeat {
        let (original, kind) = installed_recipe(history, &selected)?;
        require(kind == "agent", Failure::Ownership)?;
        let mut recipe = reconstructed(
            &original, &selected, members, &installed, &operation, &attempt,
        )?;
        recipe["wave"] = wave.clone();
        recipe
    } else {
        declared.clone()
    };
    require(
        recipe_identity(&recipe)? == recipe_identity(&declared)?,
        Failure::Ownership,
    )?;
    for event in events {
        op.event(event).await?;
    }
    op.event(json!({"type":"agent-join-recipe","recipe":recipe}))
        .await?;
    for member in &servers {
        let records = published_records(context, owner, history, member)?;
        let expected = installation(&installed_recipe(history, member)?.0, Role::Server)?;
        let (step, found) = op
            .procedure(context, member, "inspect-owned-server", async |host| {
                host_server::inspect_installation(host, &records, &expected).await
            })
            .await?;
        op.observe(
            &step,
            member,
            installation_event(
                member,
                class_name(found.class),
                "published",
                readiness_of(None),
                None,
            ),
        )
        .await?;
        require(found.class == Class::Owned, Failure::Ownership)?;
    }
    let target = installation(&recipe, Role::Agent)?;
    let unpublished = {
        let mut m = selected.clone();
        m["node_uid"] = Value::Null;
        m
    };
    let records = host_records(context, owner, &unpublished, None);
    let (step, found) = op
        .procedure(context, &selected, "inspect-agent", async |host| {
            host_server::inspect_installation(host, &records, &target).await
        })
        .await?;
    op.observe(
        &step,
        &selected,
        installation_event(
            &selected,
            class_name(found.class),
            if repeat { "published" } else { "unpublished" },
            readiness_of(None),
            None,
        ),
    )
    .await?;
    let mut class = found.class;
    require(
        class != Class::Foreign && (!repeat || class == Class::Owned),
        Failure::Ownership,
    )?;
    let observers: Vec<Observer> = servers
        .iter()
        .map(|m| {
            Ok(Observer {
                member: m.clone(),
                records: published_records(context, owner, history, m)?,
                access: host_membership::Access::Managed,
            })
        })
        .collect::<Result<_>>()?;
    let started = |class: Class| matches!(class, Class::Started | Class::Owned);
    source_view(
        context,
        op,
        owner,
        history,
        members,
        &selected,
        started(class),
    )
    .await?;
    membership_round(context, op, owner, &observers, &servers).await?;
    let first = &members[0];
    if matches!(class, Class::Absent | Class::Activating) {
        let first_records = published_records(context, owner, history, first)?;
        let (_, token) = op
            .procedure(context, first, "read-agent-join", async |host| {
                tokens::read_agent_join(host, &first_records).await
            })
            .await?;
        let mut token = Some(token);
        op.procedure(context, &selected, "supply-agent-join", async |host| {
            let token = token.take().ok_or_else(|| {
                crate::k3s::host::status::HostFailure::interrupted(
                    crate::k3s::host::status::FailureClass::Credential,
                )
            })?;
            tokens::supply_agent_join(host, &records, token).await
        })
        .await?;
        op.procedure(context, &selected, "activate-agent", async |host| {
            host_server::activate(host, &records, &target).await
        })
        .await?;
        class = Class::Activated;
    }
    if class == Class::Activated {
        source_view(context, op, owner, history, members, &selected, false).await?;
        op.procedure(context, &selected, "start-agent", async |host| {
            let budget = host
                .deadline()
                .saturating_duration_since(tokio::time::Instant::now());
            host_server::start(host, &records, &target, budget).await
        })
        .await?;
    }
    let (view, _) = source_view(context, op, owner, history, members, &selected, true).await?;
    let uid = view["members"][index]["uid"].clone();
    require(uid.is_string(), Failure::Readiness)?;
    let (step, data) = op
        .procedure(context, &selected, "observe-agent", async |host| {
            host_membership::observe_agent(host, &records).await
        })
        .await?;
    let identity = json!({"cluster":owner["cluster"],"node_uid":uid,"data":data});
    op.observe(
        &step,
        &selected,
        installation_event(
            &selected,
            class_name(class),
            if repeat { "published" } else { "unpublished" },
            readiness_of(None),
            Some(&identity),
        ),
    )
    .await?;
    if repeat {
        require(
            recorded_identity(history, &selected).as_ref() == Some(&identity),
            Failure::Ownership,
        )?;
    }
    let (last, _) = source_view(context, op, owner, history, members, &selected, true).await?;
    require(last == view, Failure::Readiness)?;
    let mut published_member = selected.clone();
    published_member["node_uid"] = uid.clone();
    if !repeat {
        let published = host_records(context, owner, &published_member, Some(&identity));
        let node = selected["member"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let (step, _) = op
            .procedure(context, &selected, "publish-agent", async |host| {
                host_server::publish_identity(host, &records, &published, None, &node).await
            })
            .await?;
        op.observe(
            &step,
            &published_member,
            installation_event(
                &published_member,
                "owned",
                "published",
                readiness_of(None),
                Some(&identity),
            ),
        )
        .await?;
        let next = owner_with_uid(owner, index, &uid)?;
        let id = operation.clone();
        op.local
            .work(move |store| store.replace_owner(next, &id))
            .await?;
    }
    if !gate_needed {
        return Ok(None);
    }
    let (_, view) = source_view(context, op, owner, history, members, &selected, true).await?;
    let servers = membership_round(context, op, owner, &observers, &servers).await?;
    Ok(Some((view, servers)))
}

