// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller;
use super::{Failure, Result, Snapshot, canonical, report, require};
use crate::k3s::commands::Refusal;
use crate::k3s::host::procedures::inspect;
use broil_core::k3s::Role;
use broil_remote::scheduler::CancellationToken;
use serde_json::{Value, json};
use std::time::Duration;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::time::Instant;

pub(in crate::k3s) struct Prepared<'a>(controller::Context<'a>);

impl<'a> Prepared<'a> {
    pub(in crate::k3s) fn new(
        project: &'a broil_config::LoadedProject,
        policy: &crate::k3s::Policy,
        target: &str,
        action: &str,
    ) -> std::result::Result<Self, Refusal> {
        let selected = broil_config::k3s::select::select(
            project,
            Some(std::ffi::OsStr::new(&policy.environment)),
            target,
        )
        .map_err(|_| Failure::Configuration)?;
        drop(selected);
        let context = controller::Context::new(project, super::duplicate(policy)?, target)?;
        if action == "create" {
            gates(&context)?;
        }
        Ok(Self(context))
    }

    pub(in crate::k3s) fn plan(&self, action: &str, member: Option<&str>) -> Result<Value> {
        selected_plan(&self.0, action, member)
    }

    pub(in crate::k3s) async fn declaration(
        &self,
        action: &str,
    ) -> super::ExecutionResult<Option<String>> {
        let context = &self.0;
        if action != "create" {
            return Ok(None);
        }
        let (owner, previous) = records(context).await?;
        let Some(owner) = owner else {
            return Ok(None);
        };
        let recorded = &owner["fingerprints"]["config_sha256"];
        if *recorded == context.owner_fingerprints["config_sha256"] {
            return Ok(None);
        }
        let Some(fixed) = previous.iter().find(|s| {
            s.request["fingerprints"]["config_sha256"] == *recorded
                && s.request["config"].is_object()
        }) else {
            return Ok(None);
        };
        let Some(field) = changed_field(&fixed.request["config"], &context.config) else {
            return Ok(None);
        };
        let target = context.scope["target"].as_str().ok_or(Failure::Integrity)?;
        Ok(Some(format!(
            "{field} of target {target} changed since creation, so run k3s plan {target} --action recreate --observe"
        )))
    }

    pub(in crate::k3s) async fn run(
        &self,
        action: &str,
        plan: Option<Value>,
        stop: CancellationToken,
    ) -> super::ExecutionResult<(Value, bool)> {
        match plan {
            Some(plan) => observe(&self.0, plan).await,
            None => Ok(execute(&self.0, action, stop).await?),
        }
    }
}

fn field_order(path: &[String]) -> &'static [&'static str] {
    let last = path.last().map(String::as_str);
    match (path.len(), last) {
        (0, _) => &[
            "version",
            "members",
            "api",
            "registration_endpoint",
            "network",
            "credentials",
            "privilege",
            "bootstrap",
            "agent_wave_size",
            "operation_timeout",
            "step_timeout",
        ],
        (_, Some("members")) => &[
            "machine",
            "role",
            "name",
            "node_ip",
            "interface",
            "labels",
            "taints",
        ],
        (1, Some("api")) => &["endpoint", "tls_sans"],
        (1, Some("network")) => &[
            "pod_cidr",
            "service_cidr",
            "cluster_dns",
            "cluster_domain",
            "flannel",
        ],
        (1, Some("credentials")) => &["server_token", "agent_token"],
        (1, Some("bootstrap")) => &["mode", "manifest", "bundle"],
        _ => &[],
    }
}

fn first_difference(
    old: &Value,
    new: &Value,
    path: &mut Vec<String>,
    shown: String,
) -> Option<String> {
    if old == new {
        return None;
    }
    let join = |key: &str| {
        if shown.is_empty() {
            key.to_owned()
        } else {
            format!("{shown}.{key}")
        }
    };
    match (old, new) {
        (Value::Object(a), Value::Object(b)) => {
            let order = field_order(path);
            let mut keys: Vec<&str> = order
                .iter()
                .copied()
                .filter(|k| a.contains_key(*k) || b.contains_key(*k))
                .collect();
            let mut rest: Vec<&str> = a
                .keys()
                .chain(b.keys())
                .map(String::as_str)
                .filter(|k| !order.contains(k))
                .collect();
            rest.sort_unstable();
            rest.dedup();
            keys.extend(rest);
            for key in keys {
                let (x, y) = (
                    a.get(key).unwrap_or(&Value::Null),
                    b.get(key).unwrap_or(&Value::Null),
                );
                path.push(key.to_owned());
                let found = first_difference(x, y, path, join(key));
                path.pop();
                if found.is_some() {
                    return found;
                }
            }
            Some(shown)
        }
        (Value::Array(a), Value::Array(b)) => {
            for index in 0..a.len().max(b.len()) {
                let at = format!("{shown}[{index}]");
                match (a.get(index), b.get(index)) {
                    (Some(x), Some(y)) => {
                        if let Some(found) = first_difference(x, y, path, at) {
                            return Some(found);
                        }
                    }
                    _ => return Some(at),
                }
            }
            Some(shown)
        }
        _ => Some(shown),
    }
}

fn changed_field(recorded: &Value, current: &Value) -> Option<String> {
    let target = first_difference(
        &recorded["target"],
        &current["target"],
        &mut Vec::new(),
        String::new(),
    );
    if let Some(field) = target {
        return Some(if field.is_empty() {
            "target".into()
        } else {
            field
        });
    }
    let mut parts: Vec<&String> = recorded
        .as_object()?
        .keys()
        .chain(current.as_object()?.keys())
        .filter(|k| k.as_str() != "target")
        .collect();
    parts.sort_unstable();
    parts.dedup();
    parts
        .into_iter()
        .find(|k| recorded.get(k.as_str()) != current.get(k.as_str()))
        .cloned()
}

fn gates(context: &controller::Context<'_>) -> std::result::Result<(), Refusal> {
    let target = context.selected.declaration;
    require(target.members.len() <= 128, Failure::Bound)?;
    require(
        matches!(
            target
                .members
                .iter()
                .filter(|m| m.role == Role::Server)
                .count(),
            1 | 3
        ) && target
            .members
            .first()
            .is_some_and(|m| m.role == Role::Server),
        Failure::Configuration,
    )?;
    super::network::reference_fit(context).map_err(|failure| Refusal {
        failure,
        boundary: None,
        detail: Some(target.members.len().to_string()),
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Stage {
    name: &'static str,
    subject: Option<String>,
    members: Vec<usize>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ceiling {
    None,
    Network,
}

#[derive(Clone, Copy)]
struct Call {
    action: &'static str,
    ceiling: Ceiling,
    seconds: u64,
}

impl Stage {
    fn calls(&self) -> Vec<Call> {
        let entries = match self.name {
            "hosts" => vec![("prepare_hosts", Ceiling::None, 0)],
            "first-server" => vec![
                ("prepare_initial_input", Ceiling::None, 0),
                ("create_first_server", Ceiling::None, 0),
            ],
            "servers" => vec![("join_server", Ceiling::None, 0)],
            "agents" => vec![("join_agents", Ceiling::None, 0)],
            "node-join" => vec![("join_agent", Ceiling::None, 0)],
            "network" => vec![("reconcile_network", Ceiling::Network, 900)],
            _ => Vec::new(),
        };
        entries
            .into_iter()
            .map(|(action, ceiling, seconds)| Call {
                action,
                ceiling,
                seconds,
            })
            .collect()
    }

    fn public_name(&self) -> &'static str {
        self.name
    }
}

fn stages(
    context: &controller::Context<'_>,
    action: &str,
    member: Option<&str>,
) -> Result<Vec<Stage>> {
    let target = context.selected.declaration;
    let mut stages = Vec::new();
    let mut add = |name, subject, members| {
        stages.push(Stage {
            name,
            subject,
            members,
        })
    };
    let agents: Vec<_> = target
        .members
        .iter()
        .enumerate()
        .filter(|(_, m)| m.role == Role::Agent)
        .map(|(i, _)| i)
        .collect();
    if action == "node-join" {
        let i = target
            .members
            .iter()
            .position(|m| Some(m.name.as_str()) == member)
            .ok_or(Failure::Configuration)?;
        require(i != 0, Failure::Configuration)?;
        add(
            if target.members[i].role == Role::Server {
                "servers"
            } else {
                "node-join"
            },
            Some(target.members[i].name.clone()),
            vec![i],
        );
        return Ok(stages);
    }
    if action == "node-join-agents" {
        add("agents", None, agents);
        return Ok(stages);
    }
    require(action == "create", Failure::Capability)?;
    {
        add("hosts", None, (0..target.members.len()).collect());
        add(
            "first-server",
            Some(target.members[0].name.clone()),
            vec![0],
        );
        for (i, m) in target
            .members
            .iter()
            .enumerate()
            .skip(1)
            .filter(|(_, m)| m.role == Role::Server)
        {
            add("servers", Some(m.name.clone()), vec![i]);
        }
        if !agents.is_empty() {
            add("agents", None, agents);
        }
    }
    add("network", None, Vec::new());
    Ok(stages)
}

use crate::k3s::origin;

fn resource(
    kind: &str,
    subject: Option<&str>,
    member: Option<&str>,
    namespace: Option<&str>,
    name: Option<&str>,
    identity_source: &str,
    attributes: Value,
) -> Value {
    json!({"kind":kind,"subject":subject,"member":member,"namespace":namespace,
        "name":name,"identity_source":identity_source,"attributes":attributes})
}

fn resources(context: &controller::Context<'_>, stage: &Stage) -> Result<Vec<Value>> {
    let t = context.selected.declaration;
    let mut out = Vec::new();
    let subject = stage.subject.as_deref();
    let mut object =
        |kind: &str, namespace: Option<&str>, name: Option<&str>, attributes: Value| {
            out.push(resource(
                kind,
                subject,
                None,
                namespace,
                name,
                if name.is_some() {
                    "profile"
                } else {
                    "execution"
                },
                attributes,
            ))
        };
    match stage.name {
        "network" => {
            let attributes = json!({
                "pod_cidr":format!("{}/{}",t.network.pod_cidr.network,t.network.pod_cidr.prefix),
                "service_cidr":format!("{}/{}",t.network.service_cidr.network,t.network.service_cidr.prefix),
                "cluster_dns":t.network.cluster_dns.to_string(),
                "cluster_domain":context.selected.cluster_domain});
            for (kind, namespace, name) in super::network::ADDONS {
                object(kind, namespace, name, attributes.clone());
            }
        }
        _ => {
            for (position, &i) in stage.members.iter().enumerate() {
                let m = &t.members[i];
                let role = if m.role == Role::Server {
                    "server"
                } else {
                    "agent"
                };
                let mut attrs = json!({"role":role,"node_name":m.name,"node_ip":m.node_ip.to_string(),
                    "source":t.members[0].name});
                let kinds: &[&str] = match stage.name {
                    "hosts" => {
                        attrs = json!({"role":role,"profile":"Ubuntu 24.04/systemd amd64","version":t.version,
                            "address":context.inventory.machines.iter().find(|machine| machine.name == m.machine).map(|machine| machine.address.as_str())});
                        &["prepared-host"]
                    }
                    "first-server" => {
                        attrs = json!({"api_endpoint":origin(&t.api.endpoint),"registration_endpoint":origin(&t.registration_endpoint),
                            "pod_cidr":format!("{}/{}",t.network.pod_cidr.network,t.network.pod_cidr.prefix),
                            "service_cidr":format!("{}/{}",t.network.service_cidr.network,t.network.service_cidr.prefix),
                            "cluster_dns":t.network.cluster_dns.to_string(),"cluster_domain":context.selected.cluster_domain});
                        &[
                            "server-configuration",
                            "server-service",
                            "server-datastore",
                            "cluster",
                        ]
                    }
                    "servers" => {
                        attrs["required_prefix"] = json!(
                            t.members[..i]
                                .iter()
                                .filter(|m| m.role == Role::Server)
                                .map(|m| &m.name)
                                .collect::<Vec<_>>()
                        );
                        &[
                            "server-configuration",
                            "server-service",
                            "server-datastore",
                            "Node",
                        ]
                    }
                    "agents" | "node-join" => {
                        attrs["labels"] = json!(m.labels);
                        attrs["taints"] = json!(m.taints.iter().map(|taint| json!({"key":taint.key,"value":taint.value,
                            "effect":match taint.effect { broil_core::k3s::TaintEffect::NoSchedule=>"NoSchedule",
                                broil_core::k3s::TaintEffect::PreferNoSchedule=>"PreferNoSchedule", broil_core::k3s::TaintEffect::NoExecute=>"NoExecute" }})).collect::<Vec<_>>());
                        attrs["wave"] =
                            json!(position / usize::from(context.selected.agent_wave_size) + 1);
                        attrs["wave_size"] = json!(context.selected.agent_wave_size);
                        &["agent-configuration", "agent-service", "Node"]
                    }
                    _ => return Err(Failure::Integrity),
                };
                for kind in kinds {
                    out.push(resource(
                        kind,
                        Some(&m.name),
                        Some(&m.machine),
                        None,
                        if *kind == "Node" { Some(&m.name) } else { None },
                        if *kind == "Node" {
                            "declaration"
                        } else {
                            "execution"
                        },
                        attrs.clone(),
                    ));
                }
            }
        }
    }
    Ok(out)
}

fn preview(context: &controller::Context<'_>, action: &str, member: Option<&str>) -> Result<Value> {
    let selected = stages(context, action, member)?;
    preview_stages(context, action, &selected)
}

fn preview_stages(
    context: &controller::Context<'_>,
    action: &str,
    selected: &[Stage],
) -> Result<Value> {
    let mut stages = Vec::new();
    for stage in selected {
        let calls: Vec<_> = stage
            .calls()
            .iter()
            .map(|call| {
                json!({"action":call.action,"wait_bound_ms":call.seconds*1000,
            "wait_condition":match call.ceiling {
                Ceiling::None => json!(null),
                Ceiling::Network => json!({"services":"ready","storage":"ready"})}})
            })
            .collect();
        stages.push(
            json!({"stage":stage.public_name(),"subject":stage.subject,"operations":calls,
            "resources":resources(context,stage)?}),
        );
    }
    let members: Vec<_> = context
        .selected
        .declaration
        .members
        .iter()
        .map(|m| {
            json!({"machine":m.machine,
        "member":m.name,"role":if m.role == Role::Server { "server" } else { "agent" }})
        })
        .collect();
    let references: Vec<_> = context
        .references
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .filter(|r| action == "create" && r["consumer"] == "supply-initial-server")
        .map(|r| json!({"set":r["set"],"key":r["key"]}))
        .collect();
    let files: Vec<Value> = Vec::new();
    Ok(
        json!({"format_version":1,"scope":context.scope,"view":"plan","action":action,"observed":false,
        "members":members,"stages":stages,"prerequisites":{"files":files,"references":references},
        "unknown":["ownership","history","member-identities","resource-identities","readiness","owner-record-fit","store-capacity","live-budgets"]}),
    )
}

pub(super) async fn records(
    context: &controller::Context<'_>,
) -> super::ExecutionResult<(Option<Value>, Vec<Snapshot>)> {
    let root = &context.project.broil_root;
    if super::deletion::marker(root, &context.scope)?.is_some()
        || super::deletion::uncreated(root, &context.scope)?
    {
        return Ok((None, Vec::new()));
    }
    let mut local = super::session::Local::open(context)?;
    let result = local
        .work(|store| {
            let snapshots = store.read_operations(None).map_err(|e| e.failure)?;
            require(
                snapshots.iter().all(|s| !s.attempts.is_empty()),
                Failure::Integrity,
            )?;
            Ok((store.observed_owner()?, snapshots))
        })
        .await;
    local.complete(result, &context.clock).await
}

pub(super) fn record_order(a: &Snapshot, b: &Snapshot) -> std::cmp::Ordering {
    b.request["created_ms"]
        .as_u64()
        .cmp(&a.request["created_ms"].as_u64())
        .then_with(|| {
            a.request["operation"]
                .as_str()
                .cmp(&b.request["operation"].as_str())
        })
}

async fn observe(
    context: &controller::Context<'_>,
    mut preview: Value,
) -> super::ExecutionResult<(Value, bool)> {
    let (owner, snapshots) = records(context).await?;
    let mut summaries: Vec<_> = snapshots.iter().map(report::summary).collect();
    summaries.sort_by(|a, b| {
        b["created_ms"]
            .as_u64()
            .cmp(&a["created_ms"].as_u64())
            .then_with(|| a["operation"].as_str().cmp(&b["operation"].as_str()))
    });
    let mut latest = BTreeMap::new();
    for snapshot in &snapshots {
        let action = snapshot.request["action"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let subject = snapshot
            .observations
            .iter()
            .find_map(|o| match o["event"]["type"].as_str()? {
                "server-join-recipe" | "agent-join-recipe" => {
                    Some(o["event"]["recipe"]["member"]["member"].clone())
                }
                _ => None,
            })
            .unwrap_or(Value::Null);
        let key = (action, canonical(&subject)?);
        let replace = latest
            .get(&key)
            .is_none_or(|old: &&Snapshot| record_order(snapshot, old).is_lt());
        if replace {
            latest.insert(key, snapshot);
        }
    }
    let mut stages = Vec::new();
    for ((action, subject), snapshot) in latest {
        let mut subject: Value =
            serde_json::from_slice(&subject).map_err(|_| Failure::Integrity)?;
        let stage = match action.as_str() {
            "prepare-hosts" => "hosts",
            "create-server" => {
                subject = snapshot.request["members"][0]["member"].clone();
                "first-server"
            }
            "prepare-state"
                if snapshot.request["schema"] == 3
                    || snapshot.request["consumer"]["action"] == "supply-initial-server" =>
            {
                "first-server"
            }
            "join-server" => "servers",
            "join-agent" => "agents",
            "reconcile-network" => "network",
            _ => continue,
        };
        stages.push(json!({"stage":stage,"action":action,"subject":subject,"operation":snapshot.request["operation"],"outcome":report::summary(snapshot)["outcome"],
            "readiness":call_readiness(snapshot)?,"recorded_ms":snapshot.observations.last().map(|o| &o["recorded_ms"])}));
    }
    preview["recorded"] = json!({"operations":summaries,"stages":stages,
        "owner":owner.as_ref().map(|o| &o["owner"]),"cluster":owner.as_ref().map(|o| &o["cluster"]),
        "members":owner.as_ref().map(|o| &o["members"])});
    let recorded_members = owner.as_ref().map(|o| &o["members"]);
    let mut members = Vec::new();
    for declared in context.members()?.as_array().ok_or(Failure::Integrity)? {
        let mut row = declared.clone();
        if let Some(found) = recorded_members
            .and_then(Value::as_array)
            .and_then(|rows| rows.iter().find(|r| r["member"] == declared["member"]))
        {
            row["node_uid"] = found["node_uid"].clone();
        }
        members.push(row);
    }
    let recorded_owner = owner.as_ref().map_or(Value::Null, |o| o["owner"].clone());
    let recorded_cluster = owner.as_ref().map_or(Value::Null, |o| o["cluster"].clone());
    let mut observed = Vec::new();
    for member in &members {
        observed.push(
            live_facts(context, member, &recorded_owner, &recorded_cluster)
                .await
                .unwrap_or_else(|failure| json!({"failure": failure.name()})),
        );
    }
    let live = crate::k3s::convergence::live(&json!({"scope": context.scope,
        "owner": recorded_owner, "cluster": recorded_cluster, "members": members,
        "observed": observed}));
    let complete = live["complete"] == true;
    let live = live["live"].clone();
    preview["observed"] = json!(true);
    preview["live"] = json!(live);
    Ok((preview, complete))
}

async fn live_facts(
    context: &controller::Context<'_>,
    member: &Value,
    owner: &Value,
    cluster: &Value,
) -> Result<Value> {
    use crate::k3s::host::procedures::access::{self, IdentityRead};
    let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
    let node = member["member"].as_str().ok_or(Failure::Integrity)?;
    let server = member["role"] == "server";
    let input = super::provision::inspect_input(context, machine, Vec::new())?;
    let mut host = context.host(machine, context.procedure_deadline())?;
    let ours = |facts: &inspect::HostFacts| {
        !cluster.is_null()
            && facts
                .claim
                .as_ref()
                .is_some_and(|c| c.scope == context.scope && *owner == c.owner.as_str())
    };
    let observed = access::observe_member(&mut host, &input, |facts| {
        match (
            ours(facts) && facts.lock == inspect::LockFact::Free,
            owner.as_str(),
        ) {
            (true, Some(owner)) if server => IdentityRead::Server {
                owner: owner.to_owned(),
                node: node.to_owned(),
            },
            (true, _) if !server => IdentityRead::Agent {
                node: node.to_owned(),
            },
            _ => IdentityRead::None,
        }
    })
    .await
    .map_err(|failure| super::session::host_failure(&failure).0)?;
    let facts = &observed.facts;
    let lock = match facts.lock {
        inspect::LockFact::Absent => "absent",
        inspect::LockFact::Free => "free",
        inspect::LockFact::Held => "held",
    };
    let claim = facts
        .claim
        .as_ref()
        .map(|c| json!({"scope": c.scope, "owner": c.owner, "member": null}));
    let identity = match &observed.identity {
        Some(Ok(identity)) => json!({"ca_sha256": identity.ca_sha256,
            "namespace_uid": identity.namespace_uid, "node_uid": identity.node_uid}),
        Some(Err(failure)) => json!({"failure": super::session::host_failure(failure).0.name()}),
        None if ours(facts) && facts.lock == inspect::LockFact::Absent => {
            json!({"failure": Failure::Ownership.name()})
        }
        None => Value::Null,
    };
    Ok(json!({"lock": lock, "claim": claim,
        "foreign": super::bootstrap::foreign_installation(facts), "identity": identity}))
}

pub(in crate::k3s) fn interrupt(stop: &CancellationToken, active: &CancellationToken) -> bool {
    if stop.is_cancelled() {
        active.cancel();
        false
    } else {
        stop.cancel();
        true
    }
}

async fn invoke(
    context: &controller::Context<'_>,
    stage: &Stage,
    call: Call,
) -> super::ExecutionResult<Option<Snapshot>> {
    let project = context.project;
    let target = context.scope["target"].as_str().ok_or(Failure::Integrity)?;
    let mut policy = super::duplicate(&context.policy)?;
    policy.deadline =
        Instant::now() + Duration::from_secs(context.selected.operation_timeout.seconds);
    let first = &context.selected.declaration.members[0].machine;
    Ok(Some(match call.action {
        "prepare_hosts" => Box::pin(super::prepare_hosts(project, policy, target)).await?,
        "prepare_initial_input" => {
            Box::pin(super::prepare_initial_input(project, policy, target, first)).await?
        }
        "create_first_server" => {
            Box::pin(super::create_first_server(project, policy, target)).await?
        }
        "join_server" => {
            Box::pin(super::join_server(
                project,
                policy,
                target,
                &context.selected.declaration.members[stage.members[0]].machine,
                first,
            ))
            .await?
        }
        "join_agents" => {
            let agents: Vec<_> = stage
                .members
                .iter()
                .map(|&i| context.selected.declaration.members[i].machine.clone())
                .collect();
            Box::pin(super::join_agents(
                project,
                policy,
                target,
                first,
                &agents,
                context.selected.agent_wave_size,
            ))
            .await?
        }
        "reconcile_network" => Box::pin(super::reconcile_network(project, policy, target)).await?,
        _ => return Err(Failure::Capability.into()),
    }))
}

fn call_readiness(snapshot: &Snapshot) -> Result<Value> {
    let mut readiness = report::report(
        &snapshot.request["scope"],
        "show",
        std::slice::from_ref(snapshot),
    )?["readiness"]
        .clone();
    if matches!(
        snapshot.request["action"].as_str(),
        Some("create-server" | "join-server" | "join-agent")
    ) {
        let machine = if snapshot.request["action"] == "create-server" {
            &snapshot.request["members"][0]["machine"]
        } else {
            let Some(recipe) = snapshot.observations.iter().find(|o| {
                matches!(
                    o["event"]["type"].as_str(),
                    Some("server-join-recipe" | "agent-join-recipe")
                )
            }) else {
                return Ok(readiness);
            };
            &recipe["event"]["recipe"]["member"]["machine"]
        };
        if let Some(observation) = snapshot.observations.iter().rev().find(|o| {
            o["event"]["type"] == "lifecycle-installation"
                && o["event"]["member"]["machine"] == *machine
                && o["event"]["readiness"].is_object()
        }) {
            readiness = observation["event"]["readiness"].clone();
        }
    }
    Ok(readiness)
}

fn reached(call: Call, snapshot: Option<&Snapshot>, readiness: &Value) -> bool {
    match call.ceiling {
        Ceiling::None => {
            call.action != "create_first_server"
                || ["api", "quorum", "nodes"]
                    .iter()
                    .all(|k| readiness[k] == "ready")
                || snapshot.is_some_and(|s| {
                    s.request["schema"] == 3
                        && report::summary(s)["outcome"] == "succeeded"
                        && s.observations
                            .iter()
                            .rev()
                            .find(|o| o["event"]["type"] == "lifecycle-installation")
                            .is_some_and(|o| o["event"]["class"] == "owned")
                })
        }
        Ceiling::Network => readiness["services"] == "ready" && readiness["storage"] == "ready",
    }
}

fn recovery(
    failure: Failure,
    interrupted: bool,
    operation: Value,
    full: bool,
    settled: bool,
    detail: Option<&str>,
    subject: Value,
) -> Value {
    if interrupted || (failure == Failure::Busy && detail == Some("writer")) {
        return json!({"choice":"rerun","operation":operation,"subject":subject});
    }
    if failure == Failure::Readiness && detail == Some("service") {
        return json!({"choice":"operator-recovery","operation":operation,"subject":subject});
    }
    if failure == Failure::Ownership && settled && detail == Some("foreign") {
        return json!({"choice":"recreate","operation":null,"subject":subject});
    }
    if (failure == Failure::Ownership && !settled) || full {
        return json!({"choice":"operator-recovery","operation":operation,"subject":null});
    }
    json!({"choice":"rerun","operation":operation,"subject":null})
}

fn interrupted_by(failure: &super::ExecutionFailure) -> bool {
    failure.failure == Failure::Transport
        || failure.snapshot.as_deref().is_some_and(|s| {
            s.observations
                .iter()
                .any(|o| o["event"]["type"] == "failure" && o["event"]["outcome"] == "interrupted")
        })
}

fn foreign_member(
    action: &str,
    snapshot: Option<&Snapshot>,
    detail: Option<&str>,
    unknown: bool,
) -> Option<Value> {
    if action != "prepare_hosts" || unknown || detail.is_some_and(|d| d != "foreign") {
        return None;
    }
    snapshot?
        .observations
        .iter()
        .find_map(|o| failed_check(o, "foreign-installation"))
}

fn blocked_inspection(observation: &Value) -> bool {
    let event = &observation["event"];
    let inspection = event["type"] == "bootstrap-host"
        || (event["type"] == "host" && event["procedure"] == "inspect-host");
    inspection
        && event["facts"]["checks"]
            .as_array()
            .is_some_and(|checks| checks.iter().any(|c| c["status"] != "pass"))
}

fn failed_check(observation: &Value, check: &str) -> Option<Value> {
    let event = &observation["event"];
    let inspection = event["type"] == "bootstrap-host"
        || (event["type"] == "host" && event["procedure"] == "inspect-host");
    let failed = inspection
        && event["facts"]["checks"].as_array().is_some_and(|checks| {
            checks
                .iter()
                .any(|c| c["check"] == check && c["status"] == "fail")
        });
    failed.then(|| event["member"]["member"].clone())
}

fn failed_step_member(snapshot: &Snapshot, procedure: Option<&str>) -> Option<Value> {
    snapshot.observations.iter().find_map(|o| {
        if o["event"]["type"] != "failure" || o["step"].is_null() {
            return None;
        }
        let step = snapshot.steps.iter().find(|s| s["step"] == o["step"])?;
        let matches = procedure.is_none_or(|p| step["action"] == format!("host:{p}").as_str());
        matches.then(|| step["recipient"]["member"].clone())
    })
}

fn cache_member(
    action: &str,
    snapshot: Option<&Snapshot>,
    detail: Option<&str>,
    unknown: bool,
) -> Option<Value> {
    if action != "prepare_hosts" || unknown {
        return None;
    }
    let snapshot = snapshot?;
    if snapshot.request["schema"] == 3 {
        return match detail {
            Some("bootstrap-cache") => snapshot
                .observations
                .iter()
                .find_map(|o| failed_check(o, "bootstrap-cache")),
            Some("tools") => snapshot
                .observations
                .iter()
                .find_map(|o| failed_check(o, "tools")),
            Some("asset") => failed_step_member(snapshot, Some("place-images")),
            None if report::summary(snapshot)["failure"] == "readiness"
                && !snapshot.observations.iter().any(blocked_inspection) =>
            {
                failed_step_member(snapshot, Some("inspect-host"))
            }
            _ => None,
        };
    }
    match detail? {
        "bootstrap-cache" => snapshot
            .observations
            .iter()
            .find_map(|o| failed_check(o, "bootstrap-cache")),
        "asset" => snapshot.steps.iter().find_map(|step| {
            let failed = step["action"] == "bootstrap:copy-asset"
                && snapshot.observations.iter().any(|o| {
                    o["step"] == step["step"]
                        && o["dispatch"] == step["dispatch"]
                        && o["event"]["type"] == "receiver"
                        && o["event"]["receipt"]["outcome"] == "failed"
                        && o["event"]["receipt"]["failure"] == "integrity"
                });
            failed.then(|| step["recipient"]["member"].clone())
        }),
        _ => None,
    }
}

pub(super) fn recorded_failure(value: &Value) -> Failure {
    [
        Failure::Configuration,
        Failure::Capability,
        Failure::Credential,
        Failure::Authentication,
        Failure::Trust,
        Failure::Ownership,
        Failure::Integrity,
        Failure::Storage,
        Failure::Transport,
        Failure::Readiness,
        Failure::Timeout,
        Failure::Cancelled,
        Failure::Bound,
        Failure::UnsupportedVersion,
        Failure::Busy,
    ]
    .into_iter()
    .find(|f| value == f.name())
    .unwrap_or(Failure::Integrity)
}

fn settling_retry(
    action: &str,
    call: Call,
    failure: Option<Failure>,
    snapshot: bool,
    detail: Option<&str>,
) -> bool {
    action == "create"
        && call.action == "reconcile_network"
        && failure == Some(Failure::Readiness)
        && !snapshot
        && detail == Some("settling")
}

fn wait_end(
    now: Instant,
    began: Instant,
    bound: Duration,
    interval: u64,
    deadline: Instant,
) -> Option<Instant> {
    let end = began + bound;
    (now < end && now < deadline)
        .then(|| (now + Duration::from_secs(interval)).min(end).min(deadline))
}

pub(super) fn selected_plan(
    context: &controller::Context<'_>,
    action: &str,
    member: Option<&str>,
) -> Result<Value> {
    preview(context, action, member)
}

async fn execute(
    context: &controller::Context<'_>,
    action: &str,
    stop: CancellationToken,
) -> Result<(Value, bool)> {
    let selected = stages(context, action, None)?;
    execute_calls(context, action, stop, selected, |stage, call| async move {
        invoke(context, &stage, call).await
    })
    .await
}

async fn execute_calls<F, Fut>(
    context: &controller::Context<'_>,
    action: &str,
    stop: CancellationToken,
    selected: Vec<Stage>,
    mut invoke: F,
) -> Result<(Value, bool)>
where
    F: FnMut(Stage, Call) -> Fut,
    Fut: std::future::Future<Output = super::ExecutionResult<Option<Snapshot>>>,
{
    let intended = preview_stages(context, action, &selected)?;
    let row = |stage: &Stage| {
        json!({"stage":stage.public_name(),"subject":stage.subject,"operations":[],"calls":[],
            "members":stage.members.iter().map(|&i| json!({"member":context.selected.declaration.members[i].name,
                "outcome":"not-run","operation":null})).collect::<Vec<_>>(),
            "outcome":"not-run","readiness":null,"failure":null,"detail":null,"waited_ms":0})
    };
    let rows: Vec<Value> = selected.iter().map(row).collect();
    let mut output = json!({"format_version":1,"scope":context.scope,"view":action,"action":action,
        "members":intended["members"],"stages_requested":selected.iter().map(|s| json!({"stage":s.public_name(),"subject":s.subject})).collect::<Vec<_>>(),
        "resources":intended["stages"].as_array().ok_or(Failure::Integrity)?.iter().flat_map(|s| s["resources"].as_array().into_iter().flatten().cloned()).collect::<Vec<_>>(),
        "stages":rows,"operations":[],"recorded":0,"possibly_recorded":[],"outcome":"succeeded","failure":null,"detail":null,
        "stopped":null,"truncated":false,
        "recovery":{"choice":"none","operation":null,"subject":null}});
    if action == "create" {
        output["recreate"] = Value::Null;
    }
    let bound = if action == "create" {
        report::CONVERGENCE_BOUND
    } else {
        report::BOUND
    };
    report::render_within(&output, false, bound)?;
    let initial = records(context).await;
    let (owner, previous) = match initial {
        Ok(records) => records,
        Err(failure) => {
            output["outcome"] = json!("refused");
            output["failure"] = json!(failure.failure.name());
            output["stopped"] = json!({"stage":selected.first().map(Stage::public_name),"subject":selected.first().and_then(|s|s.subject.as_ref())});
            if !selected.is_empty() {
                output["stages"][0]["outcome"] = json!("refused");
                output["stages"][0]["failure"] = output["failure"].clone();
            }
            output["recovery"] = recovery(
                failure.failure,
                interrupted_by(&failure),
                Value::Null,
                false,
                false,
                failure.detail,
                Value::Null,
            );
            return Ok((output, false));
        }
    };
    if action != "create" && owner.as_ref().is_none_or(|o| o["cluster"].is_null()) {
        output["outcome"] = json!("refused");
        output["failure"] = json!("readiness");
        output["stopped"] =
            json!({"stage":selected.first().map(Stage::public_name),"subject":null});
        if !selected.is_empty() {
            output["stages"][0]["outcome"] = json!("refused");
            output["stages"][0]["failure"] = json!("readiness");
        }
        output["recovery"] = json!({"choice":"create","operation":null,"subject":null});
        return Ok((output, false));
    }
    if let Some(owner) = owner.as_ref().filter(|o| !o["cluster"].is_null()) {
        let removed: Vec<Value> = owner["removed"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|r| r["member"].clone())
            .collect();
        for stage in output["stages"].as_array_mut().ok_or(Failure::Integrity)? {
            let members = stage["members"].as_array_mut().ok_or(Failure::Integrity)?;
            for name in &removed {
                match members.iter_mut().find(|m| m["member"] == *name) {
                    Some(member) => member["outcome"] = json!("skipped"),
                    None => {
                        members.push(json!({"member":name,"outcome":"skipped","operation":null}))
                    }
                }
            }
        }
    }
    let input_needed = owner.as_ref().is_none_or(|o| o["cluster"].is_null())
        && !previous.iter().any(|s| {
            s.request["action"] == "prepare-state"
                && (s.request["schema"] == 3
                    || s.request["consumer"]["action"] == "supply-initial-server")
                && report::summary(s)["outcome"] == "succeeded"
        });
    let mut operations = 0u64;
    let mut attempts = BTreeMap::<String, u64>::new();
    for stage in &selected {
        let calls = stage
            .calls()
            .iter()
            .filter(|call| call.action != "prepare_initial_input" || input_needed)
            .count() as u64;
        operations += calls;
        for &member in &stage.members {
            *attempts
                .entry(context.selected.declaration.members[member].machine.clone())
                .or_default() += calls;
        }
    }
    let target = context.scope["target"].as_str().unwrap_or("");
    if super::history::capacity(target, action, &previous, operations, &attempts).is_some() {
        output["outcome"] = json!("refused");
        output["failure"] = json!("bound");
        output["detail"] = json!("store-full");
        output["stopped"] =
            json!({"stage":selected.first().map(Stage::public_name),"subject":null});
        if !selected.is_empty() {
            output["stages"][0]["outcome"] = json!("refused");
            output["stages"][0]["failure"] = json!("bound");
            output["stages"][0]["detail"] = json!("store-full");
        }
        output["recovery"] = json!({"choice":"recreate","operation":null,"subject":null});
        return Ok((output, false));
    }
    let deadline = context.policy.deadline;
    let mut known = previous;
    let mut operation_positions = BTreeMap::<String, usize>::new();
    let mut publications = std::collections::BTreeSet::new();
    for (index, stage) in selected.iter().enumerate() {
        let mut call_number = 0;
        let mut stopped_subject = Value::Null;
        for call in stage.calls() {
            if call.action == "prepare_initial_input" && !input_needed {
                continue;
            }
            let began = Instant::now();
            let mut interval = 10u64;
            loop {
                let stopped = stop.is_cancelled();
                if stopped || Instant::now() >= deadline {
                    let failure = if stopped {
                        Failure::Cancelled
                    } else {
                        Failure::Timeout
                    };
                    output["stages"][index]["outcome"] =
                        json!(if stopped { "cancelled" } else { "waiting" });
                    output["failure"] = json!(failure.name());
                    output["recovery"] =
                        recovery(failure, false, Value::Null, false, false, None, Value::Null);
                    break;
                }
                let receipts = Receipts::within(bound);
                let result = RECEIPTS
                    .scope(receipts.clone(), invoke(stage.clone(), call))
                    .await;
                let returned = match &result {
                    Ok(s) => s.as_ref(),
                    Err(e) => e.snapshot.as_deref(),
                };
                let snapshot = returned.filter(|s| receipts.owns(s));
                if let Some(snapshot) = snapshot {
                    receipts.capture(std::slice::from_ref(snapshot));
                }
                let captured = receipts.take()?;
                if let Some(snapshot) = snapshot {
                    known.retain(|s| s.request["operation"] != snapshot.request["operation"]);
                    known.push(snapshot.clone());
                }
                call_number += 1;
                let mut evidence = Vec::new();
                let mut unknown = result.is_ok() && returned.is_some() && snapshot.is_none();
                let mut settled_failure = None;
                let mut last_operation = Value::Null;
                let mut last_readiness = Value::Null;
                let member_action = match stage.name {
                    "hosts" => "prepare-hosts",
                    "first-server" => "create-server",
                    "servers" => "join-server",
                    "agents" => "join-agent",
                    _ => "",
                };
                let mut member_evidence = Vec::new();
                for (facts, summary) in captured {
                    let operation = facts["operation"]
                        .as_str()
                        .ok_or(Failure::Integrity)?
                        .to_owned();
                    publications.insert(operation.clone());
                    require(publications.len() <= 1024, Failure::Bound)?;
                    last_operation = facts["operation"].clone();
                    last_readiness = facts["readiness"].clone();
                    if !output["stages"][index]["operations"]
                        .as_array()
                        .ok_or(Failure::Integrity)?
                        .contains(&json!(operation))
                    {
                        output["stages"][index]["operations"]
                            .as_array_mut()
                            .ok_or(Failure::Integrity)?
                            .push(json!(operation));
                    }
                    let uncertain = facts["publication"] != "durable" || summary.is_none();
                    unknown |= uncertain;
                    if uncertain
                        && !output["possibly_recorded"]
                            .as_array()
                            .ok_or(Failure::Integrity)?
                            .contains(&json!(operation))
                    {
                        output["possibly_recorded"]
                            .as_array_mut()
                            .ok_or(Failure::Integrity)?
                            .push(json!(operation));
                    }
                    if let Some(summary) = summary {
                        if summary["action"] == member_action && !uncertain {
                            member_evidence.push(facts.clone());
                        }
                        if matches!(facts["outcome"].as_str(), Some("failed" | "cancelled")) {
                            settled_failure = Some(recorded_failure(&summary["failure"]));
                        }
                        unknown |= summary["outcome"] == "interrupted";
                        if facts["publication"] == "durable" {
                            let position = match operation_positions.get(&operation) {
                                Some(&position) => position,
                                None => {
                                    let position = operation_positions.len();
                                    require(position < 1024, Failure::Bound)?;
                                    operation_positions.insert(operation, position);
                                    output["operations"]
                                        .as_array_mut()
                                        .ok_or(Failure::Integrity)?
                                        .push(Value::Null);
                                    position
                                }
                            };
                            output["operations"][position] = summary;
                        }
                    }
                    evidence.push(facts);
                }
                let readiness = snapshot
                    .map(call_readiness)
                    .transpose()?
                    .unwrap_or(last_readiness);
                let failure = result.as_ref().err().map(|e| e.failure).or(settled_failure);
                let detail = result.as_ref().err().and_then(|e| e.detail);
                unknown |= result.as_ref().err().is_some_and(interrupted_by);
                let call_outcome = if unknown {
                    "interrupted"
                } else if failure == Some(Failure::Cancelled) {
                    "cancelled"
                } else if failure.is_some() {
                    "failed"
                } else {
                    "succeeded"
                };
                output["stages"][index]["calls"].as_array_mut().ok_or(Failure::Integrity)?.push(json!({"call":call_number,
                    "action":call.action,"outcome":call_outcome,"failure":failure.map(Failure::name),"detail":detail,
                    "evidence":evidence}));
                output["stages"][index]["readiness"] = readiness.clone();
                output["recorded"] = json!(operation_positions.len());
                let latest_operation = snapshot
                    .map(|s| s.request["operation"].clone())
                    .unwrap_or(last_operation);
                if unknown
                    && latest_operation.is_string()
                    && !output["possibly_recorded"]
                        .as_array()
                        .ok_or(Failure::Integrity)?
                        .contains(&latest_operation)
                {
                    output["possibly_recorded"]
                        .as_array_mut()
                        .ok_or(Failure::Integrity)?
                        .push(latest_operation.clone());
                }
                for (row, &member) in stage.members.iter().enumerate() {
                    if output["stages"][index]["members"][row]["outcome"] == "skipped" {
                        continue;
                    }
                    let name = &context.selected.declaration.members[member].name;
                    let observed = member_evidence.iter().rev().find_map(|e| {
                        e["members"]
                            .as_array()
                            .into_iter()
                            .flatten()
                            .find(|m| {
                                m["member"]["member"] == name.as_str() && m["outcome"] != "pending"
                            })
                            .map(|m| (m["outcome"].clone(), e["operation"].clone()))
                    });
                    if let Some((outcome, operation)) = observed {
                        output["stages"][index]["members"][row]["outcome"] = outcome;
                        output["stages"][index]["members"][row]["operation"] = operation;
                    } else if output["stages"][index]["members"][row]["outcome"] != "succeeded" {
                        output["stages"][index]["members"][row]["outcome"] = json!(if unknown {
                            "interrupted"
                        } else if failure.is_some() {
                            "refused"
                        } else {
                            "pending"
                        });
                    }
                }
                let mut full = known.len() >= 1024;
                if failure.is_some() && !unknown && snapshot.is_none() && Instant::now() < deadline
                {
                    full = match records(context).await {
                        Err(_) => true,
                        Ok((_, history)) => history.len() >= 1024,
                    };
                }
                let retry_settling =
                    !unknown && settling_retry(action, call, failure, returned.is_some(), detail);
                let retry = retry_settling;
                if (failure.is_some() && !retry) || unknown {
                    let failed = failure.unwrap_or(Failure::Readiness);
                    output["stages"][index]["outcome"] = json!(call_outcome);
                    output["failure"] = json!(failed.name());
                    output["detail"] = json!(detail);
                    let subject = output["stages"][index]["members"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .find(|m| {
                            matches!(
                                m["outcome"].as_str(),
                                Some("interrupted" | "refused" | "failed")
                            )
                        })
                        .map(|m| m["member"].clone())
                        .or_else(|| stage.subject.as_ref().map(|s| json!(s)))
                        .unwrap_or(Value::Null);
                    let named = result
                        .as_ref()
                        .err()
                        .and_then(|e| e.subject.as_ref())
                        .map(|s| json!(s));
                    let subject = named.unwrap_or(subject);
                    if detail == Some("service") {
                        stopped_subject = subject.clone();
                    }
                    output["recovery"] = recovery(
                        failed,
                        unknown,
                        latest_operation,
                        full,
                        settled_failure.is_some(),
                        detail,
                        subject,
                    );
                    if let Some(member) = foreign_member(call.action, snapshot, detail, unknown) {
                        output["recovery"] =
                            json!({"choice":"recreate","operation":null,"subject":member});
                    }
                    if let Some(member) = cache_member(call.action, snapshot, detail, unknown) {
                        output["recovery"] =
                            json!({"choice":"provision","operation":null,"subject":member});
                    }
                    break;
                }
                report::render_within(&output, false, bound)?;
                let end = began + Duration::from_secs(call.seconds);
                if !retry
                    && reached(call, snapshot, &readiness)
                    && (call.seconds == 0 || Instant::now() < end)
                {
                    break;
                }
                if call.seconds == 0 || Instant::now() >= end {
                    output["stages"][index]["outcome"] = json!("waiting");
                    output["failure"] = json!("readiness");
                    if retry_settling {
                        output["detail"] = json!("settling");
                    }
                    output["recovery"] = recovery(
                        Failure::Readiness,
                        false,
                        Value::Null,
                        false,
                        false,
                        None,
                        Value::Null,
                    );
                    break;
                }
                let before = Instant::now();
                let until = wait_end(
                    before,
                    began,
                    Duration::from_secs(call.seconds),
                    interval,
                    deadline,
                )
                .unwrap_or(before);
                tokio::select! { _=stop.cancelled()=>{}, _=tokio::time::sleep_until(until)=>{} }
                let waited = output["stages"][index]["waited_ms"]
                    .as_u64()
                    .ok_or(Failure::Integrity)?;
                output["stages"][index]["waited_ms"] =
                    json!(waited.saturating_add(before.elapsed().as_millis() as u64));
                interval = (interval * 2).min(60);
                if Instant::now() >= end && !stop.is_cancelled() && Instant::now() < deadline {
                    output["stages"][index]["outcome"] = json!("waiting");
                    output["failure"] = json!("readiness");
                    if retry_settling {
                        output["detail"] = json!("settling");
                    }
                    output["recovery"] = recovery(
                        Failure::Readiness,
                        false,
                        Value::Null,
                        false,
                        false,
                        None,
                        Value::Null,
                    );
                    break;
                }
            }
            if !output["failure"].is_null() {
                output["stages"][index]["failure"] = output["failure"].clone();
                output["stages"][index]["detail"] = output["detail"].clone();
                output["outcome"] = output["stages"][index]["outcome"].clone();
                let subject = if stopped_subject.is_null() {
                    json!(stage.subject)
                } else {
                    stopped_subject
                };
                output["stopped"] = json!({"stage":stage.public_name(),"subject":subject});
                return Ok((output, false));
            }
        }
        output["stages"][index]["outcome"] = json!("succeeded");
    }
    Ok((output, true))
}

tokio::task_local! {
    static RECEIPTS: Receipts;
}

#[derive(Clone, Default)]
pub(super) struct Receipts(Arc<Mutex<ReceiptState>>);

#[derive(Default)]
struct ReceiptState {
    entries: Vec<Receipt>,
    failure: Option<Failure>,
    bound: Option<usize>,
}

struct Receipt {
    scope: Value,
    operation: Value,
    attempt: Value,
    durable: bool,
    started: bool,
    captured: Option<(Value, Value)>,
}

impl Receipts {
    fn within(bound: usize) -> Self {
        Self(Arc::new(Mutex::new(ReceiptState {
            bound: Some(bound),
            ..Default::default()
        })))
    }

    pub(super) fn current() -> Option<Self> {
        RECEIPTS.try_with(Clone::clone).ok()
    }

    fn owns(&self, snapshot: &Snapshot) -> bool {
        self.0.lock().is_ok_and(|s| {
            s.entries.iter().any(|r| {
                r.scope == snapshot.request["scope"]
                    && r.operation == snapshot.request["operation"]
                    && snapshot
                        .attempts
                        .last()
                        .is_some_and(|a| r.attempt == a["attempt"])
            })
        })
    }

    pub(super) fn publication(&self, scope: &Value, attempt: &Value, durable: bool) -> Result<()> {
        self.record(scope, attempt, durable, true)
    }

    pub(super) fn dispatched(&self, scope: &Value, attempt: &Value) -> Result<()> {
        self.record(scope, attempt, false, false)
    }

    pub(super) fn returned(&self, scope: &Value, attempt: &Value) {
        if let Ok(mut state) = self.0.lock() {
            state.entries.retain(|r| {
                r.started
                    || r.scope != *scope
                    || r.operation != attempt["operation"]
                    || r.attempt != attempt["attempt"]
            });
        }
    }

    fn record(&self, scope: &Value, attempt: &Value, durable: bool, started: bool) -> Result<()> {
        let mut state = self.0.lock().map_err(|_| Failure::Integrity)?;
        if let Some(entry) = state.entries.iter_mut().find(|r| {
            r.scope == *scope
                && r.operation == attempt["operation"]
                && r.attempt == attempt["attempt"]
        }) {
            entry.durable |= durable;
            entry.started |= started;
        } else {
            require(state.entries.len() < 1024 * 128, Failure::Bound)?;
            state.entries.push(Receipt {
                scope: scope.clone(),
                operation: attempt["operation"].clone(),
                attempt: attempt["attempt"].clone(),
                durable,
                started,
                captured: None,
            });
        }
        Ok(())
    }

    pub(super) fn capture(&self, snapshots: &[Snapshot]) {
        let Ok(mut state) = self.0.lock() else { return };
        let mut failure = None;
        let bound = state.bound.unwrap_or(report::BOUND);
        for entry in &mut state.entries {
            if let Some(snapshot) = snapshots.iter().find(|s| {
                s.request["scope"] == entry.scope
                    && s.request["operation"] == entry.operation
                    && s.attempts
                        .last()
                        .is_some_and(|a| a["attempt"] == entry.attempt)
            }) {
                match attempt_evidence(snapshot, &entry.attempt, bound) {
                    Ok(captured) => entry.captured = Some(captured),
                    Err(error) => failure = Some(error),
                }
            }
        }
        state.failure = state.failure.or(failure);
    }

    fn take(&self) -> Result<Vec<(Value, Option<Value>)>> {
        let mut state = self.0.lock().map_err(|_| Failure::Integrity)?;
        if let Some(error) = state.failure {
            return Err(error);
        }
        Ok(std::mem::take(&mut state.entries)
            .into_iter()
            .map(|entry| {
                let (mut evidence, summary) = match entry.captured {
                    Some((evidence, summary)) => (evidence, Some(summary)),
                    None => (
                        json!({"operation":entry.operation,"attempt":entry.attempt,
                    "outcome":null,"readiness":null,"members":[],"observations":[]}),
                        None,
                    ),
                };
                evidence["publication"] = json!(if entry.durable { "durable" } else { "possible" });
                (evidence, summary)
            })
            .collect())
    }
}

fn attempt_evidence(snapshot: &Snapshot, attempt: &Value, bound: usize) -> Result<(Value, Value)> {
    let mut current = snapshot.clone();
    current.attempts.retain(|a| a["attempt"] == *attempt);
    current.steps.retain(|s| s["attempt"] == *attempt);
    current.observations.retain(|o| o["attempt"] == *attempt);
    require(current.attempts.len() == 1, Failure::Integrity)?;
    let summary = report::summary(&current);
    let readiness = call_readiness(&current)?;
    let mut latest = BTreeMap::new();
    let mut observations = Vec::new();
    for observation in &current.observations {
        let event = &observation["event"];
        let kind = event["type"].as_str().unwrap_or("");
        let Some(step) = current
            .steps
            .iter()
            .find(|s| s["step"] == observation["step"] && s["dispatch"] == observation["dispatch"])
        else {
            continue;
        };
        let projected = json!({"sequence":observation["sequence"],"recorded_ms":observation["recorded_ms"],
            "source":observation["source"],"step":observation["step"],"dispatch":observation["dispatch"],"event":event});
        if kind == "dispatch" {
            observations.push(projected);
        } else if matches!(
            observation["source"]["kind"].as_str(),
            Some("receiver" | "host")
        ) && matches!(
            kind,
            "host"
                | "bootstrap-host"
                | "lifecycle-installation"
                | "server-membership"
                | "agent-membership"
                | "network-observation"
                | "ingress-observation"
                | "cert-manager-observation"
                | "issuer-observation"
                | "certificate-observation"
                | "registry-storage-observation"
                | "registry-service-observation"
                | "registry-endpoint-observation"
                | "registry-auth-observation"
                | "registry-token-observation"
                | "replication-observation"
                | "node-observation"
        ) {
            let key = canonical(&json!([
                kind,
                step["action"],
                observation["source"]["machine"],
                event["member"],
                observation["step"]
            ]))?;
            latest.insert(key, projected);
        }
    }
    observations.extend(latest.into_values());
    observations.sort_by_key(|o| o["sequence"].as_u64());
    let members: Vec<_> = current.request["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .map(|member| {
            let steps: Vec<_> = current
                .steps
                .iter()
                .filter(|s| s["recipient"] == *member)
                .collect();
            let failed = current.observations.iter().any(|o| {
                steps.iter().any(|s| s["step"] == o["step"])
                    && o["event"]["type"] == "failure"
                    && o["event"]["outcome"] == "failed"
            });
            let member_observed = current
                .observations
                .iter()
                .rev()
                .find(|o| o["event"]["type"] == "agent-membership")
                .is_some_and(|o| {
                    o["event"]["view"]["members"]
                        .as_array()
                        .is_some_and(|members| {
                            members.iter().any(|m| {
                                m["member"]["machine"] == member["machine"]
                                    && m["present"] == true
                                    && m["ready"] == true
                            })
                        })
                });
            let configure_member = current
                .observations
                .iter()
                .find(|o| o["event"]["type"] == "restart-recipe")
                .map(|o| &o["event"]["recipe"]["member"]);
            let outcome = if current.request["action"] == "configure-node-registries"
                && configure_member != Some(member)
            {
                "pending"
            } else if failed {
                "failed"
            } else if summary["outcome"] == "succeeded"
                && (if current.request["action"] == "join-agent" {
                    member_observed
                } else {
                    !steps.is_empty() || member_observed
                })
            {
                "succeeded"
            } else if summary["outcome"] == "interrupted" && !steps.is_empty() {
                "interrupted"
            } else {
                "pending"
            };
            json!({"member":member,"outcome":outcome})
        })
        .collect();
    let evidence = json!({"operation":current.request["operation"],"attempt":attempt,
        "outcome":summary["outcome"],"readiness":readiness,"members":members,"observations":observations});
    report::render_within(&evidence, false, bound)?;
    Ok((evidence, summary))
}

