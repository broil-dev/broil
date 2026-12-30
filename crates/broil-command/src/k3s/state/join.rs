// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::provenance::recipe_identity;
use super::{Failure, Result, Snapshot, canonical, require, schema, server};
use serde_json::{Value, json};

pub(super) fn join_selection(servers: &[&Value], destination: &str) -> Result<bool> {
    require(
        servers.len() == 3 && servers[0]["node_uid"].is_string(),
        Failure::Configuration,
    )?;
    let selected = servers
        .iter()
        .position(|member| member["machine"] == destination)
        .ok_or(Failure::Configuration)?;
    let pending = servers
        .iter()
        .position(|member| member["node_uid"].is_null())
        .unwrap_or(servers.len());
    require(
        selected > 0
            && servers[..pending]
                .iter()
                .all(|member| member["node_uid"].is_string())
            && servers[pending..]
                .iter()
                .all(|member| member["node_uid"].is_null())
            && (selected < pending || selected == pending && pending < 3),
        Failure::Configuration,
    )?;
    Ok(selected < pending)
}

pub(super) fn admit_views(views: &[Value], expected_peers: &[String]) -> Result<()> {
    let first = views.first().ok_or(Failure::Readiness)?["members"]
        .as_array()
        .ok_or(Failure::Integrity)?;
    let voters = first.len();
    require(
        (1..=3).contains(&voters)
            && voters == expected_peers.len()
            && views.len() > voters / 2
            && views.len() == voters
            && views
                .iter()
                .all(|view| view["healthy"] == true && view["members"].as_array() == Some(first))
            && first.iter().all(|member| {
                member["learner"] == false
                    && member["name"].as_str().is_some_and(|name| !name.is_empty())
                    && member["client_urls"]
                        .as_array()
                        .is_some_and(|urls| urls.len() == 1)
                    && member["peer_urls"].as_array().is_some_and(|urls| {
                        urls.len() == 1 && expected_peers.iter().any(|peer| urls[0] == *peer)
                    })
            })
            && expected_peers.iter().all(|peer| {
                first
                    .iter()
                    .filter(|member| member["peer_urls"][0] == *peer)
                    .count()
                    == 1
            }),
        Failure::Readiness,
    )
}


use super::controller::Context;
use super::session::{Local, Opening, Recorder};
use crate::k3s::host::procedures::{
    Records, access as host_access, membership as host_membership, server as host_server, tokens,
};
use broil_core::k3s::Role;

pub(super) fn completed(snapshot: &Snapshot) -> bool {
    let kind = |t: &str| {
        snapshot
            .observations
            .iter()
            .any(|o| o["event"]["type"] == t)
    };
    kind("recovery") && !kind("failure")
}

pub(super) fn host_records(
    context: &Context<'_>,
    owner: &Value,
    member: &Value,
    identity: Option<&Value>,
) -> Records {
    let scope = &context.scope;
    Records {
        claim: json!({"schema":1,"kind":"machine-claim","scope":scope,"owner":owner["owner"],
            "member":member,"participants_sha256":owner["participants_sha256"]}),
        ownership: json!({"schema":1,"owner":owner["owner"],
            "scope":{"project":scope["project"],"environment":scope["environment"],"target":scope["target"]},
            "machine":member,"cluster":owner["cluster"],
            "data":identity.map_or(Value::Null, |i| i["data"].clone())}),
        profile_sha256: crate::k3s::host::layout::profile_sha256(),
    }
}

pub(super) fn recorded_identity(history: &[Snapshot], member: &Value) -> Option<Value> {
    history
        .iter()
        .flat_map(|s| {
            s.observations
                .iter()
                .map(move |o| (s.request["sequence"].as_u64(), o))
        })
        .filter(|(_, o)| {
            let event = &o["event"];
            event["type"] == "lifecycle-installation"
                && event["member"]["machine"] == member["machine"]
                && event["identity"]["node_uid"] == member["node_uid"]
                && member["node_uid"].is_string()
        })
        .max_by_key(|(sequence, o)| (*sequence, o["sequence"].as_u64()))
        .map(|(_, o)| o["event"]["identity"].clone())
}

pub(super) fn published_records(
    context: &Context<'_>,
    owner: &Value,
    history: &[Snapshot],
    member: &Value,
) -> Result<Records> {
    let identity = recorded_identity(history, member).ok_or(Failure::Ownership)?;
    require(identity["cluster"] == owner["cluster"], Failure::Ownership)?;
    Ok(host_records(context, owner, member, Some(&identity)))
}

pub(super) fn installed_recipe(
    history: &[Snapshot],
    member: &Value,
) -> Result<(Value, &'static str)> {
    let found = history
        .iter()
        .filter(|s| completed(s))
        .flat_map(|s| {
            s.observations
                .iter()
                .map(move |o| (s.request["sequence"].as_u64(), o))
        })
        .filter_map(|(sequence, o)| {
            let kind = match o["event"]["type"].as_str()? {
                "lifecycle-recipe" => "initial",
                "server-join-recipe" => "join",
                "agent-join-recipe" => "agent",
                _ => return None,
            };
            (o["event"]["recipe"]["member"]["machine"] == member["machine"]).then(|| {
                (
                    sequence,
                    o["sequence"].as_u64(),
                    kind,
                    &o["event"]["recipe"],
                )
            })
        })
        .max_by_key(|(sequence, observation, _, _)| (*sequence, *observation))
        .ok_or(Failure::Ownership)?;
    Ok((found.3.clone(), found.2))
}

pub(super) fn config_bytes(recipe: &Value) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(&recipe["config"]).map_err(|_| Failure::Integrity)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn installation(recipe: &Value, role: Role) -> Result<host_server::Installation> {
    let text = |value: &Value| value.as_str().map(str::to_owned).ok_or(Failure::Integrity);
    Ok(host_server::Installation {
        role,
        config: config_bytes(recipe)?,
        k3s_sha256: text(&recipe["executable"]["sha256"])?,
        images: host_server::Asset {
            filename: text(&recipe["archive"]["filename"])?,
            size: recipe["archive"]["size"]
                .as_u64()
                .ok_or(Failure::Integrity)?,
            sha256: text(&recipe["archive"]["sha256"])?,
        },
        node: text(&recipe["config"]["node-name"])?,
        version: text(&recipe["version"])?,
    })
}

pub(super) fn class_name(class: host_server::Class) -> &'static str {
    use host_server::Class;
    match class {
        Class::Absent | Class::Activating => "absent",
        Class::Activated => "activated",
        Class::Started => "started",
        Class::Owned => "owned",
        Class::Foreign => "foreign",
    }
}

fn publication_name(publication: host_server::Publication) -> &'static str {
    match publication {
        host_server::Publication::Unpublished => "unpublished",
        host_server::Publication::Interrupted => "interrupted",
        host_server::Publication::Published => "published",
    }
}

fn ready_name(ready: host_server::Ready) -> &'static str {
    match ready {
        host_server::Ready::Ready => "ready",
        host_server::Ready::NotReady => "not-ready",
        host_server::Ready::Unobserved => "unobserved",
    }
}

pub(super) fn readiness_of(observation: Option<&host_server::Observation>) -> Value {
    let (api, quorum, nodes) =
        observation.map_or(("unobserved", "unobserved", "unobserved"), |o| {
            (
                ready_name(o.readiness.api),
                ready_name(o.readiness.quorum),
                ready_name(o.readiness.nodes),
            )
        });
    json!({"api":api,"quorum":quorum,"nodes":nodes,"services":"unobserved",
        "storage":"unobserved","publication":"unobserved"})
}

pub(super) fn installation_event(
    member: &Value,
    class: &str,
    publication: &str,
    readiness: Value,
    identity: Option<&Value>,
) -> Value {
    json!({"type":"lifecycle-installation","member":member,"class":class,
        "publication_state":publication,"activation":null,"readiness":readiness,
        "identity":identity.cloned().unwrap_or(Value::Null)})
}

pub(super) fn observed_identity(
    owner: &Value,
    observed: &host_server::Observation,
) -> Result<Value> {
    let identity = observed.identity.as_ref().ok_or(Failure::Readiness)?;
    let cluster = json!({"uid":identity.cluster_uid,"ca_sha256":identity.ca_sha256});
    require(cluster == owner["cluster"], Failure::Ownership)?;
    Ok(json!({"cluster":cluster,"node_uid":identity.node_uid,"data":identity.data}))
}

pub(super) fn owner_with_uid(owner: &Value, index: usize, uid: &Value) -> Result<Value> {
    let mut next = owner.clone();
    next["previous_generation"] = owner["generation"].clone();
    next["generation"] = json!(super::session::fresh()?);
    next["created_ms"] = json!(super::session::now()?);
    let member = next["members"].get_mut(index).ok_or(Failure::Integrity)?;
    member["node_uid"] = uid.clone();
    require(
        next["participants_sha256"] == super::participants(&next["members"])?,
        Failure::Integrity,
    )?;
    Ok(next)
}

pub(super) fn node_ip(context: &Context<'_>, member: &Value) -> Result<String> {
    context
        .selected
        .declaration
        .members
        .iter()
        .find(|m| m.machine == member["machine"])
        .map(|m| m.node_ip.to_string())
        .ok_or(Failure::Configuration)
}

pub(super) fn owned_members(context: &Context<'_>, owner: &Value) -> Result<Vec<Value>> {
    require(
        owner["scope"] == context.scope && !owner["cluster"].is_null(),
        Failure::Readiness,
    )?;
    let declared = context.members()?;
    let members = owner["members"].as_array().ok_or(Failure::Integrity)?;
    let unpublished = |m: &Value| {
        let mut m = m.clone();
        m["node_uid"] = Value::Null;
        m
    };
    require(
        declared.as_array().is_some_and(|d| {
            d.len() == members.len() && d.iter().zip(members).all(|(d, m)| *d == unpublished(m))
        }),
        Failure::Configuration,
    )?;
    Ok(members.clone())
}

#[allow(clippy::too_many_arguments)]
fn fresh_join_recipe(
    context: &Context<'_>,
    owner: &Value,
    creation: &Value,
    members: &[Value],
    selected: &Value,
    installed: &[Value],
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
    let mut config = server::rendered_config(context, owner_id, declared);
    let fields = config.as_object_mut().ok_or(Failure::Integrity)?;
    fields.remove("cluster-init");
    let mut labels = fields["node-label"].as_array().cloned().unwrap_or_default();
    labels.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    fields.insert("node-label".into(), json!(labels));
    fields.insert(
        "server".into(),
        json!(crate::k3s::origin(
            &context.selected.declaration.registration_endpoint
        )),
    );
    let mut bytes = serde_json::to_vec(&config).map_err(|_| Failure::Integrity)?;
    bytes.push(b'\n');
    let list = crate::k3s::host::guard::checksum_list(Role::Server, owner_id, &bytes);
    let recipe = json!({"schema":3,"scope":context.scope,"owner":owner_id,"operation":operation,
        "attempt":attempt,"source":members[0],"member":selected,"members":members,
        "cluster":owner["cluster"],"installed":installed,"version":creation["version"],
        "executable":creation["executable"],"archive":creation["archive"],
        "guard_sha256":crate::k3s::host::guard::guard_sha256(&list),
        "unit_sha256":crate::k3s::protocol::digest(server::unit_text(owner_id).as_bytes()),
        "config":config,"api_endpoint":creation["api_endpoint"]});
    schema::validate(&canonical(&recipe)?, "JoinRecipe", 65_536)?;
    Ok(recipe)
}

pub(super) fn reconstructed(
    original: &Value,
    member: &Value,
    members: &[Value],
    installed: &[Value],
    operation: &str,
    attempt: &str,
) -> Result<Value> {
    let mut recipe = original.clone();
    recipe["operation"] = json!(operation);
    recipe["attempt"] = json!(attempt);
    recipe["members"] = json!(members);
    recipe["member"] = member.clone();
    if recipe.get("source").is_some() {
        recipe["source"] = members[0].clone();
        recipe["installed"] = json!(installed);
    }
    require(
        recipe_identity(&recipe)? == recipe_identity(original)?,
        Failure::Ownership,
    )?;
    Ok(recipe)
}

pub(super) fn server_recipes(
    history: &[Snapshot],
    servers: &[Value],
    members: &[Value],
    operation: &str,
    attempt: &str,
) -> Result<(Vec<Value>, Vec<Value>)> {
    let mut installed = Vec::new();
    let mut events = Vec::new();
    for member in servers {
        let (original, kind) = installed_recipe(history, member)?;
        require(kind != "agent", Failure::Ownership)?;
        let recipe = reconstructed(&original, member, members, &installed, operation, attempt)?;
        installed.push(json!({"member":member,"recipe_identity_sha256":recipe_identity(&recipe)?}));
        events.push(json!({"type":"server-recipe","recipe_kind":kind,"recipe":recipe}));
    }
    for event in events.iter_mut().filter(|e| e["recipe_kind"] == "join") {
        event["recipe"]["installed"] = json!(installed);
    }
    Ok((events, installed))
}

const RAW_POLL: std::time::Duration = std::time::Duration::from_secs(2);

pub(super) fn last_sequence(op: &Recorder<'_>) -> Result<Value> {
    let snapshot = op.local.snapshot()?;
    Ok(snapshot.observations.last().ok_or(Failure::Integrity)?["sequence"].clone())
}

pub(super) struct Observer {
    pub member: Value,
    pub records: Records,
    pub access: host_membership::Access,
}

pub(super) async fn membership_round(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    owner: &Value,
    observers: &[Observer],
    voters: &[Value],
) -> Result<Vec<Value>> {
    let servers: Vec<String> = context
        .selected
        .declaration
        .members
        .iter()
        .filter(|m| m.role == Role::Server)
        .map(|m| m.node_ip.to_string())
        .collect();
    let mut views = Vec::new();
    let mut sequences = Vec::new();
    for observer in observers {
        let member = &observer.member;
        let input = host_membership::MembershipInput {
            observer: member["machine"].clone(),
            node: member["member"]
                .as_str()
                .ok_or(Failure::Integrity)?
                .to_owned(),
            node_ip: node_ip(context, member)?,
            server_ips: servers.clone(),
            version: context.selected.declaration.version.clone(),
            cluster: owner["cluster"].clone(),
        };
        let (records, access) = (&observer.records, observer.access);
        let (step, view) = op
            .procedure(context, member, "observe-membership", async |host| {
                loop {
                    let view =
                        host_membership::observe_membership(host, records, access, &input).await?;
                    let settled = view.as_ref().is_some_and(|v| {
                        v["healthy"] == true
                            && v["members"].as_array().is_some_and(|m| {
                                m.len() == voters.len() && m.iter().all(|e| e["learner"] == false)
                            })
                    });
                    let next = tokio::time::Instant::now() + RAW_POLL;
                    if settled || next >= host.deadline() {
                        return Ok(view);
                    }
                    tokio::time::sleep_until(next).await;
                }
            })
            .await?;
        let event = json!({"type":"server-membership","member":member,
            "membership":view.clone().unwrap_or(Value::Null)});
        op.observe(&step, member, event).await?;
        sequences.push(last_sequence(op)?);
        views.push(view.ok_or(Failure::Readiness)?);
    }
    let peers = voters
        .iter()
        .map(|m| Ok(format!("https://{}:2380", node_ip(context, m)?)))
        .collect::<Result<Vec<_>>>()?;
    admit_views(&views, &peers)?;
    Ok(sequences)
}

async fn managed<H: crate::k3s::host::Host>(
    host: &mut H,
    records: &Records,
    endpoint: &str,
) -> std::result::Result<host_access::Kubeconfig, crate::k3s::host::status::HostFailure> {
    host_access::read_raw(host, records)
        .await?
        .render_managed(endpoint)
}

fn prefix_observers(
    context: &Context<'_>,
    owner: &Value,
    history: &[Snapshot],
    servers: &[Value],
) -> Result<Vec<Observer>> {
    servers
        .iter()
        .map(|m| {
            Ok(Observer {
                member: m.clone(),
                records: published_records(context, owner, history, m)?,
                access: host_membership::Access::Managed,
            })
        })
        .collect()
}

async fn refresh_source(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    source: &Value,
    records: &Records,
    endpoint: &str,
) -> Result<()> {
    let node = source["member"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    op.procedure(context, source, "refresh-access", async |host| {
        let rendered = managed(host, records, endpoint).await?;
        host_server::refresh_access(host, records, &rendered, &node).await
    })
    .await
    .map(drop)
}

async fn supply_join(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    source: (&Value, &Records),
    selected: (&Value, &Records),
) -> Result<()> {
    let (source, source_records) = source;
    let (_, material) = op
        .procedure(context, source, "read-server-join", async |host| {
            tokens::read_server_join(host, source_records).await
        })
        .await?;
    let (member, records) = selected;
    let mut material = Some(material);
    op.procedure(context, member, "supply-server-join", async |host| {
        let material = material.take().ok_or_else(|| {
            crate::k3s::host::status::HostFailure::interrupted(
                crate::k3s::host::status::FailureClass::Credential,
            )
        })?;
        tokens::supply_server_join(host, records, material).await
    })
    .await
    .map(drop)
}

struct ServerSelection {
    owner: Value,
    history: Vec<Snapshot>,
    members: Vec<Value>,
    servers: Vec<Value>,
    index: usize,
    repeat: bool,
}

async fn select_server(
    context: &Context<'_>,
    local: &mut Local,
    destination: &str,
) -> Result<ServerSelection> {
    let (history, _) = local.work(|store| store.agent_context()).await?;
    let owner = Recorder::owner(local).await?.ok_or(Failure::Readiness)?;
    let members = owned_members(context, &owner)?;
    let servers: Vec<Value> = members
        .iter()
        .filter(|m| m["role"] == "server")
        .cloned()
        .collect();
    let refs: Vec<&Value> = servers.iter().collect();
    let repeat = join_selection(&refs, destination)?;
    let index = servers
        .iter()
        .position(|m| m["machine"] == destination)
        .ok_or(Failure::Configuration)?;
    Ok(ServerSelection {
        owner,
        history,
        members,
        servers,
        index,
        repeat,
    })
}

pub(super) async fn server_join(
    project: &broil_config::LoadedProject,
    policy: super::super::Policy,
    target: &str,
    destination: &str,
    prepare_only: bool,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let mut local = Local::open(&context)?;
    let result = async {
        let selection = select_server(&context, &mut local, destination).await?;
        require(!(prepare_only && selection.repeat), Failure::Configuration)?;
        let member_name = selection.servers[selection.index]["member"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let opening = Opening {
            action: if prepare_only {
                "prepare-server-inputs"
            } else {
                "join-server"
            },
            members: json!(selection.members),
            cluster: selection.owner["cluster"].clone(),
            resources: json!([]),
            rerun: if prepare_only {
                format!("k3s create {target}")
            } else {
                format!("k3s node join {target} {member_name}")
            },
        };
        let owner = selection.owner.clone();
        let mut op = Recorder::begin(&context, &mut local, &owner, opening).await?;
        let run = Box::pin(join_steps(&context, &mut op, &selection, prepare_only)).await;
        op.end(&run).await?;
        run?;
        Ok(local.snapshot()?.clone())
    }
    .await;
    local.complete(result, &context.clock).await
}

async fn join_steps(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    selection: &ServerSelection,
    prepare_only: bool,
) -> Result<()> {
    use host_server::Class;
    let ServerSelection {
        owner,
        history,
        members,
        servers,
        index,
        repeat,
    } = selection;
    let (index, repeat) = (*index, *repeat);
    let operation = op.operation().to_owned();
    let attempt = op.local.snapshot()?.attempts[0]["attempt"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let published: Vec<Value> = servers
        .iter()
        .filter(|m| m["node_uid"].is_string())
        .cloned()
        .collect();
    let prefix: Vec<Value> = if repeat {
        published.clone()
    } else {
        servers[..index].to_vec()
    };
    let others: Vec<Value> = prefix
        .iter()
        .filter(|m| m["machine"] != servers[index]["machine"])
        .cloned()
        .collect();
    let (events, installed) = server_recipes(history, &prefix, members, &operation, &attempt)?;
    let selected = servers[index].clone();
    let recipe = if repeat {
        let event = events
            .iter()
            .find(|e| e["recipe"]["member"]["machine"] == selected["machine"])
            .ok_or(Failure::Ownership)?;
        require(event["recipe_kind"] == "join", Failure::Ownership)?;
        let (creation, _) = installed_recipe(history, &servers[0])?;
        let declared = fresh_join_recipe(
            context, owner, &creation, members, &selected, &installed, &operation, &attempt,
        )?;
        require(
            recipe_identity(&declared)? == recipe_identity(&event["recipe"])?,
            Failure::Ownership,
        )?;
        event["recipe"].clone()
    } else {
        let (creation, kind) = installed_recipe(history, &servers[0])?;
        require(kind == "initial", Failure::Ownership)?;
        let recipe = fresh_join_recipe(
            context, owner, &creation, members, &selected, &installed, &operation, &attempt,
        )?;
        if let Ok((earlier, _)) = earlier_join(history, &selected) {
            require(
                recipe_identity(&earlier)? == recipe_identity(&recipe)?,
                Failure::Ownership,
            )?;
        }
        recipe
    };
    for event in &events {
        op.event(event.clone()).await?;
    }
    op.event(json!({"type":"server-join-recipe","recipe":recipe}))
        .await?;
    let installation_of = |m: &Value| -> Result<host_server::Installation> {
        installation(&installed_recipe(history, m)?.0, Role::Server)
    };
    for member in &others {
        let records = published_records(context, owner, history, member)?;
        let expected = installation_of(member)?;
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
                publication_name(found.publication),
                readiness_of(None),
                None,
            ),
        )
        .await?;
        require(found.class == Class::Owned, Failure::Ownership)?;
    }
    let target = installation(&recipe, Role::Server)?;
    let identity = recorded_identity(history, &selected);
    let unpublished = {
        let mut m = selected.clone();
        m["node_uid"] = Value::Null;
        m
    };
    let records = host_records(context, owner, &unpublished, None);
    let (step, found) = op
        .procedure(context, &selected, "inspect-join", async |host| {
            host_server::inspect_installation(host, &records, &target).await
        })
        .await?;
    op.observe(
        &step,
        &selected,
        installation_event(
            &selected,
            class_name(found.class),
            publication_name(found.publication),
            readiness_of(None),
            None,
        ),
    )
    .await?;
    let mut class = found.class;
    require(class != Class::Foreign, Failure::Ownership)?;
    require(!repeat || class == Class::Owned, Failure::Ownership)?;
    let observers = prefix_observers(context, owner, history, &others)?;
    if !repeat && matches!(class, Class::Absent | Class::Activating | Class::Activated) {
        membership_round(context, op, owner, &observers, &others).await?;
    }
    let source = &servers[0];
    let source_records = published_records(context, owner, history, source)?;
    let endpoint = recipe["api_endpoint"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    if matches!(class, Class::Absent | Class::Activating) {
        refresh_source(context, op, source, &source_records, &endpoint).await?;
        supply_join(
            context,
            op,
            (source, &source_records),
            (&selected, &records),
        )
        .await?;
    }
    if prepare_only {
        return Ok(());
    }
    if matches!(class, Class::Absent | Class::Activating) {
        op.procedure(context, &selected, "activate-join", async |host| {
            host_server::activate(host, &records, &target).await
        })
        .await?;
        class = Class::Activated;
    }
    if class == Class::Activated {
        membership_round(context, op, owner, &observers, &others).await?;
        op.procedure(context, &selected, "start-join", async |host| {
            let budget = host
                .deadline()
                .saturating_duration_since(tokio::time::Instant::now());
            host_server::start(host, &records, &target, budget).await
        })
        .await?;
    }
    let selected_records = match &identity {
        Some(identity) => host_records(context, owner, &selected, Some(identity)),
        None => records.clone(),
    };
    let (step, observed) = op
        .procedure(context, &selected, "observe-join", async |host| {
            let raw = loop {
                match host_access::read_raw(host, &selected_records).await {
                    Ok(raw) => break raw,
                    Err(failure)
                        if failure.failure == crate::k3s::host::status::FailureClass::Readiness
                            && tokio::time::Instant::now() + RAW_POLL < host.deadline() =>
                    {
                        tokio::time::sleep(RAW_POLL).await;
                    }
                    Err(failure) => return Err(failure),
                }
            };
            let budget = host
                .deadline()
                .saturating_duration_since(tokio::time::Instant::now());
            host_server::observe(host, &selected_records, &target, &raw, budget).await
        })
        .await?;
    let observed_identity = observed
        .identity
        .as_ref()
        .map(|_| observed_identity(owner, &observed))
        .transpose()?;
    op.observe(
        &step,
        &selected,
        installation_event(
            &selected,
            class_name(class),
            if repeat || class == Class::Owned {
                "published"
            } else {
                "unpublished"
            },
            readiness_of(Some(&observed)),
            observed_identity.as_ref(),
        ),
    )
    .await?;
    let ready = observed.readiness;
    require(
        ready.api == host_server::Ready::Ready
            && ready.quorum == host_server::Ready::Ready
            && ready.nodes == host_server::Ready::Ready,
        Failure::Readiness,
    )?;
    let observed_identity = observed_identity.ok_or(Failure::Readiness)?;
    if let Some(recorded) = &identity {
        require(*recorded == observed_identity, Failure::Ownership)?;
    }
    let mut voters = prefix.clone();
    if !repeat {
        voters.push(selected.clone());
    }
    let joined = |access| -> Result<Vec<Observer>> {
        let mut all = prefix_observers(context, owner, history, &others)?;
        let member = selected.clone();
        let records = if repeat {
            selected_records.clone()
        } else {
            records.clone()
        };
        all.insert(
            index.min(all.len()),
            Observer {
                member: member.clone(),
                records,
                access,
            },
        );
        if repeat {
            all.sort_by_key(|o| {
                servers
                    .iter()
                    .position(|s| s["machine"] == o.member["machine"])
            });
        }
        Ok(all)
    };
    let access = if repeat {
        host_membership::Access::Managed
    } else {
        host_membership::Access::Raw
    };
    membership_round(context, op, owner, &joined(access)?, &voters).await?;
    if repeat {
        return Ok(());
    }
    membership_round(context, op, owner, &joined(access)?, &voters).await?;
    let mut member = selected.clone();
    member["node_uid"] = observed_identity["node_uid"].clone();
    let published = host_records(context, owner, &member, Some(&observed_identity));
    let node = selected["member"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let (step, _) = op
        .procedure(context, &selected, "publish-member", async |host| {
            let rendered = managed(host, &records, &endpoint).await?;
            host_server::publish_identity(host, &records, &published, Some(&rendered), &node).await
        })
        .await?;
    op.observe(
        &step,
        &member,
        installation_event(
            &member,
            "owned",
            "published",
            readiness_of(Some(&observed)),
            Some(&observed_identity),
        ),
    )
    .await?;
    let mut readiness = readiness_of(Some(&observed));
    readiness["publication"] = json!("ready");
    op.observe(
        &step,
        &selected,
        json!({"type":"identity","member":selected,
        "cluster":owner["cluster"],"resources":[],"readiness":readiness}),
    )
    .await?;
    let position = members
        .iter()
        .position(|m| m["machine"] == selected["machine"])
        .ok_or(Failure::Integrity)?;
    let next = owner_with_uid(owner, position, &observed_identity["node_uid"])?;
    op.local
        .work(move |store| store.replace_owner(next, &operation))
        .await
}

fn earlier_join(history: &[Snapshot], member: &Value) -> Result<(Value, &'static str)> {
    history
        .iter()
        .flat_map(|s| {
            s.observations
                .iter()
                .map(move |o| (s.request["sequence"].as_u64(), o))
        })
        .filter(|(_, o)| {
            o["event"]["type"] == "server-join-recipe"
                && o["event"]["recipe"]["member"]["machine"] == member["machine"]
                && o["event"]["recipe"]["schema"] == 3
        })
        .max_by_key(|(sequence, o)| (*sequence, o["sequence"].as_u64()))
        .map(|(_, o)| (o["event"]["recipe"].clone(), "join"))
        .ok_or(Failure::Ownership)
}

