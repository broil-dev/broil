// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::provenance::recipe_identity;
use super::session::{Local, fresh, now};
use super::{Failure, Result, Snapshot, canonical, controller, require, schema};
use crate::k3s::hosts::index;
use crate::k3s::protocol;
use broil_config::LoadedProject;
use broil_core::k3s::{Role, TaintEffect};
use serde_json::{Value, json};
use std::time::Duration;

const CONTROL_LIMIT: usize = 65_536;

pub(super) fn unit_text(owner: &str) -> String {
    crate::k3s::host::guard::unit(broil_core::k3s::Role::Server, owner)
}

pub(super) fn effect(effect: TaintEffect) -> &'static str {
    match effect {
        TaintEffect::NoSchedule => "NoSchedule",
        TaintEffect::PreferNoSchedule => "PreferNoSchedule",
        TaintEffect::NoExecute => "NoExecute",
    }
}

fn server_config_bytes(
    context: &controller::Context<'_>,
    owner: &str,
    member: &broil_core::k3s::Member,
) -> Vec<u8> {
    let t = context.selected.declaration;
    let cidr = |c: broil_core::k3s::Ipv4Cidr| format!("{}/{}", c.network, c.prefix);
    let node_ip = member.node_ip.to_string();
    let (pod, service, dns) = (
        cidr(t.network.pod_cidr),
        cidr(t.network.service_cidr),
        t.network.cluster_dns.to_string(),
    );
    let sans: Vec<&str> = t.api.tls_sans.iter().map(String::as_str).collect();
    let labels: Vec<(&str, &str)> = member
        .labels
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let taints: Vec<(&str, &str, &str)> = member
        .taints
        .iter()
        .map(|t| (t.key.as_str(), t.value.as_str(), effect(t.effect)))
        .collect();
    layout::server_config(&layout::ServerConfig {
        owner,
        name: &member.name,
        node_ip: &node_ip,
        tls_sans: &sans,
        pod_cidr: &pod,
        service_cidr: &service,
        cluster_dns: &dns,
        cluster_domain: context.selected.cluster_domain,
        labels: &labels,
        taints: &taints,
    })
}

pub(super) fn rendered_config(
    context: &controller::Context<'_>,
    owner: &str,
    member: &broil_core::k3s::Member,
) -> Value {
    serde_json::from_slice(&server_config_bytes(context, owner, member))
        .expect("the layout renders canonical JSON")
}

pub(super) fn published_owner(owner: &Value, index: usize, identity: &Value) -> Result<Value> {
    let mut next = owner.clone();
    next["previous_generation"] = owner["generation"].clone();
    next["generation"] = json!(fresh()?);
    next["created_ms"] = json!(now()?);
    next["cluster"] = identity["cluster"].clone();
    let members = next["members"].as_array_mut().ok_or(Failure::Integrity)?;
    let member = members.get_mut(index).ok_or(Failure::Integrity)?;
    member["node_uid"] = identity["node_uid"].clone();
    require(
        next["participants_sha256"] == super::participants(&next["members"])?,
        Failure::Integrity,
    )?;
    rebind_restored(owner, &mut next, index)?;
    Ok(next)
}

pub(super) fn rebind_restored(prior: &Value, next: &mut Value, index: usize) -> Result<()> {
    let before = super::acting_server(prior)
        .map(|m| m["machine"].clone())
        .ok();
    let after = super::acting_server(next)?;
    if before.as_ref() == Some(&after["machine"])
        || after["member"] != next["members"][index]["member"]
    {
        return Ok(());
    }
    for resource in next["resources"]
        .as_array_mut()
        .ok_or(Failure::Integrity)?
        .iter_mut()
        .filter(|r| matches!(r["kind"].as_str(), Some("issuer" | "registry-auth")))
    {
        resource["machine"] = after["machine"].clone();
    }
    Ok(())
}

fn restore_recorded_uids(declared: &Value, recorded: &Value, published: bool) -> Result<Value> {
    let mut expected = declared.clone();
    let current = recorded.as_array().ok_or(Failure::Integrity)?;
    let selected = expected.as_array_mut().ok_or(Failure::Integrity)?;
    require(current.len() == selected.len(), Failure::Ownership)?;
    for (member, saved) in selected.iter_mut().zip(current) {
        let mut without_uid = saved.clone();
        without_uid["node_uid"] = Value::Null;
        require(*member == without_uid, Failure::Ownership)?;
        if published {
            member["node_uid"] = saved["node_uid"].clone();
        }
    }
    Ok(expected)
}


use super::controller::Context;
use super::session::{Opening, Recorder};
use crate::k3s::host::{
    SshHost, guard, layout,
    procedures::{
        self, Records, access,
        server::{
            self as host_server, Class, Inspection, Installation, Observation, Publication, Ready,
        },
        tokens,
    },
    status::{FailureClass, HostFailure},
};
use zeroize::Zeroizing;

fn ready_name(ready: Ready) -> &'static str {
    match ready {
        Ready::Ready => "ready",
        Ready::NotReady => "not-ready",
        Ready::Unobserved => "unobserved",
    }
}

fn class_name(class: Class) -> &'static str {
    match class {
        Class::Absent => "absent",
        Class::Activating => "activating",
        Class::Activated => "activated",
        Class::Started => "started",
        Class::Owned => "owned",
        Class::Foreign => "foreign",
    }
}

fn publication_name(publication: Publication) -> &'static str {
    match publication {
        Publication::Unpublished => "unpublished",
        Publication::Interrupted => "interrupted",
        Publication::Published => "published",
    }
}

fn readiness_of(observation: Option<&Observation>) -> Value {
    let (api, quorum, nodes) =
        observation.map_or(("unobserved", "unobserved", "unobserved"), |o| {
            (
                ready_name(o.readiness.api),
                ready_name(o.readiness.quorum),
                ready_name(o.readiness.nodes),
            )
        });
    json!({"api":api,"quorum":quorum,"nodes":nodes,"services":"unobserved","storage":"unobserved",
        "publication":"unobserved"})
}

fn all_ready(observation: &Observation) -> bool {
    [
        observation.readiness.api,
        observation.readiness.quorum,
        observation.readiness.nodes,
    ]
    .iter()
    .all(|r| *r == Ready::Ready)
}

fn identity_value(identity: &host_server::Identity) -> Value {
    json!({"cluster":{"uid":identity.cluster_uid,"ca_sha256":identity.ca_sha256},
        "node_uid":identity.node_uid,"data":identity.data})
}

fn member_records(scope: &Value, owner: &str, participants: &str, member: &Value) -> Records {
    let mut unpublished = member.clone();
    unpublished["node_uid"] = Value::Null;
    Records {
        claim: json!({"schema":1,"kind":"machine-claim","scope":scope,"owner":owner,
            "member":unpublished,"participants_sha256":participants}),
        ownership: json!({"schema":1,"owner":owner,
            "scope":{"project":scope["project"],"environment":scope["environment"],"target":scope["target"]},
            "machine":unpublished,"cluster":null,"data":null}),
        profile_sha256: layout::profile_sha256(),
    }
}

fn published_records(records: &Records, identity: &Value, first: bool) -> Records {
    let mut published = records.clone();
    published.ownership["cluster"] = identity["cluster"].clone();
    if first {
        published.claim["member"]["node_uid"] = identity["node_uid"].clone();
        published.ownership["machine"]["node_uid"] = identity["node_uid"].clone();
        published.ownership["data"] = identity["data"].clone();
    }
    published
}

fn first_recipe(
    context: &Context<'_>,
    owner: &str,
    members: &Value,
    operation: &str,
    attempt: &str,
) -> Result<(Installation, Value)> {
    let first = members
        .as_array()
        .and_then(|m| m.first())
        .ok_or(Failure::Configuration)?;
    let machine = first["machine"].as_str().ok_or(Failure::Integrity)?;
    let declared = context
        .selected
        .declaration
        .members
        .iter()
        .find(|m| m.machine == machine)
        .ok_or(Failure::Configuration)?;
    require(declared.role == Role::Server, Failure::Configuration)?;
    let config = server_config_bytes(context, owner, declared);
    let config_value: Value = serde_json::from_slice(&config).map_err(|_| Failure::Integrity)?;
    let name = declared.name.clone();
    let embedded = index::embedded()?;
    let entry = |id: &str| -> Result<Value> {
        let asset = embedded.index.asset(id).ok_or(Failure::Integrity)?;
        Ok(json!({"id":asset.id,"filename":asset.filename,"size":asset.size,"sha256":asset.sha256}))
    };
    let executable = entry("k3s")?;
    require(
        executable["sha256"] == layout::k3s_sha256().as_str()
            && layout::profile()["k3s_version"] == embedded.index.version.as_str(),
        Failure::Configuration,
    )?;
    let archive = entry("k3s-airgap")?;
    let list = guard::checksum_list(Role::Server, owner, &config);
    let recipe = json!({"schema":3,"scope":context.scope,"owner":owner,"operation":operation,"attempt":attempt,
        "member":first,"members":members,"version":embedded.index.version,
        "executable":executable,"archive":archive,
        "guard_sha256":guard::guard_sha256(&list),
        "unit_sha256":protocol::digest(unit_text(owner).as_bytes()),
        "config":config_value,
        "api_endpoint":crate::k3s::origin(&context.selected.declaration.api.endpoint)});
    schema::validate(&canonical(&recipe)?, "ServerRecipe", CONTROL_LIMIT)?;
    let installation = Installation {
        role: Role::Server,
        config,
        k3s_sha256: layout::k3s_sha256(),
        images: host_server::Asset {
            filename: archive["filename"]
                .as_str()
                .ok_or(Failure::Integrity)?
                .to_owned(),
            size: archive["size"].as_u64().ok_or(Failure::Integrity)?,
            sha256: archive["sha256"]
                .as_str()
                .ok_or(Failure::Integrity)?
                .to_owned(),
        },
        node: name,
        version: embedded.index.version.clone(),
    };
    Ok((installation, recipe))
}

async fn admitted_owner(context: &Context<'_>, local: &mut Local) -> Result<(Value, Value)> {
    let owner = Recorder::owner(local).await?.ok_or(Failure::Ownership)?;
    let declared = context.members()?;
    let published = !owner["cluster"].is_null();
    let members = restore_recorded_uids(&declared, &owner["members"], published)?;
    require(
        owner["fingerprints"] == context.owner_fingerprints
            && owner["participants_sha256"] == super::participants(&declared)?,
        Failure::Ownership,
    )?;
    Ok((owner, members))
}

fn owner_id(owner: &Value) -> Result<String> {
    Ok(owner["owner"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned())
}

const KUBECONFIG_POLL: Duration = Duration::from_secs(2);

fn budget(context: &Context<'_>) -> Duration {
    context
        .procedure_deadline()
        .saturating_duration_since(tokio::time::Instant::now())
        .saturating_sub(Duration::from_secs(1))
}

async fn initial_tokens(context: &Context<'_>) -> Result<tokens::InitialTokens> {
    let credentials = &context.selected.declaration.credentials;
    let references = [
        credentials.server_token.clone(),
        credentials.agent_token.clone(),
    ];
    require(references[0] != references[1], Failure::Configuration)?;
    let selected = broil_secrets::read::Selection::new(
        &context.project.config,
        &context.project.broil_root,
        Some(std::ffi::OsStr::new(context.selected.environment)),
    )
    .map_err(|_| Failure::Configuration)?;
    let cwd = context.policy.cwd.clone();
    let inputs = [
        context
            .policy
            .credentials
            .try_duplicate()
            .map_err(|_| Failure::Credential)?,
        context
            .policy
            .credentials
            .try_duplicate()
            .map_err(|_| Failure::Credential)?,
    ];
    let non_interactive = context.policy.non_interactive;
    let cancellation = context.policy.cancellation.clone();
    let deadline = context.procedure_deadline();
    let work = tokio::task::spawn_blocking(move || -> Result<[Zeroizing<Vec<u8>>; 2]> {
        let stopped = cancellation.clone();
        let control = broil_secrets::identity::AcquisitionControl::new(
            move || stopped.is_cancelled() || tokio::time::Instant::now() >= deadline,
            || Box::new(()),
        );
        let [server_inputs, agent_inputs] = inputs;
        let read = |inputs, reference: &broil_core::images::SecretReference| {
            broil_secrets::read::resolve_scalar_with_options(
                &selected,
                &cwd,
                inputs,
                &reference.key,
                Some(&reference.set),
                &control,
                non_interactive,
            )
            .map(broil_core::secret::OwnedSecret::into_bytes)
            .map_err(|_| {
                if cancellation.is_cancelled() {
                    Failure::Cancelled
                } else {
                    Failure::Credential
                }
            })
        };
        Ok([
            read(server_inputs, &references[0])?,
            read(agent_inputs, &references[1])?,
        ])
    });
    let [server, agent] = work.await.map_err(|_| Failure::Credential)??;
    tokens::InitialTokens::new(server, agent).map_err(|_| Failure::Credential)
}

pub async fn prepare_initial(
    project: &LoadedProject,
    policy: super::super::Policy,
    target: &str,
    destination: &str,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let mut local = Local::open(&context)?;
    let result = prepare_state(&context, &mut local, destination).await;
    local.complete(result, &context.clock).await
}

async fn prepare_state(
    context: &Context<'_>,
    local: &mut Local,
    destination: &str,
) -> Result<Snapshot> {
    let (owner, members) = admitted_owner(context, local).await?;
    require(owner["cluster"].is_null(), Failure::Ownership)?;
    let first = members
        .as_array()
        .and_then(|m| m.first())
        .cloned()
        .ok_or(Failure::Configuration)?;
    require(
        first["machine"] == destination && first["role"] == "server",
        Failure::Configuration,
    )?;
    let tokens = initial_tokens(context).await?;
    let id = owner_id(&owner)?;
    let records = member_records(&context.scope, &id, &super::participants(&members)?, &first);
    let target = context.scope["target"].as_str().ok_or(Failure::Integrity)?;
    let mut op = Recorder::begin(
        context,
        local,
        &owner,
        Opening {
            action: "prepare-state",
            members: members.clone(),
            cluster: Value::Null,
            resources: json!([]),
            rerun: super::report::finishing_command("prepare-state", target, None, false),
        },
    )
    .await?;
    let run = async {
        let (step, supply) = op
            .procedure(context, &first, "prepare-state", async |host| {
                tokens::prepare_state(host, &records, &tokens).await
            })
            .await?;
        let effect = |e: procedures::Effect| match e {
            procedures::Effect::Done => "done",
            procedures::Effect::Unchanged => "unchanged",
        };
        op.facts(
            &step,
            &first,
            json!({"server_token":supply.server_token.map(effect),"agent_token":effect(supply.agent_token)}),
        )
        .await
    }
    .await;
    op.end(&run).await?;
    run?;
    Ok(op.local.snapshot()?.clone())
}

pub async fn create_first_server(
    project: &LoadedProject,
    policy: super::super::Policy,
    target: &str,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let declaration = context.selected.declaration;
    let servers = declaration
        .members
        .iter()
        .filter(|m| m.role == Role::Server)
        .count();
    require(
        matches!(servers, 1 | 3)
            && declaration
                .members
                .first()
                .is_some_and(|m| m.role == Role::Server),
        Failure::Configuration,
    )?;
    let mut local = Local::open(&context)?;
    let result = first_server(&context, &mut local).await;
    local.complete(result, &context.clock).await
}

async fn first_server(context: &Context<'_>, local: &mut Local) -> Result<Snapshot> {
    let (owner, members) = admitted_owner(context, local).await?;
    let id = owner_id(&owner)?;
    let placeholder = format!("infra-operation-{}", "0".repeat(32));
    let (installation, mut recipe) =
        first_recipe(context, &id, &members, &placeholder, &"0".repeat(32))?;
    let previous = local
        .work(|store| store.read_operations(None).map_err(|e| e.failure))
        .await?;
    let identity = recipe_identity(&recipe)?;
    for snapshot in previous.iter().filter(|s| {
        s.request["action"] == "create-server"
            && super::report::summary(s)["outcome"] == "succeeded"
    }) {
        if let Some(recorded) = snapshot
            .observations
            .iter()
            .find(|o| o["event"]["type"] == "lifecycle-recipe")
            .map(|o| &o["event"]["recipe"])
        {
            if recorded["schema"] == 3 {
                require(
                    recipe_identity(recorded)? == identity,
                    Failure::Configuration,
                )?;
            }
        }
    }
    let participants = super::participants(&members)?;
    let target = context.scope["target"].as_str().ok_or(Failure::Integrity)?;
    let mut op = Recorder::begin(
        context,
        local,
        &owner,
        Opening {
            action: "create-server",
            members: members.clone(),
            cluster: owner["cluster"].clone(),
            resources: json!([]),
            rerun: super::report::finishing_command("create-server", target, None, false),
        },
    )
    .await?;
    recipe["operation"] = json!(op.operation());
    recipe["attempt"] = json!(op.attempt());
    let run = lifecycle(
        context,
        &mut op,
        &owner,
        &members,
        &participants,
        &installation,
        recipe,
    )
    .await;
    op.end(&run).await?;
    run?;
    Ok(op.local.snapshot()?.clone())
}

fn installation_facts(
    member: &Value,
    inspection: &Inspection,
    observation: Option<&Observation>,
    identity: Value,
) -> Value {
    let class = class_name(inspection.class);
    let publication = publication_name(inspection.publication);
    json!({"type":"lifecycle-installation","member":member,"class":class,"publication_state":publication,
        "activation":{"class":class,"publication_state":publication,"operation":null,"attempt":null,
            "recipe_sha256":null,"recipe_identity_sha256":null,"marker_sha256":null,
            "config_sha256":inspection.config_sha256,"unit_sha256":inspection.unit_sha256,
            "guard_sha256":inspection.guard_sha256,"identity":null},
        "readiness":readiness_of(observation),"identity":identity})
}

fn owned_identity(owned: bool, failure: HostFailure) -> HostFailure {
    if owned && failure.failure == FailureClass::Integrity {
        HostFailure::failed(FailureClass::Ownership, None)
    } else {
        failure
    }
}

fn join_recipe(history: &[Snapshot], member: &Value) -> Option<Value> {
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
        })
        .max_by_key(|(sequence, o)| (*sequence, o["sequence"].as_u64()))
        .map(|(_, o)| o["event"]["recipe"].clone())
}

const OWNED_WAIT: Duration = Duration::from_secs(120);

async fn lifecycle(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    owner: &Value,
    members: &Value,
    participants: &str,
    installation: &Installation,
    recipe: Value,
) -> Result<()> {
    op.event(json!({"type":"lifecycle-recipe","recipe":recipe}))
        .await?;
    let list = members.as_array().ok_or(Failure::Integrity)?;
    let first = list.first().ok_or(Failure::Integrity)?.clone();
    let id = owner_id(owner)?;
    let records = member_records(&context.scope, &id, participants, &first);
    let initial = if owner["cluster"].is_null() {
        Some(initial_tokens(context).await?)
    } else {
        None
    };
    let (history, _) = op.local.work(|store| store.agent_context()).await?;
    let mut servers: Vec<&Value> = list.iter().filter(|m| m["role"] == "server").collect();
    servers.sort_by(|a, b| a["machine"].as_str().cmp(&b["machine"].as_str()));
    let mut first_inspection = None;
    let mut refused_other = None;
    let mut inspected_others = std::collections::BTreeMap::new();
    for member in servers {
        if member["machine"] == first["machine"] {
            let (step, inspection) = op
                .procedure(context, &first, "inspect-installation", async |host| {
                    host_server::inspect_installation_with(
                        host,
                        &records,
                        installation,
                        initial.as_ref(),
                    )
                    .await
                })
                .await?;
            let recorded = if inspection.class == Class::Owned {
                super::join::recorded_identity(&history, &first).unwrap_or(Value::Null)
            } else {
                Value::Null
            };
            op.observe(
                &step,
                &first,
                installation_facts(&first, &inspection, None, recorded),
            )
            .await?;
            first_inspection = Some((step, inspection));
            continue;
        }
        let joined = join_recipe(&history, member)
            .map(|recipe| super::join::installation(&recipe, Role::Server))
            .transpose()?;
        let mut class_records = member_records(&context.scope, &id, participants, member);
        if joined.is_some() {
            class_records.ownership["cluster"] = owner["cluster"].clone();
        }
        let classified = joined.as_ref().unwrap_or(installation);
        let (step, inspection) = op
            .procedure(context, member, "inspect-installation", async |host| {
                host_server::inspect_class(host, &class_records, classified).await
            })
            .await?;
        op.observe(
            &step,
            member,
            installation_facts(member, &inspection, None, Value::Null),
        )
        .await?;
        let admitted = match joined {
            Some(_) => inspection.class != Class::Foreign,
            None => inspection.class == Class::Absent,
        };
        inspected_others.insert(canonical(&member["machine"])?, inspection);
        if !admitted && refused_other.is_none() {
            refused_other = Some((step, member.clone()));
        }
    }
    let (step, mut inspection) = first_inspection.ok_or(Failure::Integrity)?;
    if inspection.class == Class::Foreign {
        let failure = HostFailure::failed(FailureClass::Ownership, Some("foreign"));
        return Err(op.fail(&step, &first, failure).await);
    }
    if let Some((step, member)) = refused_other {
        let failure = HostFailure::failed(FailureClass::Ownership, None);
        return Err(op.fail(&step, &member, failure).await);
    }
    let owned = inspection.class == Class::Owned;
    if matches!(inspection.class, Class::Absent | Class::Activating) {
        let (step, effects) = op
            .procedure(context, &first, "activate-server", async |host| {
                host_server::activate(host, &records, installation).await
            })
            .await?;
        let written: Vec<Value> = effects
            .iter()
            .map(|(path, effect)| {
                json!({"path":path,"effect":match effect {
                    procedures::Effect::Done => "done",
                    procedures::Effect::Unchanged => "unchanged",
                }})
            })
            .collect();
        op.facts(&step, &first, json!({"activation":written}))
            .await?;
        inspection.class = Class::Activated;
    }
    if inspection.class == Class::Activated {
        let budget = budget(context);
        let (step, ()) = op
            .procedure(context, &first, "start-server", async |host| {
                host_server::start(host, &records, installation, budget).await
            })
            .await?;
        inspection.class = Class::Started;
        op.observe(
            &step,
            &first,
            installation_facts(&first, &inspection, None, Value::Null),
        )
        .await?;
    }
    let budget = if inspection.class == Class::Owned {
        budget(context).min(OWNED_WAIT)
    } else {
        budget(context)
    };
    let (step, observation) = op
        .procedure(context, &first, "observe-server", async |host| {
            let deadline = tokio::time::Instant::now() + budget;
            let raw = loop {
                match access::read_raw(host, &records).await {
                    Ok(raw) => break raw,
                    Err(failure)
                        if failure.failure == FailureClass::Readiness
                            && tokio::time::Instant::now() + KUBECONFIG_POLL < deadline =>
                    {
                        tokio::time::sleep(KUBECONFIG_POLL).await;
                    }
                    Err(failure) => return Err(owned_identity(owned, failure)),
                }
            };
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            host_server::observe(host, &records, installation, &raw, remaining)
                .await
                .map_err(|failure| owned_identity(owned, failure))
        })
        .await?;
    let observed = observation.identity.as_ref().map(identity_value);
    op.observe(
        &step,
        &first,
        installation_facts(
            &first,
            &inspection,
            Some(&observation),
            observed.clone().unwrap_or(Value::Null),
        ),
    )
    .await?;
    let published_cluster = &owner["cluster"];
    let identity = if inspection.class == Class::Owned {
        if let Some(observed) = &observed {
            let known = published_cluster.is_null()
                || (observed["cluster"] == *published_cluster
                    && observed["node_uid"] == first["node_uid"]);
            if !known {
                let failure = HostFailure::failed(FailureClass::Ownership, None);
                return Err(op.fail(&step, &first, failure).await);
            }
        }
        if published_cluster.is_null() {
            let Some(observed) = observed.filter(|_| all_ready(&observation)) else {
                let failure = HostFailure::failed(FailureClass::Readiness, None);
                return Err(op.fail(&step, &first, failure).await);
            };
            observed
        } else {
            json!({"cluster":published_cluster,"node_uid":first["node_uid"]})
        }
    } else {
        let Some(observed) = observed.filter(|_| all_ready(&observation)) else {
            let failure = HostFailure::failed(FailureClass::Readiness, None);
            return Err(op.fail(&step, &first, failure).await);
        };
        let published = published_records(&records, &observed, true);
        let endpoint = crate::k3s::origin(&context.selected.declaration.api.endpoint);
        let node = installation.node.clone();
        let (step, effect) = op
            .procedure(context, &first, "publish-identity", async |host| {
                let raw = access::read_raw(host, &records).await?;
                let managed = raw.render_managed(&endpoint)?;
                host_server::publish_identity(host, &records, &published, Some(&managed), &node)
                    .await
            })
            .await?;
        op.facts(
            &step,
            &first,
            json!({"publication":match effect {
                procedures::Effect::Done => "done",
                procedures::Effect::Unchanged => "unchanged",
            }}),
        )
        .await?;
        let mut member = first.clone();
        member["node_uid"] = observed["node_uid"].clone();
        let mut owned = inspection.clone();
        owned.class = Class::Owned;
        owned.publication = host_server::Publication::Published;
        op.observe(
            &step,
            &member,
            installation_facts(&member, &owned, Some(&observation), observed.clone()),
        )
        .await?;
        observed
    };
    if published_cluster.is_null() {
        let mut member = first.clone();
        member["node_uid"] = identity["node_uid"].clone();
        let readiness = readiness_of(Some(&observation));
        op.event(
            json!({"type":"identity","member":member,"cluster":identity["cluster"],
            "resources":owner["resources"],"readiness":readiness}),
        )
        .await?;
        let next = published_owner(owner, 0, &identity)?;
        let operation = op.operation().to_owned();
        op.local
            .work(move |store| store.replace_owner(next, &operation))
            .await?;
    }
    let mut others: Vec<&Value> = list
        .iter()
        .skip(1)
        .filter(|m| m["node_uid"].is_null())
        .filter(|m| {
            canonical(&m["machine"]).map_or(true, |machine| {
                inspected_others
                    .get(&machine)
                    .is_none_or(|i| i.publication != host_server::Publication::Published)
            })
        })
        .collect();
    others.sort_by(|a, b| a["machine"].as_str().cmp(&b["machine"].as_str()));
    for member in others {
        let records = member_records(&context.scope, &id, participants, member);
        let published = published_records(&records, &identity, false);
        let (step, effect) = op
            .procedure(
                context,
                member,
                "publish-cluster",
                async |host: &mut SshHost| {
                    host_server::publish_cluster(host, &records, &published).await
                },
            )
            .await?;
        op.facts(
            &step,
            member,
            json!({"publication":match effect {
                procedures::Effect::Done => "done",
                procedures::Effect::Unchanged => "unchanged",
            }}),
        )
        .await?;
        let inspected = inspected_others.get(&canonical(&member["machine"])?);
        let mut propagated = match (inspected, member["role"].as_str()) {
            (Some(inspection), _) => inspection.clone(),
            (None, Some("agent")) => continue,
            (None, _) => return Err(Failure::Integrity),
        };
        propagated.publication = host_server::Publication::Published;
        op.observe(
            &step,
            member,
            installation_facts(member, &propagated, None, Value::Null),
        )
        .await?;
    }
    Ok(())
}
