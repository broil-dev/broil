// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller::Context;
use super::session::{Local, Opening, Recorder, fresh};
use super::{Failure, Result, Snapshot, canonical, hash, require, schema};
use crate::k3s::host::{
    procedures::{
        self, claim, images,
        inspect::{
            self, HostFacts, Installation, Preflight,
            prerequisites::{self, Cidr, PrerequisiteInput, Prerequisites},
        },
    },
    status::{FailureClass, HostFailure},
    tools,
};
use crate::k3s::hosts::index;
use broil_config::LoadedProject;
use serde_json::{Value, json};

const RECIPE_DOMAIN: &str = "broil-k3s-bootstrap-recipe-v1";
const CONTROL_LIMIT: usize = 65_536;
const RESERVE: usize = 10_425;
const BINDING_LIMIT: usize = 4096;
const RESOURCE_LIMIT: usize = 512;

pub(super) struct Admitted {
    pub(super) embedded: &'static index::Embedded,
    selected: Vec<String>,
}

pub(super) fn admit(context: &Context<'_>) -> Result<Admitted> {
    let embedded = index::embedded()?;
    require(
        embedded.index.version == context.selected.declaration.version,
        Failure::Configuration,
    )?;
    let selected = embedded.index.selected();
    index::totals(&selected)?;
    Ok(Admitted {
        embedded,
        selected: selected.iter().map(|a| a.id.clone()).collect(),
    })
}

pub(super) fn declared(context: &Context<'_>, members: &Value) -> Result<(Value, Value)> {
    let target = context.selected.declaration;
    let mut hosts = Vec::new();
    for member in members.as_array().ok_or(Failure::Integrity)? {
        let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
        let declared = target
            .members
            .iter()
            .find(|m| m.machine == machine)
            .ok_or(Failure::Configuration)?;
        hosts.push(json!({"machine":machine,"interface":declared.interface,
            "node_ip":declared.node_ip.to_string()}));
    }
    let literal = |host: &str| {
        host.parse::<std::net::Ipv4Addr>()
            .is_ok_and(|address| address.to_string() == host)
    };
    let mut endpoints: Vec<String> = [
        target.api.endpoint.authority.host.as_str(),
        target.registration_endpoint.authority.host.as_str(),
    ]
    .into_iter()
    .chain(target.api.tls_sans.iter().map(String::as_str))
    .filter(|host| !literal(host))
    .map(str::to_ascii_lowercase)
    .collect();
    endpoints.sort();
    endpoints.dedup();
    let cidr = |c: broil_core::k3s::Ipv4Cidr| format!("{}/{}", c.network, c.prefix);
    let network = json!({"pod_cidr":cidr(target.network.pod_cidr),
        "service_cidr":cidr(target.network.service_cidr),"endpoints":endpoints});
    Ok((Value::Array(hosts), network))
}

struct Assembled {
    pub owner: String,
    pub operation: String,
    pub attempt: String,
    pub resources: Vec<Value>,
    pub participants: String,
    pub recipe: Value,
    pub recipe_hash: String,
}

type Attributed<T> = std::result::Result<T, (Failure, Option<&'static str>)>;

fn admit_recipe(recipe: &Value) -> Attributed<()> {
    let bytes = canonical(recipe).map_err(|f| (f, None))?;
    if bytes.len() > 65536 {
        return Err((Failure::Bound, Some("record")));
    }
    schema::validate(&bytes, "BootstrapRecipe", 65536).map_err(|f| (f, None))
}

fn assemble(
    context: &Context<'_>,
    admitted: &Admitted,
    members: &Value,
    owner: String,
) -> Attributed<Assembled> {
    assemble_selected(context, admitted, members, members, owner)
}

fn assemble_selected(
    context: &Context<'_>,
    admitted: &Admitted,
    members: &Value,
    selected: &Value,
    owner: String,
) -> Attributed<Assembled> {
    let plain = |f: Failure| (f, None);
    let operation = format!("infra-operation-{}", fresh().map_err(plain)?);
    let attempt = fresh().map_err(plain)?;
    let participants = super::participants(members).map_err(plain)?;
    let resources = Vec::new();
    for member in selected.as_array().ok_or(plain(Failure::Integrity))? {
        let machine = member["machine"]
            .as_str()
            .ok_or(plain(Failure::Integrity))?;
        require(
            crate::k3s::protocol::opaque(machine),
            Failure::Configuration,
        )
        .map_err(plain)?;
    }
    let (hosts, network) = declared(context, selected).map_err(plain)?;
    let recipe = json!({"schema":1,"scope":context.scope,"owner":owner,"operation":operation,"attempt":attempt,
        "members":members,"resources":resources,
        "index_sha256":admitted.embedded.index.sha256,"hosts":hosts,"network":network});
    admit_recipe(&recipe)?;
    let recipe_hash = hash(RECIPE_DOMAIN, &recipe).map_err(plain)?;
    Ok(Assembled {
        owner,
        operation,
        attempt,
        resources,
        participants,
        recipe,
        recipe_hash,
    })
}

fn recipe_observation(scope: &Value, assembled: &Assembled, recorded_ms: u64) -> Value {
    json!({"schema":1,"kind":"observation","scope":scope,"owner":assembled.owner,"operation":assembled.operation,
        "sequence":1,"recorded_ms":recorded_ms,"producer_ms":null,"source":{"kind":"controller","machine":null},
        "attempt":assembled.attempt,"step":null,"dispatch":null,"event":{"type":"bootstrap-recipe","recipe":assembled.recipe}})
}

fn bounds(
    scope: &Value,
    fingerprints: &Value,
    assembled: &Assembled,
    members: &[Value],
    asset_ids: &[String],
    recorded_ms: u64,
) -> std::result::Result<(), &'static str> {
    let length = |value: &Value| canonical(value).map_or(usize::MAX, |bytes| bytes.len());
    let observation = recipe_observation(scope, assembled, recorded_ms);
    if length(&observation).saturating_add(1) > 65536 {
        return Err("record");
    }
    let longest_id = asset_ids.iter().max_by_key(|id| id.len()).cloned();
    let (mut header, mut binding, mut resource) = (0usize, 0usize, 0usize);
    for (member, owned) in members.iter().zip(&assembled.resources) {
        let candidate = json!({"scope":scope,"owner":assembled.owner,"operation":assembled.operation,
            "attempt":assembled.attempt,"step":u32::MAX,"dispatch":"0".repeat(32),"recipient":member,
            "receiver_generation":u64::MAX,"request_sha256":"0".repeat(64),
            "participants_sha256":assembled.participants,"fingerprints":fingerprints});
        binding = binding.max(length(&candidate));
        resource = resource.max(length(owned));
        for (action, asset) in [
            ("inspect-host", None),
            ("inspect-generation", None),
            ("prepare-generation", None),
            ("copy-asset", longest_id.as_deref()),
            ("complete-generation", None),
        ] {
            let value = json!({"protocol":"broil-k3s-bootstrap","version":1,"action":action,
                "request_id":"0".repeat(32),"binding":candidate,"remaining_ms":7_200_000,
                "payload":{"recipe":assembled.recipe,"resource":owned,"asset":asset}});
            header = header.max(length(&value));
        }
    }
    if binding > BINDING_LIMIT {
        return Err("binding");
    }
    if resource > RESOURCE_LIMIT {
        return Err("resource");
    }
    if header > CONTROL_LIMIT {
        return Err("header");
    }
    if 14usize.saturating_add(header).saturating_add(RESERVE) > CONTROL_LIMIT {
        return Err("header-reply");
    }
    Ok(())
}

fn residue(path: &str) -> bool {
    !(path.starts_with("/usr/local/libexec/")
        || path == "/var/lib/broil/k3s/mutation.lock"
        || matches!(
            path,
            "/var/lib/broil-buildkit"
                | "/run/broil-buildkit"
                | "/var/lib/broil-nerdctl"
                | "/var/lib/cni/networks/bridge"
        ))
}

pub(super) fn foreign_installation(facts: &inspect::HostFacts) -> bool {
    facts.installation == Installation::Foreign
        || !facts.units.is_empty()
        || facts.paths.iter().any(|p| residue(p))
}

struct Inspected {
    preflight: Preflight,
    facts: Option<HostFacts>,
    prerequisites: Option<Prerequisites>,
}

fn prerequisite_input(
    context: &Context<'_>,
    recipe: &Value,
    member: &Value,
    airgap: &procedures::Asset,
) -> Result<PrerequisiteInput> {
    let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
    let hosts = recipe["hosts"].as_array().ok_or(Failure::Integrity)?;
    let address = |host: &Value| -> Result<std::net::Ipv4Addr> {
        host["node_ip"]
            .as_str()
            .and_then(|a| a.parse().ok())
            .ok_or(Failure::Integrity)
    };
    let own = hosts
        .iter()
        .find(|h| h["machine"] == machine)
        .ok_or(Failure::Integrity)?;
    let mut peers = Vec::new();
    for host in hosts.iter().filter(|h| h["machine"] != machine) {
        peers.push(address(host)?);
    }
    let network = &recipe["network"];
    let cidr = |key: &str| {
        network[key]
            .as_str()
            .and_then(Cidr::parse)
            .ok_or(Failure::Integrity)
    };
    let mut endpoints = Vec::new();
    for name in network["endpoints"].as_array().ok_or(Failure::Integrity)? {
        endpoints.push(name.as_str().ok_or(Failure::Integrity)?.to_owned());
    }
    Ok(PrerequisiteInput {
        server: member["role"] == "server",
        account: member["route"]["account"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned(),
        interface: own["interface"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned(),
        node_ip: address(own)?,
        peers,
        pod_cidr: cidr("pod_cidr")?,
        service_cidr: cidr("service_cidr")?,
        endpoints,
        airgap_filename: airgap.filename.clone(),
        airgap_size: airgap.size,
        deadline: context.procedure_deadline(),
        owned: false,
    })
}

fn decide(
    scope: &Value,
    owner: &str,
    inspected: &Inspected,
    selected: &[String],
) -> (Value, Option<HostFailure>) {
    let mut checks = Vec::new();
    let mut stop: Option<HostFailure> = None;
    let mut check =
        |stop: &mut Option<HostFailure>, name: &str, pass: Option<bool>, failure: HostFailure| {
            let status = match pass {
                None => "unknown",
                Some(true) => "pass",
                Some(false) => "fail",
            };
            if status != "pass" && stop.is_none() {
                *stop = Some(failure);
            }
            checks.push(json!({"check":name,"status":status}));
        };
    let readiness = || HostFailure::failed(FailureClass::Readiness, None);
    let profile = inspected.preflight.profile.as_ref();
    check(
        &mut stop,
        "host-profile",
        profile.map(|(os, release, architecture, init)| {
            os == "ubuntu" && release == "24.04" && architecture == "x86_64" && init == "systemd"
        }),
        HostFailure::failed(FailureClass::Readiness, Some("host-profile")),
    );
    let facts = inspected.facts.as_ref();
    let observed = inspected.prerequisites.as_ref();
    let fact = |pick: fn(&Prerequisites) -> Option<bool>| observed.and_then(pick);
    check(
        &mut stop,
        "canonical-access",
        fact(|p| p.canonical_access),
        readiness(),
    );
    check(
        &mut stop,
        "privilege",
        facts.map(|_| true),
        HostFailure::failed(FailureClass::Readiness, Some("privilege")),
    );
    check(
        &mut stop,
        "tools",
        Some(inspected.preflight.missing_tools.is_empty()),
        HostFailure::tools(&inspected.preflight.missing_tools),
    );
    if facts.is_some_and(|f| f.lock == inspect::LockFact::Held) && stop.is_none() {
        stop = Some(HostFailure::busy_writer());
    }
    check(&mut stop, "cgroups", fact(|p| p.cgroups), readiness());
    check(&mut stop, "kernel", fact(|p| p.kernel), readiness());
    check(&mut stop, "swap", fact(|p| p.swap), readiness());
    check(&mut stop, "capacity", fact(|p| p.capacity), readiness());
    check(
        &mut stop,
        "destination-storage",
        fact(|p| p.destination_storage),
        readiness(),
    );
    check(&mut stop, "interface", fact(|p| p.interface), readiness());
    check(&mut stop, "dns", fact(|p| p.dns), readiness());
    check(&mut stop, "routes", fact(|p| p.routes), readiness());
    check(&mut stop, "clock", fact(|p| p.clock), readiness());
    check(&mut stop, "ports", fact(|p| p.ports), readiness());
    let own = facts.is_some_and(|f| {
        f.claim
            .as_ref()
            .is_some_and(|c| c.scope == *scope && c.owner == owner)
    });
    let claimed = facts.is_some_and(|f| f.claim.is_some()) && !own;
    let foreign = facts.map(|f| own || !foreign_installation(f));
    check(
        &mut stop,
        "foreign-installation",
        foreign.map(|clean| clean && !claimed),
        HostFailure::failed(
            FailureClass::Ownership,
            Some(if claimed { "claimed" } else { "foreign" }),
        ),
    );
    let provisioned = facts.map(|f| {
        f.executable.state == inspect::FileState::Matching
            && f.profile.state == inspect::FileState::Matching
    });
    if provisioned == Some(false) && stop.is_none() {
        stop = Some(readiness());
    }
    check(
        &mut stop,
        "existing-generation",
        facts.map(|_| true),
        readiness(),
    );
    let cache: Option<Vec<&inspect::CacheEntryFact>> = facts.map(|f| {
        f.cache
            .entries
            .iter()
            .filter(|e| selected.contains(&e.id))
            .collect()
    });
    check(
        &mut stop,
        "bootstrap-cache",
        cache.as_ref().map(|rows| {
            rows.len() == selected.len()
                && rows
                    .iter()
                    .all(|e| e.status == inspect::EntryStatus::Present)
        }),
        HostFailure::failed(FailureClass::Readiness, Some("bootstrap-cache")),
    );
    let profile_failed = checks
        .first()
        .is_some_and(|c| c["check"] == "host-profile" && c["status"] != "pass");
    if !inspected.preflight.missing_tools.is_empty() && !profile_failed {
        stop = Some(HostFailure::tools(&inspected.preflight.missing_tools));
    }
    let domain = |value: &String, allowed: &'static str| -> &'static str {
        if value == allowed { allowed } else { "other" }
    };
    let (os, release, architecture, init) = match profile {
        Some((os, release, architecture, init)) => (
            domain(os, "ubuntu"),
            domain(release, "24.04"),
            if architecture == "x86_64" {
                "amd64"
            } else {
                "other"
            },
            domain(init, "systemd"),
        ),
        None => ("unknown", "unknown", "unknown", "unknown"),
    };
    let missing = if inspected.preflight.profile.is_some() {
        tools::missing_tools_fact(&inspected.preflight.missing_tools)
    } else {
        Value::Null
    };
    let rows = cache.map(|rows| {
        rows.iter()
            .map(|e| json!({"id":e.id,"path":e.path,"status":e.status.name()}))
            .collect::<Vec<_>>()
    });
    let count = |pick: fn(&Prerequisites) -> Option<u64>| observed.and_then(pick);
    let identity = observed
        .and_then(|p| p.mount_identity)
        .map_or(Value::Null, |(device, inode)| json!([device, inode]));
    let facts = json!({"os":os,"release":release,"architecture":architecture,"init":init,
        "logical_cpus":count(|p| p.logical_cpus),"memory_bytes":count(|p| p.memory_bytes),
        "available_bytes":count(|p| p.available_bytes),
        "available_inodes":count(|p| p.available_inodes),
        "required_bytes":count(|p| p.required_bytes),
        "required_inodes":count(|p| p.required_inodes),"mount_identity":identity,
        "cache":rows,"missing_tools":missing,"checks":checks});
    (facts, stop)
}

pub async fn prepare_hosts(
    project: &LoadedProject,
    policy: super::super::Policy,
    target: &str,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let mut local = Local::open(&context)?;
    let result = prepare(&context, &mut local).await;
    local.complete(result, &context.clock).await
}

async fn prepare(context: &Context<'_>, local: &mut Local) -> Result<Snapshot> {
    let admitted = admit(context)?;
    let members = context.members()?;
    let owner = match Recorder::owner(local).await? {
        Some(owner) => {
            let mut recorded = owner["members"].clone();
            for member in recorded.as_array_mut().ok_or(Failure::Integrity)? {
                member["node_uid"] = Value::Null;
            }
            require(
                recorded == members
                    && owner["fingerprints"] == context.owner_fingerprints
                    && owner["participants_sha256"] == super::participants(&members)?,
                Failure::Ownership,
            )?;
            owner
        }
        None => Recorder::new_owner(context, &members)?,
    };
    let owner_id = owner["owner"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let mut assembled =
        assemble(context, &admitted, &members, owner_id.clone()).map_err(|(failure, detail)| {
            local.failure_detail = detail;
            failure
        })?;
    let list = members.as_array().ok_or(Failure::Integrity)?;
    bounds(
        &context.scope,
        &context.fingerprints,
        &assembled,
        list,
        &admitted.selected,
        super::session::now()?,
    )
    .map_err(|bound| {
        local.failure_detail = Some(bound);
        Failure::Bound
    })?;
    let target = context.scope["target"].as_str().ok_or(Failure::Integrity)?;
    let mut op = Recorder::begin(
        context,
        local,
        &owner,
        Opening {
            action: "prepare-hosts",
            members: members.clone(),
            cluster: owner["cluster"].clone(),
            resources: json!([]),
            rerun: super::report::finishing_command("prepare-hosts", target, None, false),
        },
    )
    .await?;
    assembled.recipe["operation"] = json!(op.operation());
    assembled.recipe["attempt"] = json!(op.attempt());
    assembled.recipe_hash = hash(RECIPE_DOMAIN, &assembled.recipe)?;
    let run = hosts(context, &mut op, &admitted, &assembled, &owner_id).await;
    op.end(&run).await?;
    run?;
    Ok(op.local.snapshot()?.clone())
}

async fn hosts(
    context: &Context<'_>,
    op: &mut Recorder<'_>,
    admitted: &Admitted,
    assembled: &Assembled,
    owner: &str,
) -> Result<()> {
    let recipe = &assembled.recipe;
    admit_recipe(recipe).map_err(|(failure, _)| failure)?;
    require(
        hash(RECIPE_DOMAIN, recipe)? == assembled.recipe_hash,
        Failure::Integrity,
    )?;
    op.event(json!({"type":"bootstrap-recipe","recipe":recipe}))
        .await?;
    let members = recipe["members"].as_array().ok_or(Failure::Integrity)?;
    let airgap = procedures::index_assets()
        .into_iter()
        .find(|a| a.id == "k3s-airgap")
        .ok_or(Failure::Integrity)?;
    for member in members {
        let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
        let input = super::provision::inspect_input(context, machine, Vec::new())?;
        let sudo = input.sudo_route;
        let needs = prerequisite_input(context, recipe, member, &airgap)?;
        let (step, inspected) = op
            .procedure(context, member, "inspect-host", async |host| {
                let preflight = inspect::preflight(host, sudo).await?;
                if !(preflight.missing_tools.is_empty() && preflight.profile.is_some()) {
                    return Ok(Inspected {
                        preflight,
                        facts: None,
                        prerequisites: None,
                    });
                }
                let facts = inspect::inspect_host(host, &input).await?;
                let mut needs = needs.clone();
                needs.owned = facts
                    .claim
                    .as_ref()
                    .is_some_and(|c| c.scope == context.scope && c.owner == owner);
                let prerequisites = prerequisites::prerequisites(host, &needs).await?;
                Ok(Inspected {
                    preflight,
                    facts: Some(facts),
                    prerequisites: Some(prerequisites),
                })
            })
            .await?;
        let (facts, stop) = decide(&context.scope, owner, &inspected, &admitted.selected);
        op.observe(
            &step,
            member,
            json!({"type":"bootstrap-host","member":member,"facts":facts}),
        )
        .await?;
        if let Some(failure) = stop {
            return Err(op.fail(&step, member, failure).await);
        }
    }
    let participants = super::participants(&recipe["members"])?;
    let version = admitted.embedded.index.version.clone();
    for member in members {
        let mut unpublished = member.clone();
        unpublished["node_uid"] = Value::Null;
        let input = claim::ClaimInput {
            scope: context.scope.clone(),
            owner: owner.to_owned(),
            member: unpublished.clone(),
            participants_sha256: participants.clone(),
            machine: unpublished,
        };
        let (step, outcome) = op
            .procedure(context, member, "claim-host", async |host| {
                claim::claim_host(host, &input).await
            })
            .await?;
        let effect = match outcome {
            claim::ClaimOutcome::Created => "done",
            claim::ClaimOutcome::Unchanged => "unchanged",
        };
        op.facts(&step, member, json!({"claim":effect})).await?;
        let input = images::ImagesInput {
            scope: context.scope.clone(),
            owner: owner.to_owned(),
            version: version.clone(),
            airgap: airgap.clone(),
        };
        let (step, outcome) = op
            .procedure(context, member, "place-images", async |host| {
                images::place_images(host, &input).await
            })
            .await?;
        let (effect, state) = match outcome {
            images::ImagesOutcome::Copied => ("done", "verified"),
            images::ImagesOutcome::Unchanged => ("unchanged", "verified"),
        };
        op.facts(&step, member, json!({"images":effect,"state":state}))
            .await?;
    }
    Ok(())
}
