// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller::Context;
use super::leaf::{Leaf, Refused};
use super::provision::{self, Member, refused};
use super::session::now;
use super::{Failure, converge, deletion};
use crate::k3s::host::procedures::{
    inspect::{self, HostFacts, Installation},
    remove::{self as removal, RemoveInput},
};
use crate::k3s::host::status::Outcome;
use crate::k3s::{PROFILE, commands::Refusal, protocol, recreate};
use broil_config::LoadedProject;
use broil_remote::scheduler::CancellationToken;
use serde_json::{Value, json};

const OPERATION_LIMIT: u64 = 16_384;

fn from_refusal(refusal: Refusal) -> Refused {
    Refused {
        failure: refusal.failure,
        boundary: refusal.boundary,
        detail: refusal.detail,
    }
}

fn duplicate(policy: &crate::k3s::Policy) -> Leaf<crate::k3s::Policy> {
    Ok(crate::k3s::Policy {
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

fn member_values(members: &[Member]) -> Value {
    Value::Array(
        members
            .iter()
            .map(|m| json!({"member":m.name,"machine":m.machine,"role":m.role}))
            .collect(),
    )
}

fn next(target: &str) -> String {
    format!("run k3s plan {target} --action recreate --observe")
}

fn storage_paths(owner: Option<&Value>, member: &Member) -> Vec<String> {
    let recorded = owner
        .and_then(|o| deletion::recorded_replica(o, &member.machine))
        .map_or(Value::Null, Value::String);
    recreate::storage_paths(&json!({"declared":null,"recorded":recorded}))
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| p.as_str().map(str::to_owned))
        .collect()
}

struct Observed {
    members: Vec<Member>,
    hosts: Vec<Value>,
    facts: Vec<Option<HostFacts>>,
    old: deletion::OldStore,
    plan: Value,
}

fn with_privilege(plan: &mut Value, members: &[Member], unprivileged: &[bool]) {
    if !unprivileged.contains(&true) {
        return;
    }
    let listed = plan["refusals"].as_array().cloned().unwrap_or_default();
    let mut refusals = Vec::new();
    for (member, refused) in members.iter().zip(unprivileged) {
        let own = listed
            .iter()
            .filter(|r| r["subject"] == member.name.as_str())
            .cloned();
        if *refused {
            refusals.extend(
                own.filter(|r| matches!(r["detail"].as_str(), Some("host-profile" | "tools"))),
            );
            refusals.push(json!({"detail":"privilege","subject":member.name}));
        } else {
            refusals.extend(own);
        }
    }
    plan["refusals"] = json!(refusals);
    plan["approval"] = Value::Null;
    plan["decision"] = Value::Null;
}

async fn observe(context: &Context<'_>, leaf: &str) -> Leaf<Observed> {
    let target = context.scope["target"].as_str().unwrap_or("").to_owned();
    let old = deletion::old_store(
        &context.project.broil_root,
        &context.scope,
        &protocol::digest(PROFILE),
    )?;
    let operations = old.old["operations"].as_u64().ok_or(Failure::Integrity)?;
    if operations > OPERATION_LIMIT {
        return Err(refused(
            Failure::Bound,
            "size",
            format!(
                "target {target} has {operations} operations, and one recreate plan names at most {OPERATION_LIMIT}"
            ),
        ));
    }
    let members = provision::members(context, &[]);
    let mut hosts = Vec::with_capacity(members.len());
    let mut facts = Vec::with_capacity(members.len());
    let mut unprivileged = Vec::with_capacity(members.len());
    for member in &members {
        let paths = storage_paths(old.owner.as_ref(), member);
        let Some(observed) = provision::observe(context, member, paths, Some(leaf)).await? else {
            return Err(refused(
                Failure::Transport,
                "unreachable",
                format!(
                    "{} does not answer on its declared route, so restore the route and {}",
                    member.machine,
                    next(&target)
                ),
            ));
        };
        unprivileged.push(observed.unprivileged());
        hosts.push(observed.host);
        facts.push(observed.facts);
    }
    let mut plan = recreate::plan(&json!({"scope":context.scope,"target":target,
        "fingerprints":context.fingerprints,"config_sha256":context.fingerprints["config_sha256"],
        "members":member_values(&members),"hosts":hosts,"old":old.old}));
    with_privilege(&mut plan, &members, &unprivileged);
    Ok(Observed {
        members,
        hosts,
        facts,
        old,
        plan,
    })
}

fn intended(context: &Context<'_>) -> Vec<Value> {
    let members = provision::members(context, &[]);
    let effect = |action: &str, member: &Value| json!({"action":action,"image":null,"member":member,"release":null});
    let mut effects = Vec::new();
    for name in recreate::removal_order(&member_values(&members))
        .as_array()
        .into_iter()
        .flatten()
    {
        effects.push(effect("stop-services", name));
        effects.push(effect("remove-k3s", name));
        effects.push(effect("delete-host-records", name));
    }
    effects.push(effect("delete-records", &Value::Null));
    for member in &members {
        effects.push(effect("provision", &json!(member.name)));
    }
    effects.push(effect("create", &Value::Null));
    effects
}

pub(in crate::k3s) async fn plan(
    project: &LoadedProject,
    policy: crate::k3s::Policy,
    target: &str,
    observe_live: bool,
) -> Leaf<Value> {
    let prepared = converge::Prepared::new(project, &duplicate(&policy)?, target, "create")
        .map_err(from_refusal)?;
    let mut preview = prepared.plan("create", None)?;
    preview["action"] = json!("recreate");
    let context = Context::new(project, policy, target)?;
    if !observe_live {
        preview["effects"] = json!(intended(&context));
        preview["refusals"] = json!([]);
        preview["recreate"] = Value::Null;
        preview["approval"] = Value::Null;
        return Ok(preview);
    }
    let _lock = provision::target_lock(
        &project.broil_root,
        &context.scope,
        false,
        &format!("k3s plan {target} --action recreate --observe"),
    )?;
    let observed = self::observe(&context, "plan --action recreate").await?;
    preview["observed"] = json!(true);
    for key in ["recreate", "effects", "refusals", "approval"] {
        preview[key] = observed.plan[key].clone();
    }
    Ok(preview)
}

fn refusal_line(
    context: &Context<'_>,
    target: &str,
    observed: &Observed,
    entry: &Value,
) -> Refused {
    let Some(index) = observed
        .members
        .iter()
        .position(|m| entry["subject"] == m.name.as_str())
    else {
        return Failure::Integrity.into();
    };
    let machine = observed.members[index].machine.as_str();
    let host = &observed.hosts[index];
    let first = |key: &str| host[key][0].as_str().unwrap_or("").to_owned();
    match entry["detail"].as_str() {
        Some("privilege") => provision::privilege_refusal(context, machine),
        Some("host-profile") => provision::host_profile_refusal(machine, host),
        Some("tools") => provision::tools_refusal(machine, target, host),
        Some("cache" | "capacity") => {
            let found = crate::k3s::provision::cache_refusal(
                &json!({"machine":machine,"target":target,"cache":host["cache"]}),
            );
            if found.is_null() {
                return Failure::Integrity.into();
            }
            provision::admission_refusal(&found)
        }
        Some("mount") => refused(
            Failure::Readiness,
            "mount",
            format!(
                "{} on {machine} is a mount point, and recreate deletes no mount point, so unmount it and {}",
                first("mounted"),
                next(target)
            ),
        ),
        Some("replica") => refused(
            Failure::Ownership,
            "replica",
            format!(
                "{} on {machine} holds no registry replica of target {target}, so move it away and {}",
                first("storage"),
                next(target)
            ),
        ),
        _ => Failure::Integrity.into(),
    }
}

fn stale(target: &str) -> Refused {
    refused(
        Failure::Ownership,
        "stale-approval",
        format!("the observed plan changed, so {}", next(target)),
    )
}

fn stage_row(stage: &str, rows: &[(String, &'static str)]) -> Value {
    let outcome = if rows.iter().all(|(_, o)| *o == "succeeded") {
        "succeeded"
    } else if rows.iter().any(|(_, o)| *o == "interrupted") {
        "interrupted"
    } else if rows.iter().all(|(_, o)| *o == "not-run") {
        "not-run"
    } else {
        "failed"
    };
    json!({"stage":stage,"subject":null,"operations":[],"calls":[],
        "members":rows.iter().map(|(m, o)| json!({"member":m,"outcome":o,"operation":null})).collect::<Vec<_>>(),
        "outcome":outcome,"readiness":null,"failure":null,"detail":null,"waited_ms":0})
}

fn stopping(context: &Context<'_>, stop: &CancellationToken) -> bool {
    stop.is_cancelled() || context.policy.cancellation.is_cancelled()
}

struct Removal {
    rows: Vec<(String, &'static str, Value)>,
    failure: Option<(Failure, bool)>,
    stale: bool,
    subject: Option<String>,
}

fn removed(facts: &HostFacts) -> bool {
    facts.installation == Installation::Absent && facts.replicas.is_empty()
}

async fn remove(context: &Context<'_>, observed: &Observed, stop: &CancellationToken) -> Removal {
    let order = recreate::removal_order(&member_values(&observed.members));
    let host_rows = observed.plan["recreate"]["hosts"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut rows = Vec::new();
    let mut failure: Option<(Failure, bool)> = None;
    let mut stale = false;
    let mut subject = None;
    let mut effected = false;
    for name in order.as_array().into_iter().flatten() {
        let Some(index) = observed
            .members
            .iter()
            .position(|m| *name == m.name.as_str())
        else {
            continue;
        };
        let member = &observed.members[index];
        let row = &host_rows[index];
        let installation = row["installation"].clone();
        if failure.is_some() {
            rows.push((member.name.clone(), "not-run", installation));
            continue;
        }
        let replicas = row["replicas"].as_array().is_some_and(|r| !r.is_empty());
        if installation == "absent" && !replicas {
            rows.push((member.name.clone(), "succeeded", installation));
            continue;
        }
        if stopping(context, stop) {
            rows.push((member.name.clone(), "not-run", installation));
            failure = Some((Failure::Cancelled, false));
            continue;
        }
        let Some(facts) = observed.facts[index].as_ref() else {
            rows.push((member.name.clone(), "failed", installation));
            failure = Some((Failure::Integrity, false));
            continue;
        };
        let paths = storage_paths(observed.old.owner.as_ref(), member);
        let input = match provision::inspect_input(context, &member.machine, paths) {
            Ok(inspect) => RemoveInput {
                inspect,
                expected: removal::row(facts),
            },
            Err(cause) => {
                rows.push((member.name.clone(), "failed", installation));
                failure = Some((cause, false));
                continue;
            }
        };
        let result = match context.host(&member.machine, context.procedure_deadline()) {
            Ok(mut host) => removal::remove_host(&mut host, &input).await,
            Err(cause) => {
                rows.push((member.name.clone(), "failed", installation));
                failure = Some((cause, false));
                continue;
            }
        };
        let stopped = match &result.failure {
            None => None,
            Some(cut) if cut.outcome == Outcome::Interrupted => {
                rows.push((member.name.clone(), "interrupted", installation));
                failure = Some((provision::failure(cut.failure), true));
                subject = Some(member.name.clone());
                continue;
            }
            Some(cut) if cut.detail.as_deref() == Some("stale-approval") && !effected => {
                rows.push((member.name.clone(), "failed", installation));
                failure = Some((Failure::Ownership, false));
                stale = true;
                continue;
            }
            Some(cut) => Some(provision::failure(cut.failure)),
        };
        effected = true;
        let inspected = match context.host(&member.machine, context.procedure_deadline()) {
            Ok(mut host) => inspect::inspect_host(&mut host, &input.inspect)
                .await
                .map_err(|cut| provision::failure(cut.failure)),
            Err(cause) => Err(cause),
        };
        match (inspected, stopped) {
            (Err(cause), _) => {
                rows.push((member.name.clone(), "interrupted", installation));
                failure = Some((cause, true));
                subject = Some(member.name.clone());
            }
            (Ok(_), Some(stopped)) => {
                rows.push((member.name.clone(), "failed", installation));
                failure = Some((stopped, false));
            }
            (Ok(after), None) if removed(&after) => {
                rows.push((member.name.clone(), "succeeded", installation));
            }
            (Ok(_), None) => {
                rows.push((member.name.clone(), "failed", installation));
                failure = Some((Failure::Ownership, false));
            }
        }
    }
    Removal {
        rows,
        failure,
        stale,
        subject,
    }
}

struct Stop {
    stage: Value,
    failure: Failure,
    detail: Option<&'static str>,
    unknown: bool,
    provision: Option<String>,
    subject: Option<String>,
}

fn stopped(
    context: &Context<'_>,
    preview: &Value,
    stages: Vec<Value>,
    recreate_field: Value,
    stop: &Stop,
) -> Value {
    let recovery = match &stop.provision {
        Some(member) => json!({"choice":"provision","operation":null,"subject":member}),
        None => json!({"choice":"rerun","operation":null,"subject":stop.subject}),
    };
    json!({"format_version":1,"scope":context.scope,"view":"create","action":"create",
        "members":preview["members"],"stages_requested":[],"resources":[],
        "stages":stages,"operations":[],"recorded":0,"possibly_recorded":[],
        "outcome":if stop.unknown {"interrupted"} else {"failed"},"failure":stop.failure.name(),
        "detail":stop.detail,
        "stopped":{"stage":stop.stage,"subject":null},"truncated":false,
        "recovery":recovery,"recreate":recreate_field})
}

fn recreate_field(
    deleted: &Value,
    removed: &[Value],
    provisioned: &[(String, &'static str)],
) -> Value {
    json!({"deleted":deleted,"removed":removed,
        "provisioned":provisioned.iter().map(|(m, o)| json!({"member":m,"outcome":o})).collect::<Vec<_>>()})
}

pub(in crate::k3s) async fn run(
    project: &LoadedProject,
    policy: crate::k3s::Policy,
    target: &str,
    approve: &str,
    stop: CancellationToken,
) -> Leaf<(Value, bool)> {
    let prepared = converge::Prepared::new(project, &duplicate(&policy)?, target, "create")
        .map_err(from_refusal)?;
    let preview = prepared.plan("create", None)?;
    let context = Context::new(project, duplicate(&policy)?, target)?;
    let lock = provision::target_lock(
        &project.broil_root,
        &context.scope,
        true,
        &format!("k3s plan {target} --action recreate --observe"),
    )?
    .ok_or(Failure::Storage)?;
    let observed = observe(&context, "create --recreate").await?;
    if let Some(first) = observed.plan["refusals"].as_array().and_then(|r| r.first()) {
        return Err(refusal_line(&context, target, &observed, first));
    }
    if observed.plan["approval"] != approve {
        return Err(stale(target));
    }
    let delete = observed.plan["recreate"]["delete"].clone();
    let removal = remove(&context, &observed, &stop).await;
    if removal.stale {
        return Err(stale(target));
    }
    let removed_rows: Vec<(String, &'static str)> = removal
        .rows
        .iter()
        .map(|(m, o, _)| (m.clone(), *o))
        .collect();
    let removed: Vec<Value> = removal
        .rows
        .iter()
        .map(|(m, o, i)| json!({"installation":i,"member":m,"outcome":o}))
        .collect();
    let mut provisioned: Vec<(String, &'static str)> = observed
        .members
        .iter()
        .map(|m| (m.name.clone(), "not-run"))
        .collect();
    let remove_row = stage_row("remove", &removed_rows);
    if let Some((failure, unknown)) = removal.failure {
        let mut remove_row = remove_row;
        remove_row["failure"] = json!(failure.name());
        remove_row["detail"] = json!("removal");
        let stop = Stop {
            stage: json!("remove"),
            failure,
            detail: Some("removal"),
            unknown,
            provision: None,
            subject: removal.subject.clone(),
        };
        let report = stopped(
            &context,
            &preview,
            vec![remove_row, stage_row("provision", &provisioned)],
            recreate_field(&Value::Null, &removed, &provisioned),
            &stop,
        );
        return Ok((report, false));
    }
    let halted = |deleted: &Value, provisioned: &[(String, &'static str)], stop: Stop| {
        let mut provision_row = stage_row("provision", provisioned);
        if stop.stage == "provision" {
            provision_row["failure"] = json!(stop.failure.name());
            provision_row["detail"] = json!(stop.detail);
        }
        let report = stopped(
            &context,
            &preview,
            vec![remove_row.clone(), provision_row],
            recreate_field(deleted, &removed, provisioned),
            &stop,
        );
        Ok((report, false))
    };
    let deleted = json!({"operations":delete["operations"],"owner":delete["owner"],
        "releases":delete["releases"]});
    let deleting = observed.plan["effects"]
        .as_array()
        .is_some_and(|e| e.iter().any(|e| e["action"] == "delete-records"));
    if deleting {
        let done = now().and_then(|recorded_ms| {
            deletion::delete(
                &project.broil_root,
                &deletion::Deletion {
                    scope: &context.scope,
                    owner: delete["owner"].clone(),
                    approval: approve,
                    config_sha256: observed.old.marker.as_ref().map_or_else(
                        || observed.plan["recreate"]["declaration"]["recorded_sha256"].clone(),
                        |marker| marker["config_sha256"].clone(),
                    ),
                    operations: delete["operations"].as_u64().unwrap_or(0),
                    releases: delete["releases"].clone(),
                    recorded_ms,
                    predecessor: observed.old.predecessor,
                },
            )
        });
        if let Err(failure) = done {
            let stop = Stop {
                stage: json!("provision"),
                failure,
                detail: None,
                unknown: false,
                provision: None,
                subject: None,
            };
            return halted(&Value::Null, &provisioned, stop);
        }
    }
    let mut halt: Option<(Failure, Option<&'static str>, bool, Option<String>)> = None;
    for (index, member) in observed.members.iter().enumerate() {
        if stopping(&context, &stop) {
            halt = Some((Failure::Cancelled, None, false, None));
            break;
        }
        let failed = Some(member.name.clone());
        let inspected = match provision::observe(&context, member, Vec::new(), None).await {
            Ok(Some(observed)) => {
                provision::admitted(&context, member, &observed).map(|()| observed.host)
            }
            Ok(None) => Err(Failure::Transport.into()),
            Err(refusal) => Err(refusal),
        };
        let host = match inspected {
            Ok(host) => host,
            Err(refusal) => {
                provisioned[index].1 = "failed";
                halt = Some((refusal.failure, None, false, failed));
                break;
            }
        };
        let done = provision::provision_member(&context, member, &host).await;
        provisioned[index].1 = done.outcome;
        if done.outcome != "succeeded" {
            let unknown = done.outcome == "interrupted";
            halt = Some((
                done.failure.unwrap_or(Failure::Transport),
                done.detail,
                unknown,
                failed.filter(|_| !unknown),
            ));
            break;
        }
    }
    if let Some((failure, detail, unknown, member)) = halt {
        let stop = Stop {
            stage: json!("provision"),
            failure,
            detail,
            unknown,
            provision: member,
            subject: None,
        };
        return halted(&deleted, &provisioned, stop);
    }
    let first_stage = preview["stages"][0]["stage"].clone();
    let before_create = |failure: Failure| Stop {
        stage: first_stage.clone(),
        failure,
        detail: None,
        unknown: false,
        provision: None,
        subject: None,
    };
    let lent = match super::store::Lent::lend(&context.scope, lock.file()) {
        Ok(lent) => lent,
        Err(failure) => return halted(&deleted, &provisioned, before_create(failure)),
    };
    let pending = match now().and_then(|created_ms| {
        let recreated = json!({"approval":approve,"created_ms":created_ms,"deleted":deleted});
        deletion::Recreated::pending(&context.scope, recreated)
    }) {
        Ok(pending) => pending,
        Err(failure) => return halted(&deleted, &provisioned, before_create(failure)),
    };
    let created = prepared.run("create", None, stop).await;
    drop(pending);
    drop(lent);
    drop(lock);
    let (mut report, complete) = match created {
        Ok(created) => created,
        Err(failure) => {
            let stop = Stop {
                stage: first_stage.clone(),
                failure: failure.failure,
                detail: failure.detail,
                unknown: failure.failure == Failure::Transport,
                provision: None,
                subject: None,
            };
            return halted(&deleted, &provisioned, stop);
        }
    };
    report["recreate"] = recreate_field(&deleted, &removed, &provisioned);
    let mut stages = vec![remove_row, stage_row("provision", &provisioned)];
    stages.extend(report["stages"].as_array().cloned().unwrap_or_default());
    report["stages"] = json!(stages);
    Ok((report, complete))
}
