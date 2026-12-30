// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller::Context;
use super::leaf::{
    Leaf, Refused, Reported, lifecycle_envelope, list, operation_summary, owned, records, refused,
    releases, store_usage,
};
use super::provision;
use super::session::{Local, Opening, Recorder};
use super::{Failure, Result, Snapshot, canonical, hash, require, schema};
use crate::k3s::history as logic;
use crate::k3s::host::SshHost;
use crate::k3s::host::procedures::reset::{self as procedures, Chunk, ResetFacts, ResetObject};
use crate::k3s::host::status::{FailureClass, HostFailure};
use crate::k3s::release;
use broil_config::LoadedProject;
use broil_config::k3s::select;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::time::Duration;

const RECIPE: &str = "reset-recipe";
const OBSERVATION: &str = "reset-observation";
const TAGS: [&str; 4] = [
    "inspect-reset",
    "delete-namespaces",
    "delete-objects",
    "wait-reset",
];
const RECIPE_LIMIT: usize = 16_384;
const WAIT_MARGIN_MS: u64 = 30_000;

fn set_hash(set: &Value) -> Result<String> {
    hash("broil-k3s-reset-set-v1", set)
}

fn plan_command(target: &str) -> String {
    format!("k3s plan {target} --action reset --observe")
}

fn no_cluster(target: &str) -> Refused {
    refused(
        Failure::Readiness,
        "cluster",
        format!("target {target} has no published cluster, so run k3s create {target}"),
    )
}

fn stale(target: &str) -> Refused {
    refused(
        Failure::Ownership,
        "stale-approval",
        format!("the observed plan changed, so run {}", plan_command(target)),
    )
}

fn declared_scope(project: &LoadedProject, environment: &str, target: &str) -> Leaf<Value> {
    let selected = select::select(project, Some(OsStr::new(environment)), target)
        .map_err(|_| Failure::Configuration)?;
    Ok(super::scope(
        &project.broil_root,
        selected.environment,
        target,
    )?)
}

fn recorded(project: &LoadedProject, scope: &Value, target: &str) -> Leaf<()> {
    let hash = scope["hash"].as_str().ok_or(Failure::Integrity)?;
    let owner = project
        .broil_root
        .join("state/infrastructure/targets")
        .join(hash)
        .join("owner.json");
    match std::fs::symlink_metadata(&owner) {
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Err(no_cluster(target)),
        Err(_) => Err(Failure::Storage.into()),
    }
}

fn projection(scope: &Value, observed: bool) -> Value {
    json!({"format_version":1,"scope":scope,"view":"plan","action":"reset","observed":observed,
        "members":[],"effects":[],"reset":null,"refusals":[],"approval":null,"store":null})
}

fn object_row(object: &ResetObject) -> Value {
    json!({"kind":object.kind,"name":object.name,"namespace":object.namespace})
}

fn object_rows(objects: &[ResetObject]) -> Value {
    Value::Array(objects.iter().map(object_row).collect())
}

fn names(rows: &[Value]) -> Result<Vec<String>> {
    rows.iter()
        .map(|n| n.as_str().map(str::to_owned).ok_or(Failure::Integrity))
        .collect()
}

fn classified(facts: &ResetFacts) -> (Value, Value) {
    (
        json!({"namespaces":facts.namespaces.delete,"objects":object_rows(&facts.objects.delete)}),
        json!({"namespaces":facts.namespaces.keep,"objects":object_rows(&facts.objects.keep)}),
    )
}

fn unrecorded(failure: &HostFailure, target: &str, machine: &str) -> Refused {
    if failure.failure == FailureClass::Busy && failure.detail.as_deref() == Some("writer") {
        return refused(
            Failure::Busy,
            "writer",
            crate::k3s::shared::busy_writer_for("reset", target, None, machine),
        );
    }
    provision::host_refusal(failure)
}

struct Admission {
    owner: Value,
    members: Vec<Value>,
    api_server: usize,
    previous: Vec<Snapshot>,
    stored: usize,
    delete: Value,
    keep: Value,
    plan: Value,
}

fn recipe(
    context: &Context<'_>,
    owner: &Value,
    api_server: &Value,
    operation: &str,
    delete: &Value,
    keep: &Value,
) -> Result<Value> {
    let recipe = json!({"scope":context.scope,"owner":owner["owner"],"operation":operation,
        "cluster":owner["cluster"],"api_server":api_server,"delete_sha256":set_hash(delete)?,
        "keep_sha256":set_hash(keep)?,"version":1,
        "profile_sha256":context.fingerprints["profile_sha256"]});
    schema::validate(&canonical(&recipe)?, "ResetRecipe", RECIPE_LIMIT)?;
    Ok(recipe)
}

async fn admit(
    context: &Context<'_>,
    local: &mut Local,
    target: &str,
    approve: Option<&str>,
) -> Leaf<Admission> {
    let (previous, owner) = match records(local).await {
        Ok(found) => found,
        Err(Failure::Ownership) => return Err(no_cluster(target)),
        Err(failure) => return Err(failure.into()),
    };
    if owner["cluster"].is_null() {
        return Err(no_cluster(target));
    }
    let members = owned(context, &owner)?;
    let api_server = members
        .iter()
        .position(|m| m["role"] == "server")
        .ok_or(Failure::Ownership)?;
    if approve.is_some() {
        let need = logic::need("reset", &json!({}));
        let operations = need["operations"].as_u64().unwrap_or(1);
        if let Some(detail) =
            super::history::capacity(target, "reset", &previous, operations, &BTreeMap::new())
        {
            return Err(refused(Failure::Bound, "store-full", detail));
        }
    }
    let owner_id = owner["owner"].as_str().ok_or(Failure::Integrity)?;
    let machine = members[api_server]["machine"]
        .as_str()
        .ok_or(Failure::Integrity)?;
    let mut host = context.host(machine, context.procedure_deadline())?;
    let facts = procedures::inspect_reset(&mut host, owner_id)
        .await
        .map_err(|failure| unrecorded(&failure, target, machine))?;
    let (delete, keep) = classified(&facts);
    release::reset_steps(&json!({"target":target,"participants":members.len(),
        "namespaces":list(&delete["namespaces"]).len(),"objects":list(&delete["objects"]).len(),
        "terminating_namespaces":facts.terminating.namespaces.len(),
        "terminating_objects":facts.terminating.objects.len()}))
    .map_err(|refusal| refused(Failure::Bound, refusal.boundary, refusal.detail))?;
    let plan = release::reset_plan(&json!({"scope":context.scope,"owner":owner["owner"],
        "cluster":owner["cluster"],"members":members,"fingerprints":context.fingerprints,
        "delete":delete,"keep":keep}));
    if let Some(approval) = approve {
        if plan["approval"] != approval {
            return Err(stale(target));
        }
    }
    Ok(Admission {
        owner,
        members,
        api_server,
        previous,
        stored: releases(context)?.len(),
        delete,
        keep,
        plan,
    })
}

pub(in crate::k3s) async fn plan(
    project: &LoadedProject,
    policy: crate::k3s::Policy,
    target: &str,
    observe: bool,
) -> Leaf<Value> {
    let scope = declared_scope(project, &policy.environment, target)?;
    if !observe {
        let mut report = projection(&scope, false);
        report["effects"] = json!([
            {"action":"delete-namespaces","image":null,"member":null,"release":null},
            {"action":"delete-default-objects","image":null,"member":null,"release":null},
        ]);
        return Ok(report);
    }
    recorded(project, &scope, target)?;
    let context = Context::new(project, policy, target)?;
    provision::deleting(&context)?;
    let _target = provision::hold_target(
        &project.broil_root,
        &context.scope,
        false,
        &plan_command(target),
    )?;
    let mut local = Local::open(&context)?;
    let admitted = admit(&context, &mut local, target, None).await;
    let released = local.finish(&context.clock).await;
    let admission = admitted?;
    released?;
    let mut report = projection(&context.scope, true);
    report["members"] = Value::Array(admission.members.clone());
    report["effects"] = admission.plan["effects"].clone();
    report["reset"] = admission.plan["reset"].clone();
    report["approval"] = admission.plan["approval"].clone();
    report["store"] = store_usage(&admission.previous, None, admission.stored);
    Ok(report)
}

async fn step<T>(
    context: &Context<'_>,
    recorder: &mut Recorder<'_>,
    member: &Value,
    action: &'static str,
    run: impl AsyncFnOnce(&mut SshHost) -> std::result::Result<T, HostFailure>,
    facts: impl FnOnce(&T) -> Result<Value>,
) -> Result<(Value, T)> {
    let (step, value) = recorder.procedure(context, member, action, run).await?;
    let event = json!({"type":OBSERVATION,"member":member,"action":action,"facts":facts(&value)?});
    recorder.observe(&step, member, event).await?;
    Ok((step, value))
}

fn fact(key: &str, value: Value) -> Value {
    let mut fact = json!({"namespaces":null,"objects":null,"deleted":null,"pending":null});
    fact[key] = value;
    fact
}

async fn run(
    context: &Context<'_>,
    recorder: &mut Recorder<'_>,
    admission: &Admission,
) -> Result<()> {
    let member = admission.members[admission.api_server].clone();
    let owner = admission.owner["owner"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let (inspected, facts) = step(
        context,
        recorder,
        &member,
        "inspect-reset",
        async |host| procedures::inspect_reset(host, &owner).await,
        |facts: &ResetFacts| {
            let (delete, keep) = classified(facts);
            Ok(
                json!({"delete_sha256":set_hash(&delete)?,"keep_sha256":set_hash(&keep)?,
                "namespaces":facts.namespaces.delete.len(),"objects":facts.objects.delete.len()}),
            )
        },
    )
    .await?;
    let (delete, keep) = classified(&facts);
    if delete != admission.delete || keep != admission.keep {
        let failure = HostFailure::failed(FailureClass::Ownership, None);
        return Err(recorder.fail(&inspected, &member, failure).await);
    }
    let chunks = release::reset_chunks(&admission.delete);
    let namespaces: Vec<Vec<String>> = list(&chunks["namespaces"])
        .iter()
        .map(|c| names(list(c)))
        .collect::<Result<_>>()?;
    let objects: Vec<Vec<ResetObject>> = facts
        .objects
        .delete
        .chunks(release::OBJECT_CHUNK)
        .map(<[ResetObject]>::to_vec)
        .collect();
    for chunk in &namespaces {
        step(
            context,
            recorder,
            &member,
            "delete-namespaces",
            async |host| procedures::delete_namespaces(host, &owner, chunk).await,
            |deleted: &Vec<String>| Ok(fact("deleted", json!(deleted))),
        )
        .await?;
    }
    for chunk in &objects {
        step(
            context,
            recorder,
            &member,
            "delete-objects",
            async |host| procedures::delete_objects(host, &owner, chunk).await,
            |deleted: &Vec<ResetObject>| Ok(fact("deleted", object_rows(deleted))),
        )
        .await?;
    }
    let first = Duration::from_millis(
        (context.selected.step_timeout.seconds * 1000).saturating_sub(WAIT_MARGIN_MS),
    );
    let until = tokio::time::Instant::now() + first;
    for chunk in waits(&namespaces.concat(), &facts.objects.delete, &facts) {
        let wait = until.saturating_duration_since(tokio::time::Instant::now());
        let (waited, pending) = step(
            context,
            recorder,
            &member,
            "wait-reset",
            async |host| procedures::wait_reset(host, &owner, &chunk, wait).await,
            |pending: &Vec<ResetObject>| Ok(fact("pending", object_rows(pending))),
        )
        .await?;
        if !pending.is_empty() {
            let failure = HostFailure::failed(FailureClass::Timeout, None);
            let failed = recorder.fail(&waited, &member, failure).await;
            recorder.local.failure_detail = Some("terminating");
            return Err(failed);
        }
    }
    Ok(())
}

fn waits(namespaces: &[String], objects: &[ResetObject], facts: &ResetFacts) -> Vec<Chunk> {
    let terminating = &facts.terminating;
    release::wait_chunks(
        namespaces,
        &terminating.namespaces,
        release::NAMESPACE_CHUNK,
    )
    .into_iter()
    .map(Chunk::Namespaces)
    .chain(
        release::wait_chunks(objects, &terminating.objects, release::OBJECT_CHUNK)
            .into_iter()
            .map(Chunk::Objects),
    )
    .collect()
}

fn observed<'s>(snapshot: &'s Snapshot, action: &'s str) -> impl Iterator<Item = &'s Value> {
    snapshot
        .observations
        .iter()
        .filter(move |o| o["event"]["type"] == OBSERVATION && o["event"]["action"] == action)
        .map(|o| &o["event"]["facts"])
}

fn sort_objects(objects: &mut Vec<Value>) {
    objects.sort_by(|a, b| {
        (a["kind"].as_str(), a["name"].as_str()).cmp(&(b["kind"].as_str(), b["name"].as_str()))
    });
    objects.dedup();
}

fn deleted(snapshot: &Snapshot) -> Value {
    let mut namespaces: Vec<Value> = observed(snapshot, "delete-namespaces")
        .flat_map(|f| list(&f["deleted"]).to_vec())
        .collect();
    namespaces.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    namespaces.dedup();
    let mut objects: Vec<Value> = observed(snapshot, "delete-objects")
        .flat_map(|f| list(&f["deleted"]).to_vec())
        .collect();
    sort_objects(&mut objects);
    json!({"namespaces":namespaces,"objects":objects})
}

fn pending(snapshot: &Snapshot) -> Value {
    let mut rows: Vec<Value> = observed(snapshot, "wait-reset")
        .flat_map(|f| list(&f["pending"]).to_vec())
        .collect();
    sort_objects(&mut rows);
    Value::Array(rows)
}

fn waited_ms(snapshot: &Snapshot) -> u64 {
    let Some(start) = snapshot
        .steps
        .iter()
        .find(|s| s["action"] == "host:wait-reset")
        .and_then(|s| s["created_ms"].as_u64())
    else {
        return 0;
    };
    let end = snapshot
        .observations
        .iter()
        .filter(|o| o["event"]["type"] == OBSERVATION && o["event"]["action"] == "wait-reset")
        .filter_map(|o| o["recorded_ms"].as_u64())
        .max()
        .unwrap_or(start);
    end.saturating_sub(start)
}

fn report(
    context: &Context<'_>,
    admission: &Admission,
    snapshot: &Snapshot,
    store: Value,
    detail: Option<&'static str>,
    subject: Option<String>,
) -> Value {
    let mut report = lifecycle_envelope(context, "reset", store);
    let summary = operation_summary(snapshot);
    report["deleted"] = deleted(snapshot);
    report["kept"] = admission.keep.clone();
    report["pending"] = pending(snapshot);
    report["releases"] = json!([]);
    report["waited_ms"] = json!(waited_ms(snapshot));
    report["outcome"] = summary["outcome"].clone();
    report["failure"] = summary["failure"].clone();
    report["operations"] = json!([summary]);
    let succeeded = summary["outcome"] == "succeeded";
    let interrupted = summary["outcome"] == "interrupted";
    if !succeeded && !interrupted {
        report["detail"] = json!(detail);
    }
    report["recovery"] = if succeeded {
        json!({"choice":"none","operation":null,"subject":null})
    } else {
        json!({"choice":"rerun","operation":summary["operation"],
            "subject":if interrupted {json!(subject)} else {Value::Null}})
    };
    report
}

pub(in crate::k3s) async fn reset(
    project: &LoadedProject,
    policy: crate::k3s::Policy,
    target: &str,
    approve: &str,
) -> Leaf<Reported> {
    let scope = declared_scope(project, &policy.environment, target)?;
    recorded(project, &scope, target)?;
    let context = Context::new(project, policy, target)?;
    provision::deleting(&context)?;
    let mut local = Local::open(&context)?;
    let admission = match admit(&context, &mut local, target, Some(approve)).await {
        Ok(admission) => admission,
        Err(refusal) => {
            let _released = local.failure(refusal.failure, &context.clock).await;
            return Err(refusal);
        }
    };
    let owner = admission.owner.clone();
    let opening = Opening {
        action: "reset",
        members: Value::Array(admission.members.clone()),
        cluster: owner["cluster"].clone(),
        resources: json!([]),
        rerun: plan_command(target),
    };
    let mut recorder = match Recorder::begin(&context, &mut local, &owner, opening).await {
        Ok(recorder) => recorder,
        Err(failure) => return Err(local.failure(failure, &context.clock).await.into()),
    };
    let result = match recipe(
        &context,
        &owner,
        &admission.members[admission.api_server],
        recorder.operation(),
        &admission.delete,
        &admission.keep,
    ) {
        Ok(recipe) => match recorder.event(json!({"type":RECIPE,"recipe":recipe})).await {
            Ok(()) => Box::pin(run(&context, &mut recorder, &admission)).await,
            Err(failure) => Err(failure),
        },
        Err(failure) => Err(failure),
    };
    let ended = recorder.end(&result).await;
    let subject = recorder.subject.take();
    drop(recorder);
    let result = result.and(ended);
    let snapshot = local.snapshot().ok().cloned();
    let detail = local.failure_detail;
    let finished = local.complete(result, &context.clock).await;
    let (snapshot, failed) = match finished {
        Ok(()) => (snapshot, None),
        Err(failure) => (
            failure.snapshot.map(|s| *s).or(snapshot),
            Some(failure.failure),
        ),
    };
    let snapshot = snapshot.ok_or(Failure::Integrity)?;
    let store = store_usage(&admission.previous, Some(&snapshot), admission.stored);
    let mut report = report(&context, &admission, &snapshot, store, detail, subject);
    if let Some(failure) = failed {
        if report["outcome"] == "interrupted" && report["failure"].is_null() {
            report["failure"] = json!(failure.name());
        }
    }
    let complete = report["outcome"] == "succeeded";
    Ok((report, complete))
}

impl Snapshot {
    pub(super) fn reset_payload(&self, step: &Value) -> Result<()> {
        let refs = list(&step["payload_observations"]);
        require(
            refs.len() == 1 && self.request["action"] == "reset",
            Failure::Integrity,
        )?;
        let recipe_event = self
            .observations
            .iter()
            .find(|o| o["sequence"] == refs[0])
            .ok_or(Failure::Integrity)?;
        require(
            recipe_event["event"]["type"] == RECIPE
                && recipe_event["operation"] == step["operation"]
                && recipe_event["attempt"] == step["attempt"],
            Failure::Ownership,
        )?;
        let recipe = &recipe_event["event"]["recipe"];
        let tag = step["action"]
            .as_str()
            .and_then(|a| a.strip_prefix("lifecycle:release-"));
        require(
            tag.is_some_and(|t| TAGS.contains(&t))
                && recipe["scope"] == self.request["scope"]
                && recipe["owner"] == self.request["owner"]
                && recipe["operation"] == self.request["operation"]
                && recipe["cluster"] == self.request["cluster"]
                && recipe["profile_sha256"] == self.request["fingerprints"]["profile_sha256"]
                && step["recipient"] == recipe["api_server"]
                && list(&self.request["members"]).contains(&step["recipient"])
                && step["resource"].is_null(),
            Failure::Ownership,
        )
    }
}
