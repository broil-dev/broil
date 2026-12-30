// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, Snapshot, operation_id, report};
use crate::k3s::commands::Refusal;
use crate::k3s::history as logic;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;

fn refused(failure: Failure, boundary: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal {
        failure,
        boundary: Some(boundary),
        detail: Some(detail.into()),
    }
}

fn named(value: &Value, own: &str, found: &mut Vec<String>) {
    match value {
        Value::String(s) if operation_id(s) && s != own && !found.contains(s) => {
            found.push(s.clone());
        }
        Value::Array(items) => items.iter().for_each(|v| named(v, own, found)),
        Value::Object(map) => map.values().for_each(|v| named(v, own, found)),
        _ => {}
    }
}

fn cites(snapshot: &Snapshot) -> Vec<String> {
    let own = snapshot.request["operation"].as_str().unwrap_or("");
    let mut found = Vec::new();
    named(&snapshot.request, own, &mut found);
    for observation in &snapshot.observations {
        named(&observation["event"], own, &mut found);
    }
    found
}

fn recipe<'a>(snapshot: &'a Snapshot, key: &str) -> Option<&'a Value> {
    snapshot
        .observations
        .iter()
        .map(|o| &o["event"]["recipe"][key])
        .find(|v| !v.is_null())
}

fn text(value: Option<&Value>) -> Value {
    value
        .and_then(Value::as_str)
        .map_or(Value::Null, |s| json!(s))
}

fn subject(snapshot: &Snapshot) -> Value {
    let request = &snapshot.request;
    let own = request["operation"].clone();
    let action = request["action"].as_str().unwrap_or("");
    let release = request
        .get("release")
        .filter(|v| v.is_string())
        .cloned()
        .unwrap_or_else(|| text(recipe(snapshot, "release")));
    let application = request
        .get("application")
        .filter(|v| v.is_string())
        .cloned()
        .unwrap_or_else(|| text(recipe(snapshot, "application")));
    let consumer = if request["consumer"].is_null() && action != "prepare-node-registry" {
        Value::Null
    } else {
        let id = &request["consumer"]["projection"]["binding"]["resource"]["id"];
        json!({"resource": if id.is_string() { id.clone() } else { own.clone() }})
    };
    let resource = match action {
        "reconcile-issuer" | "reconcile-certificate" | "reconcile-registry-auth" => {
            let id = &request["resources"][0]["id"];
            if id.is_string() {
                id.clone()
            } else {
                own.clone()
            }
        }
        _ => Value::Null,
    };
    let member = recipe(snapshot, "member")
        .and_then(|m| m["member"].as_str().or(m.as_str()))
        .map_or(own.clone(), |m| json!(m));
    json!({"release": release, "application": application, "consumer": consumer,
        "resource": resource, "member": member})
}

pub(super) fn summary(scope: &Value, snapshot: &Snapshot) -> Result<Value> {
    let request = &snapshot.request;
    let action = request["action"].as_str().ok_or(Failure::Integrity)?;
    let shown = report::report(scope, "show", std::slice::from_ref(snapshot))?;
    let subject = subject(snapshot);
    let run = if matches!(action, "restart-member" | "configure-node-registries") {
        match (
            recipe(snapshot, "run"),
            recipe(snapshot, "position"),
            recipe(snapshot, "plan_sha256"),
        ) {
            (Some(run), Some(position), Some(plan)) => {
                json!({"run": run, "position": position, "plan_sha256": plan})
            }
            _ => Value::Null,
        }
    } else {
        Value::Null
    };
    let machines: Vec<Value> = request["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .map(|m| m["machine"].clone())
        .collect();
    let settles = snapshot
        .observations
        .iter()
        .find(|o| o["event"]["type"] == "release-settlement")
        .and_then(|o| {
            let mut found = Vec::new();
            named(
                &o["event"],
                request["operation"].as_str().unwrap_or(""),
                &mut found,
            );
            found.into_iter().next()
        });
    let pins: Vec<Value> = snapshot
        .observations
        .iter()
        .map(|o| &o["event"])
        .filter(|e| e["action"] == "pin-image" || e["type"] == "pin-image")
        .map(|e| json!({"machine": e["machine"], "effect": e["effect"]}))
        .collect();
    let input = json!({
        "operation": request["operation"], "sequence": request["sequence"],
        "created_ms": request["created_ms"], "action": action, "subject": subject,
        "release": subject["release"], "application": subject["application"], "run": run,
        "machines": machines, "attempts": snapshot.attempts.len(),
        "projection": {
            "outcome": shown["outcome"].as_str().unwrap_or("interrupted"),
            "completion_unknown": shown["completion_unknown"] == true,
            "cleanup_unknown": shown["cleanup_unknown"] == true,
            "recovery": shown["recovery"]["choice"].as_str().unwrap_or("none"),
        },
        "settles": settles, "pins": pins, "cites": cites(snapshot),
    });
    logic::summary::derive(&input).map_err(|_| Failure::Bound)
}

fn release_refusal(r: crate::k3s::release::Refusal) -> Refusal {
    Refusal {
        failure: match r.failure {
            "bound" => Failure::Bound,
            "storage" => Failure::Storage,
            _ => Failure::Integrity,
        },
        boundary: Some(r.boundary),
        detail: Some(r.detail),
    }
}

pub(super) fn release_stores(
    root: &std::path::Path,
    scope: &Value,
) -> Result<Vec<std::path::PathBuf>> {
    let directory = |path: &std::path::Path| match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(())),
        Ok(_) => Err(Failure::Integrity),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Failure::Storage),
    };
    let origin = crate::k3s::shared::release_store(root, scope, "", "")?;
    if directory(&origin)?.is_none() {
        return Ok(Vec::new());
    }
    let mut stores = vec![origin.clone()];
    let environments = origin.join("environments");
    if directory(&environments)?.is_some() {
        let mut names: Vec<std::ffi::OsString> = std::fs::read_dir(&environments)
            .map_err(|_| Failure::Storage)?
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<std::io::Result<_>>()
            .map_err(|_| Failure::Storage)?;
        names.sort();
        for name in names {
            let store = environments.join(name);
            directory(&store)?.ok_or(Failure::Storage)?;
            stores.push(store);
        }
    }
    Ok(stores)
}

fn history_release_stores(
    root: &std::path::Path,
    scope: &Value,
) -> std::result::Result<Vec<std::path::PathBuf>, Refusal> {
    release_stores(root, scope).map_err(|failure| {
        refused(
            failure,
            "release",
            "the release store's environments cannot be read",
        )
    })
}

fn all_releases(root: &std::path::Path, scope: &Value) -> std::result::Result<Vec<Value>, Refusal> {
    let mut records = Vec::new();
    for store in history_release_stores(root, scope)? {
        records.extend(crate::k3s::release::store::enumerate(&store).map_err(release_refusal)?);
    }
    Ok(records)
}

pub(super) fn usage(summaries: &[Value], releases: usize) -> Value {
    let operations = summaries.len() as u64;
    let warning = [operations, releases as u64]
        .iter()
        .any(|n| *n >= logic::WARNING);
    json!({"operations": operations, "limit": logic::CAP, "releases": releases,
        "release_limit": logic::CAP, "warning": warning})
}

pub(in crate::k3s) fn attach_store(root: &std::path::Path, scope: &Value, report: &mut Value) {
    let Some(fields) = report.as_object_mut() else {
        return;
    };
    if fields.contains_key("store") {
        return;
    }
    let usage = (|| -> std::result::Result<Value, Refusal> {
        let mut store = super::Store::new(
            root.to_path_buf(),
            scope.clone(),
            30_000,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        )?;
        let history = store.history_records();
        let released = store.release(tokio::time::Instant::now() + Duration::from_secs(5));
        let history = history?;
        released?;
        let releases = all_releases(root, scope)?.len();
        Ok(usage(&history.summaries, releases))
    })();
    fields.insert("store".to_owned(), usage.unwrap_or(Value::Null));
}

pub(super) fn capacity(
    target: &str,
    leaf: &str,
    previous: &[Snapshot],
    operations: u64,
    _attempts: &BTreeMap<String, u64>,
) -> Option<String> {
    store_full(target, leaf, previous.len() as u64, operations)
}

fn store_full(target: &str, leaf: &str, held: u64, operations: u64) -> Option<String> {
    if operations > 0 && held.saturating_add(operations) > logic::CAP {
        return Some(format!(
            "target {target} holds {held} of {} operation records and {leaf} needs {operations}, so run k3s plan {target} --action recreate --observe",
            logic::CAP
        ));
    }
    None
}

pub(in crate::k3s) fn workflow_room(
    root: &std::path::Path,
    scope: &Value,
    leaf: &str,
    plan: impl FnOnce(&Value, &[super::store::WaveRecord]) -> Result<Value>,
) -> std::result::Result<(), Refusal> {
    let Ok(mut store) = super::Store::new(
        root.to_path_buf(),
        scope.clone(),
        30_000,
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    ) else {
        return Ok(());
    };
    let history = store.history_records();
    store.release(tokio::time::Instant::now() + Duration::from_secs(5))?;
    let Ok(history) = history else {
        return Ok(());
    };
    let Some(owner) = history.owner.as_ref() else {
        return Ok(());
    };
    let need = logic::workflow_need(leaf, &plan(owner, &history.waves)?);
    let target = scope["target"].as_str().unwrap_or("");
    let operations = need["operations"].as_u64().unwrap_or(0);
    match store_full(target, leaf, history.summaries.len() as u64, operations) {
        Some(detail) => Err(refused(Failure::Bound, "store-full", detail)),
        None => Ok(()),
    }
}

fn incomplete(target: &str) -> Refusal {
    refused(
        Failure::Busy,
        "prune",
        format!(
            "an earlier Broil left a history cleanup unfinished, so run k3s plan {target} --action recreate --observe"
        ),
    )
}

pub(in crate::k3s) fn unfinished(
    root: &std::path::Path,
    scope: &Value,
    target: &str,
) -> std::result::Result<(), Refusal> {
    let path = root
        .join("state/infrastructure/targets")
        .join(scope["hash"].as_str().ok_or(Failure::Integrity)?)
        .join("history/intent.json");
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(_) => return Err(Failure::Storage.into()),
    };
    let intent = logic::intent::decode(&raw).map_err(|_| Failure::Integrity)?;
    if intent["phase"] == "local" {
        return Err(incomplete(target));
    }
    Ok(())
}

pub(in crate::k3s) fn pruned_operations(
    root: &std::path::Path,
    scope: &Value,
) -> std::result::Result<Option<u64>, Refusal> {
    let path = root
        .join("state/infrastructure/targets")
        .join(scope["hash"].as_str().ok_or(Failure::Integrity)?)
        .join("history/checkpoint.json");
    let raw = match std::fs::read(&path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Failure::Storage.into()),
    };
    let checkpoint = logic::checkpoint::decode(&raw).map_err(|_| Failure::Integrity)?;
    if checkpoint["scope"] != *scope {
        return Err(Failure::Ownership.into());
    }
    Ok(checkpoint["pruned_operations"].as_u64().filter(|n| *n > 0))
}
