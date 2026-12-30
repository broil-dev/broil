// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, Snapshot, require};
use serde_json::{Value, json};
use std::io::Write;

pub(super) fn readiness() -> Value {
    json!({"api":"unobserved","quorum":"unobserved","nodes":"unobserved",
        "services":"unobserved","storage":"unobserved","publication":"unobserved"})
}

fn clean_refusal(snapshot: &Snapshot, attempt: &Value) -> bool {
    let action = snapshot.request["action"].as_str().unwrap_or("");
    if !matches!(action, "prepare-hosts" | "create-server") {
        return false;
    }
    let mut refused = false;
    let mut inspected = false;
    for step in snapshot
        .steps
        .iter()
        .filter(|s| s["attempt"] == attempt["attempt"])
    {
        let observation = match (action, step["action"].as_str()) {
            ("prepare-hosts", Some("bootstrap:inspect-host")) => "bootstrap-host",
            (
                "create-server",
                Some("lifecycle:inspect-installation" | "lifecycle:inspect-owned-server"),
            ) => "lifecycle-installation",
            _ => return false,
        };
        let events: Vec<_> = snapshot
            .observations
            .iter()
            .filter(|o| {
                o["attempt"] == step["attempt"]
                    && o["step"] == step["step"]
                    && o["dispatch"] == step["dispatch"]
            })
            .collect();
        if !events
            .iter()
            .any(|o| o["source"]["kind"] == "receiver" && o["event"]["type"] == observation)
            || !events.iter().any(|o| {
                o["event"]["type"] == "dispatch"
                    && o["event"]["transport"]["exit"] == 0
                    && o["event"]["transport"]["signal"].is_null()
                    && o["event"]["transport"]["input_released"] == true
                    && o["event"]["transport"]["staging_cleanup"] == "clean"
            })
        {
            return false;
        }
        if events.iter().any(|o| {
            let event = &o["event"];
            (event["type"] == "dispatch"
                && (event["transport"]["exit"] != 0
                    || !event["transport"]["signal"].is_null()
                    || event["transport"]["input_released"] != true
                    || event["transport"]["staging_cleanup"] != "clean"))
                || (event["type"] == "failure"
                    && (event["completion_unknown"] != false || event["cleanup_unknown"] != false))
        }) {
            return false;
        }
        inspected = true;
        refused |= events.iter().any(|o| {
            o["event"]["type"] == "failure"
                && o["event"]["outcome"] == "failed"
                && o["event"]["completion_unknown"] == false
                && o["event"]["cleanup_unknown"] == false
                && if action == "prepare-hosts" {
                    o["event"]["failure"] == "readiness"
                } else {
                    o["event"]["failure"] == "ownership"
                        && events.iter().any(|o| {
                            o["event"]["type"] == "lifecycle-installation"
                                && o["event"]["class"] == "foreign"
                        })
                }
        });
    }
    inspected && refused
}

fn earlier(snapshot: &Snapshot) -> (&'static str, Value) {
    let mut outcome = "succeeded";
    let mut failure = Value::Null;
    let mut unknown = snapshot.attempts.iter().any(|attempt| {
        !clean_refusal(snapshot, attempt)
            && attempt["steps"].as_array().is_none_or(|ids| {
                ids.iter().any(|id| {
                    !snapshot
                        .steps
                        .iter()
                        .any(|step| step["step"] == *id && step["attempt"] == attempt["attempt"])
                })
            })
    });
    let mut cleanup = false;
    let release = super::super::release::UNKNOWN_RUN_ACTIONS
        .iter()
        .any(|action| snapshot.request["action"] == *action);
    let mut dispatch_failure = Value::Null;
    for step in &snapshot.steps {
        let mut receipt = None;
        let mut undispatched = None;
        let mut dispatched_failure = None;
        let readonly = step["action"]
            .as_str()
            .is_some_and(super::provenance::receiptless);
        let mut inspected = false;
        let mut failed_read = false;
        let mut settled = false;
        for observation in &snapshot.observations {
            if observation["attempt"] != step["attempt"]
                || observation["step"] != step["step"]
                || observation["dispatch"] != step["dispatch"]
            {
                continue;
            }
            let event = &observation["event"];
            if matches!(
                event["type"].as_str(),
                Some(
                    "bootstrap-host"
                        | "bootstrap-generation"
                        | "lifecycle-installation"
                        | "server-membership"
                        | "agent-membership"
                        | "network-observation"
                        | "addon-observation"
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
                        | "delivery-observation"
                        | "node-observation"
                        | "member-observation"
                        | "release-observation"
                        | "reset-observation"
                        | "release-hook"
                        | "inspection"
                )
            ) {
                inspected = true;
            }
            if event["type"] == "receiver" {
                let terminal = &event["receipt"];
                if terminal["binding"]["dispatch"] == step["dispatch"]
                    && terminal["action"] == step["action"]
                    && terminal["payload_sha256"] == step["payload_sha256"]
                {
                    receipt = Some(terminal);
                }
            }
            if matches!(event["type"].as_str(), Some("dispatch" | "receiver")) {
                let transport = &event["transport"];
                cleanup |=
                    transport["input_released"] != true || transport["staging_cleanup"] != "clean";
                if event["type"] == "dispatch" && transport["dispatch"] == "none" {
                    undispatched = Some(event);
                }
                if event["type"] == "dispatch" && !event["failure"].is_null() {
                    dispatched_failure.get_or_insert(&event["failure"]);
                }
            }
            if event["type"] == "failure" {
                failed_read |= readonly && event["outcome"] == "failed";
                settled |= event["outcome"] == "failed"
                    && event["completion_unknown"] != true
                    && event["cleanup_unknown"] != true;
                unknown |= event["outcome"] == "interrupted";
                unknown |= event["completion_unknown"] == true;
                cleanup |= event["cleanup_unknown"] == true;
                if outcome == "succeeded" && event["outcome"] == "failed" {
                    outcome = "failed";
                }
                if failure.is_null() {
                    failure = event["failure"].clone();
                }
            }
        }
        match receipt {
            Some(receipt)
                if receipt["outcome"] == "succeeded" && receipt["effect"] == "complete" => {}
            Some(receipt)
                if receipt["outcome"] == "succeeded"
                    && receipt["effect"] == "absent"
                    && matches!(
                        receipt["action"].as_str(),
                        Some(
                            "lifecycle:release-delete-namespaces"
                                | "lifecycle:release-delete-objects"
                        )
                    ) => {}
            Some(receipt)
                if receipt["effect"] == "absent"
                    || receipt["effect"] == "partial"
                        && receipt["outcome"] == "failed"
                        && (step["action"]
                            .as_str()
                            .is_some_and(|a| a.starts_with("lifecycle:delivery-"))
                            || receipt["action"] == "lifecycle:node-evict"
                            || receipt["action"] == "lifecycle:release-apply-objects"
                            || receipt["action"] == "lifecycle:release-delete-namespaces"
                            || receipt["action"] == "lifecycle:release-delete-objects") =>
            {
                if outcome == "succeeded" {
                    outcome = if receipt["outcome"] == "cancelled" {
                        "cancelled"
                    } else {
                        "failed"
                    };
                    failure = receipt["failure"].clone();
                }
            }
            Some(receipt) => {
                unknown = true;
                if release && failure.is_null() {
                    failure = receipt["failure"].clone();
                }
                if dispatch_failure.is_null() {
                    dispatch_failure = dispatched_failure.cloned().unwrap_or(Value::Null);
                }
            }
            None if readonly && (inspected || failed_read) => {}
            None if settled => {}
            None => match undispatched {
                Some(event)
                    if event["outcome"] == "succeeded"
                        && event["failure"].is_null()
                        && event["transport"] == super::provenance::undispatched_transport() => {}
                Some(event) if event["outcome"] == "failed" || event["outcome"] == "cancelled" => {
                    if outcome == "succeeded" {
                        outcome = if event["outcome"] == "cancelled" {
                            "cancelled"
                        } else {
                            "failed"
                        };
                        failure = event["failure"].clone();
                    }
                }
                _ => {
                    unknown = true;
                    if dispatch_failure.is_null() {
                        dispatch_failure = dispatched_failure.cloned().unwrap_or(Value::Null);
                    }
                }
            },
        }
    }
    if snapshot
        .observations
        .iter()
        .any(|o| o["event"]["type"] == "release-settlement")
    {
        unknown = false;
        if outcome == "succeeded" {
            outcome = "failed";
        }
    }
    if unknown || cleanup {
        outcome = "unknown";
    }
    if release && outcome == "unknown" && failure.is_null() {
        failure = if dispatch_failure.is_null() {
            snapshot
                .observations
                .iter()
                .find(|o| o["step"].is_null() && o["event"]["type"] == "failure")
                .map_or(Value::Null, |o| o["event"]["failure"].clone())
        } else {
            dispatch_failure
        };
    }
    if outcome == "unknown" {
        outcome = "interrupted";
    }
    (outcome, failure)
}

fn current(snapshot: &Snapshot) -> (&'static str, Value) {
    let failure = snapshot
        .observations
        .iter()
        .map(|o| &o["event"])
        .find(|e| e["type"] == "failure");
    if let Some(event) = failure {
        let outcome = match event["outcome"].as_str() {
            Some("cancelled") => "cancelled",
            Some("failed") => "failed",
            _ => "interrupted",
        };
        return (outcome, event["failure"].clone());
    }
    let recovered = snapshot
        .observations
        .iter()
        .any(|o| o["event"]["type"] == "recovery");
    (
        if recovered {
            "succeeded"
        } else {
            "interrupted"
        },
        Value::Null,
    )
}

fn projection(snapshot: &Snapshot) -> (&'static str, Value) {
    let own_failure = snapshot.observations.iter().any(|o| {
        !o["step"].is_null()
            && o["event"]["type"] == "failure"
            && o["event"].as_object().is_some_and(|e| e.len() == 3)
    });
    if snapshot.request["schema"] == 3 || own_failure {
        current(snapshot)
    } else {
        earlier(snapshot)
    }
}

pub(super) fn summary(snapshot: &Snapshot) -> Value {
    let (outcome, failure) = projection(snapshot);
    json!({"operation":snapshot.request["operation"],"created_ms":snapshot.request["created_ms"],
        "action":snapshot.request["action"],"outcome":outcome,"failure":failure})
}

fn joined(snapshot: &Snapshot) -> Option<&str> {
    snapshot
        .observations
        .iter()
        .map(|o| &o["event"])
        .find(|e| {
            matches!(
                e["type"].as_str(),
                Some("server-join-recipe" | "agent-join-recipe")
            )
        })
        .and_then(|e| e["recipe"]["member"]["member"].as_str())
        .or_else(|| {
            snapshot
                .steps
                .last()
                .and_then(|s| s["recipient"]["member"].as_str())
        })
}

pub(in crate::k3s) fn finishing_command(
    action: &str,
    target: &str,
    member: Option<&str>,
    waved: bool,
) -> String {
    match (action, member) {
        (
            "prepare-hosts"
            | "prepare-state"
            | "create-server"
            | "prepare-server-inputs"
            | "reconcile-network",
            _,
        ) => format!("k3s create {target}"),
        ("join-agent", _) if waved => format!("k3s node join-agents {target}"),
        ("join-server" | "join-agent", Some(member)) => {
            format!("k3s node join {target} {member}")
        }
        ("join-agent", None) => format!("k3s node join-agents {target}"),
        ("reset", _) => format!("k3s plan {target} --action reset --observe"),
        _ => format!("k3s plan {target} --action recreate --observe"),
    }
}

fn recovery(snapshot: &Snapshot, outcome: &str, failure: &Value) -> Value {
    if outcome != "interrupted" && !(outcome == "failed" && failure == "busy") {
        return json!({"choice":"none","command":null});
    }
    let action = snapshot.request["action"].as_str().unwrap_or("");
    let target = snapshot.request["scope"]["target"].as_str().unwrap_or("");
    let recorded = snapshot.observations.iter().rev().find_map(|o| {
        let event = &o["event"];
        (event["type"] == "recovery" && event["choice"] == "rerun")
            .then(|| event["command"].as_str())
            .flatten()
    });
    if let Some(command) = recorded {
        return json!({"choice":"rerun","command":command});
    }
    json!({"choice":"rerun","command":finishing_command(action, target, joined(snapshot), false)})
}

fn aggregate<'a>(outcomes: impl Iterator<Item = &'a str> + Clone) -> Value {
    for outcome in [
        "pending",
        "running",
        "interrupted",
        "cancelled",
        "failed",
        "succeeded",
    ] {
        if outcomes.clone().any(|o| o == outcome) {
            return json!(outcome);
        }
    }
    Value::Null
}

fn read_outcome(value: &Value) -> &str {
    match value["outcome"].as_str() {
        Some("unknown") | None => "interrupted",
        Some(outcome) => outcome,
    }
}

pub(in crate::k3s) fn listed(
    scope: &Value,
    snapshots: &[Snapshot],
    unlisted: &[Value],
) -> Result<Value> {
    let mut value = report(scope, "list", snapshots)?;
    if unlisted.is_empty() {
        return Ok(value);
    }
    let rows = value["operations"].as_array().cloned().unwrap_or_default();
    let all: Vec<&Value> = rows.iter().chain(unlisted).collect();
    value["truncated"] = json!(true);
    value["outcome"] = aggregate(all.iter().map(|v| read_outcome(v)));
    Ok(value)
}

pub(in crate::k3s) fn report(scope: &Value, view: &str, snapshots: &[Snapshot]) -> Result<Value> {
    let mut value = json!({"format_version":1,"scope":scope,"view":view,"operation":null,"attempt":null,"action":null,
        "request":null,"attempts":[],"steps":[],"observations":[],"operations":[],"members":[],"resources":[],"readiness":readiness(),
        "outcome":null,"failure":null,"truncated":false,"recovery":{"choice":"none","command":null}});
    if view == "list" {
        let mut summaries: Vec<Value> = snapshots.iter().map(summary).collect();
        summaries.sort_by(|a, b| {
            b["created_ms"]
                .as_u64()
                .cmp(&a["created_ms"].as_u64())
                .then_with(|| a["operation"].as_str().cmp(&b["operation"].as_str()))
        });
        value["truncated"] = json!(summaries.len() > 100);
        value["outcome"] = aggregate(summaries.iter().map(read_outcome));
        summaries.truncate(100);
        value["operations"] = json!(summaries);
    } else {
        require(snapshots.len() == 1, Failure::Readiness)?;
        let snapshot = &snapshots[0];
        let (outcome, failure) = projection(snapshot);
        value["operation"] = snapshot.request["operation"].clone();
        value["action"] = snapshot.request["action"].clone();
        value["recovery"] = recovery(snapshot, outcome, &failure);
        value["outcome"] = json!(outcome);
        value["failure"] = failure;
        value["attempt"] = snapshot
            .attempts
            .last()
            .map_or(Value::Null, |a| a["attempt"].clone());
        value["request"] = snapshot.request.clone();
        if let Some(request) = value["request"].as_object_mut() {
            request.remove("environment");
        }
        value["attempts"] = json!(snapshot.attempts);
        value["steps"] = json!(snapshot.steps);
        value["observations"] = json!(snapshot.observations);
        value["members"] = snapshot.request["members"].clone();
        value["resources"] = snapshot.request["resources"].clone();
        for observation in &snapshot.observations {
            let event = &observation["event"];
            let addons = event["type"] == "addon-observation"
                || event["type"] == "network-observation" && event["member"].is_null();
            if addons && snapshot.request["action"] == "reconcile-network" {
                value["readiness"]["services"] = event["services"].clone();
                value["readiness"]["storage"] = event["storage"].clone();
            }
        }
    }
    Ok(value)
}

pub(in crate::k3s) fn failed(
    scope: &Value,
    view: &str,
    snapshot: Option<&Snapshot>,
    failure: Failure,
) -> Result<Value> {
    let snapshots = snapshot.map(std::slice::from_ref).unwrap_or(&[]);
    let mut value = report(
        scope,
        if snapshots.is_empty() { "list" } else { view },
        snapshots,
    )?;
    value["view"] = json!(view);
    value["failure"] = json!(failure.name());
    let interrupted = snapshot.is_some_and(|s| {
        s.observations.iter().any(|o| {
            let event = &o["event"];
            event["type"] == "failure"
                && (event["outcome"] == "interrupted"
                    || event["completion_unknown"] == true
                    || event["cleanup_unknown"] == true)
        })
    });
    let outcome = if interrupted {
        "interrupted"
    } else if failure == Failure::Cancelled {
        "cancelled"
    } else {
        "failed"
    };
    value["outcome"] = json!(outcome);
    value["recovery"] = match snapshot {
        Some(snapshot) => recovery(snapshot, outcome, &value["failure"]),
        None => json!({"choice":"none","command":null}),
    };
    Ok(value)
}

pub(in crate::k3s) const BOUND: usize = 1_048_576;
pub(in crate::k3s) const CONVERGENCE_BOUND: usize = 4_194_304;

pub(in crate::k3s) fn render(value: &Value, table: bool) -> Result<Vec<u8>> {
    render_within(value, table, BOUND)
}

pub(in crate::k3s) fn render_within(value: &Value, table: bool, bound: usize) -> Result<Vec<u8>> {
    struct Bounded(Vec<u8>, usize);
    impl Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self
                .0
                .len()
                .checked_add(bytes.len())
                .is_none_or(|n| n > self.1)
            {
                return Err(std::io::Error::other("report bound"));
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded(Vec::new(), bound);
    if table {
        for (name, value) in value.as_object().ok_or(Failure::Integrity)? {
            output
                .write_all(name.as_bytes())
                .and_then(|_| output.write_all(b"\t"))
                .map_err(|_| Failure::Bound)?;
            serde_json::to_writer(&mut output, value).map_err(|_| Failure::Bound)?;
            output.write_all(b"\n").map_err(|_| Failure::Bound)?;
        }
    } else {
        serde_json::to_writer(&mut output, value).map_err(|_| Failure::Bound)?;
        output.write_all(b"\n").map_err(|_| Failure::Bound)?;
    }
    Ok(output.0)
}

