// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

const UNREACHABLE: [&str; 5] = [
    "transport",
    "authentication",
    "trust",
    "timeout",
    "credential",
];

pub fn live(input: &Value) -> Value {
    let empty = Vec::new();
    let members = input["members"].as_array().unwrap_or(&empty);
    let observed = input["observed"].as_array().unwrap_or(&empty);
    let mut complete = members.len() == observed.len();
    let mut rows = Vec::with_capacity(members.len());
    for (index, member) in members.iter().enumerate() {
        let (row, ok) = row(input, member, observed.get(index).unwrap_or(&Value::Null));
        complete &= ok;
        rows.push(row);
    }
    json!({"live": rows, "complete": complete})
}

fn row(input: &Value, member: &Value, observed: &Value) -> (Value, bool) {
    let shaped = |state: &str, owner: &Value, identity: Value, failure: &Value| {
        json!({"member": member["member"], "machine": member["machine"], "state": state,
            "owner": owner, "identity": identity, "failure": failure})
    };
    let refused = || shaped("refused", &Value::Null, Value::Null, &json!("ownership"));
    if !observed.is_object() {
        return (
            shaped(
                "unreachable",
                &Value::Null,
                Value::Null,
                &json!("integrity"),
            ),
            false,
        );
    }
    if let Some(failure) = observed.get("failure") {
        let class = failure.as_str().unwrap_or("integrity");
        let state = if UNREACHABLE.contains(&class) {
            "unreachable"
        } else if class == "busy" {
            "busy"
        } else {
            "refused"
        };
        return (shaped(state, &Value::Null, Value::Null, failure), false);
    }
    if observed["lock"] == "held" {
        return (
            shaped("busy", &Value::Null, Value::Null, &json!("busy")),
            false,
        );
    }
    if observed["foreign"] == true {
        return (refused(), false);
    }
    let claim = &observed["claim"];
    if claim.is_null() {
        return (
            shaped("unclaimed", &Value::Null, Value::Null, &Value::Null),
            true,
        );
    }
    let owner = &input["owner"];
    if owner.is_null() || claim["owner"] != *owner || claim["scope"] != input["scope"] {
        return (refused(), false);
    }
    let identity = &observed["identity"];
    if identity.is_null() {
        return (shaped("claimed", owner, Value::Null, &Value::Null), true);
    }
    if let Some(failure) = identity.get("failure") {
        return (shaped("claimed", owner, Value::Null, failure), false);
    }
    let cluster = &input["cluster"];
    let server = member["role"] == "server";
    let matches = !cluster.is_null()
        && identity["ca_sha256"] == cluster["ca_sha256"]
        && (!server || identity["namespace_uid"] == cluster["uid"])
        && !member["node_uid"].is_null()
        && identity["node_uid"] == member["node_uid"];
    if !matches {
        return (refused(), false);
    }
    let readiness = json!({"api": "unobserved", "quorum": "unobserved", "nodes": "unobserved",
        "services": "unobserved", "storage": "unobserved", "publication": "unobserved"});
    (
        shaped(
            "claimed",
            owner,
            json!({"member": member, "cluster": cluster, "readiness": readiness}),
            &Value::Null,
        ),
        true,
    )
}
