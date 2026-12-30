// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};
use std::path::Path;

fn rows(value: &Value) -> &[Value] {
    value.as_array().map_or(&[][..], Vec::as_slice)
}

pub fn removal_order(members: &Value) -> Value {
    let named = |role: &str| -> Vec<Value> {
        rows(members)
            .iter()
            .rev()
            .filter(|m| (m["role"] == "agent") == (role == "agent"))
            .map(|m| m["member"].clone())
            .collect()
    };
    let mut order = named("agent");
    order.extend(named("server"));
    Value::Array(order)
}

pub fn storage_paths(input: &Value) -> Value {
    let mut paths: Vec<Value> = Vec::new();
    for key in ["declared", "recorded"] {
        if input[key].is_string() && !paths.contains(&input[key]) {
            paths.push(input[key].clone());
        }
    }
    Value::Array(paths)
}

fn host_row(member: &Value, host: &Value) -> Value {
    json!({"claim":host["claim"],"installation":host["installation"],"machine":member["machine"],
        "member":member["member"],"paths":host["paths"],"profile_sha256":host["profile"]["sha256"],
        "reachable":true,"replicas":host["replicas"],"units":host["units"]})
}

pub(crate) fn supported_host(host: &Value) -> bool {
    host["os"] == "ubuntu"
        && host["release"] == "24.04"
        && host["architecture"] == "amd64"
        && host["init"] == "systemd"
}

fn refusals(members: &[Value], hosts: &[Value]) -> Vec<Value> {
    let mut found = Vec::new();
    for (member, host) in members.iter().zip(hosts) {
        let mut refuse = |detail: &str| {
            found.push(json!({"detail":detail,"subject":member["member"]}));
        };
        if !supported_host(host) {
            refuse("host-profile");
        }
        if !rows(&host["missing_tools"]).is_empty() {
            refuse("tools");
        }
        let cache = super::provision::cache_refusal(
            &json!({"machine":member["machine"],"target":"","cache":host["cache"]}),
        );
        if !cache.is_null() {
            refuse(cache["boundary"].as_str().unwrap_or("cache"));
        }
        if !rows(&host["mounted"]).is_empty() {
            refuse("mount");
        }
        if !rows(&host["storage"]).is_empty() {
            refuse("replica");
        }
    }
    found
}

pub fn plan(facts: &Value) -> Value {
    let members = rows(&facts["members"]);
    let hosts = rows(&facts["hosts"]);
    let old = &facts["old"];
    let host_rows: Vec<Value> = members
        .iter()
        .zip(hosts)
        .map(|(member, host)| host_row(member, host))
        .collect();
    let recorded = old["owner"]["config_sha256"].clone();
    let declaration = json!({"changed":recorded != facts["config_sha256"],
        "recorded_sha256":recorded,"sha256":facts["config_sha256"]});
    let owner = if old["marker"].is_null() {
        old["owner"]["owner"].clone()
    } else {
        old["marker"]["owner"].clone()
    };
    let delete = json!({"operations":old["operations"].as_u64().unwrap_or(0),"owner":owner,
        "releases":old["releases"].as_array().cloned().unwrap_or_default()});
    let effect = |action: &str, member: &Value| json!({"action":action,"image":null,"member":member,"release":null});
    let mut effects = Vec::new();
    for name in rows(&removal_order(&facts["members"])) {
        let Some(row) = host_rows.iter().find(|r| r["member"] == *name) else {
            continue;
        };
        let present = row["installation"] != "absent";
        if present {
            effects.push(effect("stop-services", name));
            effects.push(effect("remove-k3s", name));
        }
        if !rows(&row["replicas"]).is_empty() {
            effects.push(effect("delete-replica", name));
        }
        if present {
            effects.push(effect("delete-host-records", name));
        }
    }
    if !delete["owner"].is_null()
        || !old["marker"].is_null()
        || delete["operations"] != 0
        || !rows(&delete["releases"]).is_empty()
    {
        effects.push(effect("delete-records", &Value::Null));
    }
    for member in members {
        effects.push(effect("provision", &member["member"]));
    }
    effects.push(effect("create", &Value::Null));
    let refused = refusals(members, hosts);
    let recreate = json!({"declaration":declaration,"hosts":host_rows,"delete":delete});
    let (approval, decision) = if refused.is_empty() {
        let decision = json!({"schema":1,"scope":facts["scope"],"action":"recreate",
            "declaration":recreate["declaration"],"hosts":recreate["hosts"],
            "delete":recreate["delete"],"effects":effects,"fingerprints":facts["fingerprints"]});
        let approval = crate::k3s::state::hash("broil-infra-approval-v1", &decision)
            .map(|h| format!("sha256:{h}"))
            .expect("a JSON decision has a canonical encoding");
        (json!(approval), decision)
    } else {
        (Value::Null, Value::Null)
    };
    json!({"recreate":recreate,"effects":effects,"refusals":refused,"approval":approval,
        "decision":decision})
}

pub fn old_store(
    project_root: &Path,
    scope: &Value,
    profile_sha256: &str,
) -> crate::k3s::state::Result<Value> {
    crate::k3s::state::deletion::old_store(project_root, scope, profile_sha256).map(|read| read.old)
}
