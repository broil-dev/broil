// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod checkpoint;
pub mod intent;
pub mod summary;

use super::release::Refusal;
use serde_json::{Value, json};

fn refusal(failure: &'static str, detail: impl Into<String>) -> Refusal {
    Refusal::new(failure, "history", detail)
}

pub const CAP: u64 = 16_384;
pub const WARNING: u64 = 14_746;

pub const READ_PRIMITIVES: &[&str] = &[
    "read_operations",
    "agent_context",
    "stream",
    "history_records",
];

pub fn family(action: &str, request: &Value) -> Option<String> {
    match action {
        "join-server" | "join-agent" | "prepare-server-inputs" => {
            request["member"].as_str().map(str::to_owned)
        }
        _ => None,
    }
}

pub fn need(leaf: &str, input: &Value) -> Value {
    let listed = input["operations"].as_u64().unwrap_or(0);
    let operations = match leaf {
        "reset" => 1,
        "create" | "node join" | "node join-agents" => listed,
        _ => 0,
    };
    json!({"operations": operations, "releases": 0})
}

pub fn workflow_need(_leaf: &str, plan: &Value) -> Value {
    let operations = plan["waves"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|w| w.as_array().into_iter().flatten())
        .count() as u64;
    json!({"operations": operations, "releases": 0})
}

pub fn fits(need: &Value, usage: &Value) -> bool {
    let count = |v: &Value| v.as_u64().unwrap_or(u64::MAX);
    let room = |used: u64, wanted: u64| wanted == 0 || used.saturating_add(wanted) <= CAP;
    room(count(&usage["operations"]), count(&need["operations"]))
        && room(count(&usage["releases"]), count(&need["releases"]))
}

pub fn warning(usage: &Value) -> bool {
    ["operations", "releases"]
        .iter()
        .any(|k| usage[*k].as_u64().is_some_and(|n| n >= WARNING))
}

pub fn next_sequence(sequences: &[u64], pruned_through: Option<u64>) -> u64 {
    sequences
        .iter()
        .copied()
        .chain(pruned_through)
        .max()
        .unwrap_or(0)
        + 1
}

fn encode_record(
    value: &Value,
    kind: &str,
    keys: &[&str],
    limit: usize,
) -> Result<Vec<u8>, Refusal> {
    let exact = value.as_object().is_some_and(|fields| {
        fields.len() == keys.len() && keys.iter().all(|k| fields.contains_key(*k))
    });
    if !exact || value["schema"] != 1 || value["kind"] != kind {
        return Err(refusal(
            "integrity",
            format!("the {kind} record does not hold exactly its fields"),
        ));
    }
    let mut bytes = super::state::canonical(value).map_err(|_| {
        refusal(
            "integrity",
            format!("the {kind} record is not canonical JSON"),
        )
    })?;
    bytes.push(b'\n');
    if bytes.len() > limit {
        return Err(Refusal::new(
            "bound",
            "size",
            format!(
                "the {kind} record is {} bytes; the limit is {limit}",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

fn decode_record(
    bytes: &[u8],
    encode: impl Fn(&Value) -> Result<Vec<u8>, Refusal>,
) -> Result<Value, Refusal> {
    let body = bytes.strip_suffix(b"\n").ok_or_else(|| {
        refusal(
            "integrity",
            "a history record does not end in one line feed",
        )
    })?;
    let value: Value = serde_json::from_slice(body)
        .map_err(|_| refusal("integrity", "a history record is not JSON"))?;
    if encode(&value)? != bytes {
        return Err(refusal("integrity", "a history record is not canonical"));
    }
    Ok(value)
}
