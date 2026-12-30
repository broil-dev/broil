// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

use super::Refusal;

pub const NAMESPACE_CHUNK: usize = 256;
pub const OBJECT_CHUNK: usize = 64;
pub const NAMESPACE_LIMIT: u64 = 1024;
pub const OBJECT_LIMIT: u64 = 4096;

fn rows(value: &Value) -> Vec<Value> {
    value.as_array().cloned().unwrap_or_default()
}

pub fn reset_chunks(sets: &Value) -> Value {
    let mut namespaces = rows(&sets["namespaces"]);
    namespaces.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let objects = rows(&sets["objects"]);
    let chunked = |list: &[Value], size: usize| -> Vec<Value> {
        list.chunks(size)
            .map(|c| Value::Array(c.to_vec()))
            .collect()
    };
    json!({"namespaces":chunked(&namespaces, NAMESPACE_CHUNK),
        "objects":chunked(&objects, OBJECT_CHUNK)})
}

pub fn reset_steps(counts: &Value) -> Result<usize, Refusal> {
    let target = counts["target"].as_str().unwrap_or_default();
    let count = |key: &str| counts[key].as_u64().unwrap_or(0);
    let (namespaces, objects) = (count("namespaces"), count("objects"));
    if namespaces > NAMESPACE_LIMIT {
        return Err(Refusal::new(
            "bound",
            "size",
            format!(
                "target {target} has {namespaces} namespaces to delete, and one reset deletes at most {NAMESPACE_LIMIT}"
            ),
        ));
    }
    if objects > OBJECT_LIMIT {
        return Err(Refusal::new(
            "bound",
            "size",
            format!(
                "target {target} has {objects} objects to delete in default, and one reset deletes at most {OBJECT_LIMIT}"
            ),
        ));
    }
    let chunks = |entries: u64, size: usize| entries.div_ceil(size as u64);
    let deletions = chunks(namespaces, NAMESPACE_CHUNK) + chunks(objects, OBJECT_CHUNK);
    let terminating = chunks(count("terminating_namespaces"), NAMESPACE_CHUNK)
        + chunks(count("terminating_objects"), OBJECT_CHUNK);
    Ok((1 + 2 * deletions + terminating) as usize)
}

pub fn wait_chunks<T: Clone>(deleted: &[T], terminating: &[T], size: usize) -> Vec<Vec<T>> {
    deleted
        .chunks(size)
        .chain(terminating.chunks(size))
        .map(<[T]>::to_vec)
        .collect()
}

pub fn reset_waits(sets: &Value) -> Value {
    let sorted = |value: &Value| {
        let mut names = rows(value);
        names.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
        names
    };
    let namespaces = wait_chunks(
        &sorted(&sets["delete"]["namespaces"]),
        &sorted(&sets["terminating"]["namespaces"]),
        NAMESPACE_CHUNK,
    );
    let objects = wait_chunks(
        &rows(&sets["delete"]["objects"]),
        &rows(&sets["terminating"]["objects"]),
        OBJECT_CHUNK,
    );
    json!({"namespaces":namespaces,"objects":objects})
}

pub fn reset_plan(facts: &Value) -> Value {
    let effect = |action: &str| json!({"action":action,"image":null,"member":null,"release":null});
    let mut effects = Vec::new();
    if !rows(&facts["delete"]["namespaces"]).is_empty() {
        effects.push(effect("delete-namespaces"));
    }
    if !rows(&facts["delete"]["objects"]).is_empty() {
        effects.push(effect("delete-default-objects"));
    }
    let decision = json!({"schema":1,"scope":facts["scope"],"owner":facts["owner"],
        "action":"reset","cluster":facts["cluster"],"members":facts["members"],
        "delete":facts["delete"],"keep":facts["keep"],"releases":[],
        "fingerprints":facts["fingerprints"]});
    let approval = crate::k3s::state::hash("broil-infra-approval-v1", &decision)
        .map(|h| format!("sha256:{h}"))
        .expect("a JSON decision has a canonical encoding");
    json!({"reset":{"delete":facts["delete"],"keep":facts["keep"],"releases":[]},
        "effects":effects,"approval":approval,"decision":decision})
}
