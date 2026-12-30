// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::release::Refusal;
use serde_json::Value;

pub const REPORT_LIMIT: usize = 1_048_576;

const ENVELOPE: [&str; 10] = [
    "format_version",
    "scope",
    "view",
    "outcome",
    "failure",
    "detail",
    "truncated",
    "operations",
    "recovery",
    "store",
];

const SCOPE: [&str; 4] = ["environment", "hash", "project", "target"];

const STORE: [&str; 5] = [
    "operations",
    "limit",
    "releases",
    "release_limit",
    "warning",
];

const OUTCOMES: [&str; 4] = ["succeeded", "failed", "cancelled", "interrupted"];
const CHOICES: [&str; 2] = ["none", "rerun"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Json,
    Table,
}

fn fields(view: &str) -> Option<&'static [&'static str]> {
    match view {
        "reset" => Some(&["deleted", "kept", "pending", "releases", "waited_ms"]),
        _ => None,
    }
}

fn refuse(detail: impl Into<String>) -> Refusal {
    Refusal::new("bound", "report", detail)
}

fn exact(value: &Value, keys: &[&str]) -> bool {
    value
        .as_object()
        .is_some_and(|map| map.len() == keys.len() && keys.iter().all(|k| map.contains_key(*k)))
}

fn one_of(value: &Value, set: &[&str]) -> bool {
    value.as_str().is_some_and(|s| set.contains(&s))
}

pub fn encode(report: &Value, format: Format) -> Result<Vec<u8>, Refusal> {
    let map = report
        .as_object()
        .ok_or_else(|| refuse("a report is a JSON object"))?;
    let view = report["view"].as_str().unwrap_or("");
    let required = fields(view).ok_or_else(|| refuse(format!("{view:?} is not a known view")))?;
    let closed = ENVELOPE
        .iter()
        .chain(required)
        .all(|k| map.contains_key(*k))
        && map
            .keys()
            .all(|k| ENVELOPE.contains(&k.as_str()) || required.contains(&k.as_str()));
    if !closed {
        return Err(refuse(format!(
            "the {view} report holds exactly its view's fields"
        )));
    }
    let envelope = report["format_version"] == 1
        && exact(&report["scope"], &SCOPE)
        && exact(&report["store"], &STORE)
        && one_of(&report["outcome"], &OUTCOMES)
        && exact(&report["recovery"], &["choice", "operation", "subject"])
        && one_of(&report["recovery"]["choice"], &CHOICES)
        && report["operations"].is_array();
    if !envelope {
        return Err(refuse(format!("the {view} report's envelope is invalid")));
    }
    let mut bytes = Vec::new();
    match format {
        Format::Json => {
            bytes = serde_json::to_vec(report).map_err(|e| refuse(e.to_string()))?;
            bytes.push(b'\n');
        }
        Format::Table => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            for key in keys {
                bytes.extend_from_slice(key.as_bytes());
                bytes.push(b'\t');
                serde_json::to_writer(&mut bytes, &map[key]).map_err(|e| refuse(e.to_string()))?;
                bytes.push(b'\n');
                if bytes.len() > REPORT_LIMIT {
                    break;
                }
            }
        }
    }
    if bytes.len() > REPORT_LIMIT {
        return Err(refuse(format!(
            "the {view} report needs {} bytes; the limit is {REPORT_LIMIT}",
            bytes.len()
        )));
    }
    Ok(bytes)
}
