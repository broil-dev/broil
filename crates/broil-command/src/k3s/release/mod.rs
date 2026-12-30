// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod record;
mod reset;
pub mod store;

pub use reset::{
    NAMESPACE_CHUNK, NAMESPACE_LIMIT, OBJECT_CHUNK, OBJECT_LIMIT, reset_chunks, reset_plan,
    reset_steps, reset_waits, wait_chunks,
};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub failure: &'static str,
    pub boundary: &'static str,
    pub detail: String,
}

impl Refusal {
    pub fn new(failure: &'static str, boundary: &'static str, detail: impl Into<String>) -> Self {
        Self {
            failure,
            boundary,
            detail: detail.into(),
        }
    }
}

pub(crate) fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut hash = Sha256::new();
    for part in parts {
        hash.update(part);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn labeled(label: &str, value: &Value) -> String {
    let encoded = serde_json::to_vec(value).expect("JSON values encode");
    sha256_hex(&[label.as_bytes(), b"\n", &encoded])
}

pub const UNKNOWN_RUN_ACTIONS: [&str; 4] = [
    "release-deliver",
    "release-retain",
    "release-apply",
    "release-rollback",
];

pub fn unknown_run(input: &Value) -> Value {
    let projection = &input["projection"];
    let own = &input["failure"];
    let unnamed = projection["outcome"] == "unknown" && projection["failure"].is_null();
    let append = if input["ending"] == "controller"
        && unnamed
        && UNKNOWN_RUN_ACTIONS
            .iter()
            .any(|action| input["action"] == *action)
        && own.is_string()
    {
        own.clone()
    } else {
        Value::Null
    };
    let failure = if !projection["failure"].is_null() {
        projection["failure"].clone()
    } else {
        own.clone()
    };
    json!({"append": append, "failure": failure})
}
