// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{decode_record, encode_record};
use crate::k3s::release::Refusal;
use serde_json::Value;

pub const LIMIT: usize = 4_718_592;
const OTHERS: usize = 4_194_304;

const KEYS: [&str; 15] = [
    "schema",
    "kind",
    "scope",
    "owner",
    "prune",
    "approval",
    "policy",
    "cutoff_ms",
    "phase",
    "checkpoint_before",
    "checkpoint_after",
    "operations",
    "releases",
    "kinds",
    "hosts",
];

pub fn encode(value: &Value) -> Result<Vec<u8>, Refusal> {
    if !matches!(value["phase"].as_str(), Some("local" | "hosts")) {
        return Err(Refusal::new(
            "integrity",
            "history",
            "the prune intent's phase is not local or hosts",
        ));
    }
    super::checkpoint::check_kinds("kinds", &value["kinds"])?;
    if !value["kinds"].is_null() {
        let mut others = value.clone();
        others["kinds"] = Value::Null;
        encode_record(&others, "prune-intent", &KEYS, OTHERS)?;
    }
    encode_record(value, "prune-intent", &KEYS, LIMIT)
}

pub fn decode(bytes: &[u8]) -> Result<Value, Refusal> {
    decode_record(bytes, encode)
}
