// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::state::{self, Failure};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub fn origin_refusal(target: &str, origin: &str, active: &str) -> String {
    format!(
        "environment {active} shares target {target} from environment {origin}, so run this leaf in environment {origin}"
    )
}

pub fn busy_writer_for(leaf: &str, target: &str, member: Option<&str>, machine: &str) -> String {
    let next = match leaf {
        "create --recreate" | "plan --action recreate" => "plan again".to_owned(),
        "reset" => format!("run k3s plan {target} --action reset --observe again"),
        "node join" => format!("run k3s node join {target} {} again", member.unwrap_or("")),
        _ => format!("run k3s {leaf} {target} again"),
    };
    format!(
        "the host lock of {machine} is held by a running broil process, so let it finish or stop it, then {next}"
    )
}

pub fn release_store(
    root: &Path,
    scope: &Value,
    origin: &str,
    application_environment: &str,
) -> Result<PathBuf, Failure> {
    let store = root
        .join("state/releases")
        .join(scope["hash"].as_str().ok_or(Failure::Integrity)?);
    if application_environment == origin {
        return Ok(store);
    }
    Ok(store.join("environments").join(state::hash(
        "broil-k3s-release-environment-v1",
        &json!(application_environment),
    )?))
}
