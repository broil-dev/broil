// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod commands;
pub mod convergence;
pub mod history;
pub mod host;
pub(crate) mod hosts;
mod protocol;
pub mod provision;
pub mod recreate;
pub mod release;
pub mod report;
pub mod shapes;
pub mod shared;
pub mod state;

use broil_core::{model::ConfigValue, secret::environment::CredentialInputs};
use broil_remote::scheduler::CancellationToken;
use serde_json::{Value, json};
use std::{ffi::OsString, path::PathBuf};

use host::layout::PROFILE;
const COREDNS_TEMPLATE: &[u8] =
    include_bytes!("../../../../tools/k3s/templates/v1.36.4-coredns.yaml");
const LOCAL_STORAGE_TEMPLATE: &[u8] =
    include_bytes!("../../../../tools/k3s/templates/v1.36.4-local-storage.yaml");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Configuration,
    Bound,
}
pub type Result<T> = std::result::Result<T, Failure>;

pub struct Policy {
    pub environment: String,
    pub cwd: PathBuf,
    pub environment_snapshot: Vec<(OsString, OsString)>,
    pub credentials: CredentialInputs,
    pub non_interactive: bool,
    pub deadline: tokio::time::Instant,
    pub cancellation: CancellationToken,
}

#[derive(Clone, Debug)]
pub enum Operation {
    InitialServer,
    ServerJoin { source: String },
    AgentJoin { source: String },
    AdministrativeCheck,
}

fn config_json(value: &ConfigValue) -> Value {
    match value {
        ConfigValue::Null => Value::Null,
        ConfigValue::Bool(v) => json!(v),
        ConfigValue::Integer(v) => json!(v),
        ConfigValue::String(v) => json!(v),
        ConfigValue::Sequence(v) => Value::Array(v.iter().map(config_json).collect()),
        ConfigValue::Mapping(v) => {
            Value::Object(v.iter().map(|(k, v)| (k.clone(), config_json(v))).collect())
        }
    }
}

fn subtree<'a>(mut value: &'a ConfigValue, path: &[&str]) -> Result<&'a ConfigValue> {
    for key in path {
        let ConfigValue::Mapping(map) = value else {
            return Err(Failure::Configuration);
        };
        value = map.get(*key).ok_or(Failure::Configuration)?;
    }
    Ok(value)
}

fn origin(endpoint: &broil_core::images::reference::Endpoint) -> String {
    let o = endpoint.origin();
    let host = if o.host.contains(':') {
        format!("[{}]", o.host)
    } else {
        o.host
    };
    format!("{}://{}:{}", o.scheme, host, o.port)
}
