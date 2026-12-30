// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeMap;

use broil_core::error::{ConfigError, SchemaError};
use broil_core::model::BroilConfig;

use crate::extends::{base_path, origin};
use crate::raw::RawValue;

fn path(parts: &[&str]) -> Vec<String> {
    parts.iter().map(|part| part.to_string()).collect()
}

fn inherited_from(
    raw: &RawValue,
    environment: &str,
    section: &[&str],
    name: &str,
) -> Option<String> {
    let own = path(&[&["environments", environment], section, &[name]].concat());
    let found = origin(raw, &own)?;
    match found.as_slice() {
        [environments, origin_env, rest @ ..]
            if environments == "environments"
                && origin_env != environment
                && rest.len() == section.len() + 1
                && rest[..section.len()].iter().eq(section.iter())
                && rest[section.len()] == name =>
        {
            Some(origin_env.clone())
        }
        _ => None,
    }
}

pub(crate) fn machine_candidates(
    config: &BroilConfig,
    raw: &RawValue,
) -> BTreeMap<(String, String), String> {
    let mut candidates = BTreeMap::new();
    for (environment, env) in &config.environments {
        for machine in env.remote.machines.keys() {
            if let Some(origin_env) =
                inherited_from(raw, environment, &["remote", "machines"], machine)
            {
                if config
                    .environments
                    .get(&origin_env)
                    .is_some_and(|o| o.remote.machines.contains_key(machine))
                {
                    candidates.insert((environment.clone(), machine.clone()), origin_env);
                }
            }
        }
    }
    candidates
}

pub(crate) fn inherited_jumps(
    config: &BroilConfig,
    raw: &RawValue,
) -> BTreeMap<(String, String), String> {
    let mut jumps = BTreeMap::new();
    for (environment, env) in &config.environments {
        for jump in env.remote.definitions.jump_hosts.keys() {
            if let Some(origin_env) =
                inherited_from(raw, environment, &["remote", "jump_hosts"], jump)
            {
                jumps.insert((environment.clone(), jump.clone()), origin_env);
            }
        }
    }
    jumps
}

pub(crate) fn shared_targets(
    config: &BroilConfig,
    raw: &RawValue,
) -> Result<BTreeMap<(String, String), String>, ConfigError> {
    let mut shared = BTreeMap::new();
    for (environment, env) in &config.environments {
        for (name, target) in &env.k3s {
            let own = path(&["environments", environment, "k3s", name]);
            let Some(base) = base_path(raw, &own) else {
                continue;
            };
            let origin_env = match base.as_slice() {
                [environments, origin_env, k3s, base_name]
                    if environments == "environments"
                        && origin_env != environment
                        && k3s == "k3s"
                        && base_name == name =>
                {
                    origin_env.clone()
                }
                _ => continue,
            };
            let all_shared = target
                .members
                .iter()
                .all(|m| config.origins.machine(environment, &m.machine) == origin_env);
            if !all_shared {
                continue;
            }
            if origin(raw, &own).as_ref() == Some(&own) {
                let written = crate::extends::written_keys(raw, &own);
                let key_path = match written.first() {
                    Some(key) => format!("{}.{key}", own.join(".")),
                    None => own.join("."),
                };
                return Err(ConfigError::Schema(SchemaError::InvalidK3sValue {
                    key_path,
                    expected: format!(
                        "inherited unchanged from environments.{origin_env}.k3s.{name}, because {environment} shares target {name} with {origin_env}"
                    ),
                }));
            }
            shared.insert((environment.clone(), name.clone()), origin_env);
        }
    }
    Ok(shared)
}
