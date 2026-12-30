// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::syntax::invalid;
use crate::LoadedProject;
use broil_core::{
    error::ConfigError,
    images::reference::Origin,
    k3s::*,
    model::BroilConfig,
    remote::{DurationValue, MachineConfig, PrivilegeProfile},
    secrets::SecretsConfig,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsStr,
};

#[derive(Clone, Debug)]
pub struct SelectedMember<'a> {
    pub declaration: &'a Member,
    pub machine: &'a MachineConfig,
}

#[derive(Clone, Debug)]
pub struct SelectedTarget<'a> {
    pub environment: &'a str,
    pub declaration: &'a Target,
    pub config_path: String,
    pub members: Vec<SelectedMember<'a>>,
    pub privilege: Option<&'a PrivilegeProfile>,
    pub secrets: SecretsConfig,
    pub agent_wave_size: u8,
    pub operation_timeout: DurationValue,
    pub step_timeout: DurationValue,
    pub cluster_domain: &'a str,
    pub flannel: Flannel,
}

fn default_duration(value: &Option<DurationValue>, source: &str, seconds: u64) -> DurationValue {
    value
        .clone()
        .unwrap_or_else(|| DurationValue::builtin(source, seconds))
}

pub fn select<'a>(
    project: &'a LoadedProject,
    environment: Option<&OsStr>,
    target: &str,
) -> Result<SelectedTarget<'a>, ConfigError> {
    let name = environment
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| invalid("BROIL_ENV", "a nonempty exact UTF-8 environment name"))?;
    let (environment, env) = project
        .config
        .environments
        .get_key_value(name)
        .ok_or_else(|| invalid("BROIL_ENV", "a declared environment name"))?;
    let (target, _) = env.k3s.get_key_value(target).ok_or_else(|| {
        invalid(
            &format!("environments.{environment}.k3s"),
            "a declared target name",
        )
    })?;
    let origin = project.config.origins.target(environment, target);
    let (environment, env) = project
        .config
        .environments
        .get_key_value(origin)
        .ok_or_else(|| invalid("BROIL_ENV", "a declared environment name"))?;
    let (target, t) = env.k3s.get_key_value(target).ok_or_else(|| {
        invalid(
            &format!("environments.{environment}.k3s"),
            "a declared target name",
        )
    })?;
    let path = format!("environments.{environment}.k3s.{target}");
    validate_ownership(&project.config)?;
    let members = t
        .members
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let machine = env.remote.machines.get(&m.machine).ok_or_else(|| {
                invalid(
                    &format!("{path}.members.{i}.machine"),
                    "a machine in the selected environment",
                )
            })?;
            Ok(SelectedMember {
                declaration: m,
                machine,
            })
        })
        .collect::<Result<Vec<_>, ConfigError>>()?;
    let root = &project.config.remote.definitions;
    let local = &env.remote.definitions;
    let privilege = t
        .privilege
        .as_ref()
        .map(|name| {
            local
                .privilege_profiles
                .get(name)
                .or_else(|| root.privilege_profiles.get(name))
                .ok_or_else(|| {
                    invalid(
                        &format!("{path}.privilege"),
                        "an effective privilege profile",
                    )
                })
        })
        .transpose()?;
    Ok(SelectedTarget {
        environment,
        declaration: t,
        config_path: path.clone(),
        members,
        privilege,
        secrets: project.config.secrets.overlay(&env.secrets),
        agent_wave_size: t.agent_wave_size.unwrap_or(1),
        operation_timeout: default_duration(&t.operation_timeout, "2h", 7200),
        step_timeout: default_duration(&t.step_timeout, "15m", 900),
        cluster_domain: t
            .network
            .cluster_domain
            .as_deref()
            .unwrap_or("cluster.local"),
        flannel: t.network.flannel.unwrap_or(Flannel::Vxlan),
    })
}

pub(crate) fn validate_ownership(config: &BroilConfig) -> Result<(), ConfigError> {
    let mut endpoints: BTreeMap<Origin, String> = BTreeMap::new();
    let mut machines = BTreeMap::new();
    for (env_name, env) in &config.environments {
        for (name, t) in &env.k3s {
            if config.origins.target(env_name, name) != env_name {
                continue;
            }
            let path = format!("environments.{env_name}.k3s.{name}");
            for (i, m) in t.members.iter().enumerate() {
                let p = format!("{path}.members.{i}.machine");
                let machine = (config.origins.machine(env_name, &m.machine), &m.machine);
                if let Some(other) = machines.insert(machine, p.clone()) {
                    return Err(invalid(
                        &p,
                        &format!("owned by only one target; conflicts with {other}"),
                    ));
                }
            }
            let origins =
                BTreeSet::from([t.api.endpoint.origin(), t.registration_endpoint.origin()]);
            for origin in origins {
                if let Some(other) = endpoints.insert(origin, path.clone()) {
                    return Err(invalid(
                        &path,
                        &format!("distinct endpoint/port ownership; conflicts with {other}"),
                    ));
                }
            }
        }
    }
    Ok(())
}
