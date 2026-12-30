// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::super::{PROFILE, Policy, config_json, protocol, subtree};
use super::{Failure, Result, canonical, require, schema};
use broil_config::{
    LoadedProject,
    k3s::select::{self, SelectedTarget},
};
use broil_remote::{EffectiveInventory, exec::private};
use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

const VERSION: &str = "v1.36.4+k3s1";

pub(super) struct Context<'a> {
    pub project: &'a LoadedProject,
    pub policy: Policy,
    pub selected: SelectedTarget<'a>,
    pub inventory: EffectiveInventory,
    pub scope: Value,
    pub config: Value,
    pub references: Value,
    pub fingerprints: Value,
    pub owner_fingerprints: Value,
    pub(super) clock: private::ActionClock,
    pub(super) failed: AtomicBool,
}

impl<'a> Context<'a> {
    pub(super) fn new(project: &'a LoadedProject, policy: Policy, target: &str) -> Result<Self> {
        let selected = select::select(project, Some(OsStr::new(&policy.environment)), target)
            .map_err(|_| Failure::Configuration)?;
        let origin = selected.environment;
        let inventory = broil_remote::resolve(project, Some(OsStr::new(origin)))
            .map_err(|_| Failure::Configuration)?;
        let scope = super::scope(&project.broil_root, origin, target)?;
        let t = selected.declaration;
        let profile: Value = serde_json::from_slice(PROFILE).map_err(|_| Failure::Configuration)?;
        require(t.version == VERSION, Failure::Capability)?;
        let mut scripts = serde_json::Map::new();
        for machine in selected
            .members
            .iter()
            .map(|m| m.declaration.machine.as_str())
        {
            require(
                inventory.machines.iter().any(|m| m.name == machine),
                Failure::Configuration,
            )?;
            scripts.insert(
                machine.into(),
                json!({"environment":{"BROIL_ENV":origin,"BROIL_MACHINE":machine},
                    "privilege":t.privilege}),
            );
        }
        let mut config = declaration_config(project, origin, target, &selected)?;
        config["scripts"] = json!(scripts);
        let mut references = Vec::new();
        let mut reference = |consumer: &str, r: &broil_core::images::SecretReference| {
            references.push(json!({"consumer":consumer,"set":r.set,"key":r.key}));
        };
        reference("supply-initial-server", &t.credentials.server_token);
        reference("supply-initial-server", &t.credentials.agent_token);
        let references = json!(references);
        let index_sha256 = crate::k3s::hosts::index::embedded()?.index.sha256.clone();
        let fingerprints = json!({"config_sha256":super::hash("broil-infra-config-v1",&config)?,
            "references_sha256":super::hash("broil-infra-references-v1",&references)?,
            "profile_sha256":protocol::digest(PROFILE),
            "tools":[{"name":"bootstrap-index","sha256":index_sha256},
                {"name":"k3s","sha256":profile["k3s_sha256"]}]});
        schema::validate(&canonical(&config)?, "Config", 262144)?;
        schema::validate(&canonical(&references)?, "References", 262144)?;
        schema::validate(&canonical(&fingerprints)?, "Fingerprints", 65536)?;
        let clock = private::ActionClock::new(policy.deadline.min(
            tokio::time::Instant::now() + Duration::from_secs(selected.operation_timeout.seconds),
        ));
        Ok(Self {
            project,
            policy,
            selected,
            inventory,
            scope,
            config,
            references,
            owner_fingerprints: fingerprints.clone(),
            fingerprints,
            clock,
            failed: AtomicBool::new(false),
        })
    }

    pub(super) fn check(&self) -> Result<()> {
        require(!self.failed.load(Ordering::SeqCst), Failure::Transport)?;
        require(!self.policy.cancellation.is_cancelled(), Failure::Cancelled)?;
        require(
            tokio::time::Instant::now() < self.clock.deadline(),
            Failure::Timeout,
        )
    }

    pub(super) fn members(&self) -> Result<Value> {
        let members = self
            .selected
            .members
            .iter()
            .map(|m| self.member(&m.declaration.machine, Value::Null))
            .collect::<Result<Vec<_>>>()?;
        require(members.len() <= 128, Failure::Bound)?;
        Ok(Value::Array(members))
    }

    pub(super) fn member(&self, machine: &str, node_uid: Value) -> Result<Value> {
        fn key_hash(key: &broil_remote::HostKey) -> Result<String> {
            use base64ct::{Base64, Encoding};
            require(key.base64.len() <= 16384, Failure::Bound)?;
            let mut bytes = vec![0; key.base64.len()];
            let decoded = Base64::decode(&key.base64, &mut bytes).map_err(|_| Failure::Trust)?;
            Ok(protocol::digest(decoded))
        }
        let target = self
            .inventory
            .machines
            .iter()
            .find(|m| m.name == machine)
            .ok_or(Failure::Configuration)?;
        let (host, jump) = crate::remote::pinned_keys(
            self.project,
            &self.inventory,
            target,
            &self.policy.cwd,
            &self.policy.environment_snapshot,
        )
        .map_err(|class| match class {
            broil_remote::FailureClass::UnknownHostKey
            | broil_remote::FailureClass::ChangedHostKey => Failure::Trust,
            _ => Failure::Configuration,
        })?;
        self.shaped(
            machine,
            key_hash(&host)?,
            jump.as_ref().map(key_hash).transpose()?,
            node_uid,
        )
    }

    pub(super) fn widest_member(&self, machine: &str) -> Result<Value> {
        let route = &self
            .inventory
            .machines
            .iter()
            .find(|m| m.name == machine)
            .ok_or(Failure::Ownership)?
            .route;
        let jump = self.inventory.jumps.iter().any(|j| j.name == *route);
        let hash = "f".repeat(64);
        self.shaped(
            machine,
            hash.clone(),
            jump.then_some(hash),
            json!("f".repeat(128)),
        )
    }

    pub(super) fn shaped(
        &self,
        machine: &str,
        host: String,
        jump: Option<String>,
        node_uid: Value,
    ) -> Result<Value> {
        let declared = self
            .selected
            .members
            .iter()
            .find(|m| m.declaration.machine == machine)
            .ok_or(Failure::Ownership)?
            .declaration;
        let target = self
            .inventory
            .machines
            .iter()
            .find(|m| m.name == machine)
            .ok_or(Failure::Ownership)?;
        let route = json!({"address":target.address,"port":target.port,"account":target.canonical_user,
            "host_key_sha256":host});
        let jump = match jump {
            None => Value::Null,
            Some(hash) => {
                let jump = self
                    .inventory
                    .jumps
                    .iter()
                    .find(|j| j.name == target.route)
                    .ok_or(Failure::Ownership)?;
                let environment = &self.project.config.environments[self.selected.environment];
                let account = environment
                    .remote
                    .definitions
                    .auth_profiles
                    .get(&jump.auth_profile)
                    .or_else(|| {
                        self.project
                            .config
                            .remote
                            .definitions
                            .auth_profiles
                            .get(&jump.auth_profile)
                    })
                    .ok_or(Failure::Ownership)?
                    .user
                    .clone();
                json!({"address":jump.address,"port":jump.port,"account":account,"host_key_sha256":hash})
            }
        };
        let declared_role = if declared.role == broil_core::k3s::Role::Server {
            "server"
        } else {
            "agent"
        };
        let member = json!({"machine":machine,"member":declared.name,"role":declared_role,
            "route":route,"jump":jump,"node_uid":node_uid});
        schema::validate(&canonical(&member)?, "Member", 65536)?;
        Ok(member)
    }

    pub(super) fn procedure_deadline(&self) -> tokio::time::Instant {
        self.clock.deadline().min(
            tokio::time::Instant::now() + Duration::from_secs(self.selected.step_timeout.seconds),
        )
    }

    pub(super) fn host(
        &self,
        machine: &str,
        deadline: tokio::time::Instant,
    ) -> Result<crate::k3s::host::SshHost> {
        let target = self
            .inventory
            .machines
            .iter()
            .find(|m| m.name == machine)
            .ok_or(Failure::Configuration)?;
        let route = self.selected.declaration.privilege.as_deref();
        let backend = crate::remote::builder_backend(
            self.project,
            &self.inventory,
            target,
            &self.policy.cwd,
            &self.policy.environment_snapshot,
            self.policy
                .credentials
                .try_duplicate()
                .map_err(|_| Failure::Credential)?,
            route,
            self.policy.non_interactive,
        )
        .map_err(|_| Failure::Configuration)?;
        Ok(crate::k3s::host::SshHost::new(
            &self.project.broil_root,
            &self.inventory,
            machine,
            route,
            backend,
            deadline,
            self.policy.cancellation.clone(),
        ))
    }
}

fn declaration_config(
    project: &LoadedProject,
    environment: &str,
    target: &str,
    selected: &SelectedTarget<'_>,
) -> Result<Value> {
    let declaration = config_json(
        subtree(
            &project.config.normalized,
            &["environments", environment, "k3s", target],
        )
        .map_err(|_| Failure::Configuration)?,
    );
    let registries = serde_json::Map::new();
    let secrets = json!({"root":subtree(&project.config.normalized,&["secrets"]).map(config_json).unwrap_or(Value::Null),
        "environment":subtree(&project.config.normalized,&["environments",environment,"secrets"]).map(config_json).unwrap_or(Value::Null),
        "effective":{"store":selected.secrets.store,"project":selected.secrets.project,"identity":selected.secrets.identity,
            "vault":{"address":selected.secrets.vault.address,"mount":selected.secrets.vault.mount,"credential":selected.secrets.vault.credential,
                "fallback":match selected.secrets.vault.fallback {Some(broil_core::secrets::Fallback::Local)=>"local",_=>"none"}}}});
    Ok(json!({"target":declaration,"registries":registries,"secrets":secrets}))
}
