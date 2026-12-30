// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0
//! Typed Broil config model produced by schema validation.
//!
//! Maps are `BTreeMap`s: UTF-8 byte order equals Unicode-scalar-value
//! order, which is the sorted-key order that `get` needs for its
//! output. Absent and null optional sections are materialized as empty
//! maps at both the root and per-environment levels.

use std::collections::BTreeMap;

use crate::remote::{EnvironmentRemoteConfig, RemoteConfig};

/// A normalized validated configuration value exposed by `get cfg`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigValue {
    Null,
    Bool(bool),
    Integer(i64),
    String(String),
    Sequence(Vec<ConfigValue>),
    Mapping(BTreeMap<String, ConfigValue>),
}

impl Default for ConfigValue {
    fn default() -> Self {
        Self::Mapping(BTreeMap::new())
    }
}

/// The validated Broil config.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BroilConfig {
    pub local_images: crate::images::LocalImagesDefinition,
    pub scripts: BTreeMap<String, String>,
    pub env_vars: BTreeMap<String, String>,
    pub environments: BTreeMap<String, EnvironmentConfig>,
    pub remote: RemoteConfig,
    pub secrets: crate::secrets::SecretsConfig,
    pub normalized: ConfigValue,
    /// Derived facts of `$extends` origins, computed by the loader. They are not
    /// config: `normalized` and `get cfg` never contain them.
    pub origins: Origins,
}

/// The declarations that an environment shares with its origin environment
/// through `$extends`, each keyed by `(environment,
/// name)` and holding the origin environment, which is never the key's own.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Origins {
    /// Shared machines: an inherited machine with an equal route.
    pub machines: BTreeMap<(String, String), String>,
    /// Environment-local jump definitions inherited unchanged from another
    /// environment's `remote.jump_hosts`.
    pub jumps: BTreeMap<(String, String), String>,
    /// Shared K3s targets: an inherited target on shared machines.
    pub targets: BTreeMap<(String, String), String>,
}

impl Origins {
    fn origin<'a>(
        map: &'a BTreeMap<(String, String), String>,
        environment: &'a str,
        name: &str,
    ) -> &'a str {
        map.get(&(environment.to_owned(), name.to_owned()))
            .map_or(environment, String::as_str)
    }

    /// The origin environment of `environment`'s machine `name`: its own
    /// environment unless the machine is shared.
    pub fn machine<'a>(&'a self, environment: &'a str, name: &str) -> &'a str {
        Self::origin(&self.machines, environment, name)
    }

    /// The environment whose name an environment-local jump's trust alias
    /// includes.
    pub fn jump<'a>(&'a self, environment: &'a str, name: &str) -> &'a str {
        Self::origin(&self.jumps, environment, name)
    }

    /// The origin environment of `environment`'s target `name`: its own
    /// environment unless the target is shared.
    pub fn target<'a>(&'a self, environment: &'a str, name: &str) -> &'a str {
        Self::origin(&self.targets, environment, name)
    }
}

/// One validated `environments.<name>` mapping.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EnvironmentConfig {
    pub k3s: BTreeMap<String, crate::k3s::Target>,
    pub scripts: BTreeMap<String, String>,
    pub env_vars: BTreeMap<String, String>,
    pub remote: EnvironmentRemoteConfig,
    pub secrets: crate::secrets::SecretsConfig,
}
