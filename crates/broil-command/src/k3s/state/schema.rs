// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, hash, hex, nonce, operation_id, require};
use crate::images::infrastructure_io::json::Value as Private;
use serde_json::{Value, json};
use std::path::{Component, Path};
use zeroize::Zeroizing;

pub(in crate::k3s) const HOST_CHECKS: [&str; 17] = [
    "host-profile",
    "canonical-access",
    "privilege",
    "tools",
    "cgroups",
    "kernel",
    "swap",
    "capacity",
    "destination-storage",
    "interface",
    "dns",
    "routes",
    "clock",
    "ports",
    "foreign-installation",
    "existing-generation",
    "bootstrap-cache",
];

const EARLIER_HOST_CHECKS: [&str; 17] = [
    "host-profile",
    "canonical-access",
    "privilege",
    "tools",
    "sftp",
    "cgroups",
    "kernel",
    "swap",
    "capacity",
    "destination-storage",
    "interface",
    "dns",
    "routes",
    "clock",
    "ports",
    "foreign-installation",
    "existing-generation",
];

fn text(value: Private<'_>, check: impl FnOnce(&str) -> bool) -> Result<()> {
    let bytes = value.text()?;
    let value = std::str::from_utf8(bytes.get()).map_err(|_| Failure::Integrity)?;
    require(
        value.len() <= 4096 && !value.contains('\0') && check(value),
        Failure::Integrity,
    )
}

fn first_server(value: Private<'_>) -> Result<()> {
    let members = value.field("members")?.array()?;
    let first = members.first().ok_or(Failure::Integrity)?;
    require(
        value.field("member")?.raw() == first.raw() && first.field("role")?.equals("server")?,
        Failure::Integrity,
    )
}

fn procedure_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name.split('-').all(|w| {
            !w.is_empty()
                && w.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

fn named(value: Private<'_>, names: &str) -> Result<()> {
    text(value, |s| names.split('|').any(|n| s == n))
}

fn integer(value: Private<'_>, minimum: u64, maximum: u64) -> Result<()> {
    require(
        (minimum..=maximum).contains(&value.number()?),
        Failure::Bound,
    )
}

fn object(value: Private<'_>, fields: &[(&str, &str)]) -> Result<()> {
    let names: Vec<&[u8]> = fields.iter().map(|(n, _)| n.as_bytes()).collect();
    let values = value.object(&names)?;
    for ((_, kind), value) in fields.iter().zip(values) {
        check(value, kind)?;
    }
    Ok(())
}

fn array(value: Private<'_>, kind: &str, minimum: usize, maximum: usize) -> Result<()> {
    let values = value.array()?;
    require((minimum..=maximum).contains(&values.len()), Failure::Bound)?;
    for value in values {
        check(value, kind)?;
    }
    Ok(())
}

fn path(value: &str) -> bool {
    let p = Path::new(value);
    if !p.is_absolute() || value.contains('\0') {
        return false;
    }
    let mut normalized = std::path::PathBuf::new();
    for part in p.components() {
        match part {
            Component::RootDir => normalized.push("/"),
            Component::Normal(n) if n.len() <= 255 => normalized.push(n),
            _ => return false,
        }
    }
    normalized.as_os_str() == p.as_os_str()
}

fn ipv4(value: &str) -> bool {
    value
        .parse::<std::net::Ipv4Addr>()
        .is_ok_and(|address| address.to_string() == value)
}

fn cidr(value: &str) -> bool {
    let Some((network, prefix)) = value.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix.parse::<u8>() else {
        return false;
    };
    if prefix > 32 || prefix.to_string() != value[network.len() + 1..] || !ipv4(network) {
        return false;
    }
    let Ok(address) = network.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let mask = u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0);
    u32::from(address) & !mask == 0
}

fn version(value: Private<'_>) -> Result<()> {
    match value.number()? {
        1 => Ok(()),
        n if n > 1 => Err(Failure::UnsupportedVersion),
        _ => Err(Failure::Integrity),
    }
}

fn storage_fact(value: Private<'_>) -> Result<()> {
    object(
        value,
        &[
            ("class", "absent|owned|owned-drifted|foreign|unobservable"),
            (
                "parent",
                "reserved|safe|absent|unsafe|closed|untraversable|unobservable",
            ),
            ("ancestor", "?RegistryStorageAncestor"),
            ("filesystem", "supported|unsupported|unobservable"),
            ("available_mib", "?uint"),
            ("record_sha256", "?hash"),
            ("directory", "?FileIdentity"),
            ("data", "?FileIdentity"),
            ("fsid", "?uint"),
        ],
    )?;
    let parent = value.field("parent")?;
    let named =
        parent.equals("unsafe")? || parent.equals("closed")? || parent.equals("untraversable")?;
    require(
        value.field("ancestor")?.is_null() != named,
        Failure::Integrity,
    )
}

fn check(value: Private<'_>, kind: &str) -> Result<()> {
    if let Some(kind) = kind.strip_prefix('?') {
        return if value.is_null() {
            Ok(())
        } else {
            check(value, kind)
        };
    }
    if kind.contains('|') {
        return named(value, kind);
    }
    if let Some(kind) = kind.strip_prefix('=') {
        return named(value, kind);
    }
    match kind {
        "null" => require(value.is_null(), Failure::Integrity),
        "bool" => {
            value.boolean()?;
            Ok(())
        }
        "true" => require(value.boolean()?, Failure::Integrity),
        "false" => require(!value.boolean()?, Failure::Integrity),
        "version" => version(value),
        "request-version" => match value.number()? {
            1..=3 => Ok(()),
            n if n > 3 => Err(Failure::UnsupportedVersion),
            _ => Err(Failure::Integrity),
        },
        "record-version" => match value.number()? {
            1 | 3 => Ok(()),
            n if n > 3 => Err(Failure::UnsupportedVersion),
            _ => Err(Failure::Integrity),
        },
        "server-version" => integer(value, 2, 3),
        "agent-version" => integer(value, 3, 4),
        "api-endpoint" => text(value, |s| {
            s.starts_with("https://") && !s.starts_with("https://127.0.0.1:") && s.len() <= 512
        }),
        "uint" => integer(value, 0, u64::MAX),
        "counter" => integer(value, 1, u64::MAX),
        "https-port" => integer(value, 443, 443),
        "step" => integer(value, 1, u32::MAX.into()),
        "sequence" => integer(value, 1, 4096),
        "text" => text(value, |_| true),
        "name" => text(value, |s| !s.is_empty()),
        "uid" => text(value, super::super::protocol::opaque),
        "nonce" => text(value, nonce),
        "hash" => text(value, |s| hex(s, 64)),
        "operation" => text(value, operation_id),
        "path" => text(value, path),
        "approval" => text(value, |s| {
            s.strip_prefix("sha256:").is_some_and(|s| hex(s, 64))
        }),
        "failure" => named(
            value,
            "configuration|capability|credential|authentication|trust|ownership|integrity|storage|transport|readiness|timeout|cancelled|bound|unsupported-version|busy",
        ),
        "step-action" => text(value, |s| {
            s.strip_prefix("host:")
                .or_else(|| s.strip_prefix("api:"))
                .is_some_and(procedure_name)
        }),
        "procedure" => text(value, procedure_name),
        "command" => text(value, |s| {
            s.starts_with("k3s ") && s.len() <= 512 && s.bytes().all(|b| (0x20..0x7f).contains(&b))
        }),
        "outcome" => named(
            value,
            "pending|running|succeeded|failed|cancelled|interrupted|unknown",
        ),
        "action" => named(
            value,
            "inspect|reserve-owner|acquire-writer|prepare-input|admit-credential|seal-writer|retire-writer|rebind-claim|prune-attempts|credential:supply-initial-server|credential:read-server-join|credential:supply-server-join|credential:read-agent-join|credential:supply-agent-join|credential:check-admin|credential:supply-issuer-ca|credential:supply-issuer-acme|credential:supply-registry-signing|credential:supply-registry-principal|credential:supply-node-registry|credential:supply-recovery-key|credential:supply-recovery-server-token|credential:apply-secret|bootstrap:inspect-host|bootstrap:inspect-generation|bootstrap:prepare-generation|bootstrap:copy-asset|bootstrap:download-asset|bootstrap:receive-asset|bootstrap:complete-generation|lifecycle:inspect-installation|lifecycle:activate-server|lifecycle:start-server|lifecycle:observe-server|lifecycle:publish-identity|lifecycle:publish-cluster|lifecycle:prepare-join-source|lifecycle:inspect-owned-server|lifecycle:inspect-join|lifecycle:observe-membership|lifecycle:activate-join|lifecycle:start-join|lifecycle:observe-join|lifecycle:publish-member|lifecycle:inspect-agent|lifecycle:observe-agent-membership|lifecycle:activate-agent|lifecycle:start-agent|lifecycle:observe-agent|lifecycle:publish-agent|lifecycle:network-inspect-host|lifecycle:network-inspect-objects|lifecycle:network-create-object|lifecycle:ingress-inspect-host|lifecycle:ingress-import-image|lifecycle:ingress-inspect-objects|lifecycle:ingress-create-object|lifecycle:cert-manager-inspect-host|lifecycle:cert-manager-import-images|lifecycle:cert-manager-inspect-objects|lifecycle:cert-manager-create-objects|lifecycle:issuer-inspect-objects|lifecycle:issuer-create-object|lifecycle:issuer-register-input|lifecycle:issuer-activate|lifecycle:issuer-create-issuer|lifecycle:certificate-inspect-objects|lifecycle:certificate-create-object|lifecycle:registry-storage-inspect-storage|lifecycle:registry-storage-create-storage|lifecycle:registry-storage-inspect-objects|lifecycle:registry-storage-create-object|lifecycle:registry-service-inspect-host|lifecycle:registry-service-import-image|lifecycle:registry-service-inspect-objects|lifecycle:registry-service-create-object|lifecycle:registry-endpoint-inspect-objects|lifecycle:registry-endpoint-create-object|lifecycle:registry-auth-inspect-objects|lifecycle:registry-auth-create-object|lifecycle:registry-auth-register-input|lifecycle:registry-auth-activate|lifecycle:registry-token-inspect-host|lifecycle:registry-token-import-image|lifecycle:registry-token-inspect-objects|lifecycle:registry-token-create-object|lifecycle:registry-token-configure-token|lifecycle:registry-token-switch-registry|lifecycle:registry-token-configure-principals|lifecycle:node-restart|lifecycle:node-observe-node|lifecycle:node-configure-registries|lifecycle:registry-replication-inspect-replication|lifecycle:registry-replication-create-replication|lifecycle:registry-replication-create-replica|lifecycle:registry-replication-configure-replication|lifecycle:registry-replication-scan-replica|lifecycle:registry-replication-revert-replica|lifecycle:registry-replication-remove-device|lifecycle:registry-replication-stop-replication|lifecycle:registry-replication-inspect-objects|lifecycle:registry-replication-create-object|lifecycle:registry-replication-configure-reader|lifecycle:registry-replication-stop-writer|lifecycle:registry-replication-start-writer|lifecycle:delivery-inspect-images|lifecycle:delivery-check-closure|lifecycle:delivery-pull-image|lifecycle:delivery-pin-image|lifecycle:delivery-unpin-image|lifecycle:delivery-read-origin-log|lifecycle:node-cordon|lifecycle:node-uncordon|lifecycle:node-observe-drain|lifecycle:node-evict|lifecycle:node-delete-node|lifecycle:node-stop-member|lifecycle:node-start-member|lifecycle:release-discover-kinds|lifecycle:release-apply-objects|lifecycle:release-inspect-workloads|lifecycle:release-observe-release|lifecycle:release-inspect-reset|lifecycle:release-delete-namespaces|lifecycle:release-delete-objects|lifecycle:release-wait-reset|hook:before_apply|hook:health",
        ),
        "credential" => named(
            value,
            "supply-initial-server|read-server-join|supply-server-join|read-agent-join|supply-agent-join|check-admin|supply-issuer-ca|supply-issuer-acme|supply-registry-signing|supply-registry-principal|supply-node-registry|supply-recovery-key|supply-recovery-server-token|apply-secret",
        ),
        "FileIdentity" => {
            let v = value.array()?;
            require(v.len() == 2, Failure::Integrity)?;
            for n in v {
                check(n, "uint")?;
            }
            Ok(())
        }
        "ResourceIdentity" => {
            if value.raw().first() == Some(&b'[') {
                check(value, "FileIdentity")
            } else {
                check(value, "uid")
            }
        }
        "Scope" => object(
            value,
            &[
                ("project", "path"),
                ("environment", "name"),
                ("target", "uid"),
                ("hash", "hash"),
            ],
        ),
        "Cluster" => object(value, &[("uid", "uid"), ("ca_sha256", "hash")]),
        "AgentWaveBoundary" => {
            object(
                value,
                &[
                    ("schema", "version"),
                    ("kind", "=agent-wave-boundary"),
                    ("scope", "Scope"),
                    ("owner", "nonce"),
                    ("id", "nonce"),
                    ("batch_id", "nonce"),
                    ("ordinal", "counter"),
                    ("previous_gate", "?AgentWavePreviousGate"),
                    ("cluster", "Cluster"),
                    ("members", "Members"),
                    ("installed", "InstalledMembers"),
                    ("selected", "AgentWaveSelected"),
                    ("agent_wave_size", "AgentWaveWidth"),
                ],
            )?;
            let members = value.field("members")?.array()?;
            let installed = value.field("installed")?.array()?;
            let selected = value.field("selected")?.array()?;
            let active: Vec<_> = members
                .iter()
                .filter(|m| {
                    !m.field("role")
                        .is_ok_and(|r| r.equals("backup").unwrap_or(false))
                })
                .collect();
            require(
                installed.len() < active.len()
                    && selected.len() <= value.field("agent_wave_size")?.number()? as usize
                    && installed.iter().enumerate().all(|(i, e)| {
                        active.get(i).is_some_and(|m| {
                            e.field("member").is_ok_and(|v| v.raw() == m.raw())
                                && m.field("node_uid").is_ok_and(|v| !v.is_null())
                        })
                    })
                    && selected.iter().enumerate().all(|(i, name)| {
                        active.get(installed.len() + i).is_some_and(|m| {
                            m.field("role")
                                .is_ok_and(|v| v.equals("agent").unwrap_or(false))
                                && m.field("member").is_ok_and(|v| v.raw() == name.raw())
                                && m.field("node_uid").is_ok_and(|v| v.is_null())
                        })
                    }),
                Failure::Integrity,
            )
        }
        "AgentWavePreviousGate" => object(value, &[("id", "nonce"), ("gate_sha256", "hash")]),
        "AgentWaveSelected" => array(value, "name", 1, 16),
        "AgentWaveWidth" => integer(value, 1, 16),
        "AgentWaveGate" => object(
            value,
            &[
                ("schema", "version"),
                ("kind", "=agent-wave-gate"),
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("id", "nonce"),
                ("boundary_sha256", "hash"),
                ("operations", "AgentWaveOperations"),
                ("observer_operation", "operation"),
                ("agent_view_ref", "AgentWaveRef"),
                ("server_membership_refs", "AgentWaveServerRefs"),
            ],
        ),
        "AgentWaveOperations" => array(value, "operation", 1, 16),
        "AgentWaveRef" => object(
            value,
            &[("operation", "operation"), ("sequence", "sequence")],
        ),
        "AgentWaveServerRefs" => array(value, "AgentWaveRef", 1, 3),
        "Route" => {
            object(
                value,
                &[
                    ("address", "name"),
                    ("port", "uint"),
                    ("account", "name"),
                    ("host_key_sha256", "hash"),
                ],
            )?;
            integer(value.field("port")?, 1, 65535)
        }
        "Member" => object(
            value,
            &[
                ("machine", "name"),
                ("member", "?name"),
                ("role", "server|agent|backup"),
                ("route", "Route"),
                ("jump", "?Route"),
                ("node_uid", "?uid"),
            ],
        ),
        "Members" => array(value, "Member", 1, 128),
        "OwnerWriter" => object(
            value,
            &[
                ("member", "name"),
                ("operation", "operation"),
                ("moves", "counter"),
            ],
        ),
        "OwnerRemoval" => object(
            value,
            &[
                ("member", "name"),
                ("machine", "name"),
                ("operation", "operation"),
            ],
        ),
        "OwnerRemovals" => array(value, "OwnerRemoval", 0, 128),
        "Resource" => {
            object(
                value,
                &[
                    (
                        "kind",
                        "installation|node|server-input|agent-input|admin-access|issuer|registry-auth|node-registry|recovery|service|endpoint|storage|bootstrap-assets|replica|replication|application-secret",
                    ),
                    ("id", "uid"),
                    ("owner", "nonce"),
                    ("generation", "nonce"),
                    ("machine", "?name"),
                    ("path", "?text"),
                    ("namespace", "?uid"),
                    ("name", "?name"),
                    ("uid", "?uid"),
                ],
            )?;
            let location = value.field("path")?;
            if location.is_null() {
                return Ok(());
            }
            let bytes = location.text()?;
            let text = std::str::from_utf8(bytes.get()).map_err(|_| Failure::Integrity)?;
            if value.field("kind")?.equals("bootstrap-assets")? {
                require(
                    text.strip_suffix('/')
                        .is_some_and(|p| path(p) && p.contains("/assets/")),
                    Failure::Integrity,
                )
            } else {
                require(path(text), Failure::Integrity)
            }
        }
        "Resources" => array(value, "Resource", 0, 1024),
        "Reference" => object(
            value,
            &[("consumer", "credential"), ("set", "name"), ("key", "name")],
        ),
        "References" => array(value, "Reference", 0, 1024),
        "Tool" => object(value, &[("name", "uid"), ("sha256", "hash")]),
        "Tools" => array(value, "Tool", 1, 128),
        "Fingerprints" => object(
            value,
            &[
                ("config_sha256", "hash"),
                ("references_sha256", "hash"),
                ("profile_sha256", "hash"),
                ("tools", "Tools"),
            ],
        )
        .or_else(|_| {
            object(
                value,
                &[
                    ("config_sha256", "hash"),
                    ("references_sha256", "hash"),
                    ("profile_sha256", "hash"),
                    ("script_sha256", "hash"),
                    ("tools", "Tools"),
                ],
            )
        }),
        "Binding" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("attempt", "nonce"),
                ("step", "step"),
                ("dispatch", "nonce"),
                ("recipient", "Member"),
                ("receiver_generation", "uint"),
                ("request_sha256", "hash"),
                ("participants_sha256", "hash"),
                ("fingerprints", "Fingerprints"),
            ],
        ),
        "asset-id" => text(value, |s| {
            s.len() <= 64
                && s.bytes()
                    .next()
                    .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        }),
        "BootstrapRecipe" => {
            let common = [
                ("schema", "version"),
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("attempt", "nonce"),
                ("members", "Members"),
                ("resources", "Resources"),
                ("index_sha256", "hash"),
                ("hosts", "BootstrapHosts"),
                ("network", "BootstrapNetwork"),
            ];
            if value.optional("mode")?.is_some() {
                let mut earlier = common.to_vec();
                earlier.push(("mode", "online|bundle"));
                earlier.push(("manifest", "BootstrapManifest"));
                object(value, &earlier)?;
            } else {
                object(value, &common)?;
            }
            let members = value.field("members")?.array()?;
            let hosts = value.field("hosts")?.array()?;
            let mut machines = Vec::with_capacity(members.len());
            for member in members {
                machines.push(member.field("machine")?.text()?.get().to_vec());
            }
            let mut declared = Vec::with_capacity(hosts.len());
            for host in hosts {
                declared.push(host.field("machine")?.text()?.get().to_vec());
            }
            require(
                declared == machines || declared.len() == 1 && machines.contains(&declared[0]),
                Failure::Integrity,
            )?;
            Ok(())
        }
        "BootstrapHosts" => array(value, "BootstrapHost", 1, 128),
        "BootstrapHost" => object(
            value,
            &[
                ("machine", "name"),
                ("interface", "interface"),
                ("node_ip", "ipv4"),
            ],
        ),
        "BootstrapNetwork" => object(
            value,
            &[
                ("pod_cidr", "cidr"),
                ("service_cidr", "cidr"),
                ("endpoints", "DnsNames"),
            ],
        ),
        "DnsNames" => {
            array(value, "dns-name", 0, 4096)?;
            let mut previous: Option<Vec<u8>> = None;
            for name in value.array()? {
                let bytes = name.text()?;
                let current = bytes.get();
                require(
                    previous.as_deref().is_none_or(|p| p < current),
                    Failure::Integrity,
                )?;
                previous = Some(current.to_vec());
            }
            Ok(())
        }
        "interface" => text(value, |s| {
            !s.is_empty()
                && s.len() <= 15
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        }),
        "ipv4" => text(value, ipv4),
        "cidr" => text(value, cidr),
        "dns-name" => text(value, |s| {
            !s.is_empty()
                && s.len() <= 253
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        }),
        "utc-time" => text(value, |s| {
            s.len() == 20
                && s.bytes().enumerate().all(|(i, b)| match i {
                    4 | 7 => b == b'-',
                    10 => b == b'T',
                    13 | 16 => b == b':',
                    19 => b == b'Z',
                    _ => b.is_ascii_digit(),
                })
        }),
        "BootstrapManifest" => object(
            value,
            &[
                ("schema", "version"),
                ("profile_sha256", "hash"),
                ("platform", "=linux/amd64"),
                ("version", "name"),
                ("assets", "BootstrapManifestAssets"),
            ],
        ),
        "BootstrapManifestAssets" => array(value, "BootstrapManifestAsset", 1, 32),
        "BootstrapManifestAsset" => object(
            value,
            &[
                ("id", "asset-id"),
                ("size", "counter"),
                ("sha256", "hash"),
                ("origin", "name"),
                ("url", "?name"),
            ],
        ),
        "HostFacts" => {
            let common = [
                ("os", "ubuntu|other|unknown"),
                ("release", "24.04|other|unknown"),
                ("architecture", "amd64|other|unknown"),
                ("init", "systemd|other|unknown"),
                ("logical_cpus", "?uint"),
                ("memory_bytes", "?uint"),
                ("available_bytes", "?uint"),
                ("available_inodes", "?uint"),
                ("required_bytes", "?uint"),
                ("required_inodes", "?uint"),
                ("mount_identity", "?FileIdentity"),
            ];
            let (names, checks) = if value.optional("cache")?.is_some() {
                let mut names = common.to_vec();
                names.push(("checks", "HostChecks"));
                names.push(("cache", "?HostCache"));
                if value.optional("missing_tools")?.is_some() {
                    names.push(("missing_tools", "?HostMissingTools"));
                }
                (names, &HOST_CHECKS)
            } else {
                let mut names = common.to_vec();
                names.push(("checks", "EarlierHostChecks"));
                (names, &EARLIER_HOST_CHECKS)
            };
            object(value, &names)?;
            let listed = value.field("checks")?.array()?;
            require(listed.len() == checks.len(), Failure::Integrity)?;
            for (check, name) in listed.into_iter().zip(checks) {
                require(check.field("check")?.equals(name)?, Failure::Integrity)?;
            }
            Ok(())
        }
        "HostChecks" => array(value, "HostCheck", HOST_CHECKS.len(), HOST_CHECKS.len()),
        "EarlierHostChecks" => array(
            value,
            "HostCheck",
            EARLIER_HOST_CHECKS.len(),
            EARLIER_HOST_CHECKS.len(),
        ),
        "HostCache" => array(value, "HostCacheEntry", 0, 32),
        "HostMissingTools" => array(value, "HostMissingTool", 0, 64),
        "HostMissingTool" => object(value, &[("package", "name"), ("path", "path")]),
        "HostCacheEntry" => object(
            value,
            &[
                ("id", "asset-id"),
                ("path", "path"),
                ("status", "present|absent|differing"),
            ],
        ),
        "HostCheck" => object(value, &[("check", "name"), ("status", "pass|fail|unknown")]),
        "CompleteMarker" => object(
            value,
            &[
                ("schema", "version"),
                ("kind", "=bootstrap-complete"),
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("attempt", "nonce"),
                ("resource", "Resource"),
                ("recipe_sha256", "hash"),
                ("directory", "FileIdentity"),
                ("inactive", "true"),
                ("assets", "MarkerAssets"),
            ],
        ),
        "MarkerAssets" => array(value, "MarkerAsset", 1, 32),
        "MarkerAsset" => object(
            value,
            &[
                ("id", "asset-id"),
                ("size", "counter"),
                ("sha256", "hash"),
                ("identity", "FileIdentity"),
            ],
        ),
        "ServerRecipe" if value.field("schema")?.number()? == 3 => {
            object(
                value,
                &[
                    ("schema", "server-version"),
                    ("scope", "Scope"),
                    ("owner", "nonce"),
                    ("operation", "operation"),
                    ("attempt", "nonce"),
                    ("member", "Member"),
                    ("members", "Members"),
                    ("version", "name"),
                    ("executable", "IndexEntry"),
                    ("archive", "IndexEntry"),
                    ("guard_sha256", "hash"),
                    ("unit_sha256", "hash"),
                    ("config", "ServerConfig"),
                    ("api_endpoint", "api-endpoint"),
                ],
            )?;
            first_server(value)
        }
        "ServerRecipe" => {
            object(
                value,
                &[
                    ("schema", "server-version"),
                    ("scope", "Scope"),
                    ("owner", "nonce"),
                    ("operation", "operation"),
                    ("attempt", "nonce"),
                    ("member", "Member"),
                    ("members", "Members"),
                    ("assets", "ServerAssets"),
                    ("input", "ServerInput"),
                    ("version", "name"),
                    ("executable", "IndexEntry"),
                    ("archive", "IndexEntry"),
                    ("guard_sha256", "hash"),
                    ("unit_sha256", "hash"),
                    ("config", "ServerConfig"),
                    ("api_endpoint", "api-endpoint"),
                ],
            )?;
            first_server(value)
        }
        "JoinRecipe" => {
            if value.field("schema")?.number()? == 3 {
                object(
                    value,
                    &[
                        ("schema", "server-version"),
                        ("scope", "Scope"),
                        ("owner", "nonce"),
                        ("operation", "operation"),
                        ("attempt", "nonce"),
                        ("source", "Member"),
                        ("member", "Member"),
                        ("members", "Members"),
                        ("cluster", "Cluster"),
                        ("installed", "InstalledServers"),
                        ("version", "name"),
                        ("executable", "IndexEntry"),
                        ("archive", "IndexEntry"),
                        ("guard_sha256", "hash"),
                        ("unit_sha256", "hash"),
                        ("config", "JoinServerConfig"),
                        ("api_endpoint", "api-endpoint"),
                    ],
                )?;
            } else {
                object(
                    value,
                    &[
                        ("schema", "server-version"),
                        ("scope", "Scope"),
                        ("owner", "nonce"),
                        ("operation", "operation"),
                        ("attempt", "nonce"),
                        ("source", "Member"),
                        ("member", "Member"),
                        ("members", "Members"),
                        ("cluster", "Cluster"),
                        ("installed", "InstalledServers"),
                        ("assets", "ServerAssets"),
                        ("input", "ServerInput"),
                        ("source_input", "Resource"),
                        ("version", "name"),
                        ("executable", "IndexEntry"),
                        ("archive", "IndexEntry"),
                        ("guard_sha256", "hash"),
                        ("unit_sha256", "hash"),
                        ("config", "JoinServerConfig"),
                        ("api_endpoint", "api-endpoint"),
                    ],
                )?;
            }
            let members = value.field("members")?.array()?;
            let servers: Vec<_> = members
                .iter()
                .copied()
                .filter(|m| {
                    m.field("role")
                        .is_ok_and(|r| r.equals("server").unwrap_or(false))
                })
                .collect();
            let installed = value.field("installed")?.array()?;
            let (source, member) = (value.field("source")?, value.field("member")?);
            let machine = member.field("machine")?.raw();
            let published: Vec<_> = servers
                .iter()
                .copied()
                .filter(|m| m.field("node_uid").is_ok_and(|uid| !uid.is_null()))
                .collect();
            require(
                servers.len() == 3
                    && published
                        .iter()
                        .find(|m| m.field("machine").is_ok_and(|v| v.raw() != machine))
                        .is_some_and(|m| m.raw() == source.raw())
                    && servers.iter().any(|m| m.raw() == member.raw())
                    && member.raw() != source.raw()
                    && installed.iter().enumerate().all(|(i, entry)| {
                        published.get(i).is_some_and(|m| {
                            entry.field("member").is_ok_and(|v| v.raw() == m.raw())
                        })
                    }),
                Failure::Integrity,
            )
        }
        "AgentJoinRecipe" => {
            if value.field("schema")?.number()? == 4 {
                object(
                    value,
                    &[
                        ("schema", "agent-version"),
                        ("scope", "Scope"),
                        ("owner", "nonce"),
                        ("operation", "operation"),
                        ("attempt", "nonce"),
                        ("source", "Member"),
                        ("member", "Member"),
                        ("members", "Members"),
                        ("cluster", "Cluster"),
                        ("installed", "InstalledMembers"),
                        ("wave", "AgentWave"),
                        ("version", "name"),
                        ("executable", "IndexEntry"),
                        ("archive", "IndexEntry"),
                        ("guard_sha256", "hash"),
                        ("unit_sha256", "hash"),
                        ("config", "AgentConfig"),
                        ("api_endpoint", "api-endpoint"),
                    ],
                )?;
            } else {
                object(
                    value,
                    &[
                        ("schema", "agent-version"),
                        ("scope", "Scope"),
                        ("owner", "nonce"),
                        ("operation", "operation"),
                        ("attempt", "nonce"),
                        ("source", "Member"),
                        ("member", "Member"),
                        ("members", "Members"),
                        ("cluster", "Cluster"),
                        ("installed", "InstalledMembers"),
                        ("wave", "AgentWave"),
                        ("assets", "ServerAssets"),
                        ("input", "ServerInput"),
                        ("source_input", "Resource"),
                        ("version", "name"),
                        ("executable", "IndexEntry"),
                        ("archive", "IndexEntry"),
                        ("guard_sha256", "hash"),
                        ("unit_sha256", "hash"),
                        ("config", "AgentConfig"),
                        ("api_endpoint", "api-endpoint"),
                    ],
                )?;
            }
            let members = value.field("members")?.array()?;
            let installed = value.field("installed")?.array()?;
            let active: Vec<_> = members
                .iter()
                .filter(|m| {
                    !m.field("role")
                        .is_ok_and(|v| v.equals("backup").unwrap_or(false))
                })
                .collect();
            require(
                members.first().is_some_and(|m| {
                    m.raw() == value.field("source").map(|v| v.raw()).unwrap_or_default()
                }) && value.field("source")?.field("role")?.equals("server")?
                    && !value.field("source")?.field("node_uid")?.is_null()
                    && value.field("member")?.field("role")?.equals("agent")?
                    && members.iter().any(|m| {
                        m.raw() == value.field("member").map(|v| v.raw()).unwrap_or_default()
                    })
                    && installed.iter().enumerate().all(|(i, entry)| {
                        active.get(i).is_some_and(|m| {
                            entry.field("member").is_ok_and(|v| v.raw() == m.raw())
                                && m.field("node_uid").is_ok_and(|v| !v.is_null())
                        })
                    }),
                Failure::Integrity,
            )
        }
        "InstalledMembers" => array(value, "InstalledServer", 1, 128),
        "AgentWave" => object(
            value,
            &[
                ("id", "nonce"),
                ("index", "uint"),
                ("boundary_sha256", "hash"),
            ],
        ),
        "InstalledServers" => array(value, "InstalledServer", 1, 3),
        "InstalledServer" => object(
            value,
            &[("member", "Member"), ("recipe_identity_sha256", "hash")],
        ),
        "ServerAssets" => object(value, &[("generation", "nonce"), ("marker_sha256", "hash")]),
        "ServerInput" => object(value, &[("generation", "nonce")]),
        "IndexEntry" => object(
            value,
            &[
                ("id", "asset-id"),
                ("filename", "name"),
                ("size", "counter"),
                ("sha256", "hash"),
            ],
        ),
        "ServerConfig" => object(
            value,
            &[
                ("cluster-init", "true"),
                ("token-file", "path"),
                ("agent-token-file", "path"),
                ("node-name", "dns-name"),
                ("node-ip", "ipv4"),
                ("advertise-address", "ipv4"),
                ("tls-san", "TlsSans"),
                ("cluster-cidr", "cidr"),
                ("service-cidr", "cidr"),
                ("cluster-dns", "ipv4"),
                ("cluster-domain", "dns-name"),
                ("flannel-backend", "=vxlan"),
                ("secrets-encryption", "true"),
                ("write-kubeconfig", "path"),
                ("write-kubeconfig-mode", "=0600"),
                ("disable", "DisabledComponents"),
                ("disable-default-registry-endpoint", "true"),
                ("etcd-expose-metrics", "false"),
                ("kube-apiserver-arg", "ApiServerArgs"),
                ("node-label", "NodeEntries"),
                ("node-taint", "NodeEntries"),
            ],
        ),
        "JoinServerConfig" => object(
            value,
            &[
                ("server", "api-endpoint"),
                ("token-file", "path"),
                ("agent-token-file", "path"),
                ("node-name", "dns-name"),
                ("node-ip", "ipv4"),
                ("advertise-address", "ipv4"),
                ("tls-san", "TlsSans"),
                ("cluster-cidr", "cidr"),
                ("service-cidr", "cidr"),
                ("cluster-dns", "ipv4"),
                ("cluster-domain", "dns-name"),
                ("flannel-backend", "=vxlan"),
                ("secrets-encryption", "true"),
                ("write-kubeconfig", "path"),
                ("write-kubeconfig-mode", "=0600"),
                ("disable", "DisabledComponents"),
                ("disable-default-registry-endpoint", "true"),
                ("etcd-expose-metrics", "false"),
                ("kube-apiserver-arg", "ApiServerArgs"),
                ("node-label", "NodeEntries"),
                ("node-taint", "NodeEntries"),
            ],
        ),
        "AgentConfig"
            if value
                .optional("disable-default-registry-endpoint")?
                .is_some() =>
        {
            object(
                value,
                &[
                    ("server", "api-endpoint"),
                    ("token-file", "path"),
                    ("node-name", "dns-name"),
                    ("node-ip", "ipv4"),
                    ("node-label", "NodeEntries"),
                    ("node-taint", "NodeEntries"),
                    ("disable-default-registry-endpoint", "true"),
                ],
            )
        }
        "AgentConfig" => object(
            value,
            &[
                ("server", "api-endpoint"),
                ("token-file", "path"),
                ("node-name", "dns-name"),
                ("node-ip", "ipv4"),
                ("node-label", "NodeEntries"),
                ("node-taint", "NodeEntries"),
            ],
        ),
        "TlsSans" => array(value, "name", 0, 4096),
        "NodeEntries" => array(value, "name", 0, 1024),
        "DisabledComponents" => {
            const CURRENT: &[&str] = &["metrics-server"];
            const EARLIER: &[&str] = &[
                "coredns",
                "local-storage",
                "metrics-server",
                "servicelb",
                "traefik",
            ];
            let entries = value.array()?;
            let mut matched = false;
            for names in [CURRENT, EARLIER] {
                if entries.len() == names.len() {
                    let mut equal = true;
                    for (entry, name) in entries.iter().copied().zip(names) {
                        equal &= entry.equals(name)?;
                    }
                    matched |= equal;
                }
            }
            require(matched, Failure::Integrity)
        }
        "ApiServerArgs" => {
            let entries = value.array()?;
            require(entries.len() == 1, Failure::Integrity)?;
            require(
                entries[0].equals("anonymous-auth=false")?,
                Failure::Integrity,
            )
        }
        "LifecycleIdentity" => object(
            value,
            &[
                ("cluster", "Cluster"),
                ("node_uid", "uid"),
                ("data", "FileIdentity"),
            ],
        ),
        "AgentView" => object(
            value,
            &[
                ("cluster", "Cluster"),
                ("observer", "Member"),
                ("members", "AgentViewMembers"),
                ("foreign", "ForeignNodes"),
            ],
        ),
        "AgentViewMembers" => array(value, "AgentViewMember", 1, 128),
        "AgentViewMember" => object(
            value,
            &[
                ("member", "Member"),
                ("present", "bool"),
                ("uid", "?uid"),
                ("ready", "bool"),
                ("roles", "NodeEntries"),
                ("labels", "NodeEntries"),
                ("taints", "NodeEntries"),
            ],
        ),
        "ForeignNodes" => array(value, "ForeignNode", 0, 128),
        "ForeignNode" => object(value, &[("name", "name"), ("uid", "uid")]),
        "Membership" => object(
            value,
            &[
                ("cluster", "Cluster"),
                ("observer", "name"),
                ("node_uid", "uid"),
                ("healthy", "bool"),
                ("members", "EtcdMembers"),
            ],
        ),
        "EtcdMembers" => array(value, "EtcdMember", 1, 3),
        "EtcdMember" => object(
            value,
            &[
                ("id", "counter"),
                ("name", "text"),
                ("peer_urls", "PeerUrls"),
                ("client_urls", "ClientUrls"),
                ("learner", "bool"),
            ],
        ),
        "PeerUrls" => array(value, "name", 1, 1),
        "ClientUrls" => array(value, "name", 0, 1),
        "NetworkRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("members", "Members"),
                ("first_server", "Member"),
                ("version", "name"),
                ("network", "NetworkDeclaration"),
                ("profile_sha256", "hash"),
                ("coredns_template_sha256", "hash"),
                ("local_storage_template_sha256", "hash"),
                ("coredns_render_sha256", "hash"),
                ("local_storage_render_sha256", "hash"),
            ],
        ),
        "NetworkDeclaration" => object(
            value,
            &[
                ("pod_cidr", "name"),
                ("service_cidr", "name"),
                ("cluster_dns", "name"),
                ("cluster_domain", "name"),
                ("flannel", "=vxlan"),
            ],
        ),
        "NetworkObject" => object(
            value,
            &[
                ("kind", "name"),
                ("namespace", "?uid"),
                ("name", "name"),
                ("uid", "?uid"),
                (
                    "class",
                    "absent|owned-ready|owned-drifted|foreign|unobservable",
                ),
                ("spec_sha256", "?hash"),
                ("available", "ready|not-ready|unobserved"),
            ],
        ),
        "NetworkObjects" => array(value, "NetworkObject", 12, 12),
        "AddonRow" => object(
            value,
            &[
                ("kind", "Deployment|DaemonSet|Job|StorageClass"),
                ("namespace", "?=kube-system"),
                ("name", "?name"),
                ("state", "ready|not-ready|absent"),
            ],
        ),
        "AddonRows" => array(value, "AddonRow", 7, 7),
        "NetworkFact" => object(
            value,
            &[
                ("state", "ready|not-ready|unobserved"),
                (
                    "reason",
                    "observed|missing|insufficient|inaccessible|mismatch",
                ),
            ],
        ),
        "NetworkHost" => object(
            value,
            &[
                ("member", "Member"),
                ("configuration", "NetworkFact"),
                ("interface", "NetworkFact"),
                ("routes", "NetworkFact"),
                ("ports", "NetworkFact"),
                ("flannel", "NetworkFact"),
                ("proxy", "NetworkFact"),
                ("policy", "NetworkFact"),
                ("capacity", "NetworkFact"),
                ("service", "NetworkFact"),
            ],
        ),
        "IngressRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("members", "Members"),
                ("first_server", "Member"),
                ("ingress_members", "IngressMembers"),
                ("version", "name"),
                ("network", "IngressNetwork"),
                ("profile_sha256", "hash"),
                ("template_sha256", "hash"),
                ("render_sha256", "hash"),
                ("servicelb_sha256", "hash"),
            ],
        ),
        "IngressMembers" => array(value, "IngressMember", 1, 128),
        "IngressMember" => object(
            value,
            &[
                ("machine", "name"),
                ("generation", "nonce"),
                ("marker_sha256", "hash"),
            ],
        ),
        "IngressNetwork" => object(value, &[("service_cidr", "name"), ("api", "name")]),
        "IngressObject" => object(
            value,
            &[
                ("kind", "HelmChart|DaemonSet"),
                ("namespace", "=kube-system"),
                ("name", "traefik-crd|traefik|svclb-traefik"),
                ("uid", "?uid"),
                (
                    "class",
                    "absent|owned-ready|owned-drifted|foreign|unobservable",
                ),
                ("spec_sha256", "?hash"),
                ("available", "ready|not-ready|unobserved"),
            ],
        ),
        "IngressObjects" => array(value, "IngressObject", 3, 3),
        "IngressRecord" => object(
            value,
            &[
                ("uid", "?uid"),
                (
                    "class",
                    "absent|owned-ready|owned-drifted|foreign|unobservable",
                ),
                ("available", "ready|not-ready|unobserved"),
            ],
        ),
        "IngressRecords" => array(value, "IngressRecord", 51, 51),
        "IngressFact" => object(
            value,
            &[
                ("state", "ready|not-ready|unobserved"),
                (
                    "reason",
                    "observed|missing|mismatch|absent|placement|collision|unobservable|not-applicable",
                ),
            ],
        ),
        "IngressHost" => object(
            value,
            &[
                ("member", "Member"),
                ("charts", "IngressFact"),
                ("generation", "IngressFact"),
                ("image", "IngressFact"),
                ("runtime", "IngressFact"),
                ("listeners", "IngressFact"),
                ("forwarding", "IngressFact"),
                ("lb_image", "IngressFact"),
            ],
        ),
        "IngressFacts" => object(
            value,
            &[
                ("api", "IngressFact"),
                ("cordoned", "Positions"),
                ("host_ports", "Positions"),
                ("placement", "IngressFact"),
                ("servicelb", "IngressFact"),
                ("selector", "IngressFact"),
                ("ingress_class", "IngressFact"),
            ],
        ),
        "Positions" => array(value, "counter", 0, 128),
        "CertManagerRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("members", "Members"),
                ("first_server", "Member"),
                ("version", "name"),
                ("generations", "IngressMembers"),
                ("profile_sha256", "hash"),
                ("manifest_sha256", "hash"),
                ("render_sha256", "hash"),
            ],
        ),
        "CertManagerObject" => object(
            value,
            &[
                (
                    "kind",
                    "Namespace|CustomResourceDefinition|ServiceAccount|ClusterRole|ClusterRoleBinding|Role|RoleBinding|Service|Deployment|MutatingWebhookConfiguration|ValidatingWebhookConfiguration",
                ),
                ("namespace", "?cert-manager|kube-system"),
                ("name", "name"),
                ("uid", "?uid"),
                (
                    "class",
                    "absent|owned-ready|owned-drifted|foreign|unobservable",
                ),
                ("spec_sha256", "?hash"),
                ("available", "ready|not-ready|unobserved"),
            ],
        ),
        "CertManagerObjects" => array(value, "CertManagerObject", 47, 47),
        "CertManagerFact" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "observed|missing|unobservable|objects|ca-bundle|budget|timeout|mutated|crd|dry-run|denied|endpoints|certificate|call|other-webhook",
                ),
            ],
        ),
        "CertManagerHost" => object(
            value,
            &[
                ("member", "Member"),
                ("generation", "CertManagerFact"),
                ("images", "CertManagerFact"),
                ("runtime", "CertManagerFact"),
            ],
        ),
        "IssuerSecretOrigin" => object(
            value,
            &[("operation", "operation"), ("recipe_sha256", "hash")],
        ),
        "IssuerRegistrationOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("attempt", "nonce"),
                ("directory", "FileIdentity"),
                ("record_sha256", "hash"),
            ],
        ),
        "IssuerOperation" => object(value, &[("operation", "operation")]),
        "IssuerClusterOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
                ("uid", "uid"),
            ],
        ),
        "IssuerOrigins" => object(
            value,
            &[
                ("secret", "?IssuerSecretOrigin"),
                ("registration", "?IssuerRegistrationOrigin"),
                ("supply", "?IssuerOperation"),
                ("activation", "?IssuerOperation"),
                ("cluster_issuer", "?IssuerClusterOrigin"),
            ],
        ),
        "IssuerRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("issuer", "name"),
                ("resource", "Resource"),
                ("cluster_issuer_name", "name"),
                ("stage", "create|activate|finish-activation|observe"),
                ("origins", "IssuerOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "IssuerObject" => object(
            value,
            &[
                ("kind", "Secret|ClusterIssuer"),
                ("namespace", "?=cert-manager"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("activation", "?inactive|active"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "IssuerObjects" => array(value, "IssuerObject", 1, 2),
        "IssuerRegistration" => object(
            value,
            &[
                ("class", "absent|present|foreign|unobservable"),
                ("directory", "?FileIdentity"),
                ("record_sha256", "?hash"),
            ],
        ),
        "IssuerReady" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "observed|inactive|absent|pending|rejected|unobservable",
                ),
            ],
        ),
        "IssuerFact" => object(
            value,
            &[
                ("registration", "IssuerRegistration"),
                ("ready", "IssuerReady"),
            ],
        ),
        "RegistryAuthOrigins" => object(
            value,
            &[
                ("secret", "?IssuerSecretOrigin"),
                ("registration", "?IssuerRegistrationOrigin"),
                ("supply", "?IssuerOperation"),
                ("activation", "?IssuerOperation"),
            ],
        ),
        "RegistryAuthRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("registry", "name"),
                ("resource", "Resource"),
                ("principal", "?name"),
                ("stage", "create|activate|observe"),
                ("origins", "RegistryAuthOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryAuthObject" => object(
            value,
            &[
                ("kind", "=Secret"),
                ("namespace", "=broil-registry"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("activation", "?inactive|active"),
                ("keys", "?RegistryAuthKeys"),
            ],
        ),
        "RegistryAuthKeys" => array(value, "signing-key|password", 0, 1),
        "RegistryAuthObjects" => array(value, "RegistryAuthObject", 1, 1),
        "RegistryAuthSigning" => object(
            value,
            &[
                ("state", "unobservable|active|inactive|absent"),
                ("generation", "nonce"),
            ],
        ),
        "RegistryTokenOriginList" => array(value, "RegistryServiceOrigin", 5, 5),
        "RegistryTokenCertificateOrigin" => {
            object(value, &[("operation", "operation"), ("sha256", "hash")])
        }
        "RegistryTokenSwitchOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("configuration_sha256", "hash"),
                ("certificate_sha256", "hash"),
            ],
        ),
        "RegistryTokenOrigins" => object(
            value,
            &[
                ("objects", "?RegistryTokenOriginList"),
                ("certificate", "?RegistryTokenCertificateOrigin"),
                ("switch", "?RegistryTokenSwitchOrigin"),
                ("principals", "?RegistryTokenPrincipalsOrigin"),
            ],
        ),
        "RegistryTokenPrincipalsOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
                ("secrets", "RegistryTokenPrincipalSecrets"),
            ],
        ),
        "RegistryTokenPrincipalSecrets" => array(value, "RegistryTokenPrincipalSecret", 1, 8),
        "RegistryTokenPrincipalSecret" => object(
            value,
            &[
                ("id", "uid"),
                ("generation", "nonce"),
                ("name", "name"),
                ("uid", "uid"),
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
            ],
        ),
        "RegistryTokenPrincipals" => array(value, "RegistryTokenPrincipal", 1, 8),
        "RegistryTokenPrincipal" => object(
            value,
            &[
                ("name", "name"),
                ("purpose", "publication|node-pull|maintenance"),
                ("repositories", "RegistryTokenPaths"),
                ("actions", "RegistryTokenActions"),
                ("secret", "RegistryTokenPrincipalSecret"),
            ],
        ),
        "RegistryTokenPaths" => array(value, "name", 1, 64),
        "RegistryTokenActions" => array(value, "pull|push|delete", 1, 3),
        "RegistryTokenPrincipalFact" => object(
            value,
            &[
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("activation", "?inactive|active"),
            ],
        ),
        "RegistryTokenPrincipalFacts" => array(value, "RegistryTokenPrincipalFact", 1, 8),
        "RegistryTokenGrants" => array(
            value,
            "granted|other|unreachable|untrusted|unobservable",
            0,
            8,
        ),
        "RegistryTokenImage" => object(
            value,
            &[
                ("image", "=broil.invalid/candidate/auth"),
                ("digest", "hash"),
            ],
        ),
        "RegistryTokenToken" => object(
            value,
            &[
                ("realm", "name"),
                ("path", "/auth|/auth/token"),
                ("service", "name"),
                ("issuer", "=broil-registry-token"),
            ],
        ),
        "RegistryTokenCertificate" => object(value, &[("pem", "name"), ("sha256", "hash")]),
        "RegistryTokenSigning" => object(
            value,
            &[
                ("name", "name"),
                ("uid", "uid"),
                ("generation", "nonce"),
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
            ],
        ),
        "RegistryTokenAnnotations" => object(
            value,
            &[
                ("broil.dev/cluster-uid", "uid"),
                ("broil.dev/creation-operation", "operation"),
                ("broil.dev/owner", "nonce"),
                ("broil.dev/profile-sha256", "hash"),
                ("broil.dev/recipe-sha256", "hash"),
            ],
        ),
        "RegistryTokenServiceObject" => object(
            value,
            &[("uid", "uid"), ("annotations", "RegistryTokenAnnotations")],
        ),
        "RegistryTokenService" => object(
            value,
            &[
                ("configmap", "RegistryTokenServiceObject"),
                ("deployment", "RegistryTokenServiceObject"),
                ("image", "name"),
                ("path", "path"),
                ("writer", "name"),
                ("writer_generation", "counter"),
            ],
        ),
        "RegistryTokenServiceV1" => object(
            value,
            &[
                ("configmap", "RegistryTokenServiceObject"),
                ("deployment", "RegistryTokenServiceObject"),
                ("image", "name"),
                ("volume", "name"),
            ],
        ),
        "RegistryTokenRecipe" if value.optional("storage_member")?.is_some() => {
            check(value, "RegistryTokenRecipeV1")
        }
        "RegistryTokenRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("members", "Members"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("registry", "uid"),
                ("image", "RegistryTokenImage"),
                ("assets", "RegistryServiceAssetList"),
                ("tolerations", "RegistryServiceTolerations"),
                ("endpoint", "RegistryEndpointEndpoint"),
                ("trust", "RegistryEndpointTrust"),
                ("ingress", "RegistryEndpointIngress"),
                ("token", "RegistryTokenToken"),
                ("certificate", "RegistryTokenCertificate"),
                ("signing", "RegistryTokenSigning"),
                ("service", "RegistryTokenService"),
                ("principals", "?RegistryTokenPrincipals"),
                ("stage", "create|extend|configure|switch|observe|principals"),
                ("origins", "RegistryTokenOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryTokenRecipeV1" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("storage_member", "Member"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("registry", "uid"),
                ("image", "RegistryTokenImage"),
                ("assets", "RegistryServiceAssets"),
                ("tolerations", "RegistryServiceTolerations"),
                ("endpoint", "RegistryEndpointEndpoint"),
                ("trust", "RegistryEndpointTrust"),
                ("ingress", "RegistryEndpointIngress"),
                ("token", "RegistryTokenToken"),
                ("certificate", "RegistryTokenCertificate"),
                ("signing", "RegistryTokenSigning"),
                ("service", "RegistryTokenServiceV1"),
                ("principals", "?RegistryTokenPrincipals"),
                ("stage", "create|configure|switch|observe|principals"),
                ("origins", "RegistryTokenOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryTokenObject" => object(
            value,
            &[
                (
                    "kind",
                    "NetworkPolicy|Secret|DaemonSet|Deployment|Service|IngressRoute",
                ),
                ("namespace", "=broil-registry"),
                ("name", "=broil-registry-token"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "RegistryTokenObjects" => array(value, "RegistryTokenObject", 5, 5),
        "RegistryTokenSigningFact" => object(
            value,
            &[
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("activation", "?inactive|active"),
            ],
        ),
        "RegistryTokenRegistry" => object(
            value,
            &[
                ("configmap", "unobservable|absent|drifted|base|switched"),
                ("configuration_sha256", "?hash"),
                ("process", "RegistryServiceProcess"),
            ],
        ),
        "RegistryTokenEnforcement" => object(
            value,
            &[
                (
                    "registry",
                    "challenge|open|other|unreachable|untrusted|unobservable",
                ),
                ("token", "refused|other|unreachable|untrusted|unobservable"),
            ],
        ),
        "RegistryTokenEnforcementList" => array(value, "RegistryTokenEnforcement", 1, 128),
        "RegistryTokenPod" => object(
            value,
            &[("member", "name"), ("ready", "bool"), ("restarts", "?uint")],
        ),
        "RegistryTokenPods" => array(value, "RegistryTokenPod", 1, 128),
        "RegistryTokenProcess" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "?unobservable|daemonset|absent|pods|failed|pending|starting",
                ),
                ("pods", "RegistryTokenPods"),
            ],
        ),
        "RegistryReplicationMember" => object(
            value,
            &[
                ("machine", "name"),
                ("member", "name"),
                ("role", "server|agent"),
                ("route", "Route"),
                ("jump", "?Route"),
                ("node_uid", "?uid"),
                ("node_ip", "ipv4"),
            ],
        ),
        "RegistryReplicationMembers" => array(value, "RegistryReplicationMember", 1, 128),
        "RegistryReplicationDevice" => object(value, &[("member", "name"), ("device_id", "?name")]),
        "RegistryReplicationDevices" => array(value, "RegistryReplicationDevice", 1, 128),
        "RegistryReplicationDetached" => array(value, "name", 0, 128),
        "RegistryReplicationAssets" => array(value, "RegistryServiceAssets", 1, 128),
        "RegistryReplicationReader" => object(
            value,
            &[
                ("realm_path", "name"),
                ("service", "name"),
                ("certificate", "name"),
                ("switch_operation", "operation"),
            ],
        ),
        "RegistryReplicationOrigin" => object(value, &[("operation", "operation")]),
        "RegistryReplicationOriginList" => array(value, "?RegistryReplicationOrigin", 1, 128),
        "RegistryReaderOriginList" => array(value, "?RegistryServiceOrigin", 2, 2),
        "RegistryReplicationOrigins" => object(
            value,
            &[
                ("replication", "?RegistryReplicationOriginList"),
                ("objects", "?RegistryReaderOriginList"),
            ],
        ),
        "RegistryReplicationRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("version", "name"),
                ("registry", "uid"),
                ("path", "path"),
                ("writer", "name"),
                ("members", "RegistryReplicationMembers"),
                ("devices", "?RegistryReplicationDevices"),
                ("detached", "RegistryReplicationDetached"),
                ("assets", "RegistryReplicationAssets"),
                ("reader", "RegistryReplicationReader"),
                ("tolerations", "RegistryServiceTolerations"),
                ("stage", "create|extend|configure|observe|move"),
                ("origins", "RegistryReplicationOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryReplicationCompletion" => object(
            value,
            &[
                ("completion", "uint"),
                ("need_bytes", "uint"),
                ("need_items", "uint"),
                ("need_deletes", "uint"),
            ],
        ),
        "RegistryReplicationFact" => object(
            value,
            &[
                ("record", "absent|owned|owned-drifted|foreign|unobservable"),
                ("service", "running|stopped|unobservable"),
                ("device_id", "?name"),
                ("configuration", "?owned|differs"),
                ("folder", "?sendonly|receiveonly"),
                (
                    "state",
                    "in-sync|syncing|local-changes|stopped|removed|unobserved",
                ),
                ("completion", "?uint"),
                ("need_bytes", "?uint"),
                ("need_items", "?uint"),
                ("need_deletes", "?uint"),
                ("local_changes", "?uint"),
                ("peers_connected", "?uint"),
                ("peers_expected", "?uint"),
                ("bytes_received", "?uint"),
                ("bytes_sent", "?uint"),
                ("peer_completion", "?RegistryReplicationCompletion"),
            ],
        ),
        "RegistryReaderObject" => object(
            value,
            &[
                ("kind", "ConfigMap|DaemonSet"),
                ("namespace", "=broil-registry"),
                ("name", "=broil-registry-reader"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
            ],
        ),
        "RegistryReaderObjects" => array(value, "RegistryReaderObject", 2, 2),
        "RegistryReplicationPod" => object(
            value,
            &[("member", "name"), ("pod", "?name"), ("ready", "?bool")],
        ),
        "RegistryReplicationPods" => array(value, "RegistryReplicationPod", 1, 128),
        "RegistryReplicationProcess" => {
            object(value, &[("state", "ready|not-ready"), ("node", "?name")])
        }
        "RegistryReplicationWriter" => object(
            value,
            &[
                ("class", "absent|owned|foreign|unobservable"),
                ("uid", "?uid"),
                ("generation", "?uint"),
                ("process", "RegistryReplicationProcess"),
            ],
        ),
        "DeliveryMember" => object(
            value,
            &[
                ("member", "name"),
                ("role", "server|agent"),
                ("platform", "name"),
            ],
        ),
        "DeliveryMembers" => array(value, "DeliveryMember", 0, 128),
        "DeliveryExcluded" => array(value, "name", 0, 128),
        "DeliveryPlatform" => object(
            value,
            &[
                ("platform", "name"),
                ("manifest", "name"),
                ("config", "name"),
            ],
        ),
        "DeliveryPlatforms" => array(value, "DeliveryPlatform", 1, 64),
        "DeliveryImage" => object(
            value,
            &[
                ("image", "name"),
                ("artifact", "name"),
                ("reference", "name"),
                ("repository", "name"),
                ("root", "name"),
                ("managed", "bool"),
                ("platforms", "DeliveryPlatforms"),
            ],
        ),
        "DeliveryRecipeImages" => array(value, "DeliveryImage", 0, 32),
        "DeliveryReferences" => array(value, "name", 1, 1024),
        "DeliveryUnpinEntry" => object(
            value,
            &[("member", "name"), ("references", "DeliveryReferences")],
        ),
        "DeliveryUnpin" => array(value, "DeliveryUnpinEntry", 0, 128),
        "DeliveryRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("action", "release-deliver|release-retain"),
                ("release", "?name"),
                ("release_sha256", "?hash"),
                ("writer", "?name"),
                ("fallback", "?disabled|same-origin"),
                ("members", "DeliveryMembers"),
                ("excluded", "DeliveryExcluded"),
                ("images", "DeliveryRecipeImages"),
                ("unpin", "DeliveryUnpin"),
                ("profile_sha256", "hash"),
            ],
        ),
        "DeliveryCounters" => object(
            value,
            &[("in_bytes_total", "?uint"), ("connections", "?uint")],
        ),
        "DeliveryNode" => object(
            value,
            &[("architecture", "name"), ("counters", "DeliveryCounters")],
        ),
        "DeliveryImageFact" => {
            if value.raw().starts_with(b"{\"attempts\":") {
                object(
                    value,
                    &[
                        ("attempts", "uint"),
                        ("failed", "?pull|digest"),
                        ("image_id", "?name"),
                        ("reference", "name"),
                    ],
                )
            } else {
                object(
                    value,
                    &[
                        ("image_id", "?name"),
                        ("pinned", "bool"),
                        ("present", "bool"),
                        ("reference", "name"),
                        ("repo_digests_match", "bool"),
                    ],
                )
            }
        }
        "DeliveryImageFacts" => array(value, "DeliveryImageFact", 0, 1024),
        "DeliveryMissing" => object(
            value,
            &[
                ("reference", "name"),
                ("class", "root|manifest|config|layer|authorization"),
            ],
        ),
        "DeliveryMissingList" => array(value, "DeliveryMissing", 0, 32),
        "DeliveryClosure" => object(
            value,
            &[
                ("ready", "bool"),
                ("missing", "DeliveryMissingList"),
                ("counters", "DeliveryCounters"),
            ],
        ),
        "DeliveryLog" => object(
            value,
            &[
                ("complete", "bool"),
                ("requests", "uint"),
                ("bytes", "uint"),
                ("all_sized", "bool"),
                ("estimate_bytes", "uint"),
            ],
        ),
        "DeliveryFacts" => object(
            value,
            &[
                ("node", "?DeliveryNode"),
                ("images", "?DeliveryImageFacts"),
                ("closure", "?DeliveryClosure"),
                ("log", "?DeliveryLog"),
            ],
        ),
        "ReleaseChunk" => object(
            value,
            &[("first", "uint"), ("count", "counter"), ("sha256", "hash")],
        ),
        "ReleaseChunks" => array(value, "ReleaseChunk", 0, 512),
        "ReleaseSecretKeys" => array(value, "name", 1, 64),
        "ReleaseSecret" => object(
            value,
            &[
                ("secret", "name"),
                ("resource", "uid"),
                ("keys", "ReleaseSecretKeys"),
            ],
        ),
        "ReleaseSecrets" => array(value, "ReleaseSecret", 0, 32),
        "ReleaseHookPlan" => object(
            value,
            &[
                ("stage", "before_apply|health"),
                ("name", "name"),
                ("sha256", "hash"),
                ("action", "run|rerun|skip"),
            ],
        ),
        "ReleaseHookPlans" => array(value, "ReleaseHookPlan", 0, 32),
        "ReleaseRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("action", "release-apply|release-rollback"),
                ("api_server", "Member"),
                ("release", "name"),
                ("release_sha256", "hash"),
                ("application", "name"),
                ("namespace", "name"),
                ("required", "DeliveryExcluded"),
                ("excluded", "DeliveryExcluded"),
                ("objects_sha256", "hash"),
                ("chunks", "ReleaseChunks"),
                ("secrets", "ReleaseSecrets"),
                ("hooks", "ReleaseHookPlans"),
                ("settles", "?operation"),
                ("version", "version"),
                ("profile_sha256", "hash"),
            ],
        ),
        "ReleaseKindFact" => object(
            value,
            &[
                ("api_version", "name"),
                ("kind", "name"),
                ("served", "bool"),
                ("namespaced", "?bool"),
            ],
        ),
        "ReleaseKindFacts" => array(value, "ReleaseKindFact", 0, 1024),
        "ReleaseObjectFact" => match value.optional("outcome")? {
            Some(_) => object(
                value,
                &[
                    ("kind", "name"),
                    ("name", "name"),
                    ("namespace", "?name"),
                    ("outcome", "created|configured|unchanged|failed|not-run"),
                    ("uid", "?uid"),
                    ("reason", "?conflict|rejected"),
                ],
            ),
            None => object(
                value,
                &[
                    ("kind", "name"),
                    ("name", "?name"),
                    ("namespace", "?name"),
                    ("uid", "?uid"),
                ],
            ),
        },
        "ReleaseObjectFacts" => array(value, "ReleaseObjectFact", 0, 1024),
        "ReleaseWorkload" => object(
            value,
            &[
                ("kind", "name"),
                ("name", "name"),
                ("namespace", "name"),
                ("desired", "?uint"),
                ("updated", "?uint"),
                ("ready", "?uint"),
                ("available", "?uint"),
                ("outcome", "succeeded|failed|not-ready|paused|stalled"),
            ],
        ),
        "ReleaseWorkloads" => array(value, "ReleaseWorkload", 0, 1024),
        "ReleasePod" => object(
            value,
            &[
                ("namespace", "?name"),
                ("pod", "?name"),
                ("node", "?name"),
                ("reason", "node|digest"),
                ("container", "?name"),
                ("image_id", "?text"),
            ],
        ),
        "ReleasePods" => array(value, "ReleasePod", 0, 4096),
        "ReleasePresence" => object(value, &[("truncated", "bool")]),
        "ReleaseSecretFact" => match value.optional("outcome")? {
            Some(_) => object(
                value,
                &[
                    ("name", "name"),
                    ("uid", "?uid"),
                    ("outcome", "created|configured|unchanged"),
                    ("version", "?text"),
                ],
            ),
            None => object(value, &[("name", "name"), ("uid", "?uid")]),
        },
        "ReleaseSecretFacts" => array(value, "ReleaseSecretFact", 0, 32),
        "ReleaseFacts" => object(
            value,
            &[
                ("kinds", "?ReleaseKindFacts"),
                ("objects", "?ReleaseObjectFacts"),
                ("secrets", "?ReleaseSecretFacts"),
                ("workloads", "?ReleaseWorkloads"),
                ("pods", "?ReleasePods"),
                ("presence", "?ReleasePresence"),
            ],
        ),
        "ResetObservationFacts" => match value.optional("delete_sha256")? {
            Some(_) => object(
                value,
                &[
                    ("delete_sha256", "hash"),
                    ("keep_sha256", "hash"),
                    ("namespaces", "uint"),
                    ("objects", "uint"),
                ],
            ),
            None => check(value, "ResetFact"),
        },
        "ResetRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("api_server", "Member"),
                ("delete_sha256", "hash"),
                ("keep_sha256", "hash"),
                ("version", "version"),
                ("profile_sha256", "hash"),
            ],
        ),
        "ResetFact" => object(
            value,
            &[
                ("namespaces", "?Public"),
                ("objects", "?Public"),
                ("deleted", "?Public"),
                ("pending", "?Public"),
            ],
        ),
        "ReleaseSettledHook" => object(value, &[("name", "name"), ("outcome", "=unknown")]),
        "ReleaseSettledHooks" => array(value, "ReleaseSettledHook", 1, 16),
        "RestartRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("version", "name"),
                ("run", "operation"),
                ("position", "uint"),
                ("plan", "NodePlan"),
                ("plan_sha256", "hash"),
                ("member", "Member"),
                ("wave_end", "bool"),
                ("profile_sha256", "hash"),
            ],
        ),
        "NodeRecipe" => match value.optional("registries")? {
            Some(_) => check(value, "ConfigureRecipe"),
            None if value.optional("participants")?.is_some() => check(value, "MemberRecipe"),
            None if value.optional("schema")?.is_some() => check(value, "AgentJoinRecipe"),
            None => check(value, "RestartRecipe"),
        },
        "MemberRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("version", "name"),
                (
                    "action",
                    "node-drain|node-uncordon|node-remove|node-replace|rebind-declaration",
                ),
                ("phase", "?begin|complete"),
                ("member", "Member"),
                ("participants", "Members"),
                ("removed", "OwnerRemovals"),
                ("writer", "?OwnerWriter"),
                ("reachability", "reachable|unreachable"),
                ("writer_move", "?Public"),
                ("transition", "?Public"),
                ("decision_sha256", "?hash"),
                ("profile_sha256", "hash"),
            ],
        ),
        "ConfigureRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("version", "name"),
                ("run", "operation"),
                ("position", "uint"),
                ("plan", "ConfigurePlan"),
                ("plan_sha256", "hash"),
                ("member", "Member"),
                ("wave_end", "bool"),
                ("profile_sha256", "hash"),
                ("registries", "NodeRegistryEntries"),
            ],
        ),
        "ConfigurePlan" => object(
            value,
            &[
                ("members", "ConfigurePlanMembers"),
                ("wave_width", "AgentWaveWidth"),
                ("waves", "NodeWaves"),
                ("profile_sha256", "hash"),
            ],
        ),
        "ConfigurePlanMembers" => array(value, "ConfigurePlanMember", 1, 128),
        "ConfigurePlanMember" => object(
            value,
            &[
                ("member", "name"),
                ("role", "server|agent"),
                ("recipe_identity_sha256", "hash"),
                ("registries_sha256", "hash"),
            ],
        ),
        "NodeRegistryEntries" => array(value, "NodeRegistryEntry", 1, 8),
        "NodeRegistryEntry" if value.optional("managed")?.is_some() => object(
            value,
            &[
                ("registry", "uid"),
                ("authority", "name"),
                ("origin", "name"),
                ("managed", "bool"),
                ("username", "name"),
                ("fallback", "disabled|same-origin"),
                ("principal", "?NodeRegistryGeneration"),
                ("resource", "NodeRegistryGeneration"),
                ("ca", "bool"),
            ],
        ),
        "NodeRegistryEntry" => object(
            value,
            &[
                ("registry", "uid"),
                ("authority", "name"),
                ("origin", "name"),
                ("username", "name"),
                ("fallback", "disabled|same-origin"),
                ("principal", "?NodeRegistryGeneration"),
                ("resource", "NodeRegistryGeneration"),
                ("ca", "bool"),
            ],
        ),
        "NodeRegistryGeneration" => object(value, &[("id", "uid"), ("generation", "nonce")]),
        "NodePlan" => object(
            value,
            &[
                ("members", "NodePlanMembers"),
                ("wave_width", "AgentWaveWidth"),
                ("waves", "NodeWaves"),
                ("profile_sha256", "hash"),
            ],
        ),
        "NodePlanMembers" => array(value, "NodePlanMember", 1, 128),
        "NodePlanMember" => object(
            value,
            &[
                ("member", "name"),
                ("role", "server|agent"),
                ("recipe_identity_sha256", "hash"),
            ],
        ),
        "NodeWaves" => array(value, "NodeWave", 0, 128),
        "NodeWave" => array(value, "name", 1, 16),
        "NodeUnit" => object(
            value,
            &[
                ("name", "broil-k3s.service|broil-k3s-agent.service"),
                ("active", "name"),
                ("sub", "name"),
                ("result", "name"),
                ("invocation", "?nonce"),
                ("previous_invocation", "?nonce"),
                ("n_restarts", "uint"),
            ],
        ),
        "NodeFacts" => object(
            value,
            &[
                ("member", "name"),
                ("present", "bool"),
                ("condition", "ready|not-ready|unobserved"),
                ("uid", "ready|not-ready|unobserved"),
                ("kubelet", "ready|not-ready|unobserved"),
                ("labels", "ready|not-ready|unobserved"),
                ("taints", "ready|not-ready|unobserved"),
                ("lease", "ready|not-ready|unobserved"),
                ("api", "ready|not-ready|unobserved"),
                ("etcd", "ready|not-ready|unobserved"),
                ("ready", "bool"),
            ],
        ),
        "MemberNode" => object(
            value,
            &[
                ("name", "name"),
                ("present", "bool"),
                ("uid", "?uid"),
                ("cordoned", "bool"),
                ("pods", "MemberPods"),
                ("total", "?uint"),
                ("evictable", "?uint"),
                ("next", "?MemberCursor"),
            ],
        ),
        "MemberCursor" => object(value, &[("namespace", "name"), ("pod", "name")]),
        "MemberPods" => array(value, "MemberPod", 0, 1024),
        "MemberPod" => object(
            value,
            &[
                ("namespace", "name"),
                ("pod", "name"),
                ("class", "daemon|writer|local-storage|unmanaged|evictable"),
                ("terminating", "bool"),
            ],
        ),
        "CertificateOrigins" => object(
            value,
            &[
                ("certificate", "?IssuerSecretOrigin"),
                ("cluster_issuer", "IssuerClusterOrigin"),
            ],
        ),
        "CertificateIssuer" => object(
            value,
            &[
                ("name", "name"),
                ("cluster_issuer_name", "name"),
                ("secret_name", "name"),
            ],
        ),
        "CertificateNames" => array(value, "dns-name", 1, 1024),
        "CertificateSpec" => object(
            value,
            &[
                ("dns_names", "CertificateNames"),
                ("duration_s", "counter"),
                ("renew_before_s", "counter"),
            ],
        ),
        "CertificateRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("certificate", "name"),
                ("resource", "Resource"),
                ("certificate_name", "name"),
                ("secret_name", "name"),
                ("issuer", "CertificateIssuer"),
                ("spec", "CertificateSpec"),
                ("stage", "create|observe"),
                ("origins", "CertificateOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "CertificateObject" => object(
            value,
            &[
                ("kind", "Certificate|Secret|ClusterIssuer"),
                ("namespace", "?=cert-manager"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "CertificateObjects" => array(value, "CertificateObject", 3, 3),
        "CertificateReady" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "observed|unobservable|issuer|absent|expired|rejected|pending|names|lifetime",
                ),
            ],
        ),
        "CertificateIssued" => object(
            value,
            &[
                ("not_before", "utc-time"),
                ("not_after", "utc-time"),
                ("renewal_time", "utc-time"),
                ("chain_not_after", "utc-time"),
                ("renewal", "issuer|failed|overdue|issuing|scheduled"),
                ("last_failure_time", "?utc-time"),
            ],
        ),
        "CertificateFact" => object(
            value,
            &[
                ("ready", "CertificateReady"),
                ("issued", "?CertificateIssued"),
            ],
        ),
        "RegistryStorageDirectoryOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
                ("record_sha256", "hash"),
                ("directory", "FileIdentity"),
                ("data", "FileIdentity"),
                ("fsid", "uint"),
            ],
        ),
        "RegistryStorageVolumeOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
                ("uid", "uid"),
            ],
        ),
        "RegistryStorageOrigins" => {
            object(value, &[("directories", "RegistryStorageDirectoryOrigins")])
        }
        "RegistryStorageDirectoryOrigins" => {
            array(value, "?RegistryStorageDirectoryOrigin", 1, 128)
        }
        "RegistryStorageOriginsV1" => object(
            value,
            &[
                ("directory", "?RegistryStorageDirectoryOrigin"),
                ("volume", "?RegistryStorageVolumeOrigin"),
            ],
        ),
        "RegistryStorageClaim" => object(
            value,
            &[
                ("apiVersion", "=v1"),
                ("kind", "=PersistentVolumeClaim"),
                ("namespace", "=broil-registry"),
                ("name", "name"),
            ],
        ),
        "RegistryStorageRecipe" if value.optional("storage_member")?.is_some() => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("storage_member", "Member"),
                ("version", "name"),
                ("registry", "uid"),
                ("path", "path"),
                ("capacity_mib", "counter"),
                ("volume", "name"),
                ("claim", "RegistryStorageClaim"),
                ("runtime", "RegistryStorageRuntime"),
                ("stage", "create|observe"),
                ("origins", "RegistryStorageOriginsV1"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryStorageRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("members", "Members"),
                ("version", "name"),
                ("registry", "uid"),
                ("path", "path"),
                ("capacity_mib", "counter"),
                ("runtime", "RegistryStorageRuntime"),
                ("stage", "create|extend|observe"),
                ("origins", "RegistryStorageOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryStorageRuntime" => object(value, &[("uid", "uint"), ("gid", "uint")]),
        "RegistryStorageAncestor" => {
            object(
                value,
                &[
                    ("depth", "uint"),
                    ("uid", "uint"),
                    ("gid", "uint"),
                    ("mode", "uint"),
                ],
            )?;
            integer(value.field("uid")?, 0, u64::from(u32::MAX))?;
            integer(value.field("gid")?, 0, u64::from(u32::MAX))?;
            integer(value.field("mode")?, 0, 0o7777)
        }
        "RegistryStorageFact" => storage_fact(value),
        "RegistryStorageNode" => object(
            value,
            &[
                ("member", "name"),
                ("node", "ready|not-ready|drifted|unobservable"),
            ],
        ),
        "RegistryStorageNodes" => array(value, "RegistryStorageNode", 1, 128),
        "RegistryStorageFactV1" => object(
            value,
            &[
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("parent", "reserved|safe|absent|unsafe|unobservable"),
                ("filesystem", "supported|unsupported|unobservable"),
                ("available_mib", "?uint"),
                ("record_sha256", "?hash"),
                ("directory", "?FileIdentity"),
                ("data", "?FileIdentity"),
                ("fsid", "?uint"),
            ],
        ),
        "RegistryStorageObject" => object(
            value,
            &[
                ("kind", "=PersistentVolume"),
                ("namespace", "null"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "RegistryStorageObjects" => array(value, "RegistryStorageObject", 1, 1),
        "RegistryStorageVolume" => object(
            value,
            &[
                ("phase", "?name"),
                ("binding", "pending|reserved|bound|released|failed"),
            ],
        ),
        "RegistryServiceOrigin" => object(
            value,
            &[
                ("operation", "operation"),
                ("recipe_sha256", "hash"),
                ("uid", "uid"),
            ],
        ),
        "RegistryServiceOriginList" => array(value, "?RegistryServiceOrigin", 5, 5),
        "RegistryServiceImageOrigin" => object(value, &[("operation", "operation")]),
        "RegistryServiceImageOrigins" => array(value, "?RegistryServiceImageOrigin", 1, 128),
        "RegistryServiceOrigins" => object(
            value,
            &[
                ("objects", "RegistryServiceOriginList"),
                ("configuration", "?hash"),
                ("images", "RegistryServiceImageOrigins"),
            ],
        ),
        "RegistryServiceMemberAssets" => object(
            value,
            &[
                ("member", "name"),
                ("generation", "nonce"),
                ("marker_sha256", "hash"),
            ],
        ),
        "RegistryServiceAssetList" => array(value, "RegistryServiceMemberAssets", 1, 128),
        "RegistryServiceStorage" => object(
            value,
            &[
                ("path", "path"),
                ("capacity_mib", "counter"),
                ("runtime", "RegistryStorageRuntime"),
                ("origins", "RegistryStorageOrigins"),
            ],
        ),
        "RegistryServiceOriginListV1" => array(value, "?RegistryServiceOrigin", 6, 6),
        "RegistryServiceOriginsV1" => object(
            value,
            &[
                ("objects", "RegistryServiceOriginListV1"),
                ("configuration", "?hash"),
            ],
        ),
        "RegistryServiceAssets" => {
            object(value, &[("generation", "nonce"), ("marker_sha256", "hash")])
        }
        "RegistryServiceStorageV1" => object(
            value,
            &[
                ("path", "path"),
                ("capacity_mib", "counter"),
                ("volume", "name"),
                ("claim", "RegistryStorageClaim"),
                ("runtime", "RegistryStorageRuntime"),
                ("origins", "RegistryStorageOriginsV1"),
            ],
        ),
        "RegistryServiceToleration" => object(
            value,
            &[
                ("key", "name"),
                ("value", "text"),
                ("effect", "NoSchedule|PreferNoSchedule|NoExecute"),
            ],
        ),
        "RegistryServiceTolerations" => array(value, "RegistryServiceToleration", 0, 64),
        "RegistryServiceRecipe" if value.optional("storage_member")?.is_some() => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("storage_member", "Member"),
                ("version", "name"),
                ("registry", "uid"),
                ("registry_version", "name"),
                ("image", "name"),
                ("assets", "RegistryServiceAssets"),
                ("storage", "RegistryServiceStorageV1"),
                ("tolerations", "RegistryServiceTolerations"),
                ("stage", "create|observe"),
                ("origins", "RegistryServiceOriginsV1"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryServiceRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("members", "Members"),
                ("writer", "name"),
                ("writer_generation", "counter"),
                ("version", "name"),
                ("registry", "uid"),
                ("registry_version", "name"),
                ("image", "name"),
                ("assets", "RegistryServiceAssetList"),
                ("storage", "RegistryServiceStorage"),
                ("tolerations", "RegistryServiceTolerations"),
                ("stage", "create|extend|observe"),
                ("origins", "RegistryServiceOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryServiceObject" => object(
            value,
            &[
                (
                    "kind",
                    "Namespace|NetworkPolicy|ConfigMap|PersistentVolumeClaim|Service|Deployment",
                ),
                ("namespace", "?=broil-registry"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "RegistryServiceObjects" => array(value, "RegistryServiceObject", 5, 5),
        "RegistryServiceObjectsV1" => array(value, "RegistryServiceObject", 6, 6),
        "RegistryServiceProcess" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "?unobservable|stopped|deployment|absent|pods|node|failed|pending|starting",
                ),
                ("node", "?uid"),
                ("restarts", "?uint"),
            ],
        ),
        "RegistryServiceVolume" => object(
            value,
            &[
                ("record", "RegistryStorageObject"),
                ("phase", "?name"),
                ("binding", "?pending|reserved|bound|released|failed"),
                ("claim_uid", "?uid"),
            ],
        ),
        "RegistryEndpointOriginList" => array(value, "?RegistryServiceOrigin", 3, 3),
        "RegistryEndpointServiceOrigins" => array(value, "RegistryServiceOrigin", 5, 6),
        "RegistryEndpointOrigins" => object(
            value,
            &[
                ("objects", "RegistryEndpointOriginList"),
                ("service", "RegistryEndpointServiceOrigins"),
                ("certificate", "CertificateOrigins"),
            ],
        ),
        "RegistryEndpointEndpoint" => object(
            value,
            &[
                ("name", "name"),
                ("host", "dns-name"),
                ("port", "https-port"),
                ("origin", "name"),
            ],
        ),
        "RegistryEndpointCertificates" => array(value, "name", 1, 256),
        "RegistryEndpointTrust" => object(
            value,
            &[
                ("certificates", "RegistryEndpointCertificates"),
                ("sha256", "hash"),
            ],
        ),
        "RegistryEndpointCertificate" => object(
            value,
            &[
                ("name", "name"),
                ("certificate", "uid"),
                ("secret", "uid"),
                ("uid", "uid"),
                ("cluster_issuer", "uid"),
            ],
        ),
        "RegistryEndpointIngress" => array(value, "ipv4", 1, 128),
        "RegistryEndpointRecipe" => object(
            value,
            &[
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("cluster", "Cluster"),
                ("first_server", "Member"),
                ("anchor_uid", "uid"),
                ("version", "name"),
                ("registry", "uid"),
                ("endpoint", "RegistryEndpointEndpoint"),
                ("trust", "RegistryEndpointTrust"),
                ("certificate", "RegistryEndpointCertificate"),
                ("ingress", "RegistryEndpointIngress"),
                ("stage", "create|observe"),
                ("origins", "RegistryEndpointOrigins"),
                ("profile_sha256", "hash"),
            ],
        ),
        "RegistryEndpointObject" => object(
            value,
            &[
                ("kind", "NetworkPolicy|IngressRoute"),
                ("namespace", "broil-registry|cert-manager"),
                ("name", "name"),
                ("uid", "?uid"),
                ("class", "absent|owned|owned-drifted|foreign|unobservable"),
                ("spec_sha256", "?hash"),
            ],
        ),
        "RegistryEndpointObjects" => array(value, "RegistryEndpointObject", 3, 3),
        "RegistryEndpointIssued" => object(
            value,
            &[
                ("state", "present|deleted|absent|unobservable"),
                ("leaf_sha256", "?hash"),
            ],
        ),
        "RegistryEndpointServed" => object(
            value,
            &[
                ("state", "ready|not-ready"),
                (
                    "reason",
                    "?unreachable|untrusted|name|stale|unobservable|backend",
                ),
            ],
        ),
        "RegistryEndpointServedList" => array(value, "RegistryEndpointServed", 1, 128),
        "Installation" => object(
            value,
            &[
                ("class", "absent|activating|activated|started|owned|foreign"),
                ("publication_state", "unpublished|interrupted|published"),
                ("operation", "?operation"),
                ("attempt", "?nonce"),
                ("recipe_sha256", "?hash"),
                ("recipe_identity_sha256", "?hash"),
                ("marker_sha256", "?hash"),
                ("config_sha256", "?hash"),
                ("unit_sha256", "?hash"),
                ("guard_sha256", "?hash"),
                ("identity", "?LifecycleIdentity"),
            ],
        ),
        "Transport" => object(
            value,
            &[
                ("dispatch", "none|possible|confirmed"),
                ("exit", "?uint"),
                ("signal", "?uid"),
                ("input_released", "bool"),
                ("staging_cleanup", "clean|residue|unknown"),
            ],
        ),
        "Readiness" => object(
            value,
            &[
                ("api", "unobserved|ready|not-ready|unknown"),
                ("quorum", "unobserved|ready|not-ready|unknown"),
                ("nodes", "unobserved|ready|not-ready|unknown"),
                ("services", "unobserved|ready|not-ready|unknown"),
                ("storage", "unobserved|ready|not-ready|unknown"),
                ("publication", "unobserved|ready|not-ready|unknown"),
            ],
        ),
        "Proposal" => object(value, &[("decision", "Decision"), ("digest", "approval")]),
        "Decision" => object(
            value,
            &[
                ("schema", "version"),
                ("scope", "Scope"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("failed_attempt", "nonce"),
                ("original_step", "step"),
                ("action", "reserve-owner|prepare-input"),
                ("request_sha256", "hash"),
                ("local_generation", "nonce"),
                ("members", "Members"),
                ("cluster", "?Cluster"),
                ("resources", "Resources"),
                ("fingerprints", "Fingerprints"),
                ("participants_sha256", "hash"),
                ("receivers", "Receivers"),
                ("effects", "Effects"),
                ("gates", "Gates"),
            ],
        ),
        "Receivers" => array(value, "Receiver", 1, 128),
        "Receiver" => object(
            value,
            &[
                ("machine", "name"),
                ("generation", "uint"),
                ("state", "absent|reserved|active|sealed|retired|unknown"),
                ("terminal_sha256", "?hash"),
                ("retirement_sha256", "?hash"),
            ],
        ),
        "Effects" => array(value, "Effect", 1, 1024),
        "Effect" => object(
            value,
            &[
                ("action", "action"),
                ("machine", "name"),
                ("resource", "?Resource"),
            ],
        ),
        "Gates" => {
            object(
                value,
                &[
                    ("writers_settled", "true"),
                    ("original_selection_intact", "true"),
                    ("destination_absent", "true"),
                    ("lifecycle_required", "bool"),
                ],
            )?;
            require(
                !value.field("lifecycle_required")?.boolean()?,
                Failure::Integrity,
            )
        }
        "Steps" => array(value, "step", 1, 1024),
        "Sequences" => array(value, "sequence", 0, 4096),
        "Source" => object(
            value,
            &[("kind", "controller|host|receiver"), ("machine", "?name")],
        ),
        "Public" => public(value),
        "Consumer" => object(
            value,
            &[("action", "consumer-action"), ("projection", "Projection")],
        ),
        "consumer-action" => named(
            value,
            "supply-initial-server|supply-server-join|supply-agent-join|check-admin|supply-issuer-ca|supply-issuer-acme|supply-registry-signing|supply-registry-principal|supply-node-registry|supply-recovery-key|supply-recovery-server-token",
        ),
        "Projection" => object(
            value,
            &[
                ("schema", "version"),
                ("binding", "ProjectionBinding"),
                ("declaration", "Public"),
                ("scripts", "Public"),
                ("registries", "Public"),
                ("secrets", "Public"),
                ("references", "ConsumerReferences"),
                ("profile", "Public"),
            ],
        ),
        "ConsumerReferences" => array(value, "ConsumerReference", 0, 1024),
        "ConsumerReference" => object(value, &[("set", "name"), ("key", "name")]),
        "CredentialResource" => object(
            value,
            &[
                (
                    "kind",
                    "server-input|agent-input|admin-access|issuer|registry-auth|node-registry|recovery",
                ),
                ("id", "uid"),
                ("generation", "nonce"),
                ("uid", "?uid"),
            ],
        ),
        "ProjectionBinding" => object(
            value,
            &[
                ("project", "path"),
                ("environment", "name"),
                ("target", "uid"),
                ("owner", "nonce"),
                ("operation", "operation"),
                ("attempt", "nonce"),
                ("source", "?PublicMember"),
                ("destination", "PublicMember"),
                ("cluster", "?Cluster"),
                ("resource", "CredentialResource"),
                ("issuer", "?name"),
                ("service", "?name"),
                ("principal", "?name"),
                ("origin", "?name"),
                ("recovery", "?uid"),
                ("profile_sha256", "hash"),
                ("script_sha256", "hash"),
            ],
        ),
        "Config" => object(
            value,
            &[
                ("target", "Public"),
                ("registries", "Public"),
                ("secrets", "Public"),
                ("scripts", "Public"),
            ],
        ),
        "Terminal" => object(
            value,
            &[
                ("schema", "version"),
                ("kind", "=terminal"),
                ("binding", "Binding"),
                ("action", "action"),
                ("payload_sha256", "hash"),
                ("outcome", "succeeded|failed|cancelled"),
                ("failure", "?failure"),
                ("effect", "absent|complete|partial|unknown"),
                ("writer_ended", "true"),
                ("resource", "?Resource"),
                ("resource_identity", "?ResourceIdentity"),
                ("completed_ms", "uint"),
            ],
        ),
        "PublicMember" => object(
            value,
            &[
                ("machine", "name"),
                ("member", "?name"),
                ("role", "server|agent|backup"),
                ("node_uid", "?uid"),
            ],
        ),
        "RecreatedRelease" => object(
            value,
            &[
                ("application", "?name"),
                ("environment", "?name"),
                ("records", "counter"),
            ],
        ),
        "RecreatedReleases" => array(value, "RecreatedRelease", 0, 4096),
        "RecreatedDeleted" => object(
            value,
            &[
                ("operations", "uint"),
                ("owner", "?nonce"),
                ("releases", "RecreatedReleases"),
            ],
        ),
        "Recreated" => object(
            value,
            &[
                ("approval", "approval"),
                ("created_ms", "uint"),
                ("deleted", "RecreatedDeleted"),
            ],
        ),
        "RecreateTrash" => object(value, &[("target", "?trash"), ("releases", "?trash")]),
        "recreate-deletion" => object(
            value,
            &[
                ("schema", "version"),
                ("kind", "=recreate-deletion"),
                ("scope", "Scope"),
                ("owner", "?nonce"),
                ("approval", "approval"),
                ("config_sha256", "?hash"),
                ("operations", "uint"),
                ("releases", "RecreatedReleases"),
                ("trash", "RecreateTrash"),
                ("recorded_ms", "uint"),
            ],
        ),
        "trash" => text(value, |s| s.strip_prefix(".trash-").is_some_and(nonce)),
        "Event" => event(value),
        "owner" | "request" | "attempt" | "step-record" | "observation" => record(value, kind),
        _ => Err(Failure::Integrity),
    }
}

fn event(value: Private<'_>) -> Result<()> {
    let kind = value.field("type")?.text()?;
    let kind = std::str::from_utf8(kind.get()).map_err(|_| Failure::Integrity)?;
    let mut fields = vec![("type", "name")];
    fields.extend_from_slice(match kind {
        "local-publication" => &[
            ("record", "owner|request|attempt|step|observation"),
            ("identity", "?FileIdentity"),
            ("state", "durable|not-published|possibly-published"),
        ][..],
        "dispatch" => &[
            ("transport", "Transport"),
            ("outcome", "outcome"),
            ("failure", "?failure"),
        ],
        "receiver" => &[("receipt", "Terminal"), ("transport", "Transport")],
        "identity" => &[
            ("member", "?Member"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("readiness", "Readiness"),
        ],
        "reservation" => &[
            ("member", "Member"),
            ("generation", "uint"),
            ("state", "absent|reserved|active|sealed|retired|unknown"),
            ("receipt_sha256", "?hash"),
        ],
        "recovery" if value.optional("proposal")?.is_some() => &[
            ("choice", "observe|retry|operator-recovery|none"),
            ("proposal", "?Proposal"),
        ],
        "recovery" => &[("choice", "none|rerun"), ("command", "?command")],
        "failure" if value.optional("completion_unknown")?.is_some() => &[
            ("failure", "?failure"),
            ("outcome", "outcome"),
            ("completion_unknown", "bool"),
            ("cleanup_unknown", "bool"),
        ],
        "failure" => &[
            ("failure", "?failure"),
            ("outcome", "failed|cancelled|interrupted"),
        ],
        "host" => &[
            ("member", "Member"),
            ("procedure", "procedure"),
            ("facts", "Public"),
        ],
        "bootstrap-recipe" => &[("recipe", "BootstrapRecipe")],
        "bootstrap-host" => &[("member", "Member"), ("facts", "HostFacts")],
        "bootstrap-asset" => &[
            ("resource", "Resource"),
            ("asset", "asset-id"),
            ("identity", "?FileIdentity"),
            ("state", "absent|received|verified|unknown"),
        ],
        "bootstrap-generation" => &[
            ("resource", "Resource"),
            ("marker", "?CompleteMarker"),
            ("identity", "?FileIdentity"),
        ],
        "lifecycle-recipe" => &[("recipe", "ServerRecipe")],
        "server-recipe" => &[("recipe_kind", "initial|join"), ("recipe", "Public")],
        "server-join-recipe" => &[("recipe", "JoinRecipe")],
        "server-membership" => &[("member", "Member"), ("membership", "?Membership")],
        "agent-recipe" | "agent-join-recipe" => &[("recipe", "AgentJoinRecipe")],
        "agent-membership" => &[("view", "AgentView")],
        "network-recipe" => &[("recipe", "NetworkRecipe")],
        "ingress-recipe" => &[("recipe", "IngressRecipe")],
        "cert-manager-recipe" => &[("recipe", "CertManagerRecipe")],
        "issuer-recipe" => &[("recipe", "IssuerRecipe")],
        "certificate-recipe" => &[("recipe", "CertificateRecipe")],
        "registry-storage-recipe" => &[("recipe", "RegistryStorageRecipe")],
        "registry-service-recipe" => &[("recipe", "RegistryServiceRecipe")],
        "registry-endpoint-recipe" => &[("recipe", "RegistryEndpointRecipe")],
        "registry-auth-recipe" => &[("recipe", "RegistryAuthRecipe")],
        "registry-token-recipe" => &[("recipe", "RegistryTokenRecipe")],
        "replication-recipe" => &[("recipe", "RegistryReplicationRecipe")],
        "replication-observation" => &[
            ("member", "?Member"),
            ("replication", "?RegistryReplicationFact"),
            ("objects", "?RegistryReaderObjects"),
            ("readers", "?RegistryReplicationPods"),
            ("tokens", "?RegistryReplicationPods"),
            ("writer", "?RegistryReplicationWriter"),
            ("node", "?RegistryStorageNodes"),
            ("cordoned", "?bool"),
        ],
        "delivery-recipe" => &[("recipe", "DeliveryRecipe")],
        "release-recipe" => &[("recipe", "ReleaseRecipe")],
        "reset-recipe" => &[("recipe", "ResetRecipe")],
        "reset-observation" => &[
            ("member", "Member"),
            (
                "action",
                "inspect-reset|delete-namespaces|delete-objects|wait-reset",
            ),
            ("facts", "ResetObservationFacts"),
        ],
        "release-observation" => &[
            ("member", "Member"),
            (
                "action",
                "discover-kinds|apply-objects|inspect-workloads|observe-release|apply-secret",
            ),
            ("facts", "ReleaseFacts"),
        ],
        "release-hook" => &[
            ("stage", "before_apply|health"),
            ("name", "name"),
            ("location", "name"),
            ("attempt", "name"),
            ("exit", "?uint"),
            ("signal", "?name"),
            ("duration_ms", "uint"),
            ("outcome", "succeeded|failed|unknown"),
        ],
        "release-evidence" => &[
            ("release", "name"),
            ("applied", "bool"),
            ("healthy", "bool"),
            ("changed", "bool"),
            ("detail", "?name"),
        ],
        "release-settlement" => &[
            ("operation", "operation"),
            ("approval", "?approval"),
            ("hooks", "ReleaseSettledHooks"),
        ],
        "delivery-observation" => &[
            ("member", "Member"),
            ("kind", "inspect|closure|pull|pin|unpin|origin-log"),
            ("facts", "DeliveryFacts"),
        ],
        "restart-recipe" => &[("recipe", "NodeRecipe")],
        "component-assets" => &[("entries", "IngressMembers")],
        "member-recipe" => &[("recipe", "MemberRecipe")],
        "writer-move" => &[
            ("from", "name"),
            ("to", "name"),
            ("operation", "operation"),
            ("loss_possible", "bool"),
        ],
        "member-observation" => &[
            ("member", "Member"),
            (
                "kind",
                "cordon|uncordon|observe-drain|evict|delete-node|stop-member|start-member",
            ),
            ("node", "?MemberNode"),
            ("unit", "?NodeUnit"),
        ],
        "node-observation" => &[
            ("member", "Member"),
            ("kind", "restart|node|configure"),
            ("unit", "?NodeUnit"),
            ("node", "?NodeFacts"),
        ],
        "node-registry-supply" => &[("principal", "?NodeRegistryGeneration")],
        "registry-token-observation" if value.optional("nodes")?.is_some() => &[
            ("member", "?Member"),
            ("generation", "?ready|not-ready"),
            ("image", "?ready|conflicting|not-ready|unobservable"),
            ("runtime", "?ready|not-ready"),
            ("objects", "?RegistryTokenObjects"),
            ("signing", "?RegistryTokenSigningFact"),
            ("token", "?RegistryTokenProcess"),
            ("registry", "?RegistryTokenRegistry"),
            ("nodes", "?RegistryStorageNodes"),
            ("enforcement", "?RegistryTokenEnforcementList"),
            ("principals", "?RegistryTokenPrincipalFacts"),
            ("grants", "?RegistryTokenGrants"),
        ],
        "registry-token-observation" => &[
            ("member", "?Member"),
            ("generation", "?ready|not-ready"),
            ("image", "?ready|conflicting|not-ready|unobservable"),
            ("runtime", "?ready|not-ready"),
            ("objects", "?RegistryTokenObjects"),
            ("signing", "?RegistryTokenSigningFact"),
            ("token", "?RegistryServiceProcess"),
            ("registry", "?RegistryTokenRegistry"),
            ("node", "?ready|not-ready|drifted|unobservable"),
            ("cordoned", "?bool"),
            ("enforcement", "?RegistryTokenEnforcementList"),
            ("principals", "?RegistryTokenPrincipalFacts"),
            ("grants", "?RegistryTokenGrants"),
        ],
        "registry-auth-observation" => &[
            ("member", "null"),
            ("objects", "?RegistryAuthObjects"),
            ("registration", "?IssuerRegistration"),
            ("signing", "?RegistryAuthSigning"),
            ("services", "?unobserved|not-ready"),
        ],
        "registry-endpoint-observation" => &[
            ("objects", "RegistryEndpointObjects"),
            ("issued", "RegistryEndpointIssued"),
            ("served", "RegistryEndpointServedList"),
        ],
        "registry-service-observation" if value.optional("nodes")?.is_some() => &[
            ("member", "?Member"),
            ("generation", "?ready|not-ready"),
            ("image", "?ready|conflicting|not-ready|unobservable"),
            ("runtime", "?ready|not-ready"),
            ("storage", "?RegistryStorageFact"),
            ("objects", "?RegistryServiceObjects"),
            ("process", "?RegistryServiceProcess"),
            ("nodes", "?RegistryStorageNodes"),
        ],
        "registry-service-observation" => &[
            ("member", "?Member"),
            ("generation", "?ready|not-ready"),
            ("image", "?ready|conflicting|not-ready|unobservable"),
            ("runtime", "?ready|not-ready"),
            ("storage", "?RegistryStorageFactV1"),
            ("objects", "?RegistryServiceObjectsV1"),
            ("process", "?RegistryServiceProcess"),
            ("volume", "?RegistryServiceVolume"),
            ("node", "?ready|not-ready|drifted|unobservable"),
            ("cordoned", "?bool"),
        ],
        "registry-storage-observation" if value.optional("nodes")?.is_some() => &[
            ("member", "?Member"),
            ("storage", "?RegistryStorageFact"),
            ("nodes", "?RegistryStorageNodes"),
        ],
        "registry-storage-observation" => &[
            ("member", "?Member"),
            ("storage", "?RegistryStorageFactV1"),
            ("objects", "?RegistryStorageObjects"),
            ("volume", "?RegistryStorageVolume"),
            ("node", "?ready|not-ready|drifted|unobservable"),
            ("cordoned", "?bool"),
        ],
        "certificate-observation" => &[
            ("member", "null"),
            ("objects", "?CertificateObjects"),
            ("certificate", "?CertificateFact"),
            ("services", "?ready|not-ready"),
        ],
        "issuer-observation" => &[
            ("member", "null"),
            ("objects", "?IssuerObjects"),
            ("issuer", "?IssuerFact"),
            ("services", "?unobserved|not-ready"),
        ],
        "cert-manager-observation" => &[
            ("member", "?Member"),
            ("hosts", "?CertManagerHost"),
            ("objects", "?CertManagerObjects"),
            ("webhook", "?CertManagerFact"),
            ("services", "?unobserved|not-ready"),
        ],
        "ingress-observation" => &[
            ("member", "?Member"),
            ("hosts", "?IngressHost"),
            ("objects", "?IngressObjects"),
            ("results", "?IngressRecords"),
            ("ingress", "?IngressFacts"),
            ("services", "?unobserved|not-ready"),
        ],
        "addon-observation" => &[
            ("addons", "AddonRows"),
            ("services", "ready|not-ready"),
            ("storage", "ready|not-ready"),
        ],
        "network-observation" => &[
            ("member", "?Member"),
            ("hosts", "?NetworkHost"),
            ("objects", "?NetworkObjects"),
            ("services", "unobserved|ready|not-ready|unknown"),
            ("storage", "unobserved|ready|not-ready|unknown"),
        ],
        "inspection" => &[
            ("subject", "owner|writer|dispatch|resource"),
            ("observed_dispatch", "?nonce"),
            ("resource", "?Resource"),
            ("status", "ok|absent"),
            ("data", "Public"),
        ],
        "lifecycle-installation" => &[
            ("member", "Member"),
            ("class", "absent|activating|activated|started|owned|foreign"),
            ("publication_state", "unpublished|interrupted|published"),
            ("activation", "?Installation"),
            ("readiness", "Readiness"),
            ("identity", "?LifecycleIdentity"),
        ],
        _ => return Err(Failure::Integrity),
    });
    object(value, &fields)?;
    if kind == "server-recipe" {
        check(
            value.field("recipe")?,
            if value.field("recipe_kind")?.equals("initial")? {
                "ServerRecipe"
            } else {
                "JoinRecipe"
            },
        )?;
    }
    Ok(())
}

fn record(value: Private<'_>, kind: &str) -> Result<()> {
    let stored_kind = if kind == "step-record" { "step" } else { kind };
    require(
        value.field("kind")?.equals(stored_kind)?,
        Failure::Integrity,
    )?;
    let current = kind != "owner" && value.field("schema")?.number()? == 3;
    let mut fields = vec![
        (
            "schema",
            match kind {
                "request" => "request-version",
                "owner" => "version",
                _ => "record-version",
            },
        ),
        ("kind", "name"),
        ("scope", "Scope"),
        ("owner", "nonce"),
    ];
    fields.extend_from_slice(match kind {
        "owner" if value.optional("recreated")?.is_some() => &[
            ("generation", "nonce"),
            ("previous_generation", "?nonce"),
            ("created_ms", "uint"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("lock_identity", "FileIdentity"),
            ("writer", "?OwnerWriter"),
            ("removed", "OwnerRemovals"),
            ("maintained", "bool"),
            ("recreated", "?Recreated"),
        ][..],
        "owner" if value.optional("maintained")?.is_some() => &[
            ("generation", "nonce"),
            ("previous_generation", "?nonce"),
            ("created_ms", "uint"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("lock_identity", "FileIdentity"),
            ("writer", "?OwnerWriter"),
            ("removed", "OwnerRemovals"),
            ("maintained", "bool"),
        ][..],
        "owner" => &[
            ("generation", "nonce"),
            ("previous_generation", "?nonce"),
            ("created_ms", "uint"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("lock_identity", "FileIdentity"),
        ],
        "request" if current => &[
            ("operation", "operation"),
            ("created_ms", "uint"),
            ("sequence", "counter"),
            ("action", "uid"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("config", "Config"),
            ("references", "References"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("operation_timeout_ms", "counter"),
            ("step_timeout_ms", "counter"),
        ],
        "attempt" if current => &[
            ("operation", "operation"),
            ("attempt", "nonce"),
            ("created_ms", "uint"),
            ("request_sha256", "hash"),
        ],
        "step-record" if current => &[
            ("operation", "operation"),
            ("attempt", "nonce"),
            ("step", "step"),
            ("created_ms", "uint"),
            ("action", "step-action"),
            ("recipient", "?Member"),
            ("resource", "?Resource"),
            ("request_sha256", "hash"),
        ],
        "observation" if current => &[
            ("operation", "operation"),
            ("sequence", "sequence"),
            ("recorded_ms", "uint"),
            ("producer_ms", "?uint"),
            ("source", "Source"),
            ("attempt", "?nonce"),
            ("step", "?step"),
            ("event", "Event"),
        ],
        "request" if value.optional("environment")?.is_some() => &[
            ("operation", "operation"),
            ("created_ms", "uint"),
            ("sequence", "counter"),
            ("action", "uid"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("config", "Config"),
            ("references", "References"),
            ("consumer", "?Consumer"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("operation_timeout_ms", "counter"),
            ("step_timeout_ms", "counter"),
            ("environment", "name"),
        ],
        "request" => &[
            ("operation", "operation"),
            ("created_ms", "uint"),
            ("sequence", "counter"),
            ("action", "uid"),
            ("members", "Members"),
            ("cluster", "?Cluster"),
            ("resources", "Resources"),
            ("config", "Config"),
            ("references", "References"),
            ("consumer", "?Consumer"),
            ("fingerprints", "Fingerprints"),
            ("participants_sha256", "hash"),
            ("operation_timeout_ms", "counter"),
            ("step_timeout_ms", "counter"),
        ],
        "attempt" => &[
            ("operation", "operation"),
            ("attempt", "nonce"),
            ("created_ms", "uint"),
            ("request_sha256", "hash"),
            ("parent_attempt", "?nonce"),
            ("original_step", "?step"),
            ("approval", "?Proposal"),
            ("steps", "Steps"),
        ],
        "step-record" => &[
            ("operation", "operation"),
            ("attempt", "nonce"),
            ("step", "step"),
            ("original_step", "?step"),
            ("created_ms", "uint"),
            ("dispatch", "nonce"),
            ("action", "action"),
            ("recipient", "?Member"),
            ("resource", "?Resource"),
            ("expected_receiver_generation", "uint"),
            ("request_sha256", "hash"),
            ("payload_sha256", "hash"),
            ("payload_observations", "Sequences"),
        ],
        "observation" => &[
            ("operation", "operation"),
            ("sequence", "sequence"),
            ("recorded_ms", "uint"),
            ("producer_ms", "?uint"),
            ("source", "Source"),
            ("attempt", "?nonce"),
            ("step", "?step"),
            ("dispatch", "?nonce"),
            ("event", "Event"),
        ],
        _ => return Err(Failure::Integrity),
    });
    object(value, &fields)
}

fn public(value: Private<'_>) -> Result<()> {
    match value.raw().first() {
        Some(b'"') => text(value, |_| true),
        Some(b'{') => {
            for (k, v) in value.members()? {
                text(k, |_| true)?;
                public(v)?;
            }
            Ok(())
        }
        Some(b'[') => {
            for v in value.array()? {
                public(v)?;
            }
            Ok(())
        }
        Some(b't' | b'f') => {
            value.boolean()?;
            Ok(())
        }
        Some(b'n') => require(value.is_null(), Failure::Integrity),
        _ => {
            value.number()?;
            Ok(())
        }
    }
}

fn encode(value: Private<'_>, out: &mut Zeroizing<Vec<u8>>) -> Result<()> {
    match value.raw().first() {
        Some(b'"') => {
            let text = value.text()?;
            require(text.get().len() <= 4096, Failure::Bound)?;
            let s = std::str::from_utf8(text.get()).map_err(|_| Failure::Integrity)?;
            serde_json::to_writer(&mut **out, s).map_err(|_| Failure::Integrity)?;
        }
        Some(b'{') => {
            let mut pairs = Vec::new();
            for (k, v) in value.members()? {
                pairs.push((k.text()?, k, v));
            }
            pairs.sort_by(|a, b| a.0.get().cmp(b.0.get()));
            out.push(b'{');
            for (i, (_, k, v)) in pairs.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(k, out)?;
                out.push(b':');
                encode(v, out)?;
            }
            out.push(b'}');
        }
        Some(b'[') => {
            out.push(b'[');
            for (i, v) in value.array()?.into_iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                encode(v, out)?;
            }
            out.push(b']');
        }
        _ => out.extend_from_slice(value.raw()),
    }
    require(out.len() <= 1_048_576, Failure::Bound)
}

pub(in crate::k3s) fn validate(bytes: &[u8], kind: &str, limit: usize) -> Result<()> {
    let value = Private::parse_bounded(bytes, limit, 17)?;
    fn containers(value: Private<'_>, depth: usize) -> Result<()> {
        if matches!(value.raw().first(), Some(b'{' | b'[')) {
            require(depth < 16, Failure::Bound)?;
            if value.raw().first() == Some(&b'{') {
                for (_, child) in value.members()? {
                    containers(child, depth + 1)?;
                }
            } else {
                for child in value.array()? {
                    containers(child, depth + 1)?;
                }
            }
        }
        Ok(())
    }
    containers(value, 0)?;
    public(value)?;
    check(value, kind)?;
    let mut encoded = Zeroizing::new(Vec::new());
    encode(value, &mut encoded)?;
    require(encoded.as_slice() == bytes, Failure::Integrity)
}

pub(in crate::k3s) fn decode(bytes: &[u8], kind: &str, limit: usize) -> Result<Value> {
    validate(bytes, kind, limit)?;
    let value: Value = serde_json::from_slice(bytes).map_err(|_| Failure::Integrity)?;
    semantic(&value)?;
    Ok(value)
}

pub(super) fn join_shape(value: &Value) -> Result<()> {
    if value["action"] == "join-server" {
        let members = value["members"].as_array().ok_or(Failure::Integrity)?;
        let servers: Vec<_> = members.iter().filter(|m| m["role"] == "server").collect();
        let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
        let binding = &value["consumer"]["projection"]["binding"];
        let selected = |m: &Value, p: &Value| {
            ["machine", "member", "role", "node_uid"]
                .iter()
                .all(|key| m[*key] == p[*key])
        };
        let pending = servers
            .iter()
            .position(|m| m["node_uid"].is_null())
            .unwrap_or(servers.len());
        let destination = resources
            .get(1)
            .map(|r| &r["machine"])
            .ok_or(Failure::Integrity)?;
        let selected_index = servers
            .iter()
            .position(|m| &m["machine"] == destination)
            .ok_or(Failure::Integrity)?;
        let repeat = value["consumer"].is_null();
        let first = (1..3).contains(&selected_index)
            && servers[..pending].iter().all(|m| !m["node_uid"].is_null())
            && servers[pending..].iter().all(|m| m["node_uid"].is_null())
            && (repeat && selected_index < pending
                || !repeat
                    && selected_index == pending
                    && value["consumer"]["action"] == "supply-server-join"
                    && selected(servers[0], &binding["source"])
                    && selected(servers[pending], &binding["destination"]))
            && resources[0]["machine"] == servers[0]["machine"];
        let acting = servers.iter().find(|m| m["node_uid"].is_string());
        let replacement = !repeat
            && servers.iter().enumerate().all(|(n, m)| {
                if n == selected_index {
                    m["node_uid"].is_null()
                } else {
                    m["node_uid"].is_string()
                }
            })
            && value["consumer"]["action"] == "supply-server-join"
            && acting.is_some_and(|source| {
                selected(source, &binding["source"]) && resources[0]["machine"] == source["machine"]
            })
            && selected(servers[selected_index], &binding["destination"]);
        require(
            servers.len() == 3
                && !value["cluster"].is_null()
                && resources.len() == 2
                && (first || replacement)
                && resources[1]["machine"] == servers[selected_index]["machine"]
                && resources.iter().all(|r| {
                    r["kind"] == "server-input"
                        && r["owner"] == value["owner"]
                        && r["id"] == resources[0]["id"]
                        && r["generation"] == resources[0]["generation"]
                        && r["uid"].is_null()
                        && r["namespace"].is_null()
                        && r["name"].is_null()
                        && r["path"]
                            == format!(
                                "/var/lib/broil/k3s/owners/{}/resources/{}/{}",
                                value["owner"].as_str().unwrap_or(""),
                                r["id"].as_str().unwrap_or(""),
                                r["generation"].as_str().unwrap_or("")
                            )
                        && (repeat
                            || ["kind", "id", "generation", "uid"]
                                .iter()
                                .all(|key| r[*key] == binding["resource"][*key]))
                }),
            Failure::Ownership,
        )?;
    }
    if value["action"] == "join-agent" {
        let members = value["members"].as_array().ok_or(Failure::Integrity)?;
        let servers: Vec<_> = members.iter().filter(|m| m["role"] == "server").collect();
        let agents: Vec<_> = members.iter().filter(|m| m["role"] == "agent").collect();
        let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
        let destination = resources.get(1).ok_or(Failure::Integrity)?["machine"].clone();
        let selected = agents
            .iter()
            .position(|m| m["machine"] == destination)
            .ok_or(Failure::Integrity)?;
        let pending = agents
            .iter()
            .position(|m| m["node_uid"].is_null())
            .unwrap_or(agents.len());
        let repeat = value["consumer"].is_null();
        let binding = &value["consumer"]["projection"]["binding"];
        let same = |a: &Value, b: &Value| {
            ["machine", "member", "role", "node_uid"]
                .iter()
                .all(|key| a[*key] == b[*key])
        };
        let bound = value["consumer"]["action"] == "supply-agent-join"
            && same(&members[0], &binding["source"])
            && same(agents[selected], &binding["destination"]);
        let first = agents[..pending].iter().all(|m| m["node_uid"].is_string())
            && agents[pending..].iter().all(|m| m["node_uid"].is_null())
            && (repeat && selected < pending || !repeat && selected == pending && bound);
        let replacement = agents[selected]["node_uid"].is_null() && (repeat || bound);
        require(
            matches!(servers.len(), 1 | 3)
                && !agents.is_empty()
                && servers.iter().all(|m| m["node_uid"].is_string())
                && (first || replacement)
                && !value["cluster"].is_null()
                && resources.len() == 2
                && resources[0]["machine"] == members[0]["machine"]
                && resources[1]["machine"] == agents[selected]["machine"]
                && resources.iter().all(|r| {
                    r["kind"] == "agent-input"
                        && r["owner"] == value["owner"]
                        && r["id"] == resources[0]["id"]
                        && r["generation"] == resources[0]["generation"]
                        && r["uid"].is_null()
                        && r["namespace"].is_null()
                        && r["name"].is_null()
                        && r["path"]
                            == format!(
                                "/var/lib/broil/k3s/owners/{}/resources/{}/{}",
                                value["owner"].as_str().unwrap_or(""),
                                r["id"].as_str().unwrap_or(""),
                                r["generation"].as_str().unwrap_or("")
                            )
                        && (repeat
                            || ["kind", "id", "generation", "uid"]
                                .iter()
                                .all(|key| r[*key] == binding["resource"][*key]))
                }),
            Failure::Ownership,
        )?;
    }
    Ok(())
}

fn semantic(value: &Value) -> Result<()> {
    let current = value["schema"] == 3
        && matches!(
            value["kind"].as_str(),
            Some("request" | "attempt" | "step" | "observation")
        );
    if value.get("project").is_some()
        && value.get("environment").is_some()
        && value.get("target").is_some()
        && value.get("hash").is_some()
    {
        require(
            value["hash"]
                == hash(
                    "broil-infra-scope-v1",
                    &json!([value["project"], value["environment"], value["target"]]),
                )?,
            Failure::Integrity,
        )?;
    }
    if let Some(scope) = value.get("scope") {
        if scope.get("hash").is_some() {
            require(
                scope["hash"]
                    == hash(
                        "broil-infra-scope-v1",
                        &json!([scope["project"], scope["environment"], scope["target"]]),
                    )?,
                Failure::Integrity,
            )?;
        }
    }
    if let (Some(members), Some(expected)) =
        (value.get("members"), value.get("participants_sha256"))
    {
        require(
            *expected == super::participants(&json!(super::survivors(value)?))?,
            Failure::Integrity,
        )?;
        let mut machines = std::collections::BTreeSet::new();
        for m in members.as_array().ok_or(Failure::Integrity)? {
            require(
                machines.insert(m["machine"].as_str().ok_or(Failure::Integrity)?),
                Failure::Integrity,
            )?;
        }
    }
    if value.get("decision").is_some() {
        require(
            value["digest"]
                == format!(
                    "sha256:{}",
                    hash("broil-infra-approval-v1", &value["decision"])?
                ),
            Failure::Integrity,
        )?;
    }
    if value["kind"] == "request" {
        require(
            value.get("environment").is_none()
                || matches!(
                    value["action"].as_str(),
                    Some(
                        "release-deliver" | "release-retain" | "release-apply" | "release-rollback"
                    )
                ),
            Failure::Integrity,
        )?;
        if !current {
            super::recipe::validate_request(value)?;
        }
        if !current && value["action"] == "prepare-server-inputs" {
            let members = value["members"].as_array().ok_or(Failure::Integrity)?;
            let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
            let binding = &value["consumer"]["projection"]["binding"];
            let selected = |member: &Value, selected: &Value| {
                ["machine", "member", "role", "node_uid"]
                    .iter()
                    .all(|key| member[*key] == selected[*key])
            };
            require(
                (3..=128).contains(&members.len())
                    && resources.len() == 2
                    && members.iter().filter(|m| m["role"] == "server").count() == 3
                    && members[0]["role"] == "server"
                    && !value["cluster"].is_null()
                    && value["consumer"]["action"] == "supply-server-join"
                    && selected(&members[0], &binding["source"])
                    && !members[0]["node_uid"].is_null()
                    && members[1..].iter().all(|m| m["node_uid"].is_null())
                    && members[1..].iter().any(|member| {
                        member["role"] == "server" && selected(member, &binding["destination"])
                    })
                    && resources[0]["machine"] == members[0]["machine"]
                    && resources[1]["machine"] == binding["destination"]["machine"]
                    && resources.iter().all(|r| {
                        r["owner"] == value["owner"]
                            && r["kind"] == "server-input"
                            && r["id"] == resources[0]["id"]
                            && r["generation"] == resources[0]["generation"]
                            && r["uid"].is_null()
                            && r["namespace"].is_null()
                            && r["name"].is_null()
                            && r["path"]
                                == format!(
                                    "/var/lib/broil/k3s/owners/{}/resources/{}/{}",
                                    value["owner"].as_str().unwrap_or(""),
                                    r["id"].as_str().unwrap_or(""),
                                    r["generation"].as_str().unwrap_or("")
                                )
                            && ["kind", "id", "generation", "uid"]
                                .iter()
                                .all(|key| r[*key] == binding["resource"][*key])
                    }),
                Failure::Ownership,
            )?;
        }
        if !current {
            join_shape(value)?;
        }
        require(
            value["fingerprints"]["config_sha256"]
                == hash("broil-infra-config-v1", &value["config"])?
                && value["fingerprints"]["references_sha256"]
                    == hash("broil-infra-references-v1", &value["references"])?
                && value["operation_timeout_ms"]
                    .as_u64()
                    .is_some_and(|v| v <= 7_200_000)
                && value["step_timeout_ms"]
                    .as_u64()
                    .is_some_and(|v| v <= 7_200_000),
            Failure::Integrity,
        )?;
    }
    if value["kind"] == "terminal" {
        require(
            value["outcome"] != "succeeded"
                || (value["effect"] == "complete" && value["failure"].is_null()),
            Failure::Integrity,
        )?;
    }
    if value["kind"] == "step" && !current {
        let references = value["payload_observations"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        require(
            references.windows(2).all(|v| v[0].as_u64() < v[1].as_u64()),
            Failure::Integrity,
        )?;
        let action = value["action"].as_str().unwrap_or("");
        let admitted = if action == "retire-writer" {
            true
        } else if action.starts_with("bootstrap:") {
            references.len() == 1
        } else if action.starts_with("lifecycle:registry-service-") {
            (1..=10).contains(&references.len())
        } else if action.starts_with("lifecycle:registry-endpoint-") {
            (1..=6).contains(&references.len())
        } else if action.starts_with("lifecycle:registry-replication-") {
            (1..=132).contains(&references.len())
        } else if action.starts_with("lifecycle:registry-token-") {
            (1..=8).contains(&references.len())
        } else if action.starts_with("lifecycle:") {
            (1..=5).contains(&references.len())
        } else if action == "credential:apply-secret" {
            (1..=2).contains(&references.len())
        } else if action == "admit-credential" {
            references.len() <= 2
        } else {
            references.is_empty()
        };
        require(admitted, Failure::Integrity)?;
    }
    if value["kind"] == "observation" && current && value["source"]["kind"] == "host" {
        let event = &value["event"];
        require(
            !value["attempt"].is_null()
                && !value["step"].is_null()
                && value.get("dispatch").is_none()
                && value["source"]["machine"].is_string()
                && (!event["member"].is_object()
                    || event["member"]["machine"] == value["source"]["machine"]),
            Failure::Integrity,
        )?;
    } else if value["kind"] == "observation" {
        let event = &value["event"];
        match event["type"].as_str() {
            Some(
                "bootstrap-recipe" | "lifecycle-recipe" | "server-recipe" | "server-join-recipe"
                | "agent-recipe" | "agent-join-recipe",
            ) => require(
                value["source"]["kind"] == "controller"
                    && !value["attempt"].is_null()
                    && value["step"].is_null()
                    && value["dispatch"].is_null()
                    && event["recipe"]["attempt"] == value["attempt"]
                    && event["recipe"]["scope"] == value["scope"]
                    && event["recipe"]["owner"] == value["owner"]
                    && event["recipe"]["operation"] == value["operation"],
                Failure::Integrity,
            )?,
            Some("bootstrap-host") => require(
                value["source"]["kind"] == "receiver"
                    && value["source"]["machine"] == event["member"]["machine"]
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("lifecycle-installation" | "server-membership") => require(
                value["source"]["kind"] == "receiver"
                    && value["source"]["machine"] == event["member"]["machine"]
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("agent-membership") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some(
                "network-recipe"
                | "ingress-recipe"
                | "cert-manager-recipe"
                | "issuer-recipe"
                | "certificate-recipe"
                | "registry-storage-recipe"
                | "registry-service-recipe"
                | "registry-endpoint-recipe"
                | "registry-auth-recipe"
                | "registry-token-recipe"
                | "replication-recipe"
                | "delivery-recipe"
                | "release-recipe"
                | "reset-recipe"
                | "restart-recipe",
            ) => require(
                value["source"]["kind"] == "controller"
                    && !value["attempt"].is_null()
                    && value["step"].is_null()
                    && value["dispatch"].is_null()
                    && event["recipe"]["scope"] == value["scope"]
                    && event["recipe"]["owner"] == value["owner"],
                Failure::Integrity,
            )?,
            Some("cert-manager-observation") if value["source"]["kind"] == "controller" => require(
                !value["attempt"].is_null()
                    && value["step"].is_null()
                    && value["dispatch"].is_null()
                    && event["member"].is_null()
                    && !event["objects"].is_null(),
                Failure::Integrity,
            )?,
            Some("network-observation" | "ingress-observation" | "cert-manager-observation") => {
                require(
                    value["source"]["kind"] == "receiver"
                        && !value["attempt"].is_null()
                        && !value["step"].is_null()
                        && !value["dispatch"].is_null()
                        && (event["member"].is_null()
                            || event["member"]["machine"] == value["source"]["machine"])
                        && (event["member"].is_null() != event["objects"].is_null()),
                    Failure::Integrity,
                )?
            }
            Some("addon-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("registry-storage-observation") if event.get("nodes").is_some() => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && (event["member"].is_null()
                        || event["member"]["machine"] == value["source"]["machine"])
                    && event["member"].is_null() == event["storage"].is_null()
                    && event["member"].is_null() != event["nodes"].is_null(),
                Failure::Integrity,
            )?,
            Some("registry-storage-observation" | "registry-service-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && (event["member"].is_null()
                        || event["member"]["machine"] == value["source"]["machine"])
                    && event["member"].is_null() == event["storage"].is_null()
                    && event["member"].is_null() != event["objects"].is_null(),
                Failure::Integrity,
            )?,
            Some("registry-token-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && (event["member"].is_null()
                        || event["member"]["machine"] == value["source"]["machine"])
                    && event["member"].is_null() == event["generation"].is_null()
                    && (event["member"].is_null() || event["objects"].is_null()),
                Failure::Integrity,
            )?,
            Some("replication-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && (event["member"].is_null()
                        || event["member"]["machine"] == value["source"]["machine"])
                    && event["member"].is_null() == event["replication"].is_null()
                    && event["member"].is_null() != event["objects"].is_null(),
                Failure::Integrity,
            )?,
            Some("release-observation" | "reset-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && event["member"]["machine"] == value["source"]["machine"],
                Failure::Integrity,
            )?,
            Some("release-hook") => require(
                value["source"]["kind"] == "controller"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("release-evidence" | "release-settlement") => require(
                value["source"]["kind"] == "controller"
                    && value["attempt"].is_null()
                    && value["step"].is_null()
                    && value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("delivery-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && event["member"]["machine"] == value["source"]["machine"],
                Failure::Integrity,
            )?,
            Some("node-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null()
                    && match event["kind"].as_str() {
                        Some("restart") => event["unit"].is_object() && event["node"].is_null(),
                        Some("node") => event["unit"].is_null() && event["node"].is_object(),
                        _ => event["unit"].is_null() && event["node"].is_null(),
                    },
                Failure::Integrity,
            )?,
            Some("node-registry-supply" | "component-assets") => require(
                value["source"]["kind"] == "controller"
                    && !value["attempt"].is_null()
                    && value["step"].is_null()
                    && value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("registry-endpoint-observation") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some(
                "issuer-observation" | "certificate-observation" | "registry-auth-observation",
            ) => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("inspection") => require(
                value["source"]["kind"] == "receiver"
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            Some("bootstrap-asset" | "bootstrap-generation") => require(
                value["source"]["kind"] == "receiver"
                    && value["source"]["machine"] == event["resource"]["machine"]
                    && event["resource"]["kind"] == "bootstrap-assets"
                    && event["resource"]["owner"] == value["owner"]
                    && !value["attempt"].is_null()
                    && !value["step"].is_null()
                    && !value["dispatch"].is_null(),
                Failure::Integrity,
            )?,
            _ => {}
        }
    }
    if value["kind"] == "request" && value["action"] == "prepare-hosts" && !current {
        let members = value["members"].as_array().ok_or(Failure::Integrity)?;
        let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
        let selected: Vec<&Value> = if value["cluster"].is_null() {
            members.iter().collect()
        } else {
            resources
                .iter()
                .filter_map(|r| {
                    members
                        .iter()
                        .find(|m| m["machine"] == r["machine"] && m["node_uid"].is_null())
                })
                .collect()
        };
        require(
            value["consumer"].is_null()
                && resources.len() == selected.len()
                && (value["cluster"].is_null() || resources.len() == 1)
                && selected.into_iter().zip(resources).all(|(m, r)| {
                    r["kind"] == "bootstrap-assets"
                        && r["id"] == m["machine"]
                        && r["machine"] == m["machine"]
                        && r["owner"] == value["owner"]
                        && r["path"]
                            == format!(
                                "/var/lib/broil/k3s/owners/{}/assets/{}/",
                                value["owner"].as_str().unwrap_or(""),
                                r["generation"].as_str().unwrap_or("")
                            )
                        && r["namespace"].is_null()
                        && r["name"].is_null()
                        && r["uid"].is_null()
                })
                && value["fingerprints"]["tools"]
                    .as_array()
                    .is_some_and(|tools| tools.iter().any(|t| t["name"] == "bootstrap-recipe")),
            Failure::Integrity,
        )?;
    }
    if value["kind"] == "request" && value["action"] == "reconcile-network" {
        let members = value["members"].as_array().ok_or(Failure::Integrity)?;
        let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
        let all_null = resources.iter().all(|r| r["uid"].is_null());
        let all_bound = resources.iter().all(|r| r["uid"].is_string());
        require(
            !value["cluster"].is_null()
                && value["consumer"].is_null()
                && members.first().is_some_and(|m| m["role"] == "server")
                && members.iter().all(|m| {
                    (m["role"] == "server" || m["role"] == "agent") && m["node_uid"].is_string()
                })
                && (resources.is_empty() || resources.len() == 12)
                && (all_null || all_bound)
                && resources.iter().enumerate().all(|(index, resource)| {
                    let (namespace, name) = super::store::NETWORK_OBJECTS[index];
                    resource["kind"] == if index < 6 { "service" } else { "storage" }
                        && resource["id"] == format!("network-object-{:02}", index + 1)
                        && resource["owner"] == value["owner"]
                        && resource["machine"].is_null()
                        && resource["path"].is_null()
                        && resource["namespace"] == serde_json::json!(namespace)
                        && resource["name"] == serde_json::json!(name)
                }),
            Failure::Ownership,
        )?;
    }
    if value["kind"] == "request" && value["action"] == "create-server" && !current {
        let members = value["members"].as_array().ok_or(Failure::Integrity)?;
        let resources = value["resources"].as_array().ok_or(Failure::Integrity)?;
        let first = members.first().ok_or(Failure::Integrity)?;
        require(
            value["consumer"].is_null()
                && first["role"] == "server"
                && resources.len() == 1
                && resources.iter().all(|r| {
                    r["kind"] == "server-input"
                        && r["machine"] == first["machine"]
                        && r["owner"] == value["owner"]
                        && r["path"]
                            == format!(
                                "/var/lib/broil/k3s/owners/{}/resources/{}/{}",
                                value["owner"].as_str().unwrap_or(""),
                                r["id"].as_str().unwrap_or(""),
                                r["generation"].as_str().unwrap_or("")
                            )
                        && r["namespace"].is_null()
                        && r["name"].is_null()
                }),
            Failure::Integrity,
        )?;
    }
    match value {
        Value::Object(v) => {
            for (key, child) in v {
                if value["kind"] == "request" && matches!(key.as_str(), "config" | "consumer") {
                    continue;
                }
                semantic(child)?;
            }
        }
        Value::Array(v) => {
            for v in v {
                semantic(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}
