// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

pub const PROFILE: &[u8] = include_bytes!("../../../../../tools/k3s/action-profile.json");

pub const LAYOUT: u64 = 1;

pub fn profile_sha256() -> String {
    super::primitive::sha256_hex(PROFILE)
}

pub fn profile() -> Value {
    serde_json::from_slice(PROFILE).expect("the compiled-in action profile is JSON")
}

pub fn k3s_sha256() -> String {
    profile()["k3s_sha256"]
        .as_str()
        .expect("the action profile pins k3s_sha256")
        .to_owned()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig<'a> {
    pub owner: &'a str,
    pub name: &'a str,
    pub node_ip: &'a str,
    pub tls_sans: &'a [&'a str],
    pub pod_cidr: &'a str,
    pub service_cidr: &'a str,
    pub cluster_dns: &'a str,
    pub cluster_domain: &'a str,
    pub labels: &'a [(&'a str, &'a str)],
    pub taints: &'a [(&'a str, &'a str, &'a str)],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgentConfig<'a> {
    pub owner: &'a str,
    pub server: &'a str,
    pub name: &'a str,
    pub node_ip: &'a str,
    pub labels: &'a [(&'a str, &'a str)],
    pub taints: &'a [(&'a str, &'a str, &'a str)],
}

pub fn owner_path(owner: &str, relative: &str) -> String {
    format!("/var/lib/broil/k3s/owners/{owner}/{relative}")
}

fn labels(labels: &[(&str, &str)]) -> Vec<String> {
    let mut sorted: Vec<(&str, &str)> = labels.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    sorted.iter().map(|(k, v)| format!("{k}={v}")).collect()
}

fn taints(taints: &[(&str, &str, &str)]) -> Vec<String> {
    taints
        .iter()
        .map(|(k, v, e)| format!("{k}={v}:{e}"))
        .collect()
}

fn canonical(value: &Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(value).expect("a JSON value serializes");
    bytes.push(b'\n');
    bytes
}

pub fn server_config(input: &ServerConfig<'_>) -> Vec<u8> {
    canonical(&json!({
        "cluster-init": true,
        "token-file": owner_path(input.owner, "active/server-token"),
        "agent-token-file": owner_path(input.owner, "active/agent-token"),
        "node-name": input.name,
        "node-ip": input.node_ip,
        "advertise-address": input.node_ip,
        "tls-san": input.tls_sans,
        "cluster-cidr": input.pod_cidr,
        "service-cidr": input.service_cidr,
        "cluster-dns": input.cluster_dns,
        "cluster-domain": input.cluster_domain,
        "flannel-backend": "vxlan",
        "secrets-encryption": true,
        "write-kubeconfig": owner_path(input.owner, "admin-raw.yaml"),
        "write-kubeconfig-mode": "0600",
        "disable": ["metrics-server"],
        "disable-default-registry-endpoint": true,
        "etcd-expose-metrics": false,
        "kube-apiserver-arg": ["anonymous-auth=false"],
        "node-label": labels(input.labels),
        "node-taint": taints(input.taints),
    }))
}

pub fn agent_config(input: &AgentConfig<'_>) -> Vec<u8> {
    canonical(&json!({
        "server": input.server,
        "token-file": owner_path(input.owner, "active/agent-token"),
        "node-name": input.name,
        "node-ip": input.node_ip,
        "disable-default-registry-endpoint": true,
        "node-label": labels(input.labels),
        "node-taint": taints(input.taints),
    }))
}

pub fn machine_claim_keys() -> &'static [&'static str] {
    &[
        "kind",
        "member",
        "owner",
        "participants_sha256",
        "schema",
        "scope",
    ]
}

pub fn ownership_keys() -> &'static [&'static str] {
    &["cluster", "data", "machine", "owner", "schema", "scope"]
}
