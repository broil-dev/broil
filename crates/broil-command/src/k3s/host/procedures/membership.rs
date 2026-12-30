// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::access::{RAW_ENDPOINT, ca_hash, ca_part, kubectl, namespace_uid};
use super::records::host_io::{Compare, Run, failed, integrity, no_codes, owner_file};
use super::{Part, Records, parts, records::PART_SUFFIX};
use crate::k3s::host::{
    Host, LockMode,
    paths::Paths,
    status::{FailureClass, HostFailure},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Managed,
    Raw,
}

impl Access {
    fn file(self) -> &'static str {
        match self {
            Access::Managed => "admin.yaml",
            Access::Raw => "admin-raw.yaml",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct MembershipInput {
    pub observer: Value,
    pub node: String,
    pub node_ip: String,
    pub server_ips: Vec<String>,
    pub version: String,
    pub cluster: Value,
}

const IDENTITY_BOUND: usize = 49152;
const DB_BOUND: usize = 65536;
const NODES_BOUND: usize = 57344;

fn readiness() -> HostFailure {
    failed(FailureClass::Readiness)
}

fn query(paths: &Paths, owner: &str, access: Access, args: &str) -> Command {
    Command::plain(format!(
        "{} --server={RAW_ENDPOINT} {args} < {}{PART_SUFFIX}",
        kubectl(paths),
        q(&paths.at(&owner_file(owner, access.file())))
    ))
}

pub fn identity_step(
    paths: &Paths,
    owner: &str,
    access: Access,
    node: &str,
) -> Result<Step, QuoteError> {
    let node = quote(node)?;
    Ok(Step {
        name: "membership-identity",
        commands: vec![
            query(paths, owner, access, "get namespace kube-system -o json"),
            query(paths, owner, access, &format!("get node {node} -o json")),
            ca_part(paths),
        ],
        stdout_bound: IDENTITY_BOUND,
    })
}

pub fn db_step(paths: &Paths, owner: &str, access: Access) -> Step {
    Step {
        name: "membership-db",
        commands: vec![
            query(paths, owner, access, "get --raw /db/info"),
            query(paths, owner, access, "get --raw '/readyz?verbose'"),
        ],
        stdout_bound: DB_BOUND,
    }
}

fn member(value: &Value, server_ips: &[String]) -> Result<Value, HostFailure> {
    let object = value.as_object().ok_or_else(integrity)?;
    if object.keys().any(|k| {
        !matches!(
            k.as_str(),
            "ID" | "name" | "peerURLs" | "clientURLs" | "isLearner"
        )
    }) {
        return Err(integrity());
    }
    let id = object
        .get("ID")
        .and_then(Value::as_u64)
        .filter(|id| *id > 0);
    let id = id.ok_or_else(integrity)?;
    let name = match object.get("name") {
        None => String::new(),
        Some(Value::String(name))
            if name.len() <= 262
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')) =>
        {
            name.clone()
        }
        Some(_) => return Err(integrity()),
    };
    let urls = |key: &str, port: u16, required: bool| -> Result<Vec<String>, HostFailure> {
        let list = match object.get(key) {
            None if !required => return Ok(Vec::new()),
            Some(Value::Array(list)) => list,
            _ => return Err(integrity()),
        };
        let mut out = Vec::new();
        for url in list {
            let url = url.as_str().ok_or_else(integrity)?;
            let ip = url
                .strip_prefix("https://")
                .and_then(|rest| rest.strip_suffix(&format!(":{port}")))
                .filter(|ip| {
                    ip.parse::<std::net::Ipv4Addr>()
                        .is_ok_and(|a| a.to_string() == *ip)
                })
                .ok_or_else(integrity)?;
            if !server_ips.iter().any(|s| s == ip) {
                return Err(readiness());
            }
            out.push(url.to_owned());
        }
        Ok(out)
    };
    let peer_urls = urls("peerURLs", 2380, true)?;
    let client_urls = urls("clientURLs", 2379, false)?;
    let peer_ip = peer_urls.first().filter(|_| peer_urls.len() == 1);
    let peer_ip = peer_ip.ok_or_else(integrity)?;
    if client_urls.len() > 1
        || client_urls
            .first()
            .is_some_and(|c| c.replace(":2379", ":2380") != *peer_ip)
    {
        return Err(integrity());
    }
    let learner = match object.get("isLearner") {
        None => false,
        Some(Value::Bool(flag)) => *flag,
        Some(_) => return Err(integrity()),
    };
    Ok(
        json!({"id":id,"name":name,"peer_urls":peer_urls,"client_urls":client_urls,"learner":learner}),
    )
}

pub fn decode_members(stdout: &[u8], server_ips: &[String]) -> Result<Vec<Value>, HostFailure> {
    if !crate::k3s::host::strict_json(stdout, 8) {
        return Err(integrity());
    }
    let value: Value = serde_json::from_slice(stdout).map_err(|_| integrity())?;
    let object = value.as_object().ok_or_else(integrity)?;
    if object.len() != 1 {
        return Err(integrity());
    }
    let list = object.get("members").and_then(Value::as_array);
    let list = list.filter(|l| (1..=3).contains(&l.len()));
    let mut members = list
        .ok_or_else(integrity)?
        .iter()
        .map(|m| member(m, server_ips))
        .collect::<Result<Vec<_>, _>>()?;
    members.sort_by_key(|m| m["id"].as_u64());
    for (i, a) in members.iter().enumerate() {
        for b in &members[i + 1..] {
            if a["id"] == b["id"]
                || a["peer_urls"] == b["peer_urls"]
                || !a["name"].as_str().unwrap_or("").is_empty() && a["name"] == b["name"]
            {
                return Err(integrity());
            }
        }
    }
    Ok(members)
}

fn condition_true(node: &Value, kind: &str) -> bool {
    node["status"]["conditions"].as_array().is_some_and(|list| {
        list.iter()
            .any(|c| c["type"] == kind && c["status"] == "True")
    })
}

pub fn project(
    identity: &[Part],
    db: &[Part],
    input: &MembershipInput,
    published_uid: Option<&str>,
) -> Result<Option<Value>, HostFailure> {
    let ([namespace, node, ca], [info, ready]) = (identity, db) else {
        return Err(integrity());
    };
    if namespace.status != 0 || node.status != 0 || info.status != 0 {
        return Ok(None);
    }
    let cluster_uid = namespace_uid(&namespace.stdout)?;
    let ca_sha256 = ca_hash(ca)?;
    let cluster = json!({"uid":cluster_uid,"ca_sha256":ca_sha256});
    if cluster != input.cluster {
        return Err(HostFailure::failed(FailureClass::Ownership, None));
    }
    let node: Value = serde_json::from_slice(&node.stdout).map_err(|_| readiness())?;
    let uid = node["metadata"]["uid"].as_str().filter(|u| !u.is_empty());
    let uid = uid.ok_or_else(readiness)?.to_owned();
    if node["kind"] != "Node" || node["metadata"]["name"] != input.node.as_str() {
        return Err(integrity());
    }
    if published_uid.is_some_and(|p| p != uid) {
        return Err(HostFailure::failed(FailureClass::Ownership, None));
    }
    let members = decode_members(&info.stdout, &input.server_ips)?;
    let annotations = &node["metadata"]["annotations"];
    let etcd_name = annotations["etcd.k3s.cattle.io/node-name"].as_str();
    let etcd_address = annotations["etcd.k3s.cattle.io/node-address"].as_str();
    let own_peer = format!("https://{}:2380", input.node_ip);
    let bound = members
        .iter()
        .any(|m| m["peer_urls"] == json!([own_peer]) && etcd_name.is_some_and(|n| m["name"] == n))
        && etcd_address == Some(input.node_ip.as_str());
    let checks = String::from_utf8_lossy(&ready.stdout);
    let healthy = ready.status == 0
        && checks.lines().any(|l| l.trim() == "[+]etcd ok")
        && checks.lines().any(|l| l.trim() == "[+]etcd-readiness ok")
        && condition_true(&node, "Ready")
        && node["status"]["nodeInfo"]["kubeletVersion"] == input.version.as_str()
        && bound;
    Ok(Some(
        json!({"cluster":cluster,"observer":input.observer,"node_uid":uid,
        "healthy":healthy,"members":members}),
    ))
}

pub async fn observe_membership<H: Host>(
    host: &mut H,
    records: &Records,
    access: Access,
    input: &MembershipInput,
) -> Result<Option<Value>, HostFailure> {
    let published = records.claim["member"]["node_uid"].as_str();
    let mut run = Run::open_state_output(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Publication).await?;
        let owner = host_records.owner.clone();
        let step = identity_step(run.paths(), &owner, access, &input.node)
            .map_err(|_| failed(FailureClass::Configuration))?;
        let reply = run.step(&step, &[], no_codes).await?;
        let identity = parts(&reply.stdout, 3)?;
        let reply = run
            .step(&db_step(run.paths(), &owner, access), &[], no_codes)
            .await?;
        let db = parts(&reply.stdout, 2)?;
        project(&identity, &db, input, published)
    }
    .await;
    run.finish(result).await
}

fn nodes_step(paths: &Paths, owner: &str) -> Result<Step, QuoteError> {
    let template = quote(concat!(
        r#"jsonpath={range .items[*]}{.metadata.name}{"\t"}{.metadata.uid}{"\t"}"#,
        r#"{.status.conditions[?(@.type=="Ready")].status}{"\t"}{.status.nodeInfo.kubeletVersion}"#,
        r#"{"\t"}{.metadata.labels}{"\t"}{.spec.taints}{"\n"}{end}"#
    ))?;
    Ok(Step {
        name: "agent-membership",
        commands: vec![
            query(
                paths,
                owner,
                Access::Managed,
                "get namespace kube-system -o json",
            ),
            query(
                paths,
                owner,
                Access::Managed,
                &format!("get nodes -o {template}"),
            ),
            ca_part(paths),
        ],
        stdout_bound: NODES_BOUND,
    })
}

const SYSTEM_LABELS: [&str; 5] = [
    "kubernetes.io/",
    "node.kubernetes.io/",
    "beta.kubernetes.io/",
    "k3s.io/",
    "node-role.kubernetes.io/",
];

fn entry(member: &Value, fields: &[&str], version: &str) -> Result<Value, HostFailure> {
    let labels: Map<String, Value> = match fields[4] {
        "" => Map::new(),
        text => serde_json::from_str(text).map_err(|_| integrity())?,
    };
    let taints: Vec<Value> = match fields[5] {
        "" => Vec::new(),
        text => serde_json::from_str(text).map_err(|_| integrity())?,
    };
    let server = [
        "node-role.kubernetes.io/control-plane",
        "node-role.kubernetes.io/master",
    ]
    .iter()
    .any(|k| labels.contains_key(*k));
    let mut custom = Vec::new();
    for (key, value) in &labels {
        let value = value.as_str().ok_or_else(integrity)?;
        if !SYSTEM_LABELS.iter().any(|p| key.starts_with(p)) {
            custom.push(format!("{key}={value}"));
        }
    }
    custom.sort();
    let mut scoped = Vec::new();
    for taint in &taints {
        let key = taint["key"].as_str().ok_or_else(integrity)?;
        let effect = taint["effect"].as_str().ok_or_else(integrity)?;
        let value = taint["value"].as_str().unwrap_or("");
        scoped.push(format!("{key}={value}:{effect}"));
    }
    scoped.sort();
    Ok(json!({"member":member,"present":true,"uid":fields[1],
        "ready":fields[2] == "True" && fields[3] == version,
        "roles":[if server {"server"} else {"agent"}],"labels":custom,"taints":scoped}))
}

pub async fn observe_agent_membership<H: Host>(
    host: &mut H,
    records: &Records,
    observer: &Value,
    members: &[Value],
    version: &str,
) -> Result<Value, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Exact).await?;
        let step = nodes_step(run.paths(), &host_records.owner)
            .map_err(|_| failed(FailureClass::Configuration))?;
        let reply = run.step(&step, &[], no_codes).await?;
        let split = parts(&reply.stdout, 3)?;
        if split[0].status != 0 || split[1].status != 0 {
            return Err(readiness());
        }
        let cluster =
            json!({"uid":namespace_uid(&split[0].stdout)?,"ca_sha256":ca_hash(&split[2])?});
        let text = std::str::from_utf8(&split[1].stdout).map_err(|_| integrity())?;
        let mut nodes: Vec<Vec<&str>> = Vec::new();
        for line in text.lines().filter(|l| !l.is_empty()) {
            let fields: Vec<&str> = line.split('\t').collect();
            if fields.len() != 6 || fields[0].is_empty() || fields[1].is_empty() {
                return Err(integrity());
            }
            if nodes.iter().any(|n| n[0] == fields[0]) || nodes.len() >= 128 {
                return Err(integrity());
            }
            nodes.push(fields);
        }
        let mut entries = Vec::with_capacity(members.len());
        for member in members {
            let name = member["member"].as_str().ok_or_else(integrity)?;
            entries.push(match nodes.iter().find(|n| n[0] == name) {
                Some(fields) => entry(member, fields, version)?,
                None => json!({"member":member,"present":false,"uid":null,"ready":false,
                    "roles":[],"labels":[],"taints":[]}),
            });
        }
        let foreign: Vec<Value> = nodes
            .iter()
            .filter(|n| !members.iter().any(|m| m["member"] == n[0]))
            .map(|n| json!({"name":n[0],"uid":n[1]}))
            .collect();
        Ok(json!({"cluster":cluster,"observer":observer,"members":entries,"foreign":foreign}))
    }
    .await;
    run.finish(result).await
}

const RANCHER: &str = "/var/lib/rancher/k3s";
const AGENT_UNIT: &str = "broil-k3s-agent.service";

pub async fn observe_agent<H: Host>(
    host: &mut H,
    records: &Records,
) -> Result<[u64; 2], HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        run.check_records(records, Compare::Publication).await?;
        let systemctl = run.paths().tool(Tool::Systemctl);
        let step = Step {
            name: "observe-agent",
            commands: vec![
                Command::checked(
                    format!("{systemctl} is-active --quiet {AGENT_UNIT}"),
                    20,
                    Mark::None,
                ),
                Command::checked(
                    format!("{systemctl} is-enabled --quiet {AGENT_UNIT}"),
                    21,
                    Mark::None,
                ),
            ],
            stdout_bound: 4096,
        };
        run.step(&step, &[], |_| Some(readiness())).await?;
        let data = run.stat(RANCHER).await?.ok_or_else(readiness)?;
        Ok([data.device, data.inode])
    }
    .await;
    run.finish(result).await
}
