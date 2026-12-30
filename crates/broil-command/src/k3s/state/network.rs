// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::session::Local;
use super::{Failure, Result, Snapshot, canonical, controller, require, schema};
use crate::k3s::{COREDNS_TEMPLATE, LOCAL_STORAGE_TEMPLATE, PROFILE, protocol};
use broil_config::LoadedProject;
use serde_json::{Value, json};

pub(super) const ADDONS: [(&str, Option<&str>, Option<&str>); 7] = [
    ("Deployment", Some("kube-system"), Some("coredns")),
    (
        "Deployment",
        Some("kube-system"),
        Some("local-path-provisioner"),
    ),
    ("Deployment", Some("kube-system"), Some("traefik")),
    ("DaemonSet", Some("kube-system"), None),
    ("Job", Some("kube-system"), Some("helm-install-traefik-crd")),
    ("Job", Some("kube-system"), Some("helm-install-traefik")),
    ("StorageClass", None, Some("local-path")),
];

pub(super) fn reference_fit(context: &controller::Context<'_>) -> Result<()> {
    let members = context
        .selected
        .members
        .iter()
        .map(|m| {
            let mut member = context.widest_member(&m.declaration.machine)?;
            member["node_uid"] = json!("f".repeat(36));
            Ok(member)
        })
        .collect::<Result<Vec<_>>>()?;
    let owner_id = "f".repeat(32);
    let owner = json!({"owner":owner_id,"members":members,
        "cluster":{"uid":"f".repeat(36),"ca_sha256":"f".repeat(64)}});
    recipe(context, &owner, &format!("infra-operation-{owner_id}")).map(|_| ())
}

pub(super) fn replaced(mut source: String, substitutions: &[(&str, &str)]) -> Result<Vec<u8>> {
    for (before, after) in substitutions {
        require(source.matches(before).count() == 1, Failure::Integrity)?;
        source = source.replace(before, after);
    }
    require(
        !source.contains("%{") && !source.contains("%}"),
        Failure::Integrity,
    )?;
    Ok(source.into_bytes())
}

fn render_hashes(network: &Value, profile: &Value) -> Result<(String, String)> {
    let text = |field: &str| network[field].as_str().ok_or(Failure::Configuration);
    let dns = text("cluster_dns")?;
    let domain = text("cluster_domain")?;
    let list = format!("[{dns}]");
    let images = &profile["network_images"];
    let image = |name: &str, path: &str| -> Result<String> {
        let digest = images[name].as_str().ok_or(Failure::Configuration)?;
        require(
            digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit()),
            Failure::Configuration,
        )?;
        Ok(format!("docker.io/{path}@sha256:{digest}"))
    };
    let core_image = image("coredns", "rancher/mirrored-coredns-coredns")?;
    let provisioner = image("provisioner", "rancher/local-path-provisioner")?;
    let helper = image("helper", "rancher/mirrored-library-busybox")?;
    let coredns = replaced(
        std::str::from_utf8(COREDNS_TEMPLATE)
            .map_err(|_| Failure::Integrity)?
            .into(),
        &[
            (
                "data:\n  Corefile: |",
                "data:\n  NodeHosts: \"\"\n  Corefile: |",
            ),
            ("%{CLUSTER_DOMAIN}%", domain),
            ("%{CLUSTER_DNS}%", dns),
            ("%{CLUSTER_DNS_LIST}%", &list),
            ("%{CLUSTER_DNS_IPFAMILYPOLICY}%", "SingleStack"),
            (
                "%{SYSTEM_DEFAULT_REGISTRY}%rancher/mirrored-coredns-coredns:1.14.6",
                &core_image,
            ),
        ],
    )?;
    let local = replaced(
        std::str::from_utf8(LOCAL_STORAGE_TEMPLATE)
            .map_err(|_| Failure::Integrity)?
            .into(),
        &[
            (
                "%{SYSTEM_DEFAULT_REGISTRY}%rancher/local-path-provisioner:v0.0.37",
                &provisioner,
            ),
            (
                "%{SYSTEM_DEFAULT_REGISTRY}%rancher/mirrored-library-busybox:1.37.0",
                &helper,
            ),
            (
                "%{DEFAULT_LOCAL_STORAGE_PATH}%",
                "/var/lib/rancher/k3s/storage",
            ),
        ],
    )?;
    Ok((protocol::digest(&coredns), protocol::digest(&local)))
}

fn recipe(context: &controller::Context<'_>, owner: &Value, operation: &str) -> Result<Value> {
    let selected = context.selected.declaration;
    let profile: Value = serde_json::from_slice(PROFILE).map_err(|_| Failure::Configuration)?;
    let cidr = |value: broil_core::k3s::Ipv4Cidr| format!("{}/{}", value.network, value.prefix);
    let network = json!({"pod_cidr":cidr(selected.network.pod_cidr),
        "service_cidr":cidr(selected.network.service_cidr),
        "cluster_dns":selected.network.cluster_dns.to_string(),
        "cluster_domain":context.selected.cluster_domain,"flannel":"vxlan"});
    let (coredns, local) = render_hashes(&network, &profile)?;
    let members = &owner["members"];
    let recipe = json!({"scope":context.scope,"owner":owner["owner"],"operation":operation,
        "cluster":owner["cluster"],"members":members,"first_server":members[0],
        "version":selected.version,"network":network,
        "profile_sha256":context.fingerprints["profile_sha256"],
        "coredns_template_sha256":profile["network_templates"]["coredns"],
        "local_storage_template_sha256":profile["network_templates"]["local_storage"],
        "coredns_render_sha256":coredns,"local_storage_render_sha256":local});
    schema::validate(&canonical(&recipe)?, "NetworkRecipe", 32_768)?;
    Ok(recipe)
}

pub(super) fn check_agent_view(
    context: &controller::Context<'_>,
    members: &[Value],
    cluster: &Value,
    view: &Value,
) -> std::result::Result<(), Refusal> {
    let plain = |f: Failure| (f, None);
    require(
        view["cluster"] == *cluster
            && &view["observer"] == members.first().ok_or(plain(Failure::Integrity))?
            && view["foreign"].as_array().is_some_and(Vec::is_empty)
            && view["members"]
                .as_array()
                .is_some_and(|items| items.len() == members.len()),
        Failure::Ownership,
    )
    .map_err(plain)?;
    for (index, expected) in members.iter().enumerate() {
        let item = &view["members"][index];
        require(
            item["member"] == *expected
                && item["present"] == true
                && item["uid"] == expected["node_uid"]
                && item["ready"] == true
                && item["roles"] == json!([expected["role"]]),
            Failure::Readiness,
        )
        .map_err(plain)?;
        let (labels, taints) = declared(context, expected).map_err(plain)?;
        require(item["labels"] == labels, Failure::Ownership).map_err(plain)?;
        match taint_difference(&item["taints"], &taints) {
            TaintDifference::None => {}
            TaintDifference::Condition => return Err(plain(Failure::Readiness)),
            TaintDifference::Other => return Err(plain(Failure::Ownership)),
        }
    }
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum TaintDifference {
    None,
    Condition,
    Other,
}

fn condition_taint(taint: &Value) -> bool {
    taint.as_str().is_some_and(|t| {
        t.starts_with("node.kubernetes.io/")
            || t.starts_with("node.cloudprovider.kubernetes.io/uninitialized=")
    })
}

pub(super) fn taint_difference(observed: &Value, declared: &Value) -> TaintDifference {
    if observed == declared {
        return TaintDifference::None;
    }
    let without = |v: &Value| -> Option<Vec<Value>> {
        Some(
            v.as_array()?
                .iter()
                .filter(|t| !condition_taint(t))
                .cloned()
                .collect(),
        )
    };
    match (without(observed), without(declared)) {
        (Some(o), Some(d)) if o == d => TaintDifference::Condition,
        _ => TaintDifference::Other,
    }
}

pub(super) fn declared(
    context: &controller::Context<'_>,
    member: &Value,
) -> Result<(Value, Value)> {
    let declared = context
        .selected
        .members
        .iter()
        .find(|m| m.declaration.machine == member["machine"])
        .ok_or(Failure::Configuration)?
        .declaration;
    let mut labels: Vec<_> = declared
        .labels
        .iter()
        .map(|(key, value)| json!(format!("{key}={value}")))
        .collect();
    labels.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    let mut taints = Vec::new();
    for taint in &declared.taints {
        let effect = match taint.effect {
            broil_core::k3s::TaintEffect::NoSchedule => "NoSchedule",
            broil_core::k3s::TaintEffect::PreferNoSchedule => "PreferNoSchedule",
            broil_core::k3s::TaintEffect::NoExecute => "NoExecute",
        };
        taints.push(json!(format!("{}={}:{effect}", taint.key, taint.value)));
    }
    taints.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
    Ok((json!(labels), json!(taints)))
}

const HOST_FACTS: [&str; 9] = [
    "configuration",
    "interface",
    "routes",
    "ports",
    "flannel",
    "proxy",
    "policy",
    "capacity",
    "service",
];

pub(super) fn settling(hosts: &Value) -> bool {
    let pending: Vec<_> = HOST_FACTS
        .into_iter()
        .filter(|key| hosts[*key]["state"] != "ready")
        .collect();
    pending
        .iter()
        .all(|key| matches!(*key, "flannel" | "proxy" | "policy" | "ports"))
        && pending
            .iter()
            .any(|key| matches!(*key, "flannel" | "proxy" | "policy"))
}

pub(super) fn host_refusal(hosts: &[Value]) -> Option<Option<&'static str>> {
    let mut refusing = hosts
        .iter()
        .filter(|hosts| !HOST_FACTS.iter().all(|key| hosts[*key]["state"] == "ready"))
        .peekable();
    refusing
        .peek()
        .is_some()
        .then(|| refusing.all(settling).then_some("settling"))
}


use super::controller::Context;
use super::join::{
    admit_views, config_bytes, installed_recipe, node_ip, owned_members, published_records,
};
use super::session::{Opening, Recorder};
use crate::k3s::host::{
    SshHost,
    procedures::{membership as host_membership, readiness},
    status::HostFailure,
};
use broil_core::k3s::Role;

type Refusal = (Failure, Option<&'static str>);

async fn unrecorded<T>(
    context: &Context<'_>,
    machine: &Value,
    run: impl AsyncFnOnce(&mut SshHost) -> std::result::Result<T, HostFailure>,
) -> std::result::Result<T, Refusal> {
    context.check().map_err(|f| (f, None))?;
    let machine = machine.as_str().ok_or((Failure::Integrity, None))?;
    let mut host = context
        .host(machine, context.procedure_deadline())
        .map_err(|f| (f, None))?;
    run(&mut host)
        .await
        .map_err(|f| super::session::host_failure(&f))
}

fn fact_word(fact: readiness::Fact) -> &'static str {
    use readiness::Fact;
    match fact {
        Fact::Configuration => "configuration",
        Fact::Interface => "interface",
        Fact::Routes => "routes",
        Fact::Ports => "ports",
        Fact::Flannel => "flannel",
        Fact::Proxy => "proxy",
        Fact::Policy => "policy",
        Fact::Capacity => "capacity",
        Fact::Service => "service",
    }
}

fn hosts_value(member: &Value, facts: &readiness::HostFacts) -> Value {
    let mut hosts = json!({"member":member});
    for (fact, state) in &facts.facts {
        let (state, reason) = match state {
            readiness::State::Ready => ("ready", "observed"),
            readiness::State::NotReady => ("not-ready", "missing"),
            readiness::State::Unobserved => ("unobserved", "inaccessible"),
        };
        hosts[fact_word(*fact)] = json!({"state":state,"reason":reason});
    }
    hosts
}

fn stopped_member(hosts: &[Value]) -> Option<String> {
    hosts
        .iter()
        .find(|h| h["service"]["state"] == "not-ready")
        .and_then(|h| h["member"]["member"].as_str().map(str::to_owned))
}

fn hosts_refusal(hosts: &[Value]) -> Option<Refusal> {
    if stopped_member(hosts).is_some() {
        return Some((Failure::Readiness, Some("service")));
    }
    if hosts.iter().any(|h| h["configuration"]["state"] != "ready") {
        return Some((Failure::Configuration, None));
    }
    host_refusal(hosts).map(|detail| (Failure::Readiness, detail))
}

fn expected_hosts(
    context: &Context<'_>,
    history: &[Snapshot],
    members: &[Value],
) -> Result<Vec<readiness::Expected>> {
    let t = context.selected.declaration;
    let cidr = |c: broil_core::k3s::Ipv4Cidr| format!("{}/{}", c.network, c.prefix);
    members
        .iter()
        .map(|member| {
            let declared = t
                .members
                .iter()
                .find(|m| m.machine == member["machine"])
                .ok_or(Failure::Configuration)?;
            Ok(readiness::Expected {
                member: member["member"]
                    .as_str()
                    .ok_or(Failure::Integrity)?
                    .to_owned(),
                role: if member["role"] == "server" {
                    Role::Server
                } else {
                    Role::Agent
                },
                config: config_bytes(&installed_recipe(history, member)?.0)?,
                interface: declared.interface.clone(),
                node_ip: node_ip(context, member)?,
                pod_cidr: cidr(t.network.pod_cidr),
                service_cidr: cidr(t.network.service_cidr),
                capacity_path: "/var/lib/rancher/k3s/storage".into(),
                min_free_bytes: 134_217_728,
            })
        })
        .collect()
}

async fn source_read(
    context: &Context<'_>,
    owner: &Value,
    history: &[Snapshot],
    members: &[Value],
) -> std::result::Result<(), Refusal> {
    let plain = |f: Failure| (f, None);
    let first = &members[0];
    let records = published_records(context, owner, history, first).map_err(plain)?;
    let version = context.selected.declaration.version.clone();
    let settle = tokio::time::Instant::now() + SOURCE_SETTLE;
    loop {
        let view = unrecorded(context, &first["machine"], async |host| {
            host_membership::observe_agent_membership(host, &records, first, members, &version)
                .await
        })
        .await?;
        match check_agent_view(context, members, &owner["cluster"], &view) {
            Err(_)
                if condition_only(context, members, &view)
                    && tokio::time::Instant::now() + SOURCE_POLL < settle =>
            {
                tokio::time::sleep(SOURCE_POLL).await;
            }
            result => {
                result?;
                break;
            }
        }
    }
    let servers: Vec<Value> = members
        .iter()
        .filter(|m| m["role"] == "server")
        .cloned()
        .collect();
    let server_ips: Vec<String> = servers
        .iter()
        .map(|m| node_ip(context, m))
        .collect::<Result<_>>()
        .map_err(plain)?;
    let mut views = Vec::new();
    for member in &servers {
        let records = published_records(context, owner, history, member).map_err(plain)?;
        let input = host_membership::MembershipInput {
            observer: member["machine"].clone(),
            node: member["member"].as_str().unwrap_or("").to_owned(),
            node_ip: node_ip(context, member).map_err(plain)?,
            server_ips: server_ips.clone(),
            version: version.clone(),
            cluster: owner["cluster"].clone(),
        };
        let view = unrecorded(context, &member["machine"], async |host| {
            host_membership::observe_membership(
                host,
                &records,
                host_membership::Access::Managed,
                &input,
            )
            .await
        })
        .await?;
        views.push(view.ok_or((Failure::Readiness, None))?);
    }
    let peers: Vec<String> = server_ips
        .iter()
        .map(|ip| format!("https://{ip}:2380"))
        .collect();
    admit_views(&views, &peers).map_err(plain)
}

const SOURCE_POLL: std::time::Duration = std::time::Duration::from_secs(2);
const SOURCE_SETTLE: std::time::Duration = std::time::Duration::from_secs(30);

fn condition_only(context: &controller::Context<'_>, members: &[Value], view: &Value) -> bool {
    members.iter().enumerate().all(|(index, expected)| {
        let item = &view["members"][index];
        let Ok((labels, taints)) = declared(context, expected) else {
            return false;
        };
        item["member"] == *expected
            && item["present"] == true
            && item["uid"] == expected["node_uid"]
            && item["labels"] == labels
            && taint_difference(&item["taints"], &taints) != TaintDifference::Other
    })
}

struct Admitted {
    owner: Value,
    history: Vec<Snapshot>,
    members: Vec<Value>,
    expected: Vec<readiness::Expected>,
}

async fn admit(context: &Context<'_>, local: &mut Local) -> std::result::Result<Admitted, Refusal> {
    let plain = |f: Failure| (f, None);
    let (history, _) = local
        .work(|store| store.agent_context())
        .await
        .map_err(plain)?;
    let owner = Recorder::owner(local)
        .await
        .map_err(plain)?
        .ok_or((Failure::Readiness, None))?;
    let members = owned_members(context, &owner).map_err(plain)?;
    require(
        members.iter().all(|m| m["node_uid"].is_string()),
        Failure::Ownership,
    )
    .map_err(plain)?;
    let expected = expected_hosts(context, &history, &members).map_err(plain)?;
    let source = source_read(context, &owner, &history, &members).await;
    let mut hosts = Vec::new();
    for (member, expected) in members.iter().zip(&expected) {
        let records = published_records(context, &owner, &history, member).map_err(plain)?;
        let inspected = unrecorded(context, &member["machine"], async |host| {
            readiness::network_inspect_host(host, &records, expected).await
        })
        .await;
        match inspected {
            Ok(facts) => hosts.push(hosts_value(member, &facts)),
            Err(refusal) => return Err(source.err().unwrap_or(refusal)),
        }
    }
    if let Some(member) = stopped_member(&hosts) {
        local.failure_subject = Some(member);
        return Err((Failure::Readiness, Some("service")));
    }
    source?;
    if let Some(refusal) = hosts_refusal(&hosts) {
        return Err(refusal);
    }
    Ok(Admitted {
        owner,
        history,
        members,
        expected,
    })
}

pub(super) async fn reconcile(
    project: &LoadedProject,
    policy: super::super::Policy,
    target: &str,
) -> super::ExecutionResult<Snapshot> {
    let context = Context::new(project, policy, target)?;
    let mut local = Local::open(&context)?;
    let admitted = match admit(&context, &mut local).await {
        Ok(admitted) => admitted,
        Err((failure, detail)) => {
            local.failure_detail = detail;
            let mut refused = local.failure(failure, &context.clock).await;
            refused.snapshot = None;
            return Err(refused);
        }
    };
    let result = async {
        let Admitted {
            owner,
            history,
            members,
            expected,
        } = &admitted;
        let opening = Opening {
            action: "reconcile-network",
            members: json!(members),
            cluster: owner["cluster"].clone(),
            resources: json!([]),
            rerun: format!("k3s create {target}"),
        };
        let mut op = Recorder::begin(&context, &mut local, owner, opening).await?;
        let run = async {
            let mut recipe_owner = owner.clone();
            recipe_owner["members"] = json!(members);
            let network_recipe = recipe(&context, &recipe_owner, op.operation())?;
            op.event(json!({"type":"network-recipe","recipe":network_recipe}))
                .await?;
            let mut hosts = Vec::new();
            for (member, expected) in members.iter().zip(expected) {
                let records = published_records(&context, owner, history, member)?;
                let (step, facts) = op
                    .procedure(&context, member, "network-inspect-host", async |host| {
                        readiness::network_inspect_host(host, &records, expected).await
                    })
                    .await?;
                let value = hosts_value(member, &facts);
                op.observe(
                    &step,
                    member,
                    json!({"type":"network-observation","member":member,
                    "hosts":value,"objects":null,"services":"unobserved","storage":"unobserved"}),
                )
                .await?;
                hosts.push(value);
            }
            if let Some((failure, detail)) = hosts_refusal(&hosts) {
                op.local.failure_detail = detail;
                op.local.failure_subject = stopped_member(&hosts);
                return Err(failure);
            }
            if let Err((failure, detail)) = source_read(&context, owner, history, members).await {
                op.local.failure_detail = detail;
                return Err(failure);
            }
            let first = &members[0];
            let records = published_records(&context, owner, history, first)?;
            let (step, rows) = op
                .procedure(&context, first, "network-inspect-objects", async |host| {
                    readiness::network_inspect_objects(host, &records).await
                })
                .await?;
            let event = readiness::addon_observation(rows).event();
            op.observe(&step, first, event).await?;
            let recorded = op
                .local
                .snapshot()?
                .observations
                .last()
                .ok_or(Failure::Integrity)?;
            readiness::AddonObservation::from_event(&recorded["event"])
                .map_err(|_| Failure::Integrity)?;
            Ok(())
        }
        .await;
        op.end(&run).await?;
        run?;
        Ok(local.snapshot()?.clone())
    }
    .await;
    local.complete(result, &context.clock).await
}

