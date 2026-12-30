// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::access::kubectl;
use super::records::host_io::{Compare, Run, failed, integrity, no_codes, owner_file};
use super::{Records, parts, records::PART_SUFFIX};
use crate::k3s::host::{
    Host, LockMode,
    paths::Paths,
    primitive,
    status::{FailureClass, HostFailure},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use broil_core::k3s::Role;
use serde_json::{Map, Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
pub enum Fact {
    Configuration,
    Interface,
    Routes,
    Ports,
    Flannel,
    Proxy,
    Policy,
    Capacity,
    Service,
}

pub const FACTS: [Fact; 9] = [
    Fact::Configuration,
    Fact::Interface,
    Fact::Routes,
    Fact::Ports,
    Fact::Flannel,
    Fact::Proxy,
    Fact::Policy,
    Fact::Capacity,
    Fact::Service,
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Ready,
    NotReady,
    Unobserved,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFacts {
    pub member: String,
    pub facts: Vec<(Fact, State)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Expected {
    pub member: String,
    pub role: Role,
    pub config: Vec<u8>,
    pub interface: String,
    pub node_ip: String,
    pub pod_cidr: String,
    pub service_cidr: String,
    pub capacity_path: String,
    pub min_free_bytes: u64,
}

const CONFIG: &str = "/etc/rancher/k3s/config.yaml";
const CONFIG_BOUND: usize = 65536;

fn part(text: String) -> Command {
    Command::plain(format!("{text}{PART_SUFFIX}"))
}

fn fact_name(fact: Fact) -> &'static str {
    match fact {
        Fact::Configuration => "fact-configuration",
        Fact::Interface => "fact-interface",
        Fact::Routes => "fact-routes",
        Fact::Ports => "fact-ports",
        Fact::Flannel => "fact-flannel",
        Fact::Proxy => "fact-proxy",
        Fact::Policy => "fact-policy",
        Fact::Capacity => "fact-capacity",
        Fact::Service => "fact-service",
    }
}

fn fact_bound(fact: Fact) -> usize {
    match fact {
        Fact::Configuration => CONFIG_BOUND + 1,
        Fact::Interface | Fact::Flannel => 16384,
        Fact::Routes | Fact::Ports => 32768,
        Fact::Proxy | Fact::Policy => 57344,
        Fact::Capacity | Fact::Service => 256,
    }
}

fn unit(role: Role) -> &'static str {
    super::server::unit_name(role)
}

pub fn fact_step(paths: &Paths, fact: Fact, expected: &Expected) -> Result<Step, QuoteError> {
    if fact == Fact::Configuration {
        return Ok(primitive::read_bounded(paths, CONFIG, CONFIG_BOUND));
    }
    let ip = paths.tool(Tool::Ip);
    let save = paths.tool(Tool::IptablesSave);
    let commands = match fact {
        Fact::Configuration => Vec::new(),
        Fact::Interface => vec![part(format!(
            "{ip} -j address show dev {}",
            quote(&expected.interface)?
        ))],
        Fact::Routes => vec![
            part(format!("{ip} -j route show")),
            part(format!("{ip} -j -6 route show")),
        ],
        Fact::Ports => vec![part(format!("{} -Hlntup", paths.tool(Tool::Ss)))],
        Fact::Flannel => vec![part(format!("{ip} -j -d link show flannel.1"))],
        Fact::Proxy => vec![
            part(format!("{save} -t nat")),
            part(format!("{} list tables", paths.tool(Tool::Nft))),
        ],
        Fact::Policy => vec![part(format!("{save} -t filter"))],
        Fact::Capacity => vec![part(format!(
            "{} -f -c '%a|%S' -- {}",
            paths.tool(Tool::Stat),
            quote(&paths.at(&expected.capacity_path))?
        ))],
        Fact::Service => vec![part(format!(
            "{} is-active {}",
            paths.tool(Tool::Systemctl),
            unit(expected.role)
        ))],
    };
    Ok(Step {
        name: fact_name(fact),
        commands,
        stdout_bound: fact_bound(fact),
    })
}

fn state(flag: bool) -> State {
    if flag { State::Ready } else { State::NotReady }
}

fn json_array(stdout: &[u8]) -> Result<Vec<Value>, HostFailure> {
    match serde_json::from_slice::<Value>(stdout) {
        Ok(Value::Array(items)) => Ok(items),
        _ => Err(integrity()),
    }
}

fn network(text: &str) -> Option<(u32, u32)> {
    let (address, prefix) = match text.split_once('/') {
        Some((a, p)) => (a, p.parse::<u32>().ok()?),
        None => (text, 32),
    };
    if prefix > 32 {
        return None;
    }
    let address: std::net::Ipv4Addr = address.parse().ok()?;
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    Some((u32::from(address) & mask, prefix))
}

fn mask(prefix: u32) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn overlaps(a: (u32, u32), b: (u32, u32)) -> bool {
    let shorter = a.1.min(b.1);
    a.0 & mask(shorter) == b.0 & mask(shorter)
}

fn inside(inner: (u32, u32), outer: (u32, u32)) -> bool {
    inner.1 >= outer.1 && inner.0 & mask(outer.1) == outer.0
}

fn listener(line: &str) -> Option<(String, u16, String)> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    if fields.len() < 5 {
        return None;
    }
    let protocol = fields[0].to_owned();
    let port = fields[4].rsplit(':').next()?.parse::<u16>().ok()?;
    let holder = line
        .split_once("users:((\"")
        .and_then(|(_, rest)| rest.split_once('"'))
        .map(|(name, _)| name.to_owned())
        .unwrap_or_default();
    Some((protocol, port, holder))
}

fn configuration(expected: &Expected, stdout: &[u8]) -> Result<State, HostFailure> {
    if stdout.len() > CONFIG_BOUND {
        return Err(failed(FailureClass::Bound));
    }
    if expected.role == Role::Server {
        if let Ok(config) = serde_json::from_slice::<Value>(stdout) {
            if config["disable"] != json!(["metrics-server"]) {
                return Err(failed(FailureClass::Configuration));
            }
        }
    }
    Ok(state(stdout == expected.config.as_slice()))
}

pub fn derive(fact: Fact, expected: &Expected, stdout: &[u8]) -> Result<State, HostFailure> {
    if fact == Fact::Configuration {
        return configuration(expected, stdout);
    }
    let count = match fact {
        Fact::Routes | Fact::Proxy => 2,
        _ => 1,
    };
    let split = parts(stdout, count)?;
    let first = &split[0];
    Ok(match fact {
        Fact::Configuration => State::Unobserved,
        Fact::Interface => {
            if first.status != 0 {
                return Ok(State::NotReady);
            }
            let links = json_array(&first.stdout)?;
            state(links.iter().any(|link| {
                let flags = link["flags"].as_array();
                link["ifname"] == expected.interface.as_str()
                    && flags.is_some_and(|f| f.iter().any(|flag| flag == "UP"))
                    && matches!(link["operstate"].as_str(), Some("UP" | "UNKNOWN"))
                    && link["addr_info"].as_array().is_some_and(|addresses| {
                        addresses.iter().any(|a| {
                            a["family"] == "inet" && a["local"] == expected.node_ip.as_str()
                        })
                    })
            }))
        }
        Fact::Routes => {
            if split.iter().any(|p| p.status != 0) {
                return Ok(State::NotReady);
            }
            let v4 = json_array(&split[0].stdout)?;
            json_array(&split[1].stdout)?;
            let (Some(pods), Some(services), Some(node)) = (
                network(&expected.pod_cidr),
                network(&expected.service_cidr),
                network(&expected.node_ip),
            ) else {
                return Err(failed(FailureClass::Configuration));
            };
            let mut api_route = false;
            let mut conflict = false;
            for route in &v4 {
                let Some(dst) = route["dst"].as_str() else {
                    return Err(integrity());
                };
                if dst == "default" {
                    api_route = true;
                    continue;
                }
                let Some(net) = network(dst) else {
                    continue;
                };
                api_route |= inside(node, net);
                let flannel = matches!(route["dev"].as_str(), Some("cni0" | "flannel.1"));
                if overlaps(net, services)
                    || (overlaps(net, pods) && !(flannel && inside(net, pods)))
                {
                    conflict = true;
                }
            }
            state(api_route && !conflict)
        }
        Fact::Ports => {
            if first.status != 0 {
                return Ok(State::NotReady);
            }
            let text = std::str::from_utf8(&first.stdout).map_err(|_| integrity())?;
            let listeners: Vec<(String, u16, String)> = text.lines().filter_map(listener).collect();
            let mut required: Vec<(&str, u16)> =
                vec![("tcp", 10250), ("tcp", 10256), ("udp", 8472)];
            if expected.role == Role::Server {
                required.push(("tcp", 6443));
            }
            state(required.iter().all(|(protocol, port)| {
                let held: Vec<&(String, u16, String)> = listeners
                    .iter()
                    .filter(|(p, n, _)| p == protocol && n == port)
                    .collect();
                !held.is_empty()
                    && (*protocol == "udp"
                        || held.iter().all(|(_, _, holder)| holder.starts_with("k3s")))
            }))
        }
        Fact::Flannel => {
            if first.status != 0 {
                return Ok(State::NotReady);
            }
            let links = json_array(&first.stdout)?;
            state(links.iter().any(|link| {
                let info = &link["linkinfo"];
                link["ifname"] == "flannel.1"
                    && info["info_kind"] == "vxlan"
                    && (info["info_data"]["port"].is_null() || info["info_data"]["port"] == 8472)
            }))
        }
        Fact::Proxy => {
            let nat = split[0].status == 0
                && String::from_utf8_lossy(&split[0].stdout).contains(":KUBE-SERVICES");
            let nft = split[1].status == 0
                && String::from_utf8_lossy(&split[1].stdout)
                    .lines()
                    .any(|l| l.trim() == "table ip kube-proxy");
            state(nat || nft)
        }
        Fact::Policy => state(
            first.status == 0 && String::from_utf8_lossy(&first.stdout).contains(":KUBE-ROUTER-"),
        ),
        Fact::Capacity => {
            if first.status != 0 {
                return Ok(State::NotReady);
            }
            let fields =
                super::listing::statfs_fields(&first.stdout, '|', 2).ok_or_else(integrity)?;
            state(fields[0].saturating_mul(fields[1]) >= expected.min_free_bytes)
        }
        Fact::Service => match first.status {
            0 => State::Ready,
            3 | 4 => State::NotReady,
            _ => return Err(integrity()),
        },
    })
}

async fn existing<H: Host>(run: &mut Run<'_, H>, path: &str) -> Result<String, HostFailure> {
    let mut current = path.to_owned();
    loop {
        if run.stat(&current).await?.is_some() {
            return Ok(current);
        }
        if current == "/" {
            return Err(integrity());
        }
        current = super::records::host_io::parent(&current).to_owned();
    }
}

pub async fn network_inspect_host<H: Host>(
    host: &mut H,
    records: &Records,
    expected: &Expected,
) -> Result<HostFacts, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        run.check_records(records, Compare::Exact).await?;
        let mut expected = expected.clone();
        expected.capacity_path = existing(&mut run, &expected.capacity_path).await?;
        let mut facts = Vec::with_capacity(FACTS.len());
        for fact in FACTS {
            let stdout = if fact == Fact::Configuration {
                match run.stat(CONFIG).await? {
                    None => Vec::new(),
                    Some(stat) => {
                        if stat.size > CONFIG_BOUND as u64 {
                            return Err(failed(FailureClass::Bound));
                        }
                        let size = usize::try_from(stat.size).map_err(|_| integrity())?;
                        run.read(CONFIG, size).await?.to_vec()
                    }
                }
            } else {
                let step = fact_step(run.paths(), fact, &expected)
                    .map_err(|_| failed(FailureClass::Configuration))?;
                run.step(&step, &[], no_codes).await?.stdout.to_vec()
            };
            facts.push((fact, derive(fact, &expected, &stdout)?));
        }
        Ok(HostFacts {
            member: expected.member.clone(),
            facts,
        })
    }
    .await;
    run.finish(result).await
}

pub fn settling(members: &[HostFacts]) -> bool {
    let mut any = false;
    for member in members {
        let unready: Vec<Fact> = member
            .facts
            .iter()
            .filter(|(_, s)| *s != State::Ready)
            .map(|(f, _)| *f)
            .collect();
        if unready.is_empty() {
            continue;
        }
        any = true;
        let within = unready
            .iter()
            .all(|f| matches!(f, Fact::Flannel | Fact::Proxy | Fact::Policy | Fact::Ports));
        let component = unready
            .iter()
            .any(|f| matches!(f, Fact::Flannel | Fact::Proxy | Fact::Policy));
        if !(within && component) {
            return false;
        }
    }
    any
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Service,
    Deployment,
    DaemonSet,
    Job,
    StorageClass,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Service => "service",
            Kind::Deployment => "deployment",
            Kind::DaemonSet => "daemonset",
            Kind::Job => "job",
            Kind::StorageClass => "storageclass",
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Service => "Service",
            Kind::Deployment => "Deployment",
            Kind::DaemonSet => "DaemonSet",
            Kind::Job => "Job",
            Kind::StorageClass => "StorageClass",
        }
    }

    fn from_name(name: &str) -> Option<Kind> {
        Some(match name {
            "Service" => Kind::Service,
            "Deployment" => Kind::Deployment,
            "DaemonSet" => Kind::DaemonSet,
            "Job" => Kind::Job,
            "StorageClass" => Kind::StorageClass,
            _ => return None,
        })
    }

    fn namespaced(self) -> bool {
        self != Kind::StorageClass
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RowState {
    Ready,
    NotReady,
    Absent,
}

impl RowState {
    fn word(self) -> &'static str {
        match self {
            RowState::Ready => "ready",
            RowState::NotReady => "not-ready",
            RowState::Absent => "absent",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub kind: Kind,
    pub namespace: Option<String>,
    pub name: Option<String>,
    pub state: RowState,
}

pub const OBJECT_BOUND: usize = 16384;

const NAMESPACE: &str = "kube-system";

pub fn object_step(paths: &Paths, owner: &str, kind: Kind, name: &str) -> Result<Step, QuoteError> {
    let namespace = if kind.namespaced() {
        format!(" -n {NAMESPACE}")
    } else {
        String::new()
    };
    Ok(Step {
        name: "object",
        commands: vec![Command::checked(
            format!(
                "{} get {} {} --ignore-not-found -o json{namespace} < {}",
                kubectl(paths),
                kind.word(),
                quote(name)?,
                q(&paths.at(&owner_file(owner, "admin.yaml")))
            ),
            50,
            Mark::None,
        )],
        stdout_bound: OBJECT_BOUND,
    })
}

fn object_codes(_code: u8) -> Option<HostFailure> {
    Some(failed(FailureClass::Readiness))
}

fn readiness() -> HostFailure {
    failed(FailureClass::Readiness)
}

fn object(kind: Kind, name: &str, stdout: &[u8]) -> Result<Value, HostFailure> {
    let value: Value = serde_json::from_slice(stdout).map_err(|_| readiness())?;
    let metadata = &value["metadata"];
    let namespace_ok = if kind.namespaced() {
        metadata["namespace"] == NAMESPACE
    } else {
        metadata["namespace"].is_null()
    };
    if value["kind"] != kind.name() || metadata["name"] != name || !namespace_ok {
        return Err(readiness());
    }
    Ok(value)
}

fn count(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

fn condition(value: &Value, kind: &str) -> bool {
    value["status"]["conditions"]
        .as_array()
        .is_some_and(|list| {
            list.iter()
                .any(|c| c["type"] == kind && c["status"] == "True")
        })
}

pub fn row(kind: Kind, name: &str, stdout: &[u8]) -> Result<Row, HostFailure> {
    let row = |state| Row {
        kind,
        namespace: kind.namespaced().then(|| NAMESPACE.to_owned()),
        name: Some(name.to_owned()),
        state,
    };
    if stdout.is_empty() {
        return Ok(row(RowState::Absent));
    }
    let value = object(kind, name, stdout)?;
    let generation = &value["metadata"]["generation"];
    let status = &value["status"];
    let ready = match kind {
        Kind::Service => true,
        Kind::Deployment => {
            let replicas = count(&value["spec"]["replicas"]);
            generation.is_u64()
                && status["observedGeneration"] == *generation
                && replicas >= 1
                && count(&status["availableReplicas"]) == replicas
        }
        Kind::DaemonSet => {
            let desired = count(&status["desiredNumberScheduled"]);
            generation.is_u64()
                && status["observedGeneration"] == *generation
                && desired >= 1
                && count(&status["numberReady"]) == desired
                && count(&status["numberAvailable"]) == desired
        }
        Kind::Job => condition(&value, "Complete"),
        Kind::StorageClass => {
            value["metadata"]["annotations"]["storageclass.kubernetes.io/is-default-class"]
                == "true"
        }
    };
    Ok(row(if ready {
        RowState::Ready
    } else {
        RowState::NotReady
    }))
}

pub fn daemonset_name(service: &[u8]) -> Result<Option<String>, HostFailure> {
    if service.is_empty() {
        return Ok(None);
    }
    let value = object(Kind::Service, "traefik", service)?;
    match value["metadata"]["uid"].as_str() {
        Some(uid) if uid.len() >= 8 && uid.is_ascii() => {
            Ok(Some(format!("svclb-traefik-{}", &uid[..8])))
        }
        _ => Err(readiness()),
    }
}

const FIXED: [(Kind, &str); 6] = [
    (Kind::Deployment, "coredns"),
    (Kind::Deployment, "local-path-provisioner"),
    (Kind::Deployment, "traefik"),
    (Kind::Job, "helm-install-traefik-crd"),
    (Kind::Job, "helm-install-traefik"),
    (Kind::StorageClass, "local-path"),
];

pub fn addon_rows(service: &[u8], reads: &[&[u8]]) -> Result<Vec<Row>, HostFailure> {
    let daemonset = daemonset_name(service)?;
    let expected = if daemonset.is_some() { 7 } else { 6 };
    if reads.len() != expected {
        return Err(integrity());
    }
    let mut rows = Vec::with_capacity(7);
    let mut next = reads.iter();
    for (i, (kind, name)) in FIXED.iter().enumerate() {
        if i == 3 {
            rows.push(match &daemonset {
                Some(name) => row(Kind::DaemonSet, name, next.next().ok_or_else(integrity)?)?,
                None => Row {
                    kind: Kind::DaemonSet,
                    namespace: Some(NAMESPACE.to_owned()),
                    name: None,
                    state: RowState::Absent,
                },
            });
        }
        rows.push(row(*kind, name, next.next().ok_or_else(integrity)?)?);
    }
    Ok(rows)
}

fn rows_ready(rows: &[Row], indices: &[usize]) -> State {
    state(rows.len() == 7 && indices.iter().all(|i| rows[*i].state == RowState::Ready))
}

pub fn services(rows: &[Row]) -> State {
    rows_ready(rows, &[0, 2, 3, 4, 5])
}

pub fn storage(rows: &[Row]) -> State {
    rows_ready(rows, &[1, 6])
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddonObservation {
    pub addons: Vec<Row>,
    pub services: State,
    pub storage: State,
}

pub fn addon_observation(rows: Vec<Row>) -> AddonObservation {
    AddonObservation {
        services: services(&rows),
        storage: storage(&rows),
        addons: rows,
    }
}

fn state_word(state: State) -> &'static str {
    match state {
        State::Ready => "ready",
        State::NotReady => "not-ready",
        State::Unobserved => "unobserved",
    }
}

fn exact_keys(value: &Value, keys: &[&str]) -> Result<Map<String, Value>, HostFailure> {
    let object = value.as_object().ok_or_else(integrity)?;
    if object.len() != keys.len() || !keys.iter().all(|k| object.contains_key(*k)) {
        return Err(integrity());
    }
    Ok(object.clone())
}

fn optional_string(value: &Value) -> Result<Option<String>, HostFailure> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) => Ok(Some(text.clone())),
        _ => Err(integrity()),
    }
}

impl AddonObservation {
    pub fn event(&self) -> Value {
        let addons: Vec<Value> = self
            .addons
            .iter()
            .map(|row| {
                json!({
                    "kind": row.kind.name(),
                    "namespace": row.namespace,
                    "name": row.name,
                    "state": row.state.word(),
                })
            })
            .collect();
        json!({
            "type": "addon-observation",
            "addons": addons,
            "services": state_word(self.services),
            "storage": state_word(self.storage),
        })
    }

    pub fn from_event(event: &Value) -> Result<AddonObservation, HostFailure> {
        let object = exact_keys(event, &["type", "addons", "services", "storage"])?;
        if object["type"] != "addon-observation" {
            return Err(integrity());
        }
        let items = object["addons"].as_array().ok_or_else(integrity)?;
        if items.len() != 7 {
            return Err(integrity());
        }
        let mut rows = Vec::with_capacity(7);
        for item in items {
            let fields = exact_keys(item, &["kind", "namespace", "name", "state"])?;
            let kind = fields["kind"]
                .as_str()
                .and_then(Kind::from_name)
                .ok_or_else(integrity)?;
            let state = match fields["state"].as_str() {
                Some("ready") => RowState::Ready,
                Some("not-ready") => RowState::NotReady,
                Some("absent") => RowState::Absent,
                _ => return Err(integrity()),
            };
            rows.push(Row {
                kind,
                namespace: optional_string(&fields["namespace"])?,
                name: optional_string(&fields["name"])?,
                state,
            });
        }
        let observation = addon_observation(rows);
        if object["services"] != state_word(observation.services)
            || object["storage"] != state_word(observation.storage)
        {
            return Err(integrity());
        }
        Ok(observation)
    }
}

async fn read_object<H: Host>(
    run: &mut Run<'_, H>,
    owner: &str,
    kind: Kind,
    name: &str,
) -> Result<Vec<u8>, HostFailure> {
    let step = object_step(run.paths(), owner, kind, name)
        .map_err(|_| failed(FailureClass::Configuration))?;
    run.step(&step, &[], object_codes)
        .await
        .map(|reply| reply.stdout.to_vec())
}

pub async fn network_inspect_objects<H: Host>(
    host: &mut H,
    records: &Records,
) -> Result<Vec<Row>, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Exact).await?;
        let owner = host_records.owner.clone();
        let service = read_object(&mut run, &owner, Kind::Service, "traefik").await?;
        let daemonset = daemonset_name(&service)?;
        let mut reads: Vec<Vec<u8>> = Vec::with_capacity(7);
        for (i, (kind, name)) in FIXED.iter().enumerate() {
            if let (3, Some(name)) = (i, &daemonset) {
                reads.push(read_object(&mut run, &owner, Kind::DaemonSet, name).await?);
            }
            reads.push(read_object(&mut run, &owner, *kind, name).await?);
        }
        let slices: Vec<&[u8]> = reads.iter().map(Vec::as_slice).collect();
        addon_rows(&service, &slices)
    }
    .await;
    run.finish(result).await
}
