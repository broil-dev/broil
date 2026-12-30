// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::access::{self, Kubeconfig, ca_hash, ca_part, kubectl_part, namespace_uid, node_object};
use super::records::host_io::{
    CLAIM, Compare, HostRecords, Run, failed, integrity, no_codes, owner_file, ownership,
    record_bytes, require_dir, require_file, require_private_dir, sha256_hex,
};
use super::tokens::{AgentToken, InitialTokens, ServerJoinMaterial, TokenFile};
use super::{Effect, Part, Records, parts};
use crate::k3s::host::{
    Host, LockMode, guard,
    paths::Paths,
    primitive::{self, FileType},
    status::{FailureClass, HostFailure, restarted},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use broil_core::k3s::Role;
use serde_json::Value;
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub filename: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installation {
    pub role: Role,
    pub config: Vec<u8>,
    pub k3s_sha256: String,
    pub images: Asset,
    pub node: String,
    pub version: String,
}

pub fn unit_name(role: Role) -> &'static str {
    match role {
        Role::Server => "broil-k3s.service",
        Role::Agent => "broil-k3s-agent.service",
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Class {
    Absent,
    Activating,
    Activated,
    Started,
    Owned,
    Foreign,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Publication {
    Unpublished,
    Interrupted,
    Published,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inspection {
    pub class: Class,
    pub publication: Publication,
    pub config_sha256: Option<String>,
    pub unit_sha256: Option<String>,
    pub guard_sha256: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ready {
    Ready,
    NotReady,
    Unobserved,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Readiness {
    pub api: Ready,
    pub quorum: Ready,
    pub nodes: Ready,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub cluster_uid: String,
    pub ca_sha256: String,
    pub node_uid: String,
    pub data: [u64; 2],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub readiness: Readiness,
    pub identity: Option<Identity>,
}

const CONFIG_DIR: &str = "/etc/rancher/k3s";
const RANCHER_ETC: &str = "/etc/rancher";
const UNIT_DIR: &str = "/etc/systemd/system";
const RANCHER: &str = "/var/lib/rancher/k3s";
const IMAGES_DIR: &str = "/var/lib/rancher/k3s/agent/images";
const STOCK_UNITS: [&str; 2] = [
    "/etc/systemd/system/k3s.service",
    "/etc/systemd/system/k3s-agent.service",
];
const OBSERVE_BOUND: usize = 49152;
const START_BOUND: usize = 4096;
const POLL: Duration = Duration::from_secs(2);

fn readiness_detail(detail: &str) -> HostFailure {
    HostFailure::failed(FailureClass::Readiness, Some(detail))
}

fn readiness() -> HostFailure {
    failed(FailureClass::Readiness)
}

fn datastore(role: Role) -> &'static str {
    match role {
        Role::Server => "/var/lib/rancher/k3s/server/db",
        Role::Agent => "/var/lib/rancher/k3s/agent/containerd",
    }
}

fn other_role(role: Role) -> Role {
    match role {
        Role::Server => Role::Agent,
        Role::Agent => Role::Server,
    }
}

pub fn start_step(paths: &Paths, role: Role) -> Step {
    let systemctl = paths.tool(Tool::Systemctl);
    let unit = unit_name(role);
    Step {
        name: "start",
        commands: vec![
            Command::checked(format!("{systemctl} daemon-reload"), 10, Mark::None),
            Command::checked(format!("{systemctl} enable {unit}"), 11, Mark::Enable),
            Command::checked(format!("{systemctl} start {unit}"), 12, Mark::Start),
        ],
        stdout_bound: START_BOUND,
    }
}

pub fn start_codes(code: u8) -> Option<HostFailure> {
    match code {
        10..=12 => Some(readiness()),
        _ => Some(integrity()),
    }
}

pub fn start_poll_step(paths: &Paths, role: Role) -> Step {
    let systemctl = paths.tool(Tool::Systemctl);
    let unit = unit_name(role);
    Step {
        name: "start-poll",
        commands: vec![
            Command::checked(
                format!("{systemctl} is-active --quiet {unit}"),
                20,
                Mark::None,
            ),
            Command::checked(
                format!("{systemctl} is-enabled --quiet {unit}"),
                21,
                Mark::None,
            ),
            Command::checked(
                format!("[ -d {} ]", q(&paths.at(datastore(role)))),
                22,
                Mark::None,
            ),
        ],
        stdout_bound: START_BOUND,
    }
}

pub fn poll_codes(code: u8) -> Option<HostFailure> {
    match code {
        20 | 21 => Some(readiness()),
        22 => None,
        _ => Some(integrity()),
    }
}

pub fn observe_step(paths: &Paths, kubeconfig_len: usize, node: &str) -> Result<Step, QuoteError> {
    let node = quote(node)?;
    Ok(Step {
        name: "observe",
        commands: vec![
            kubectl_part(paths, kubeconfig_len, "get --raw '/readyz'"),
            kubectl_part(paths, kubeconfig_len, "get --raw '/readyz?verbose'"),
            kubectl_part(paths, kubeconfig_len, "get namespace kube-system -o json"),
            kubectl_part(paths, kubeconfig_len, &format!("get node {node} -o json")),
            ca_part(paths),
            Command::plain(format!(
                "{} -c '%d|%i' -- {}{}",
                paths.tool(Tool::Stat),
                q(&paths.at(RANCHER)),
                super::records::PART_SUFFIX
            )),
        ],
        stdout_bound: OBSERVE_BOUND,
    })
}

fn ready(flag: bool) -> Ready {
    if flag { Ready::Ready } else { Ready::NotReady }
}

fn data_identity(stdout: &[u8]) -> Result<[u64; 2], HostFailure> {
    let text = std::str::from_utf8(stdout).map_err(|_| integrity())?;
    let line = text.strip_suffix('\n').ok_or_else(integrity)?;
    let (device, inode) = line.split_once('|').ok_or_else(integrity)?;
    let number = |field: &str| {
        if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
            return Err(integrity());
        }
        field.parse::<u64>().map_err(|_| integrity())
    };
    Ok([number(device)?, number(inode)?])
}

pub fn parse_observation(
    parts: &[Part],
    node: &str,
    version: &str,
    ca_sha256: &str,
) -> Result<Observation, HostFailure> {
    let [api, verbose, namespace, node_part, ca, data] = parts else {
        return Err(integrity());
    };
    let api_ready = api.status == 0 && matches!(&api.stdout[..], b"ok" | b"ok\n");
    let quorum_ready = verbose.status == 0 && {
        let text = String::from_utf8_lossy(&verbose.stdout);
        text.lines().any(|l| l == "[+]etcd ok") && text.lines().any(|l| l == "[+]etcd-readiness ok")
    };
    let node_value = if node_part.status == 0 {
        Some(node_object(&node_part.stdout, node)?)
    } else {
        None
    };
    let nodes_ready = node_value.as_ref().is_some_and(|object| {
        let conditions = object["status"]["conditions"].as_array();
        let condition = conditions.is_some_and(|list| {
            list.iter()
                .any(|c| c["type"] == "Ready" && c["status"] == "True")
        });
        condition && object["status"]["nodeInfo"]["kubeletVersion"] == version
    });
    let host_ca = if ca.status == 0 {
        let hash = ca_hash(ca)?;
        if hash != ca_sha256 {
            return Err(integrity());
        }
        Some(hash)
    } else {
        None
    };
    let identity = match (&node_value, host_ca) {
        (Some(object), Some(hash)) if namespace.status == 0 && data.status == 0 => Some(Identity {
            cluster_uid: namespace_uid(&namespace.stdout)?,
            ca_sha256: hash,
            node_uid: object["metadata"]["uid"].as_str().unwrap_or("").to_owned(),
            data: data_identity(&data.stdout)?,
        }),
        _ => None,
    };
    Ok(Observation {
        readiness: Readiness {
            api: ready(api_ready),
            quorum: ready(quorum_ready),
            nodes: ready(nodes_ready),
        },
        identity,
    })
}

struct Rendered {
    config: Vec<u8>,
    unit: Vec<u8>,
    guard: Vec<u8>,
}

fn render(paths: &Paths, owner: &str, installation: &Installation) -> Rendered {
    let role = installation.role;
    let unit = guard::render_unit(paths, role, owner);
    let guard_list = format!(
        "{}  {}\n{}  {}\n{}  {}\n",
        installation.k3s_sha256,
        paths.at(guard::K3S),
        sha256_hex(&installation.config),
        paths.at(guard::CONFIG),
        sha256_hex(unit.as_bytes()),
        paths.at(guard::unit_path(role)),
    );
    Rendered {
        config: installation.config.clone(),
        unit: unit.into_bytes(),
        guard: guard_list.into_bytes(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SetFile {
    Config,
    Log,
    Guard,
    Unit,
}

const SET: [SetFile; 4] = [SetFile::Config, SetFile::Log, SetFile::Guard, SetFile::Unit];

impl SetFile {
    fn path(self, owner: &str, role: Role) -> String {
        match self {
            SetFile::Config => guard::CONFIG.to_owned(),
            SetFile::Log => owner_file(owner, "service/service.log"),
            SetFile::Guard => owner_file(owner, "service/guard.sha256"),
            SetFile::Unit => guard::unit_path(role).to_owned(),
        }
    }

    fn mode(self) -> u32 {
        match self {
            SetFile::Unit => 0o644,
            _ => 0o600,
        }
    }

    fn bytes(self, rendered: &Rendered) -> Option<&[u8]> {
        match self {
            SetFile::Config => Some(&rendered.config),
            SetFile::Log => None,
            SetFile::Guard => Some(&rendered.guard),
            SetFile::Unit => Some(&rendered.unit),
        }
    }
}

struct Found {
    class: Class,
    publication: Publication,
    present: [bool; 4],
    hashes: [Option<String>; 4],
    datastore: bool,
}

impl Found {
    fn inspection(&self) -> Inspection {
        Inspection {
            class: self.class,
            publication: self.publication,
            config_sha256: self.hashes[0].clone(),
            unit_sha256: self.hashes[3].clone(),
            guard_sha256: self.hashes[2].clone(),
        }
    }
}

fn cluster_agrees(records: &Records, host: &HostRecords) -> Result<(), HostFailure> {
    let expected = &records.ownership["cluster"];
    let found = &host.ownership["cluster"];
    if found == expected || expected.is_null() {
        Ok(())
    } else {
        Err(ownership())
    }
}

fn unit_check_step(paths: &Paths, role: Role) -> Step {
    Step {
        name: "unit-state",
        commands: vec![Command::plain(format!(
            "{} is-enabled --quiet {}{}",
            paths.tool(Tool::Systemctl),
            unit_name(role),
            super::records::PART_SUFFIX
        ))],
        stdout_bound: 64,
    }
}

fn list_step(paths: &Paths, dir: &str) -> Step {
    Step {
        name: "list",
        commands: vec![Command::checked(
            format!(
                "{} -P {} -mindepth 1 -maxdepth 1 -printf '%y %m %p %l\\n'",
                paths.tool(Tool::Find),
                q(&paths.at(dir))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 16384,
    }
}

async fn entries<H: Host>(run: &mut Run<'_, H>, dir: &str) -> Result<Vec<String>, HostFailure> {
    let step = list_step(run.paths(), dir);
    let reply = run
        .step(&step, &[], super::records::host_io::codes_integrity)
        .await?;
    let found = primitive::parse_find(&reply.stdout).map_err(|_| integrity())?;
    found
        .into_iter()
        .map(|entry| {
            let path = run
                .paths()
                .production_path(&entry.path)
                .ok_or_else(integrity)?;
            let name = path
                .strip_prefix(dir)
                .and_then(|rest| rest.strip_prefix('/'))
                .filter(|name| !name.is_empty() && !name.contains('/'))
                .ok_or_else(integrity)?;
            Ok(name.to_owned())
        })
        .collect()
}

async fn rancher_installed<H: Host>(
    run: &mut Run<'_, H>,
    images: &str,
) -> Result<bool, HostFailure> {
    if run.stat(RANCHER).await?.is_none() {
        return Ok(false);
    }
    if entries(run, RANCHER)
        .await?
        .iter()
        .any(|n| n != "storage" && n != "agent")
    {
        return Ok(true);
    }
    let agent = format!("{RANCHER}/agent");
    if run.stat(&agent).await?.is_none() {
        return Ok(false);
    }
    if entries(run, &agent).await?.iter().any(|n| n != "images") {
        return Ok(true);
    }
    if run.stat(IMAGES_DIR).await?.is_none() {
        return Ok(false);
    }
    Ok(entries(run, IMAGES_DIR)
        .await?
        .iter()
        .any(|n| n != images && !n.starts_with(".partial-")))
}

async fn classify<H: Host>(
    run: &mut Run<'_, H>,
    records: &Records,
    host_records: &HostRecords,
    installation: &Installation,
) -> Result<Found, HostFailure> {
    cluster_agrees(records, host_records)?;
    let role = installation.role;
    let owner = &host_records.owner;
    let rendered = render(run.paths(), owner, installation);
    let mut present = [false; 4];
    let mut hashes: [Option<String>; 4] = Default::default();
    let mut foreign = false;
    for (i, file) in SET.iter().enumerate() {
        let path = file.path(owner, role);
        let Some(stat) = run.stat(&path).await? else {
            continue;
        };
        present[i] = true;
        if stat.kind != FileType::Regular {
            foreign = true;
            continue;
        }
        if *file == SetFile::Log {
            foreign |= require_file(&stat, file.mode()).is_err();
            continue;
        }
        let hash = run.hash(&path).await?;
        let expected = file.bytes(&rendered).map(sha256_hex);
        foreign |= require_file(&stat, file.mode()).is_err() || expected.as_ref() != Some(&hash);
        hashes[i] = Some(hash);
    }
    for unit in STOCK_UNITS
        .iter()
        .copied()
        .chain([guard::unit_path(other_role(role))])
    {
        foreign |= run.stat(unit).await?.is_some();
    }
    let datastore_present = run.stat(datastore(role)).await?.is_some();
    let admin_written =
        role == Role::Server && run.stat(&owner_file(owner, "admin.yaml")).await?.is_some();
    let claim_uid = host_records.claim_node_uid();
    let ownership_uid = host_records.ownership_node_uid();
    let publication = match (claim_uid, ownership_uid) {
        (Some(c), Some(o)) if c == o => Publication::Published,
        (Some(c), Some(o)) if c != o => {
            foreign = true;
            Publication::Interrupted
        }
        (None, Some(_)) => {
            foreign = true;
            Publication::Interrupted
        }
        (Some(_), None) => Publication::Interrupted,
        _ if admin_written => Publication::Interrupted,
        _ => Publication::Unpublished,
    };
    let count = present.iter().filter(|p| **p).count();
    let class = if foreign {
        Class::Foreign
    } else if count == 0 {
        let dirs = run.stat(CONFIG_DIR).await?.is_some()
            || run.stat(&owner_file(owner, "service")).await?.is_some();
        if datastore_present
            || publication != Publication::Unpublished
            || rancher_installed(run, &installation.images.filename).await?
        {
            Class::Foreign
        } else if dirs {
            Class::Activating
        } else {
            Class::Absent
        }
    } else if count < SET.len() {
        if datastore_present || publication != Publication::Unpublished {
            Class::Foreign
        } else {
            Class::Activating
        }
    } else if !datastore_present {
        if publication == Publication::Unpublished {
            Class::Activated
        } else {
            Class::Foreign
        }
    } else {
        let step = unit_check_step(run.paths(), role);
        let reply = run.step(&step, &[], no_codes).await?;
        let enabled = parts(&reply.stdout, 1)?[0].status == 0;
        if !enabled {
            Class::Foreign
        } else if publication == Publication::Published {
            let data = run.stat(RANCHER).await?.ok_or_else(integrity)?;
            let published = &host_records.ownership;
            let data_matches = published["data"] == serde_json::json!([data.device, data.inode]);
            if data_matches && !published["cluster"].is_null() {
                Class::Owned
            } else {
                Class::Foreign
            }
        } else if role == Role::Server
            && records.ownership["cluster"].is_null()
            && !host_records.ownership["cluster"].is_null()
        {
            Class::Foreign
        } else {
            Class::Started
        }
    };
    Ok(Found {
        class,
        publication,
        present,
        hashes,
        datastore: datastore_present,
    })
}

async fn token_file<H: Host>(
    run: &mut Run<'_, H>,
    owner: &str,
    name: &str,
) -> Result<Option<Zeroizing<Vec<u8>>>, HostFailure> {
    run.read_private(
        &owner_file(owner, &format!("active/{name}")),
        0o600,
        super::tokens::READ_BOUND,
    )
    .await
}

async fn verify_prerequisites<H: Host>(
    run: &mut Run<'_, H>,
    records: &Records,
    owner: &str,
    installation: &Installation,
    credentials: bool,
) -> Result<(), HostFailure> {
    let images = &installation.images;
    if images.filename.is_empty()
        || images.filename.contains(['/', '\0', '\n'])
        || images.filename.starts_with('.')
    {
        return Err(failed(FailureClass::Configuration));
    }
    let path = format!("{IMAGES_DIR}/{}", images.filename);
    let stats = run
        .stat_components(&path)
        .await?
        .ok_or_else(|| readiness_detail("assets"))?;
    let (file, dirs) = stats.split_last().ok_or_else(integrity)?;
    for dir in &dirs[dirs.len().saturating_sub(4)..] {
        require_private_dir(dir)?;
    }
    require_file(file, 0o600)?;
    if file.size != images.size || run.hash(&path).await? != images.sha256 {
        return Err(integrity());
    }

    if credentials {
        verify_credentials(run, records, owner, installation).await?;
    }
    verify_executable(run, installation).await
}

async fn verify_credentials<H: Host>(
    run: &mut Run<'_, H>,
    records: &Records,
    owner: &str,
    installation: &Installation,
) -> Result<(), HostFailure> {
    let active = owner_file(owner, "active");
    let dir = run
        .stat(&active)
        .await?
        .ok_or_else(|| readiness_detail("input"))?;
    require_dir(&dir, 0o700)?;
    let ca = records.ownership["cluster"]["ca_sha256"].as_str();
    let content = |result: Result<(), HostFailure>| result.map_err(|_| integrity());
    match installation.role {
        Role::Agent => {
            if token_file(run, owner, "server-token").await?.is_some() {
                return Err(ownership());
            }
            let token = token_file(run, owner, "agent-token")
                .await?
                .ok_or_else(|| readiness_detail("input"))?;
            let ca = ca.ok_or_else(ownership)?;
            content(AgentToken::check(token, ca).map(drop))?;
        }
        Role::Server => {
            let server = token_file(run, owner, "server-token")
                .await?
                .ok_or_else(|| readiness_detail("input"))?;
            let agent = token_file(run, owner, "agent-token")
                .await?
                .ok_or_else(|| readiness_detail("input"))?;
            match ca {
                None => content(InitialTokens::new(server, agent).map(drop))?,
                Some(ca) => content(ServerJoinMaterial::check(server, agent, ca).map(drop))?,
            }
        }
    }
    Ok(())
}

async fn verify_executable<H: Host>(
    run: &mut Run<'_, H>,
    installation: &Installation,
) -> Result<(), HostFailure> {
    let executable = run.stat(guard::K3S).await?.ok_or_else(readiness)?;
    if executable.kind != FileType::Regular || executable.uid != 0 || executable.mode & 0o022 != 0 {
        return Err(ownership());
    }
    if run.hash(guard::K3S).await? != installation.k3s_sha256 {
        return Err(integrity());
    }
    Ok(())
}

pub async fn inspect_installation<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
) -> Result<Inspection, HostFailure> {
    inspect_installation_with(host, records, installation, None).await
}

pub async fn inspect_installation_with<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
    initial: Option<&InitialTokens>,
) -> Result<Inspection, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Publication).await?;
        let found = classify(&mut run, records, &host_records, installation).await?;
        if matches!(found.class, Class::Absent | Class::Activating) {
            let credentials =
                installation.role == Role::Server && records.ownership["cluster"].is_null();
            verify_prerequisites(
                &mut run,
                records,
                &host_records.owner,
                installation,
                credentials,
            )
            .await?;
            if let Some(initial) = initial.filter(|_| credentials) {
                verify_initial(&mut run, &host_records.owner, initial).await?;
            }
        }
        Ok(found.inspection())
    }
    .await;
    run.finish(result).await
}

async fn verify_initial<H: Host>(
    run: &mut Run<'_, H>,
    owner: &str,
    initial: &InitialTokens,
) -> Result<(), HostFailure> {
    for (file, name) in [
        (TokenFile::ServerToken, "server-token"),
        (TokenFile::AgentToken, "agent-token"),
    ] {
        let path = owner_file(owner, &format!("active/{name}"));
        if let Some(stat) = run.stat(&path).await? {
            let hash = run.hash(&path).await?;
            if !initial.matches(file, stat.size, &hash) {
                return Err(integrity());
            }
        }
    }
    Ok(())
}

pub async fn inspect_class<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
) -> Result<Inspection, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Publication).await?;
        let found = classify(&mut run, records, &host_records, installation).await?;
        let mut inspection = found.inspection();
        if inspection.publication == Publication::Unpublished
            && !host_records.ownership["cluster"].is_null()
        {
            inspection.publication = Publication::Published;
        }
        Ok(inspection)
    }
    .await;
    run.finish(result).await
}

async fn activation_dir<H: Host>(
    run: &mut Run<'_, H>,
    dir: &str,
    mode: u32,
    exact: bool,
) -> Result<(), HostFailure> {
    match run.stat(dir).await? {
        None => {
            run.make_dir(dir, mode).await?;
            let stat = run.stat(dir).await?.ok_or_else(integrity)?;
            require_dir(&stat, mode).map_err(|_| integrity())
        }
        Some(stat) if exact => require_dir(&stat, mode),
        Some(stat) => require_private_dir(&stat),
    }
}

pub async fn activate<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
) -> Result<Vec<(String, Effect)>, HostFailure> {
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = run.check_records(records, Compare::Publication).await?;
            let owner = host_records.owner.clone();
            let role = installation.role;
            let found = classify(&mut run, records, &host_records, installation).await?;
            let report = |present: [bool; 4], done: [bool; 4]| -> Vec<(String, Effect)> {
                SET.iter()
                    .enumerate()
                    .map(|(i, file)| {
                        let effect = if done[i] || !present[i] {
                            Effect::Done
                        } else {
                            Effect::Unchanged
                        };
                        (file.path(&owner, role), effect)
                    })
                    .collect()
            };
            match found.class {
                Class::Activated => {
                    return Ok(report([true; 4], [false; 4]));
                }
                Class::Absent | Class::Activating => {}
                _ => return Err(ownership()),
            }
            verify_prerequisites(&mut run, records, &owner, installation, true).await?;
            let service = owner_file(&owner, "service");
            activation_dir(&mut run, RANCHER_ETC, 0o755, false).await?;
            activation_dir(&mut run, CONFIG_DIR, 0o700, true).await?;
            activation_dir(&mut run, &service, 0o700, true).await?;
            for dir in [CONFIG_DIR, service.as_str(), UNIT_DIR] {
                run.remove_temporaries(dir).await?;
            }
            let rendered = render(run.paths(), &owner, installation);
            let mut done = [false; 4];
            for i in [0usize, 1, 3, 2] {
                if found.present[i] {
                    continue;
                }
                let file = SET[i];
                let path = file.path(&owner, role);
                match file.bytes(&rendered) {
                    Some(bytes) => {
                        let dir = super::records::host_io::parent(&path).to_owned();
                        let name = path.rsplit('/').next().unwrap_or("").to_owned();
                        run.write(&dir, &name, file.mode(), bytes).await?;
                    }
                    None => {
                        let step =
                            primitive::create_exclusive_empty(run.paths(), &path, file.mode());
                        run.step(&step, &[], super::records::host_io::codes_integrity)
                            .await?;
                        run.verify_file(&path, file.mode(), b"").await?;
                    }
                }
                done[i] = true;
            }
            Ok(report(found.present, done))
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            return result;
        }
    }
}

pub async fn start<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
    budget: Duration,
) -> Result<(), HostFailure> {
    let deadline = Instant::now() + budget;
    let mut attempts = 0;
    let mut sent = false;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = run.check_records(records, Compare::Publication).await?;
            let found = classify(&mut run, records, &host_records, installation).await?;
            let role = installation.role;
            if !sent {
                if found.datastore || found.class != Class::Activated {
                    return Err(ownership());
                }
                let step = start_step(run.paths(), role);
                run.step(&step, &[], start_codes).await?;
                sent = true;
            } else if !matches!(found.class, Class::Activated | Class::Started) {
                return Err(ownership());
            }
            let poll = start_poll_step(run.paths(), role);
            loop {
                let reply = run.step(&poll, &[], poll_codes).await?;
                if reply.status == 0 {
                    break;
                }
                if Instant::now() + POLL > deadline {
                    return Err(HostFailure::interrupted(FailureClass::Timeout));
                }
                tokio::time::sleep(POLL).await;
            }
            let after = classify(&mut run, records, &host_records, installation).await?;
            if after.class != Class::Started {
                return Err(integrity());
            }
            Ok(())
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            return result;
        }
    }
}

pub async fn observe<H: Host>(
    host: &mut H,
    records: &Records,
    installation: &Installation,
    kubeconfig: &Kubeconfig,
    budget: Duration,
) -> Result<Observation, HostFailure> {
    let deadline = Instant::now() + budget;
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        run.check_records(records, Compare::Publication).await?;
        let step = observe_step(run.paths(), kubeconfig.bytes().len(), &installation.node)
            .map_err(|_| failed(FailureClass::Configuration))?;
        let ca = kubeconfig.ca_sha256();
        loop {
            let payload = kubeconfig.payload(4)?;
            let reply = run.step(&step, &payload, no_codes).await?;
            drop(payload);
            let split = parts(&reply.stdout, 6)?;
            let observation =
                parse_observation(&split, &installation.node, &installation.version, &ca)?;
            let all = observation.readiness;
            let done =
                all.api == Ready::Ready && all.quorum == Ready::Ready && all.nodes == Ready::Ready;
            if done || Instant::now() + POLL > deadline {
                return Ok(observation);
            }
            tokio::time::sleep(POLL).await;
        }
    }
    .await;
    run.finish(result).await
}

async fn replace<H: Host>(
    run: &mut Run<'_, H>,
    path: &str,
    bytes: &[u8],
    must_exist: bool,
) -> Result<Effect, HostFailure> {
    match run.compare_file(path, 0o600, bytes).await? {
        Some(true) => return Ok(Effect::Unchanged),
        None if must_exist => return Err(ownership()),
        _ => {}
    }
    let dir = super::records::host_io::parent(path).to_owned();
    let name = path.rsplit('/').next().unwrap_or("").to_owned();
    run.remove_temporaries(&dir).await?;
    run.write(&dir, &name, 0o600, bytes).await?;
    Ok(Effect::Done)
}

fn combine(effects: &[Effect]) -> Effect {
    if effects.contains(&Effect::Done) {
        Effect::Done
    } else {
        Effect::Unchanged
    }
}

fn unpublished(records: &Records) -> (Value, Value) {
    let mut claim = records.claim.clone();
    let mut record = records.ownership.clone();
    claim["member"]["node_uid"] = Value::Null;
    record["cluster"] = Value::Null;
    record["data"] = Value::Null;
    record["machine"]["node_uid"] = Value::Null;
    (claim, record)
}

pub async fn publish_identity<H: Host>(
    host: &mut H,
    records: &Records,
    published: &Records,
    managed: Option<&Kubeconfig>,
    node: &str,
) -> Result<Effect, HostFailure> {
    publish(host, records, published, managed, node, false).await
}

pub async fn refresh_access<H: Host>(
    host: &mut H,
    records: &Records,
    managed: &Kubeconfig,
    node: &str,
) -> Result<Effect, HostFailure> {
    publish(host, records, records, Some(managed), node, true).await
}

async fn publish<H: Host>(
    host: &mut H,
    records: &Records,
    published: &Records,
    managed: Option<&Kubeconfig>,
    node: &str,
    refresh: bool,
) -> Result<Effect, HostFailure> {
    if unpublished(records) != unpublished(published) {
        return Err(ownership());
    }
    let node_uid = published.claim["member"]["node_uid"]
        .as_str()
        .ok_or_else(ownership)?
        .to_owned();
    let cluster = &published.ownership["cluster"];
    if cluster.is_null() || published.ownership["machine"]["node_uid"] != node_uid.as_str() {
        return Err(ownership());
    }
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = run.check_records(records, Compare::Publication).await?;
            let owner = host_records.owner.clone();
            for found in [
                host_records.claim_node_uid(),
                host_records.ownership_node_uid(),
            ]
            .into_iter()
            .flatten()
            {
                if found != node_uid {
                    return Err(ownership());
                }
            }
            let host_cluster = &host_records.ownership["cluster"];
            if !host_cluster.is_null() && host_cluster != cluster {
                return Err(ownership());
            }
            let data = run.stat(RANCHER).await?.ok_or_else(ownership)?;
            if published.ownership["data"] != serde_json::json!([data.device, data.inode]) {
                return Err(ownership());
            }
            let mut effects = Vec::new();
            if let Some(managed) = managed {
                if !managed.is_managed() {
                    return Err(integrity());
                }
                let verified = access::verify_live(&mut run, managed, node).await?;
                if cluster["uid"] != verified.cluster_uid.as_str()
                    || cluster["ca_sha256"] != verified.ca_sha256.as_str()
                    || verified.node_uid != node_uid
                {
                    return Err(ownership());
                }
                let admin = owner_file(&owner, "admin.yaml");
                if refresh {
                    if run
                        .compare_file(&admin, 0o600, managed.bytes())
                        .await?
                        .is_none()
                    {
                        return Err(ownership());
                    }
                    let dir = super::records::host_io::parent(&admin).to_owned();
                    run.remove_temporaries(&dir).await?;
                    run.write(&dir, "admin.yaml", 0o600, managed.bytes())
                        .await?;
                    effects.push(Effect::Done);
                } else {
                    effects.push(replace(&mut run, &admin, managed.bytes(), false).await?);
                }
            }
            let record = owner_file(&owner, "ownership.json");
            if refresh {
                for (path, bytes) in [
                    (CLAIM.to_owned(), record_bytes(&published.claim)?),
                    (record.clone(), record_bytes(&published.ownership)?),
                ] {
                    if run.compare_file(&path, 0o600, &bytes).await? != Some(true) {
                        return Err(ownership());
                    }
                }
                return Ok(combine(&effects));
            }
            effects.push(replace(&mut run, CLAIM, &record_bytes(&published.claim)?, true).await?);
            effects.push(
                replace(
                    &mut run,
                    &record,
                    &record_bytes(&published.ownership)?,
                    true,
                )
                .await?,
            );
            Ok(combine(&effects))
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            return result;
        }
    }
}

pub async fn publish_cluster<H: Host>(
    host: &mut H,
    records: &Records,
    published: &Records,
) -> Result<Effect, HostFailure> {
    let cluster = &published.ownership["cluster"];
    if cluster.is_null() || unpublished(records) != unpublished(published) {
        return Err(ownership());
    }
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = run.check_records(records, Compare::Publication).await?;
            let host_cluster = &host_records.ownership["cluster"];
            if !host_cluster.is_null() && host_cluster != cluster {
                return Err(ownership());
            }
            for path in [
                guard::CONFIG,
                guard::unit_path(Role::Server),
                guard::unit_path(Role::Agent),
            ] {
                if run.stat(path).await?.is_some() {
                    return Err(ownership());
                }
            }
            let record = owner_file(&host_records.owner, "ownership.json");
            let effect = replace(
                &mut run,
                &record,
                &record_bytes(&published.ownership)?,
                true,
            )
            .await?;
            Ok(effect)
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            return result;
        }
    }
}
