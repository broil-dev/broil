// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::assets::kit::{
    self, Conn, any_code, integrity, observe, private_dir, root_file, within,
};
use super::{Asset, provision::BUILDKIT_UNIT};
use crate::k3s::host::{
    Host, LockMode, LockName, Paths, Privilege,
    primitive::{FileType, Stat},
    status::{FailureClass, HostFailure, LockStatus},
    step::{Command, Mark, Step, q},
    tools::{self, Tool},
};
use serde_json::Value;

pub mod prerequisites;

pub(crate) const BROIL: &str = "/var/lib/broil";
pub(crate) const ROOT: &str = "/var/lib/broil/k3s";
pub(crate) const CLAIM: &str = "/var/lib/broil/k3s/machine-claim.json";
pub(crate) const PROFILE: &str = "/var/lib/broil/k3s/action-profile.json";
pub(crate) const LOCK: &str = "/var/lib/broil/k3s/mutation.lock";
pub(crate) const OWNERS: &str = "/var/lib/broil/k3s/owners";
pub(crate) const K3S: &str = "/usr/local/libexec/broil-k3s";
pub(crate) const LIBEXEC: &str = "/usr/local/libexec";
pub(crate) const NERDCTL: &str = "/usr/local/libexec/broil-nerdctl";
pub(crate) const RANCHER: &str = "/var/lib/rancher/k3s";
pub(crate) const UNITS: &str = "/etc/systemd/system";
pub(crate) const STOCK: &str = "/usr/local/bin/k3s";
pub(crate) const BUILDKIT: &str = "broil-buildkit.service";
pub(crate) const BUILDKIT_PATH: &str = "/etc/systemd/system/broil-buildkit.service";
pub(crate) const WANTS_DIRS: [&str; 2] = [
    "/etc/systemd/system/broil-k3s.service.wants",
    "/etc/systemd/system/broil-k3s-agent.service.wants",
];
pub(crate) const WANTS: [&str; 2] = [
    "/etc/systemd/system/broil-k3s.service.wants/broil-buildkit.service",
    "/etc/systemd/system/broil-k3s-agent.service.wants/broil-buildkit.service",
];
pub(crate) const CACHE_ROOT: &str = "/var/cache/broil";
pub(crate) const CACHE: &str = "/var/cache/broil/k3s";
pub(crate) const CACHE_LOCK: &str = "/var/cache/broil/k3s/.lock";
pub(crate) const UNIT_NAMES: [&str; 5] = [
    "broil-k3s.service",
    "broil-k3s-agent.service",
    "broil-k3s-replication.service",
    "k3s.service",
    "k3s-agent.service",
];
const STOCK_PATHS: [&str; 3] = [
    "/etc/systemd/system/k3s.service",
    "/etc/systemd/system/k3s-agent.service",
    STOCK,
];
pub(crate) const FIXED: [&str; 14] = [
    "/etc/rancher/k3s",
    "/var/lib/kubelet",
    "/run/k3s",
    "/run/flannel",
    "/var/lib/cni/networks/cbr0",
    "/var/lib/cni/flannel",
    "/var/lib/broil-k3s-incoming",
    "/var/lib/broil-k3s-replication",
    "/etc/systemd/system/k3s.service.env",
    "/etc/systemd/system/k3s-agent.service.env",
    STOCK,
    "/usr/local/bin/k3s-killall.sh",
    "/usr/local/bin/k3s-uninstall.sh",
    "/usr/local/bin/k3s-agent-uninstall.sh",
];
pub(crate) const BUILD: [&str; 4] = [
    "/var/lib/broil-buildkit",
    "/run/broil-buildkit",
    "/var/lib/broil-nerdctl",
    "/var/lib/cni/networks/bridge",
];
const LINKS: [&str; 3] = [
    "/usr/local/bin/kubectl",
    "/usr/local/bin/crictl",
    "/usr/local/bin/ctr",
];
const RESERVED: [&str; 12] = [
    "/etc/rancher",
    "/run",
    "/var/lib/rancher",
    "/var/lib/kubelet",
    "/var/lib/cni",
    "/var/log/pods",
    "/var/log/containers",
    "/var/lib/broil",
    "/var/lib/broil-k3s-incoming",
    "/var/lib/broil-k3s-replication",
    "/var/cache/broil",
    "/root/.broil",
];
const PATHS_MAX: usize = 64;

pub struct InspectInput {
    pub scope: Value,
    pub version: String,
    pub assets: Vec<Asset>,
    pub profile: Vec<u8>,
    pub nerdctl_sha256: String,
    pub storage_paths: Vec<String>,
    pub sudo_route: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installation {
    Absent,
    Owned,
    Claimed,
    Foreign,
    Residue,
}

impl Installation {
    pub fn name(self) -> &'static str {
        match self {
            Installation::Absent => "absent",
            Installation::Owned => "owned",
            Installation::Claimed => "claimed",
            Installation::Foreign => "foreign",
            Installation::Residue => "residue",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileState {
    Absent,
    Matching,
    Differing,
}

impl FileState {
    pub fn name(self) -> &'static str {
        match self {
            FileState::Absent => "absent",
            FileState::Matching => "matching",
            FileState::Differing => "differing",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFact {
    pub state: FileState,
    pub sha256: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryStatus {
    Absent,
    Present,
    Differing,
}

impl EntryStatus {
    pub fn name(self) -> &'static str {
        match self {
            EntryStatus::Absent => "absent",
            EntryStatus::Present => "present",
            EntryStatus::Differing => "differing",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheEntryFact {
    pub id: String,
    pub path: String,
    pub status: EntryStatus,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CacheFacts {
    pub available_bytes: u64,
    pub directory: Option<String>,
    pub entries: Vec<CacheEntryFact>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockFact {
    Absent,
    Free,
    Held,
}

impl LockFact {
    pub fn name(self) -> &'static str {
        match self {
            LockFact::Absent => "absent",
            LockFact::Free => "free",
            LockFact::Held => "held",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimFact {
    pub scope: Value,
    pub owner: String,
}

impl ClaimFact {
    pub fn public(&self) -> Value {
        serde_json::json!({
            "environment": self.scope["environment"],
            "owner": self.owner,
            "project": self.scope["project"],
            "target": self.scope["target"],
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFacts {
    pub os: String,
    pub release: String,
    pub architecture: String,
    pub init: String,
    pub installation: Installation,
    pub claim: Option<ClaimFact>,
    pub executable: FileFact,
    pub profile: FileFact,
    pub nerdctl: FileState,
    pub buildkit: FileState,
    pub cache: CacheFacts,
    pub units: Vec<String>,
    pub paths: Vec<String>,
    pub mounted: Vec<String>,
    pub replicas: Vec<String>,
    pub storage: Vec<String>,
    pub lock: LockFact,
    pub missing_tools: Vec<Tool>,
}

const INSPECTION_TOOLS: [Tool; 6] = [
    Tool::Cat,
    Tool::Head,
    Tool::Sha256sum,
    Tool::Stat,
    Tool::Find,
    Tool::Flock,
];

pub async fn inspect_host<H: Host>(
    host: &mut H,
    input: &InspectInput,
) -> Result<HostFacts, HostFailure> {
    check_storage_paths(&input.storage_paths)?;
    let mut conn = Conn::open(host, Privilege::Privileged).await?;
    let result = inspect_in(&mut conn, input).await;
    conn.finish(result).await
}

pub(super) async fn inspect_in<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &InspectInput,
) -> Result<HostFacts, HostFailure> {
    let missing = tools_check(conn, input.sudo_route).await?;
    let lock = match conn.lock(LockName::Host, LockMode::Shared).await {
        Ok(LockStatus::Taken) => LockFact::Free,
        Ok(LockStatus::NoFile) => LockFact::Absent,
        Ok(LockStatus::Held) => LockFact::Held,
        Err(failure) if failure == HostFailure::busy_writer() => LockFact::Held,
        Err(failure) => return Err(failure),
    };
    let mut facts = facts(conn, input).await?;
    facts.lock = lock;
    facts.missing_tools = missing;
    Ok(facts)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Preflight {
    pub profile: Option<(String, String, String, String)>,
    pub missing_tools: Vec<Tool>,
}

pub async fn preflight<H: Host>(host: &mut H, sudo_route: bool) -> Result<Preflight, HostFailure> {
    let mut conn = Conn::open(host, Privilege::UnprivilegedReadOnly).await?;
    let result = preflight_in(&mut conn, sudo_route).await;
    conn.finish(result).await
}

async fn preflight_in<H: Host>(
    conn: &mut Conn<'_, H>,
    sudo_route: bool,
) -> Result<Preflight, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(&tools::check(&paths, sudo_route), &[], any_code)
        .await?;
    let missing =
        tools::parse_missing(&reply.stdout, &paths, sudo_route).map_err(|_| integrity())?;
    let profile = if missing.iter().any(|t| INSPECTION_TOOLS.contains(t)) {
        None
    } else {
        let os = kit::read(conn, "/etc/os-release", 16384).await?;
        let (os, release) = os_release(&os);
        let architecture = first_line(&kit::read(conn, "/proc/sys/kernel/arch", 64).await?);
        let init = first_line(&kit::read(conn, "/proc/1/comm", 64).await?);
        Some((os, release, architecture, init))
    };
    Ok(Preflight {
        profile,
        missing_tools: missing,
    })
}

pub(crate) async fn tools_check<H: Host>(
    conn: &mut Conn<'_, H>,
    sudo_route: bool,
) -> Result<Vec<Tool>, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(&tools::check(&paths, sudo_route), &[], any_code)
        .await?;
    let missing =
        tools::parse_missing(&reply.stdout, &paths, sudo_route).map_err(|_| integrity())?;
    if missing.iter().any(|t| INSPECTION_TOOLS.contains(t)) {
        return Err(HostFailure::tools(&missing));
    }
    Ok(missing)
}

pub(super) fn check_storage_paths(storage: &[String]) -> Result<(), HostFailure> {
    let refuse = || HostFailure::failed(FailureClass::Configuration, Some("storage"));
    if storage.len() > 2 {
        return Err(refuse());
    }
    for path in storage {
        let components: Vec<&str> = path.split('/').skip(1).collect();
        let closed = path.starts_with('/')
            && path.len() <= 4090
            && !path.contains(['\0', '\n'])
            && components
                .iter()
                .all(|c| !c.is_empty() && *c != "." && *c != ".." && c.len() <= 255);
        if !closed || RESERVED.iter().any(|r| within(path, r)) {
            return Err(refuse());
        }
    }
    Ok(())
}

pub(crate) fn readlink_step(paths: &Paths, absolute: &str) -> Step {
    let target = paths.at(absolute);
    Step {
        name: "readlink",
        commands: vec![Command::checked(
            format!(
                "{} -P {} -maxdepth 0 -printf '%l\\n'",
                paths.tool(Tool::Find),
                q(&target)
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 4097,
    }
}

pub(crate) async fn link_target<H: Host>(
    conn: &mut Conn<'_, H>,
    absolute: &str,
) -> Result<String, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(&readlink_step(&paths, absolute), &[], any_code)
        .await?;
    let text = std::str::from_utf8(&reply.stdout).map_err(|_| integrity())?;
    let target = text.strip_suffix('\n').ok_or_else(integrity)?;
    Ok(target.to_owned())
}

fn cat_step(paths: &Paths, absolute: &str, bound: usize) -> Step {
    Step {
        name: "mountinfo",
        commands: vec![Command::checked(
            format!("{} -- {}", paths.tool(Tool::Cat), q(&paths.at(absolute))),
            10,
            Mark::None,
        )],
        stdout_bound: bound,
    }
}

pub(crate) async fn mounts<H: Host>(conn: &mut Conn<'_, H>) -> Result<Vec<String>, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(
            &cat_step(&paths, "/proc/self/mountinfo", 49152),
            &[],
            any_code,
        )
        .await?;
    kit::mount_points(&paths, &reply.stdout)
}

fn token(value: &str) -> String {
    let plain = !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'));
    if plain {
        value.to_owned()
    } else {
        "other".to_owned()
    }
}

fn os_release(bytes: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(bytes);
    let field = |key: &str| {
        text.lines()
            .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').trim_matches('\'').to_owned())
            .unwrap_or_default()
    };
    (token(&field("ID")), token(&field("VERSION_ID")))
}

fn first_line(bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    token(text.lines().next().unwrap_or("").trim())
}

pub(crate) fn valid_scope(value: &Value) -> bool {
    value.as_object().is_some_and(|scope| {
        scope.len() == 4
            && ["project", "environment", "target", "hash"]
                .iter()
                .all(|k| scope.get(*k).is_some_and(Value::is_string))
    })
}

pub(crate) fn hex32(value: &Value) -> bool {
    value.as_str().is_some_and(|s| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn decode_claim(bytes: &[u8]) -> Option<ClaimFact> {
    let value: Value = serde_json::from_slice(bytes).ok()?;
    let claim = value.as_object()?;
    let readable = claim.get("schema") == Some(&Value::from(1))
        && claim.get("kind").and_then(Value::as_str) == Some("machine-claim")
        && claim.get("scope").is_some_and(valid_scope)
        && claim.get("owner").is_some_and(hex32);
    readable.then(|| ClaimFact {
        scope: claim["scope"].clone(),
        owner: claim["owner"].as_str().unwrap_or_default().to_owned(),
    })
}

pub(crate) enum ClaimRead {
    Absent,
    Readable(ClaimFact),
    Unreadable,
}

pub(crate) async fn read_claim<H: Host>(
    conn: &mut Conn<'_, H>,
    stat: Option<&Stat>,
) -> Result<ClaimRead, HostFailure> {
    let Some(stat) = stat else {
        return Ok(ClaimRead::Absent);
    };
    if stat.kind != FileType::Regular || stat.size > 16384 {
        return Ok(ClaimRead::Unreadable);
    }
    let bytes = kit::read(conn, CLAIM, 16384).await?;
    Ok(match decode_claim(&bytes) {
        Some(claim) => ClaimRead::Readable(claim),
        None => ClaimRead::Unreadable,
    })
}

pub(crate) async fn executable_fact<H: Host>(
    conn: &mut Conn<'_, H>,
    stat: Option<&Stat>,
    pin: &Asset,
) -> Result<FileFact, HostFailure> {
    let Some(stat) = stat else {
        return Ok(FileFact {
            state: FileState::Absent,
            sha256: None,
        });
    };
    if stat.kind != FileType::Regular {
        return Ok(FileFact {
            state: FileState::Differing,
            sha256: None,
        });
    }
    let digest = kit::hash(conn, K3S).await?;
    let matching = root_file(stat, 0o755) && stat.size == pin.size && digest == pin.sha256;
    Ok(FileFact {
        state: if matching {
            FileState::Matching
        } else {
            FileState::Differing
        },
        sha256: Some(digest),
    })
}

pub(crate) use crate::k3s::host::primitive::sha256_hex;

pub(crate) async fn profile_fact<H: Host>(
    conn: &mut Conn<'_, H>,
    root: Option<&Stat>,
    file: Option<&Stat>,
    profile: &[u8],
) -> Result<FileFact, HostFailure> {
    let absent = FileFact {
        state: FileState::Absent,
        sha256: None,
    };
    let Some(root) = root.filter(|r| r.kind == FileType::Directory) else {
        return Ok(absent);
    };
    let Some(file) = file else {
        return Ok(absent);
    };
    if file.kind != FileType::Regular {
        return Ok(FileFact {
            state: FileState::Differing,
            sha256: None,
        });
    }
    let digest = kit::hash(conn, PROFILE).await?;
    let matching = root_file(file, 0o600)
        && file.size == profile.len() as u64
        && digest == sha256_hex(profile)
        && root.uid == 0
        && root.mode & 0o7777 == 0o700;
    Ok(FileFact {
        state: if matching {
            FileState::Matching
        } else {
            FileState::Differing
        },
        sha256: Some(digest),
    })
}

pub(crate) fn nerdctl_files(prefix: &str) -> Vec<String> {
    super::provision::NERDCTL_MEMBERS
        .iter()
        .copied()
        .chain(["buildkitd.toml", "nerdctl.toml", "archive.sha256"])
        .map(|m| format!("{prefix}/{m}"))
        .collect()
}

pub(crate) async fn nerdctl_fact<H: Host>(
    conn: &mut Conn<'_, H>,
    prefix: Option<&Stat>,
    pin: &str,
) -> Result<FileState, HostFailure> {
    let Some(prefix) = prefix else {
        return Ok(FileState::Absent);
    };
    if !(prefix.kind == FileType::Directory && prefix.uid == 0 && prefix.mode & 0o7777 == 0o755) {
        return Ok(FileState::Differing);
    }
    let files = nerdctl_files(NERDCTL);
    let names: Vec<&str> = files.iter().map(String::as_str).collect();
    let stats = observe(conn, &names).await?;
    let regular = stats.iter().all(|s| {
        s.as_ref()
            .is_some_and(|s| s.kind == FileType::Regular && s.uid == 0)
    });
    if !regular {
        return Ok(FileState::Differing);
    }
    let sha = kit::read(conn, &format!("{NERDCTL}/archive.sha256"), 66).await?;
    Ok(if sha[..] == *format!("{pin}\n").as_bytes() {
        FileState::Matching
    } else {
        FileState::Differing
    })
}

pub(crate) async fn buildkit_fact<H: Host>(
    conn: &mut Conn<'_, H>,
    unit: Option<&Stat>,
    wants: [Option<&Stat>; 2],
) -> Result<FileState, HostFailure> {
    if unit.is_none() && wants.iter().all(Option::is_none) {
        return Ok(FileState::Absent);
    }
    let Some(unit) = unit.filter(|u| root_file(u, 0o644)) else {
        return Ok(FileState::Differing);
    };
    if unit.size != BUILDKIT_UNIT.len() as u64 {
        return Ok(FileState::Differing);
    }
    let bytes = kit::read(conn, BUILDKIT_PATH, BUILDKIT_UNIT.len()).await?;
    if bytes[..] != *BUILDKIT_UNIT.as_bytes() {
        return Ok(FileState::Differing);
    }
    let target = conn.paths().at(BUILDKIT_PATH);
    for (path, stat) in WANTS.iter().zip(wants) {
        if !stat.is_some_and(|s| s.kind == FileType::Symlink) {
            return Ok(FileState::Differing);
        }
        if link_target(conn, path).await? != target {
            return Ok(FileState::Differing);
        }
    }
    Ok(FileState::Matching)
}

pub(crate) fn entry_ok(stat: &Stat, size: u64) -> bool {
    stat.kind == FileType::Regular
        && stat.uid == 0
        && stat.links == 1
        && matches!(stat.mode & 0o7777, 0o644 | 0o600)
        && stat.size == size
}

pub(crate) fn lock_ok(stat: &Stat) -> bool {
    root_file(stat, 0o600)
}

pub(crate) fn cache_paths(version: &str, assets: &[Asset]) -> Vec<String> {
    let dir = format!("{CACHE}/{version}");
    let mut out: Vec<String> = ["/var", "/var/cache", CACHE_ROOT, CACHE]
        .iter()
        .map(|p| (*p).to_owned())
        .collect();
    out.push(dir.clone());
    out.push(CACHE_LOCK.to_owned());
    out.extend(assets.iter().map(|a| format!("{dir}/{}", a.filename)));
    out
}

pub(crate) fn cache_violation(version: &str, stats: &[Option<Stat>]) -> Option<String> {
    let dir = format!("{CACHE}/{version}");
    for stat in &stats[..2] {
        if !stat.as_ref().is_some_and(|s| s.kind == FileType::Directory) {
            return Some(CACHE_ROOT.to_owned());
        }
    }
    for (stat, path) in stats[2..5].iter().zip([CACHE_ROOT, CACHE, dir.as_str()]) {
        match stat {
            None => break,
            Some(stat) if !private_dir(stat) => return Some(path.to_owned()),
            Some(_) => {}
        }
    }
    match &stats[5] {
        Some(lock) if !lock_ok(lock) => Some(CACHE_LOCK.to_owned()),
        _ => None,
    }
}

pub(crate) async fn cache_fact<H: Host>(
    conn: &mut Conn<'_, H>,
    version: &str,
    assets: &[Asset],
    stats: &[Option<Stat>],
) -> Result<CacheFacts, HostFailure> {
    let directory = cache_violation(version, stats);
    let below = directory.as_deref().is_some_and(|d| d != CACHE_LOCK);
    let dir = format!("{CACHE}/{version}");
    let entries = assets
        .iter()
        .zip(&stats[6..])
        .map(|(asset, stat)| CacheEntryFact {
            id: asset.id.clone(),
            path: format!("{dir}/{}", asset.filename),
            status: if below {
                EntryStatus::Differing
            } else {
                match stat {
                    None => EntryStatus::Absent,
                    Some(s) if entry_ok(s, asset.size) => EntryStatus::Present,
                    Some(_) => EntryStatus::Differing,
                }
            },
        })
        .collect();
    let deepest = [dir.as_str(), CACHE, CACHE_ROOT, "/var/cache"]
        .into_iter()
        .zip([&stats[4], &stats[3], &stats[2], &stats[1]])
        .find(|(_, s)| s.as_ref().is_some_and(|s| s.kind == FileType::Directory))
        .map_or("/", |(p, _)| p);
    let paths = conn.paths();
    let reply = conn
        .run(&super::listing::statfs(&paths, deepest), &[], any_code)
        .await?;
    let available_bytes = super::listing::parse_statfs(&reply.stdout).ok_or_else(integrity)?;
    Ok(CacheFacts {
        available_bytes,
        directory,
        entries,
    })
}

pub(crate) fn libexec_temporary(name: &str) -> bool {
    let hex = |s: &str| {
        s.len() == 32
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if let Some(n) = name.strip_prefix(".broil-tmp-") {
        return hex(n);
    }
    if let Some(n) = name.strip_prefix(".broil-k3s.") {
        return hex(n);
    }
    if let Some(n) = name.strip_prefix(".broil-nerdctl-old.") {
        return hex(n);
    }
    if let Some(n) = name.strip_prefix(".broil-nerdctl.") {
        return hex(n.strip_suffix(".tar.gz").unwrap_or(n));
    }
    false
}

pub(crate) struct Removal {
    pub units: Vec<String>,
    pub paths: Vec<String>,
}

pub(crate) async fn removal<H: Host>(conn: &mut Conn<'_, H>) -> Result<Removal, HostFailure> {
    let mut wanted: Vec<String> = UNIT_NAMES.iter().map(|u| format!("{UNITS}/{u}")).collect();
    wanted.extend(FIXED.iter().chain(&BUILD).map(|p| (*p).to_owned()));
    wanted.extend(LINKS.iter().map(|p| (*p).to_owned()));
    wanted.extend([RANCHER.to_owned(), ROOT.to_owned(), LIBEXEC.to_owned()]);
    let names: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let stats = observe(conn, &names).await?;
    let stat = |path: &str| {
        wanted
            .iter()
            .position(|w| w == path)
            .and_then(|i| stats[i].clone())
    };
    let units: Vec<String> = UNIT_NAMES
        .iter()
        .filter(|u| stat(&format!("{UNITS}/{u}")).is_some())
        .map(|u| (*u).to_owned())
        .collect();
    let mut paths: Vec<String> = FIXED
        .iter()
        .chain(&BUILD)
        .filter(|p| stat(p).is_some())
        .map(|p| (*p).to_owned())
        .collect();
    let stock = conn.paths().at(STOCK);
    for link in LINKS {
        if stat(link).is_some_and(|s| s.kind == FileType::Symlink) {
            let target = link_target(conn, link).await?;
            if target == stock || target == "k3s" || target == STOCK {
                paths.push(link.to_owned());
            }
        }
    }
    match stat(RANCHER) {
        Some(s) if s.kind == FileType::Directory => {
            if kit::names(conn, RANCHER, "*")
                .await?
                .iter()
                .any(|n| n != "storage")
            {
                paths.push(RANCHER.to_owned());
            }
        }
        Some(_) => paths.push(RANCHER.to_owned()),
        None => {}
    }
    if stat(ROOT).is_some_and(|s| s.kind == FileType::Directory) {
        for name in kit::names(conn, ROOT, "*").await? {
            if name != "action-profile.json" {
                paths.push(format!("{ROOT}/{name}"));
            }
        }
    }
    if stat(LIBEXEC).is_some_and(|s| s.kind == FileType::Directory) {
        for name in kit::names(conn, LIBEXEC, ".broil-*").await? {
            if libexec_temporary(&name) {
                paths.push(format!("{LIBEXEC}/{name}"));
            }
        }
    }
    paths.extend(units.iter().map(|u| format!("{UNITS}/{u}")));
    if paths.len() > PATHS_MAX {
        return Err(HostFailure::failed(FailureClass::Bound, None));
    }
    paths.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    paths.dedup();
    Ok(Removal { units, paths })
}

fn counts_for_residue(path: &str) -> bool {
    !within(path, LIBEXEC) && !BUILD.contains(&path)
}

const STORAGE_FIELDS: [&str; 15] = [
    "schema",
    "kind",
    "scope",
    "owner",
    "operation",
    "attempt",
    "cluster",
    "registry",
    "member",
    "path",
    "capacity_mib",
    "runtime",
    "directory",
    "data",
    "fsid",
];

pub(crate) async fn replica<H: Host>(
    conn: &mut Conn<'_, H>,
    path: &str,
    stat: &Stat,
    scopes: &[&Value],
    points: &[String],
) -> Result<bool, HostFailure> {
    if points.iter().any(|p| within(p, path)) {
        return Ok(false);
    }
    if !(stat.kind == FileType::Directory
        && stat.uid == 0
        && stat.gid == 0
        && stat.mode & 0o7777 == 0o711)
    {
        return Ok(false);
    }
    if kit::names(conn, path, "*").await? != ["broil-storage.json", "data"] {
        return Ok(false);
    }
    let record_path = format!("{path}/broil-storage.json");
    let data_path = format!("{path}/data");
    let stats = observe(conn, &[record_path.as_str(), data_path.as_str()]).await?;
    let (Some(record), Some(data)) = (&stats[0], &stats[1]) else {
        return Ok(false);
    };
    if !(root_file(record, 0o600) && record.size <= 8192) {
        return Ok(false);
    }
    if !(data.kind == FileType::Directory
        && data.uid == 10000
        && data.gid == 10000
        && data.mode & 0o007 == 0)
    {
        return Ok(false);
    }
    let bytes = kit::read(conn, &record_path, 8192).await?;
    let Ok(value) = serde_json::from_slice::<Value>(&bytes) else {
        return Ok(false);
    };
    let canonical = serde_json::to_vec(&value).map_err(|_| integrity())?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    let Some(fields) = value.as_object() else {
        return Ok(false);
    };
    Ok(canonical == body
        && fields.len() == STORAGE_FIELDS.len()
        && STORAGE_FIELDS.iter().all(|f| fields.contains_key(*f))
        && fields["schema"] == 1
        && fields["kind"] == "registry-storage"
        && fields["path"] == path
        && scopes.iter().any(|s| fields["scope"] == **s))
}

pub(crate) async fn facts<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &InspectInput,
) -> Result<HostFacts, HostFailure> {
    let points = mounts(conn).await?;
    let os = kit::read(conn, "/etc/os-release", 16384).await?;
    let (os, release) = os_release(&os);
    let architecture = first_line(&kit::read(conn, "/proc/sys/kernel/arch", 64).await?);
    let init = first_line(&kit::read(conn, "/proc/1/comm", 64).await?);

    let cache = cache_paths(&input.version, &input.assets);
    let mut wanted: Vec<String> = vec![
        ROOT.to_owned(),
        CLAIM.to_owned(),
        PROFILE.to_owned(),
        K3S.to_owned(),
        NERDCTL.to_owned(),
        BUILDKIT_PATH.to_owned(),
        WANTS[0].to_owned(),
        WANTS[1].to_owned(),
    ];
    wanted.extend(STOCK_PATHS.iter().map(|p| (*p).to_owned()));
    wanted.extend(cache.iter().cloned());
    let names: Vec<&str> = wanted.iter().map(String::as_str).collect();
    let stats = observe(conn, &names).await?;
    let [root, claim, profile, k3s, nerdctl, unit, want0, want1] =
        [0, 1, 2, 3, 4, 5, 6, 7].map(|i| stats[i].as_ref());
    let stock_present = stats[8..11].iter().any(Option::is_some);
    let cache_stats = &stats[11..];

    let pin = input
        .assets
        .iter()
        .find(|a| a.id == "k3s")
        .ok_or_else(integrity)?;
    let claim = read_claim(conn, claim).await?;
    let executable = executable_fact(conn, k3s, pin).await?;
    let profile = profile_fact(conn, root, profile, &input.profile).await?;
    let nerdctl = nerdctl_fact(conn, nerdctl, &input.nerdctl_sha256).await?;
    let buildkit = buildkit_fact(conn, unit, [want0, want1]).await?;
    let cache = cache_fact(conn, &input.version, &input.assets, cache_stats).await?;
    let Removal { units, paths } = removal(conn).await?;

    let (claim, unreadable) = match claim {
        ClaimRead::Absent => (None, false),
        ClaimRead::Readable(claim) => (Some(claim), false),
        ClaimRead::Unreadable => (None, true),
    };
    let installation = match &claim {
        Some(c) if c.scope == input.scope => Installation::Owned,
        Some(_) => Installation::Claimed,
        None if stock_present => Installation::Foreign,
        None if unreadable || paths.iter().any(|p| counts_for_residue(p)) => Installation::Residue,
        None => Installation::Absent,
    };
    let mounted: Vec<String> = paths
        .iter()
        .filter(|p| p.as_str() != RANCHER && points.contains(p))
        .cloned()
        .collect();

    let mut scopes = vec![&input.scope];
    if let Some(c) = &claim {
        scopes.push(&c.scope);
    }
    let storage_names: Vec<&str> = input.storage_paths.iter().map(String::as_str).collect();
    let storage_stats = observe(conn, &storage_names).await?;
    let (mut replicas, mut storage) = (Vec::new(), Vec::new());
    for (path, stat) in input.storage_paths.iter().zip(&storage_stats) {
        let Some(stat) = stat else { continue };
        if replica(conn, path, stat, &scopes, &points).await? {
            replicas.push(path.clone());
        } else {
            storage.push(path.clone());
        }
    }

    Ok(HostFacts {
        os,
        release,
        architecture,
        init,
        installation,
        claim,
        executable,
        profile,
        nerdctl,
        buildkit,
        cache,
        units,
        paths,
        mounted,
        replicas,
        storage,
        lock: LockFact::Absent,
        missing_tools: Vec::new(),
    })
}
