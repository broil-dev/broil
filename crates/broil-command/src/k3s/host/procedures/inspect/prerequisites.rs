// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::super::assets::kit::{self, Conn, observe};
use super::super::images::IMAGES_DIR;
use crate::k3s::host::{
    Host, Paths, Privilege,
    primitive::FileType,
    status::{FailureClass, HostFailure, Outcome},
    step::{Command, Mark, Step, quote},
    tools::Tool,
};
use std::net::Ipv4Addr;
use tokio::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Cidr {
    fn mask(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(prefix.min(32)))
        }
    }

    pub fn contains(self, address: Ipv4Addr) -> bool {
        u32::from(address) & Self::mask(self.prefix)
            == u32::from(self.network) & Self::mask(self.prefix)
    }

    pub fn overlaps(self, other: Cidr) -> bool {
        let prefix = self.prefix.min(other.prefix);
        u32::from(self.network) & Self::mask(prefix)
            == u32::from(other.network) & Self::mask(prefix)
    }

    pub fn parse(text: &str) -> Option<Cidr> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => {
                let digits = !prefix.is_empty() && prefix.bytes().all(|b| b.is_ascii_digit());
                (
                    address,
                    if digits {
                        prefix.parse().ok()?
                    } else {
                        return None;
                    },
                )
            }
            None => (text, 32),
        };
        let network: Ipv4Addr = address.parse().ok()?;
        (prefix <= 32).then_some(Cidr { network, prefix })
    }
}

#[derive(Clone, Debug)]
pub struct PrerequisiteInput {
    pub server: bool,
    pub account: String,
    pub interface: String,
    pub node_ip: Ipv4Addr,
    pub peers: Vec<Ipv4Addr>,
    pub pod_cidr: Cidr,
    pub service_cidr: Cidr,
    pub endpoints: Vec<String>,
    pub airgap_filename: String,
    pub airgap_size: u64,
    pub deadline: Instant,
    pub owned: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prerequisites {
    pub logical_cpus: Option<u64>,
    pub memory_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
    pub available_inodes: Option<u64>,
    pub required_bytes: Option<u64>,
    pub required_inodes: Option<u64>,
    pub mount_identity: Option<(u64, u64)>,
    pub canonical_access: Option<bool>,
    pub cgroups: Option<bool>,
    pub kernel: Option<bool>,
    pub swap: Option<bool>,
    pub capacity: Option<bool>,
    pub destination_storage: Option<bool>,
    pub interface: Option<bool>,
    pub dns: Option<bool>,
    pub routes: Option<bool>,
    pub clock: Option<bool>,
    pub ports: Option<bool>,
}

const RESERVE: u64 = 1_073_741_824;
const PLANNED_INODES: u64 = 15;
const CHECK_BUDGET: Duration = Duration::from_secs(10);
const DNS_BATCH: usize = 16;
const TABLE_MAX: usize = 4096;
const SERVER_PORTS: [u16; 9] = [6443, 9345, 2379, 2380, 10250, 10257, 10259, 80, 443];
const AGENT_PORTS: [u16; 1] = [10250];
const VXLAN_PORT: u16 = 8472;

pub async fn prerequisites<H: Host>(
    host: &mut H,
    input: &PrerequisiteInput,
) -> Result<Prerequisites, HostFailure> {
    let mut conn = Conn::open(host, Privilege::Privileged).await?;
    let result = observe_all(&mut conn, input).await;
    conn.finish(result).await
}

fn settle<T>(result: Result<Option<T>, HostFailure>) -> Result<Option<T>, HostFailure> {
    match result {
        Ok(value) => Ok(value),
        Err(failure) if failure.outcome == Outcome::Interrupted => Err(failure),
        Err(_) => Ok(None),
    }
}

fn begin(input: &PrerequisiteInput) -> Result<Instant, HostFailure> {
    let now = Instant::now();
    if now >= input.deadline {
        return Err(HostFailure::interrupted(FailureClass::Timeout));
    }
    let reserve = input
        .deadline
        .checked_sub(Duration::from_secs(1))
        .unwrap_or(now);
    Ok((now + CHECK_BUDGET).min(reserve))
}

async fn observe_all<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
) -> Result<Prerequisites, HostFailure> {
    let canonical_access = {
        let end = begin(input)?;
        settle(canonical_access(conn, input, end).await)?
    };
    let mut out = Prerequisites {
        canonical_access,
        ..Prerequisites::default()
    };
    begin(input)?;
    out.cgroups = settle(cgroups(conn).await)?;
    begin(input)?;
    out.kernel = settle(kernel(conn).await)?;
    begin(input)?;
    out.swap = settle(swap(conn).await)?;
    begin(input)?;
    let cpus = settle(logical_cpus(conn).await)?;
    let memory = settle(memory_bytes(conn).await)?;
    out.logical_cpus = cpus;
    out.memory_bytes = memory;
    let storage = settle(storage(conn, input).await.map(Some))?;
    if let Some(storage) = &storage {
        out.available_bytes = storage.available_bytes;
        out.available_inodes = storage.available_inodes;
        out.required_bytes = Some(storage.required_bytes);
        out.required_inodes = Some(PLANNED_INODES);
        out.mount_identity = Some(storage.identity);
    }
    let floor = if input.server {
        (2, 2_147_483_648)
    } else {
        (1, 536_870_912)
    };
    out.capacity = match (
        cpus,
        memory,
        out.available_bytes,
        out.available_inodes,
        out.required_bytes,
    ) {
        (Some(cpus), Some(memory), Some(bytes), Some(inodes), Some(required)) => Some(
            cpus >= floor.0 && memory >= floor.1 && bytes >= required && inodes >= PLANNED_INODES,
        ),
        _ => None,
    };
    begin(input)?;
    out.destination_storage = match &storage {
        Some(storage) => settle(destination_storage(conn, &storage.directory).await)?,
        None => None,
    };
    out.interface = {
        let end = begin(input)?;
        settle(interface(conn, input, end).await)?
    };
    out.dns = {
        let end = begin(input)?;
        settle(dns(conn, input, end).await)?
    };
    out.routes = {
        let end = begin(input)?;
        settle(routes(conn, input, end).await)?
    };
    out.clock = {
        let end = begin(input)?;
        settle(clock(conn, end).await)?
    };
    out.ports = {
        let end = begin(input)?;
        settle(ports(conn, input, end).await)?
    };
    Ok(out)
}


fn utility(paths: &Paths, seconds: u64, argv: &[String], bound: usize) -> Step {
    Step {
        name: "prerequisite",
        commands: vec![Command::plain(format!(
            "{{ {} -k 1 {seconds} {}; printf 'exit %s\\n' \"$?\"; }} | {} -c {bound}",
            paths.tool(Tool::Timeout),
            argv.join(" "),
            paths.tool(Tool::Head),
        ))],
        stdout_bound: bound,
    }
}

fn parse_utility(stdout: &[u8], bound: usize) -> Option<(u32, String)> {
    if stdout.len() >= bound {
        return None;
    }
    let text = std::str::from_utf8(stdout).ok()?;
    let body = text.strip_suffix('\n')?;
    let (output, last) = match body.rsplit_once('\n') {
        Some((output, last)) => (format!("{output}\n"), last),
        None => (String::new(), body),
    };
    let status = last.strip_prefix("exit ")?;
    let digits = !status.is_empty() && status.bytes().all(|b| b.is_ascii_digit());
    digits
        .then(|| status.parse().ok())
        .flatten()
        .map(|s| (s, output))
}

async fn run_utility<H: Host>(
    conn: &mut Conn<'_, H>,
    end: Instant,
    argv: &[String],
    bound: usize,
) -> Result<Option<(u32, String)>, HostFailure> {
    let seconds = end.saturating_duration_since(Instant::now()).as_secs();
    if seconds == 0 {
        return Ok(None);
    }
    let paths = conn.paths();
    let step = utility(&paths, seconds, argv, bound);
    let reply = conn.run(&step, &[], kit::reported).await?;
    Ok(parse_utility(&reply.stdout, bound).filter(|(status, _)| *status != 124 && *status != 137))
}

fn arg(text: &str) -> Result<String, HostFailure> {
    quote(text).map_err(|_| kit::integrity())
}

async fn text<H: Host>(
    conn: &mut Conn<'_, H>,
    path: &str,
    bound: usize,
) -> Result<String, HostFailure> {
    let bytes = kit::read(conn, path, bound).await?;
    String::from_utf8(bytes.to_vec()).map_err(|_| kit::integrity())
}

fn number(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}


async fn canonical_access<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
    end: Instant,
) -> Result<Option<bool>, HostFailure> {
    let account = &input.account;
    let valid = !account.is_empty()
        && account.len() <= 32
        && account
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && account
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-');
    if !valid {
        return Ok(Some(false));
    }
    let paths = conn.paths();
    let argv = [
        paths.tool(Tool::Getent),
        "passwd".to_owned(),
        "--".to_owned(),
        arg(account)?,
    ];
    let Some((status, output)) = run_utility(conn, end, &argv, 4096).await? else {
        return Ok(None);
    };
    if status != 0 {
        return Ok(Some(false));
    }
    let mut lines = output.lines();
    let (Some(line), None) = (lines.next(), lines.next()) else {
        return Ok(Some(false));
    };
    let fields: Vec<&str> = line.split(':').collect();
    let home = if account == "root" {
        "/root".to_owned()
    } else {
        format!("/home/{account}")
    };
    Ok(Some(
        fields.len() == 7
            && fields[0] == account
            && number(fields[2]).is_some_and(|uid| (uid == 0) == (account == "root"))
            && fields[5] == home,
    ))
}

async fn cgroups<H: Host>(conn: &mut Conn<'_, H>) -> Result<Option<bool>, HostFailure> {
    const CONTROLLERS: &str = "/sys/fs/cgroup/cgroup.controllers";
    if kit::observe_one(conn, CONTROLLERS).await?.is_none() {
        return Ok(Some(false));
    }
    let listed = text(conn, CONTROLLERS, 4096).await?;
    let names: Vec<&str> = listed.split_whitespace().collect();
    Ok(Some(
        ["cpu", "memory", "pids"].iter().all(|c| names.contains(c)),
    ))
}

async fn kernel<H: Host>(conn: &mut Conn<'_, H>) -> Result<Option<bool>, HostFailure> {
    const BRIDGE: &str = "/proc/sys/net/bridge/bridge-nf-call-iptables";
    const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
    let filesystems = text(conn, "/proc/filesystems", 16384).await?;
    let overlay = filesystems
        .lines()
        .any(|line| line.split('\t').nth(1) == Some("overlay"));
    let stats = observe(conn, &[BRIDGE, FORWARD]).await?;
    let forward = match &stats[1] {
        Some(_) => text(conn, FORWARD, 64).await?.trim() == "1",
        None => false,
    };
    Ok(Some(overlay && stats[0].is_some() && forward))
}

async fn swap<H: Host>(conn: &mut Conn<'_, H>) -> Result<Option<bool>, HostFailure> {
    let swaps = text(conn, "/proc/swaps", 16384).await?;
    Ok(Some(swaps.lines().count() <= 1))
}

async fn logical_cpus<H: Host>(conn: &mut Conn<'_, H>) -> Result<Option<u64>, HostFailure> {
    let online = text(conn, "/sys/devices/system/cpu/online", 4096).await?;
    let mut count = 0u64;
    for range in online.trim().split(',') {
        let (low, high) = range.split_once('-').unwrap_or((range, range));
        let (Some(low), Some(high)) = (number(low), number(high)) else {
            return Ok(None);
        };
        if high < low {
            return Ok(None);
        }
        count = count.saturating_add(high - low + 1);
    }
    Ok(Some(count))
}

async fn memory_bytes<H: Host>(conn: &mut Conn<'_, H>) -> Result<Option<u64>, HostFailure> {
    let meminfo = text(conn, "/proc/meminfo", 16384).await?;
    Ok(meminfo.lines().find_map(|line| {
        let rest = line.strip_prefix("MemTotal:")?.trim();
        number(rest.strip_suffix(" kB")?.trim())?.checked_mul(1024)
    }))
}

struct Storage {
    directory: String,
    identity: (u64, u64),
    available_bytes: Option<u64>,
    available_inodes: Option<u64>,
    required_bytes: u64,
}

async fn storage<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
) -> Result<Storage, HostFailure> {
    let images = IMAGES_DIR;
    let file = format!("{images}/{}", input.airgap_filename);
    let mut chain = vec!["/".to_owned()];
    let mut path = String::new();
    for part in images.trim_start_matches('/').split('/') {
        path.push('/');
        path.push_str(part);
        chain.push(path.clone());
    }
    chain.push(file);
    let names: Vec<&str> = chain.iter().map(String::as_str).collect();
    let stats = observe(conn, &names).await?;
    let (file, directories) = stats.split_last().ok_or_else(kit::integrity)?;
    let mut deepest = None;
    for (name, stat) in chain.iter().zip(directories) {
        match stat {
            Some(stat) if stat.kind == FileType::Directory => {
                deepest = Some((name.clone(), (stat.device, stat.inode)));
            }
            _ => break,
        }
    }
    let (directory, identity) = deepest.ok_or_else(kit::integrity)?;
    let paths = conn.paths();
    let step = Step {
        name: "statfs",
        commands: vec![Command::checked(
            format!(
                "{} -f -c '%a %S %d' -- {}",
                paths.tool(Tool::Stat),
                arg(&paths.at(&directory))?
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 96,
    };
    let reply = conn.run(&step, &[], kit::any_code).await?;
    let fields = super::super::listing::statfs_fields(&reply.stdout, ' ', 3);
    let (available_bytes, available_inodes) = match fields.as_deref() {
        Some([blocks, size, inodes]) => (blocks.checked_mul(*size), Some(*inodes)),
        _ => (None, None),
    };
    let missing = file.is_none();
    Ok(Storage {
        directory,
        identity,
        available_bytes,
        available_inodes,
        required_bytes: RESERVE + if missing { input.airgap_size } else { 0 },
    })
}

async fn destination_storage<H: Host>(
    conn: &mut Conn<'_, H>,
    directory: &str,
) -> Result<Option<bool>, HostFailure> {
    let paths = conn.paths();
    let mountinfo = text(conn, "/proc/self/mountinfo", 49152).await?;
    let mounts = kit::mount_types(&paths, mountinfo.as_bytes())?;
    if mounts.len() > TABLE_MAX {
        return Ok(None);
    }
    let holds = |point: &str| {
        point == "/" || directory == point || directory.starts_with(&format!("{point}/"))
    };
    let best = mounts
        .iter()
        .filter(|(point, _)| holds(point))
        .max_by_key(|(point, _)| point.len());
    Ok(Some(best.is_some_and(|(_, kind)| {
        matches!(kind.as_str(), "ext4" | "xfs" | "btrfs")
    })))
}

async fn interface<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
    end: Instant,
) -> Result<Option<bool>, HostFailure> {
    let name = &input.interface;
    let valid = !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
    if !valid {
        return Ok(Some(false));
    }
    let paths = conn.paths();
    let argv = [
        paths.tool(Tool::Ip),
        "-4".to_owned(),
        "-o".to_owned(),
        "addr".to_owned(),
        "show".to_owned(),
        "dev".to_owned(),
        arg(name)?,
    ];
    let Some((status, output)) = run_utility(conn, end, &argv, 16384).await? else {
        return Ok(None);
    };
    let wanted = input.node_ip.to_string();
    Ok(Some(
        status == 0
            && output.lines().any(|line| {
                let words: Vec<&str> = line.split_whitespace().collect();
                words.windows(2).any(|w| {
                    w[0] == "inet" && w[1].split_once('/').is_some_and(|(a, _)| a == wanted)
                })
            }),
    ))
}

async fn dns<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
    end: Instant,
) -> Result<Option<bool>, HostFailure> {
    let paths = conn.paths();
    for batch in input.endpoints.chunks(DNS_BATCH) {
        let mut argv = vec![
            paths.tool(Tool::Getent),
            "ahostsv4".to_owned(),
            "--".to_owned(),
        ];
        for name in batch {
            argv.push(arg(name)?);
        }
        let Some((status, output)) = run_utility(conn, end, &argv, 32768).await? else {
            return Ok(None);
        };
        if status != 0 {
            return Ok(Some(false));
        }
        for line in output.lines() {
            let Some(address) = line
                .split_whitespace()
                .next()
                .and_then(|a| a.parse::<Ipv4Addr>().ok())
            else {
                return Ok(None);
            };
            if input.pod_cidr.contains(address) || input.service_cidr.contains(address) {
                return Ok(Some(false));
            }
        }
    }
    Ok(Some(true))
}

async fn routes<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
    end: Instant,
) -> Result<Option<bool>, HostFailure> {
    let paths = conn.paths();
    let ip = paths.tool(Tool::Ip);
    let argv = [
        ip.clone(),
        "-4".to_owned(),
        "route".to_owned(),
        "show".to_owned(),
    ];
    let Some((status, output)) = run_utility(conn, end, &argv, 32768).await? else {
        return Ok(None);
    };
    if status != 0 {
        return Ok(Some(false));
    }
    let mut listed = 0usize;
    for line in output.lines() {
        listed += 1;
        if listed > TABLE_MAX {
            return Ok(None);
        }
        let device = {
            let words: Vec<&str> = line.split_whitespace().collect();
            words
                .windows(2)
                .find(|w| w[0] == "dev")
                .map(|w| w[1].to_owned())
        };
        if input.owned && device.as_deref().is_some_and(|d| K3S_LINKS.contains(&d)) {
            continue;
        }
        let mut words = line.split_whitespace();
        let mut first = words.next();
        if matches!(
            first,
            Some(
                "blackhole"
                    | "unreachable"
                    | "prohibit"
                    | "unicast"
                    | "local"
                    | "broadcast"
                    | "throw"
                    | "nat"
                    | "anycast"
                    | "multicast"
            )
        ) {
            first = words.next();
        }
        match first {
            None | Some("default") => {}
            Some(prefix) => {
                let Some(route) = Cidr::parse(prefix) else {
                    return Ok(None);
                };
                if route.overlaps(input.pod_cidr) || route.overlaps(input.service_cidr) {
                    return Ok(Some(false));
                }
            }
        }
    }
    for peer in &input.peers {
        let argv = [
            ip.clone(),
            "-4".to_owned(),
            "route".to_owned(),
            "get".to_owned(),
            peer.to_string(),
        ];
        let Some((status, _)) = run_utility(conn, end, &argv, 4096).await? else {
            return Ok(None);
        };
        if status != 0 {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

async fn clock<H: Host>(conn: &mut Conn<'_, H>, end: Instant) -> Result<Option<bool>, HostFailure> {
    let paths = conn.paths();
    let argv = [
        paths.tool(Tool::Timedatectl),
        "show".to_owned(),
        "-p".to_owned(),
        "NTPSynchronized".to_owned(),
        "--value".to_owned(),
    ];
    let Some((status, output)) = run_utility(conn, end, &argv, 256).await? else {
        return Ok(None);
    };
    Ok(Some(status == 0 && output.trim() == "yes"))
}

async fn ports<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &PrerequisiteInput,
    end: Instant,
) -> Result<Option<bool>, HostFailure> {
    let tcp: &[u16] = if input.server {
        &SERVER_PORTS
    } else {
        &AGENT_PORTS
    };
    let paths = conn.paths();
    let argv = [paths.tool(Tool::Ss), "-Hlntup".to_owned()];
    let Some((status, output)) = run_utility(conn, end, &argv, 32768).await? else {
        return Ok(None);
    };
    if status != 0 {
        return Ok(None);
    }
    let lines: Vec<&str> = output.lines().collect();
    if lines.len() > TABLE_MAX {
        return Ok(None);
    }
    let mut pids = std::collections::BTreeSet::new();
    for line in lines {
        let Some(listener) = listener(line) else {
            return Ok(None);
        };
        let conflict = match listener.protocol {
            "tcp" => tcp.contains(&listener.port),
            "udp" => listener.port == VXLAN_PORT,
            _ => return Ok(None),
        };
        if !conflict {
            continue;
        }
        if !input.owned {
            return Ok(Some(false));
        }
        match listener.holders {
            None if listener.protocol == "udp" => {}
            None => return Ok(Some(false)),
            Some(holders) if holders.is_empty() => return Ok(None),
            Some(holders) => pids.extend(holders),
        }
    }
    if pids.len() > HOLDERS_MAX {
        return Ok(None);
    }
    for pid in pids {
        let Some(exe) = executable(conn, pid).await? else {
            return Ok(None);
        };
        if exe != super::K3S && !exe.starts_with(K3S_DATA) {
            return Ok(Some(false));
        }
    }
    Ok(Some(true))
}

#[derive(Debug, PartialEq, Eq)]
struct Listener<'l> {
    protocol: &'l str,
    port: u16,
    holders: Option<Vec<u32>>,
}

fn listener(line: &str) -> Option<Listener<'_>> {
    let fields: Vec<&str> = line.split_whitespace().collect();
    let (protocol, local) = (*fields.first()?, *fields.get(4)?);
    let port = local.rsplit_once(':')?.1.parse::<u16>().ok()?;
    let holders = line.split_once("users:((").map(|(_, users)| {
        users
            .match_indices(",pid=")
            .filter_map(|(at, marker)| {
                let rest = &users[at + marker.len()..];
                let digits = rest
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(rest.len());
                rest[digits..]
                    .starts_with(",fd=")
                    .then(|| number(&rest[..digits]))
                    .flatten()
                    .and_then(|pid| u32::try_from(pid).ok())
            })
            .collect()
    });
    Some(Listener {
        protocol,
        port,
        holders,
    })
}

const HOLDERS_MAX: usize = 32;
const K3S_DATA: &str = "/var/lib/rancher/k3s/data/";
const K3S_LINKS: [&str; 7] = [
    "cni0",
    "nerdctl0",
    "flannel.1",
    "flannel-v6.1",
    "flannel-wg",
    "flannel-wg-v6",
    "kube-ipvs0",
];

async fn executable<H: Host>(
    conn: &mut Conn<'_, H>,
    pid: u32,
) -> Result<Option<String>, HostFailure> {
    let link = format!("/proc/{pid}/exe");
    if kit::observe_one(conn, &link).await?.is_none() {
        return Ok(None);
    }
    let target = super::link_target(conn, &link).await?;
    Ok(kit::production(&conn.paths(), &target).or(Some(target)))
}

