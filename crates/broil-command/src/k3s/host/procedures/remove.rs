// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::EffectOutcome;
use super::assets::kit::{self, Conn, any_code, integrity, observe, reported, within};
use super::inspect::{self, CLAIM, HostFacts, InspectInput, LIBEXEC, LOCK, RANCHER, ROOT, UNITS};
use crate::k3s::host::{
    Host, LockMode, LockName, Paths, Privilege,
    primitive::{self, FileType},
    status::{FailureClass, HostFailure, LockStatus, Outcome},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use serde_json::{Value, json};
use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    fn tool(self) -> Tool {
        match self {
            Family::V4 => Tool::Iptables,
            Family::V6 => Tool::Ip6tables,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemovalEffect {
    StopServices,
    RemoveK3s,
    DeleteReplica,
    DeleteHostRecords,
}

impl RemovalEffect {
    pub const ALL: [RemovalEffect; 4] = [
        RemovalEffect::StopServices,
        RemovalEffect::RemoveK3s,
        RemovalEffect::DeleteReplica,
        RemovalEffect::DeleteHostRecords,
    ];

    pub fn name(self) -> &'static str {
        match self {
            RemovalEffect::StopServices => "stop-services",
            RemovalEffect::RemoveK3s => "remove-k3s",
            RemovalEffect::DeleteReplica => "delete-replica",
            RemovalEffect::DeleteHostRecords => "delete-host-records",
        }
    }
}

pub struct RemoveInput {
    pub inspect: InspectInput,
    pub expected: Value,
}

#[derive(Debug)]
pub struct RemoveResult {
    pub effects: Vec<(RemovalEffect, EffectOutcome)>,
    pub failure: Option<HostFailure>,
}

pub fn row(facts: &HostFacts) -> Value {
    json!({
        "claim": facts.claim.as_ref().map(inspect::ClaimFact::public),
        "installation": facts.installation.name(),
        "paths": facts.paths,
        "profile_sha256": facts.profile.sha256,
        "replicas": facts.replicas,
        "units": facts.units,
    })
}

const CHAINS: [&str; 3] = ["KUBE-", "CNI-", "FLANNEL"];
const TABLES: [&str; 3] = ["filter", "nat", "mangle"];
const LINK_NAMES: [&str; 7] = [
    "cni0",
    "nerdctl0",
    "flannel.1",
    "flannel-v6.1",
    "flannel-wg",
    "flannel-wg-v6",
    "kube-ipvs0",
];
const RUNTIME: [&str; 3] = ["/run/k3s", RANCHER, "/var/lib/kubelet"];
const STORAGE: &str = "/var/lib/rancher/k3s/storage";
const SYNCTHING: &str = "/var/lib/broil-k3s-replication/bin/syncthing";
const RECORDS: [&str; 2] = [
    "/var/lib/broil-k3s-incoming",
    "/var/lib/broil-k3s-replication",
];
const COMMANDS: usize = 80;

fn numbered(texts: Vec<String>, mark: Mark) -> Vec<Command> {
    texts
        .into_iter()
        .enumerate()
        .map(|(i, text)| Command::checked(text, 10 + i as u8, mark))
        .collect()
}


pub fn is_active(paths: &Paths, unit: &str) -> Result<Step, QuoteError> {
    Ok(Step {
        name: "is-active",
        commands: numbered(
            vec![format!(
                "{} is-active -- {}",
                paths.tool(Tool::Systemctl),
                quote(unit)?
            )],
            Mark::None,
        ),
        stdout_bound: 256,
    })
}

pub fn stop_buildkit(paths: &Paths) -> Step {
    Step {
        name: "stop-buildkit",
        commands: numbered(
            vec![format!(
                "{} stop -- 'broil-buildkit.service'",
                paths.tool(Tool::Systemctl)
            )],
            Mark::None,
        ),
        stdout_bound: 1024,
    }
}

pub fn stop_units(paths: &Paths, units: &[String]) -> Result<Step, QuoteError> {
    let tool = paths.tool(Tool::Systemctl);
    let mut texts = Vec::new();
    for unit in units {
        let unit = quote(unit)?;
        texts.push(format!("{tool} stop -- {unit}"));
        texts.push(format!("{tool} disable -- {unit}"));
    }
    Ok(Step {
        name: "stop-units",
        commands: numbered(texts, Mark::None),
        stdout_bound: 4096,
    })
}

pub fn processes(paths: &Paths) -> Step {
    Step {
        name: "processes",
        commands: numbered(
            vec![format!(
                "{} -P {} -mindepth 1 -maxdepth 1 -name '[0-9]*' -printf '%f\\n'",
                paths.tool(Tool::Find),
                q(&paths.at("/proc"))
            )],
            Mark::None,
        ),
        stdout_bound: 32768,
    }
}

pub fn process(paths: &Paths, pid: u32) -> Step {
    Step {
        name: "process",
        commands: numbered(
            vec![
                format!(
                    "{} -P {} -maxdepth 0 -printf '%l\\n'",
                    paths.tool(Tool::Find),
                    q(&paths.at(&format!("/proc/{pid}/exe")))
                ),
                format!(
                    "{} -- {}",
                    paths.tool(Tool::Cat),
                    q(&paths.at(&format!("/proc/{pid}/stat")))
                ),
            ],
            Mark::None,
        ),
        stdout_bound: 4096,
    }
}

pub fn kill(_paths: &Paths, pids: &[u32]) -> Step {
    let pids: Vec<String> = pids.iter().map(u32::to_string).collect();
    Step {
        name: "kill",
        commands: numbered(
            vec![format!("kill -KILL {}", pids.join(" "))],
            Mark::Removal,
        ),
        stdout_bound: 1024,
    }
}

pub fn mountinfo(paths: &Paths) -> Step {
    Step {
        name: "mountinfo",
        commands: numbered(
            vec![format!(
                "{} -- {}",
                paths.tool(Tool::Cat),
                q(&paths.at("/proc/self/mountinfo"))
            )],
            Mark::None,
        ),
        stdout_bound: 49152,
    }
}

pub fn umount(paths: &Paths, points: &[String]) -> Result<Step, QuoteError> {
    let texts = points
        .iter()
        .map(|p| {
            Ok(format!(
                "{} -- {}",
                paths.tool(Tool::Umount),
                quote(&paths.at(p))?
            ))
        })
        .collect::<Result<Vec<_>, QuoteError>>()?;
    Ok(Step {
        name: "umount",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}

pub fn netns_list(paths: &Paths) -> Step {
    Step {
        name: "netns-list",
        commands: numbered(
            vec![format!("{} netns list", paths.tool(Tool::Ip))],
            Mark::None,
        ),
        stdout_bound: 16384,
    }
}

pub fn netns_delete(paths: &Paths, names: &[String]) -> Result<Step, QuoteError> {
    let texts = names
        .iter()
        .map(|n| {
            Ok(format!(
                "{} netns delete {}",
                paths.tool(Tool::Ip),
                quote(n)?
            ))
        })
        .collect::<Result<Vec<_>, QuoteError>>()?;
    Ok(Step {
        name: "netns-delete",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}

pub fn links(paths: &Paths) -> Step {
    Step {
        name: "links",
        commands: numbered(
            vec![format!("{} -o link show", paths.tool(Tool::Ip))],
            Mark::None,
        ),
        stdout_bound: 32768,
    }
}

pub fn links_delete(paths: &Paths, names: &[String]) -> Result<Step, QuoteError> {
    let texts = names
        .iter()
        .map(|n| {
            Ok(format!(
                "{} link delete {}",
                paths.tool(Tool::Ip),
                quote(n)?
            ))
        })
        .collect::<Result<Vec<_>, QuoteError>>()?;
    Ok(Step {
        name: "links-delete",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}

pub fn rules(paths: &Paths, family: Family, table: &str) -> Result<Step, QuoteError> {
    let text = if table == "filter" {
        format!("{} -S", paths.tool(family.tool()))
    } else {
        format!("{} -t {} -S", paths.tool(family.tool()), quote(table)?)
    };
    Ok(Step {
        name: "rules",
        commands: numbered(vec![text], Mark::None),
        stdout_bound: 49152,
    })
}

pub fn rules_delete(
    paths: &Paths,
    family: Family,
    table: &str,
    jumps: &[(String, usize)],
    chains: &[String],
) -> Result<Step, QuoteError> {
    let tool = paths.tool(family.tool());
    let t = quote(table)?;
    let mut texts = Vec::new();
    for (chain, number) in jumps {
        texts.push(format!("{tool} -t {t} -D {} {number}", quote(chain)?));
    }
    for chain in chains {
        texts.push(format!("{tool} -t {t} -F {}", quote(chain)?));
    }
    for chain in chains {
        texts.push(format!("{tool} -t {t} -X {}", quote(chain)?));
    }
    Ok(Step {
        name: "rules-delete",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}

pub fn ipsets(paths: &Paths) -> Step {
    Step {
        name: "ipsets",
        commands: numbered(
            vec![format!("{} list -n", paths.tool(Tool::Ipset))],
            Mark::None,
        ),
        stdout_bound: 32768,
    }
}

pub fn ipsets_destroy(paths: &Paths, names: &[String]) -> Result<Step, QuoteError> {
    let texts = names
        .iter()
        .map(|n| Ok(format!("{} destroy {}", paths.tool(Tool::Ipset), quote(n)?)))
        .collect::<Result<Vec<_>, QuoteError>>()?;
    Ok(Step {
        name: "ipsets-destroy",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}

pub fn nft_tables(paths: &Paths) -> Step {
    Step {
        name: "nft-tables",
        commands: numbered(
            vec![format!("{} list tables", paths.tool(Tool::Nft))],
            Mark::None,
        ),
        stdout_bound: 16384,
    }
}

pub fn nft_delete(paths: &Paths, tables: &[(&str, &str)]) -> Result<Step, QuoteError> {
    let mut texts = Vec::new();
    for (family, name) in tables {
        let family = if matches!(*family, "ip" | "ip6") {
            (*family).to_owned()
        } else {
            quote(family)?
        };
        texts.push(format!(
            "{} delete table {family} {}",
            paths.tool(Tool::Nft),
            quote(name)?
        ));
    }
    Ok(Step {
        name: "nft-delete",
        commands: numbered(texts, Mark::Removal),
        stdout_bound: 1024,
    })
}


fn readiness(detail: &str) -> HostFailure {
    HostFailure::failed(FailureClass::Readiness, Some(detail))
}

fn mount_failure(_code: u8) -> Option<HostFailure> {
    Some(readiness("mount"))
}

fn network_failure(_code: u8) -> Option<HostFailure> {
    Some(readiness("network"))
}

fn services_failure(_code: u8) -> Option<HostFailure> {
    Some(readiness("services"))
}

fn text(stdout: &[u8]) -> Result<&str, HostFailure> {
    std::str::from_utf8(stdout).map_err(|_| integrity())
}

pub async fn remove_host<H: Host>(host: &mut H, input: &RemoveInput) -> RemoveResult {
    let mut attempts = 0;
    let mut approved = false;
    let mut done: Vec<RemovalEffect> = Vec::new();
    loop {
        let mut result = remove_once(host, input, &mut approved).await;
        for (effect, outcome) in &mut result.effects {
            if *outcome == EffectOutcome::Unchanged && done.contains(effect) {
                *outcome = EffectOutcome::Done;
            }
        }
        match result.failure.clone() {
            Some(failure) if failure.is_restart() => {
                attempts += 1;
                if attempts > crate::k3s::host::status::RESTARTS {
                    return RemoveResult {
                        failure: Some(HostFailure::bound()),
                        ..result
                    };
                }
                done.extend(
                    result
                        .effects
                        .iter()
                        .filter(|(_, outcome)| *outcome == EffectOutcome::Done)
                        .map(|(effect, _)| *effect),
                );
            }
            _ => return result,
        }
    }
}

async fn remove_once<H: Host>(
    host: &mut H,
    input: &RemoveInput,
    approved: &mut bool,
) -> RemoveResult {
    let mut effects: Vec<(RemovalEffect, EffectOutcome)> = RemovalEffect::ALL
        .iter()
        .map(|e| (*e, EffectOutcome::NotRun))
        .collect();
    let mut conn = match Conn::open_wide(host, Privilege::Privileged).await {
        Ok(conn) => conn,
        Err(failure) => {
            return RemoveResult {
                effects,
                failure: Some(failure),
            };
        }
    };
    let failure = match begin(&mut conn, input, approved).await {
        Ok(facts) => {
            let mut failure = None;
            for (effect, outcome) in &mut effects {
                let result = match effect {
                    RemovalEffect::StopServices => stop_services(&mut conn, &facts).await,
                    RemovalEffect::RemoveK3s => remove_k3s(&mut conn, &facts).await,
                    RemovalEffect::DeleteReplica => delete_replica(&mut conn, &facts, input).await,
                    RemovalEffect::DeleteHostRecords => {
                        delete_host_records(&mut conn, &facts).await
                    }
                };
                match result {
                    Ok(done) => *outcome = done,
                    Err(cut) => {
                        *outcome = if cut.outcome == Outcome::Interrupted {
                            EffectOutcome::Interrupted
                        } else {
                            EffectOutcome::Failed
                        };
                        failure = Some(cut);
                        break;
                    }
                }
            }
            failure
        }
        Err(refused) => Some(refused),
    };
    let failure = conn.finish(failure.map_or(Ok(()), Err)).await.err();
    RemoveResult { effects, failure }
}

async fn begin<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &RemoveInput,
    approved: &mut bool,
) -> Result<HostFacts, HostFailure> {
    match conn.lock(LockName::Host, LockMode::Exclusive).await? {
        LockStatus::Taken | LockStatus::NoFile => {}
        LockStatus::Held => return Err(HostFailure::busy_writer()),
    }
    let facts = inspect::facts(conn, &input.inspect).await?;
    if !*approved {
        if row(&facts) != input.expected {
            return Err(HostFailure::failed(
                FailureClass::Ownership,
                Some("stale-approval"),
            ));
        }
        *approved = true;
    }
    if !facts.mounted.is_empty() {
        return Err(readiness("mount"));
    }
    Ok(facts)
}

fn done(changed: bool) -> EffectOutcome {
    if changed {
        EffectOutcome::Done
    } else {
        EffectOutcome::Unchanged
    }
}

struct Proc {
    exe: Option<String>,
    parent: u32,
    state: char,
}

async fn read_process<H: Host>(
    conn: &mut Conn<'_, H>,
    pid: u32,
) -> Result<Option<Proc>, HostFailure> {
    let paths = conn.paths();
    let reply = conn.run(&process(&paths, pid), &[], reported).await?;
    if reply.status != 0 {
        return Ok(None);
    }
    let out = text(&reply.stdout)?;
    let (exe, stat) = out.split_once('\n').ok_or_else(integrity)?;
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    let fields: Vec<&str> = stat
        .rsplit_once(')')
        .ok_or_else(integrity)?
        .1
        .split_whitespace()
        .collect();
    let state = fields
        .first()
        .and_then(|s| s.chars().next())
        .ok_or_else(integrity)?;
    let parent = fields
        .get(1)
        .and_then(|p| p.parse().ok())
        .ok_or_else(integrity)?;
    Ok(Some(Proc {
        exe: paths.production_path(exe).map(str::to_owned),
        parent,
        state,
    }))
}

fn k3s_executable(exe: &str) -> bool {
    exe == inspect::K3S
        || exe == inspect::STOCK
        || exe == SYNCTHING
        || exe.starts_with("/var/lib/rancher/k3s/data/")
}

async fn pids<H: Host>(conn: &mut Conn<'_, H>) -> Result<Vec<u32>, HostFailure> {
    let paths = conn.paths();
    let reply = conn.run(&processes(&paths), &[], any_code).await?;
    text(&reply.stdout)?
        .lines()
        .map(|l| {
            (!l.is_empty() && l.bytes().all(|b| b.is_ascii_digit()))
                .then(|| l.parse::<u32>().ok())
                .flatten()
                .ok_or_else(integrity)
        })
        .collect()
}

async fn end_processes<H: Host>(conn: &mut Conn<'_, H>) -> Result<bool, HostFailure> {
    let mut table = Vec::new();
    for pid in pids(conn).await? {
        if let Some(p) = read_process(conn, pid).await? {
            table.push((pid, p));
        }
    }
    let mut doomed: Vec<u32> = table
        .iter()
        .filter(|(_, p)| {
            p.exe.as_deref().is_some_and(k3s_executable) && !matches!(p.state, 'Z' | 'X')
        })
        .map(|(pid, _)| *pid)
        .collect();
    let mut i = 0;
    while i < doomed.len() {
        let parent = doomed[i];
        for (pid, p) in &table {
            if p.parent == parent && !doomed.contains(pid) && !matches!(p.state, 'Z' | 'X') {
                doomed.push(*pid);
            }
        }
        i += 1;
    }
    if doomed.is_empty() {
        return Ok(false);
    }
    let paths = conn.paths();
    for chunk in doomed.chunks(200) {
        conn.run(&kill(&paths, chunk), &[], reported).await?;
    }
    for _ in 0..50 {
        let mut alive = false;
        for pid in &doomed {
            if read_process(conn, *pid)
                .await?
                .is_some_and(|p| !matches!(p.state, 'Z' | 'X'))
            {
                alive = true;
                break;
            }
        }
        if !alive {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    Err(readiness("processes"))
}

async fn stop_services<H: Host>(
    conn: &mut Conn<'_, H>,
    facts: &HostFacts,
) -> Result<EffectOutcome, HostFailure> {
    let paths = conn.paths();
    let mut changed = false;
    let step = is_active(&paths, inspect::BUILDKIT).map_err(|_| integrity())?;
    let reply = conn.run(&step, &[], reported).await?;
    let state = text(&reply.stdout)?.trim();
    if !matches!(state, "inactive" | "failed" | "unknown" | "") {
        conn.run(&stop_buildkit(&paths), &[], services_failure)
            .await?;
        changed = true;
    }
    if !facts.units.is_empty() {
        let step = stop_units(&paths, &facts.units).map_err(|_| integrity())?;
        conn.run(&step, &[], services_failure).await?;
        changed = true;
    }
    changed |= end_processes(conn).await?;
    Ok(done(changed))
}

async fn mount_points<H: Host>(conn: &mut Conn<'_, H>) -> Result<Vec<String>, HostFailure> {
    let paths = conn.paths();
    let reply = conn.run(&mountinfo(&paths), &[], any_code).await?;
    kit::mount_points(&paths, &reply.stdout)
}

fn below(points: &[String]) -> Vec<String> {
    let mut out: Vec<String> = points
        .iter()
        .filter(|p| {
            (RUNTIME.iter().any(|r| p.starts_with(&format!("{r}/"))) && !within(p, STORAGE))
                || p.strip_prefix("/run/netns/cni-")
                    .is_some_and(|n| !n.is_empty() && !n.contains('/'))
        })
        .cloned()
        .collect();
    out.sort_by_key(|p| std::cmp::Reverse(p.matches('/').count()));
    out
}

async fn delete<H: Host>(
    conn: &mut Conn<'_, H>,
    path: &str,
    points: &[String],
    keep: Option<&str>,
) -> Result<bool, HostFailure> {
    let paths = conn.paths();
    let Some(stat) = kit::observe_one(conn, path).await? else {
        return Ok(false);
    };
    if stat.kind != FileType::Directory {
        conn.run(&primitive::remove_file(&paths, path), &[], any_code)
            .await?;
        return Ok(true);
    }
    if let Some(keep) = keep {
        let mut changed = false;
        for child in kit::names(conn, path, "*").await? {
            if child != keep {
                changed |= Box::pin(delete(conn, &format!("{path}/{child}"), points, None)).await?;
            }
        }
        return Ok(changed);
    }
    if points.iter().any(|p| within(p, path)) {
        return Err(readiness("mount"));
    }
    conn.run(&primitive::remove_tree(&paths, path), &[], any_code)
        .await?;
    Ok(true)
}

fn unit_file(path: &str) -> bool {
    path.strip_prefix(UNITS)
        .and_then(|rest| rest.strip_prefix('/'))
        .is_some_and(|name| inspect::UNIT_NAMES.contains(&name))
}

fn record(path: &str) -> bool {
    RECORDS.contains(&path)
        || path.starts_with(&format!("{ROOT}/"))
        || unit_file(path)
        || path.starts_with(&format!("{LIBEXEC}/.broil-k3s."))
        || path.starts_with(&format!("{LIBEXEC}/.broil-nerdctl"))
}

async fn remove_k3s<H: Host>(
    conn: &mut Conn<'_, H>,
    facts: &HostFacts,
) -> Result<EffectOutcome, HostFailure> {
    let paths = conn.paths();
    let mut changed = false;
    let points = mount_points(conn).await?;
    for chunk in below(&points).chunks(COMMANDS) {
        let step = umount(&paths, chunk).map_err(|_| integrity())?;
        conn.run(&step, &[], mount_failure).await?;
        changed = true;
    }
    let points = mount_points(conn).await?;
    if !below(&points).is_empty() {
        return Err(readiness("mount"));
    }
    changed |= network(conn).await?;
    if facts.replicas.is_empty() {
        changed |= delete(conn, CLAIM, &points, None).await?;
    }
    for path in &facts.paths {
        if !record(path) {
            let keep = (path == RANCHER).then_some("storage");
            changed |= delete(conn, path, &points, keep).await?;
        }
    }
    Ok(done(changed))
}

type Chains = (Vec<(String, usize)>, Vec<String>);

fn chains_of(dump: &str) -> Result<Chains, HostFailure> {
    let ours = |name: &str| CHAINS.iter().any(|c| name.starts_with(c));
    let mut counts = std::collections::HashMap::<String, usize>::new();
    let (mut jumps, mut chains) = (Vec::new(), Vec::new());
    for line in dump.lines() {
        let words: Vec<&str> = line.split_whitespace().collect();
        match words.first() {
            Some(&"-N") => {
                let name = words.get(1).ok_or_else(integrity)?;
                if ours(name) {
                    chains.push((*name).to_owned());
                }
            }
            Some(&"-A") => {
                let chain = words.get(1).ok_or_else(integrity)?;
                let n = counts.entry((*chain).to_owned()).or_insert(0);
                *n += 1;
                let jumps_ours = words
                    .windows(2)
                    .any(|w| matches!(w[0], "-j" | "-g" | "--jump" | "--goto") && ours(w[1]));
                if !ours(chain) && jumps_ours {
                    jumps.push(((*chain).to_owned(), *n));
                }
            }
            _ => {}
        }
    }
    jumps.reverse();
    Ok((jumps, chains))
}

async fn network<H: Host>(conn: &mut Conn<'_, H>) -> Result<bool, HostFailure> {
    let paths = conn.paths();
    let mut changed = false;
    let reply = conn.run(&netns_list(&paths), &[], network_failure).await?;
    let spaces: Vec<String> = text(&reply.stdout)?
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .filter(|n| n.starts_with("cni-"))
        .map(str::to_owned)
        .collect();
    for chunk in spaces.chunks(COMMANDS) {
        let step = netns_delete(&paths, chunk).map_err(|_| integrity())?;
        conn.run(&step, &[], network_failure).await?;
        changed = true;
    }
    let reply = conn.run(&links(&paths), &[], network_failure).await?;
    let mut present = Vec::new();
    for line in text(&reply.stdout)?.lines() {
        if let Some(name) = line.split(':').nth(1) {
            let name = name.trim();
            let name = name.split('@').next().unwrap_or(name);
            present.push(name.to_owned());
        }
    }
    let doomed: Vec<String> = LINK_NAMES
        .iter()
        .filter(|n| present.iter().any(|p| p == *n))
        .map(|n| (*n).to_owned())
        .collect();
    if !doomed.is_empty() {
        let step = links_delete(&paths, &doomed).map_err(|_| integrity())?;
        conn.run(&step, &[], network_failure).await?;
        changed = true;
    }
    for family in [Family::V4, Family::V6] {
        for table in TABLES {
            let step = rules(&paths, family, table).map_err(|_| integrity())?;
            let reply = conn.run(&step, &[], network_failure).await?;
            let (jumps, chains) = chains_of(text(&reply.stdout)?)?;
            if jumps.is_empty() && chains.is_empty() {
                continue;
            }
            changed = true;
            if jumps.len() + 2 * chains.len() <= COMMANDS {
                let step = rules_delete(&paths, family, table, &jumps, &chains)
                    .map_err(|_| integrity())?;
                conn.run(&step, &[], network_failure).await?;
                continue;
            }
            for chunk in jumps.chunks(COMMANDS) {
                let step =
                    rules_delete(&paths, family, table, chunk, &[]).map_err(|_| integrity())?;
                conn.run(&step, &[], network_failure).await?;
            }
            for step in chain_steps(&paths, family, table, &chains)? {
                conn.run(&step, &[], network_failure).await?;
            }
        }
    }
    let reply = conn.run(&ipsets(&paths), &[], network_failure).await?;
    let sets: Vec<String> = text(&reply.stdout)?
        .split_whitespace()
        .filter(|n| n.starts_with("KUBE-"))
        .map(str::to_owned)
        .collect();
    for chunk in sets.chunks(COMMANDS) {
        let step = ipsets_destroy(&paths, chunk).map_err(|_| integrity())?;
        conn.run(&step, &[], network_failure).await?;
        changed = true;
    }
    let reply = conn.run(&nft_tables(&paths), &[], network_failure).await?;
    let listed: Vec<&str> = text(&reply.stdout)?.lines().map(str::trim).collect();
    let tables: Vec<(&str, &str)> = ["ip", "ip6"]
        .into_iter()
        .filter(|f| listed.contains(&format!("table {f} kube-proxy").as_str()))
        .map(|f| (f, "kube-proxy"))
        .collect();
    if !tables.is_empty() {
        let step = nft_delete(&paths, &tables).map_err(|_| integrity())?;
        conn.run(&step, &[], network_failure).await?;
        changed = true;
    }
    Ok(changed)
}

fn chain_steps(
    paths: &Paths,
    family: Family,
    table: &str,
    chains: &[String],
) -> Result<Vec<Step>, HostFailure> {
    let tool = paths.tool(family.tool());
    let t = quote(table).map_err(|_| integrity())?;
    let mut steps = Vec::new();
    for flag in ["-F", "-X"] {
        for chunk in chains.chunks(COMMANDS) {
            let texts = chunk
                .iter()
                .map(|c| Ok(format!("{tool} -t {t} {flag} {}", quote(c)?)))
                .collect::<Result<Vec<_>, QuoteError>>()
                .map_err(|_| integrity())?;
            steps.push(Step {
                name: "rules-delete",
                commands: numbered(texts, Mark::Removal),
                stdout_bound: 1024,
            });
        }
    }
    Ok(steps)
}

async fn delete_replica<H: Host>(
    conn: &mut Conn<'_, H>,
    facts: &HostFacts,
    input: &RemoveInput,
) -> Result<EffectOutcome, HostFailure> {
    if facts.replicas.is_empty() {
        return Ok(EffectOutcome::Unchanged);
    }
    let mut scopes = vec![&input.inspect.scope];
    if let Some(claim) = &facts.claim {
        scopes.push(&claim.scope);
    }
    for path in &facts.replicas {
        let points = mount_points(conn).await?;
        let Some(stat) = kit::observe_one(conn, path).await? else {
            continue;
        };
        if !inspect::replica(conn, path, &stat, &scopes, &points).await? {
            return Err(HostFailure::failed(
                FailureClass::Ownership,
                Some("replica"),
            ));
        }
        delete(conn, path, &points, None).await?;
    }
    let points = mount_points(conn).await?;
    delete(conn, CLAIM, &points, None).await?;
    Ok(EffectOutcome::Done)
}

async fn delete_host_records<H: Host>(
    conn: &mut Conn<'_, H>,
    facts: &HostFacts,
) -> Result<EffectOutcome, HostFailure> {
    let paths = conn.paths();
    let points = mount_points(conn).await?;
    let mut changed = false;
    for path in &facts.paths {
        if record(path) && path != LOCK && !unit_file(path) {
            changed |= delete(conn, path, &points, None).await?;
        }
    }
    if !facts.units.is_empty() {
        for unit in &facts.units {
            delete(conn, &format!("{UNITS}/{unit}"), &points, None).await?;
        }
        let step = Step {
            name: "daemon-reload",
            commands: numbered(
                vec![format!("{} daemon-reload", paths.tool(Tool::Systemctl))],
                Mark::None,
            ),
            stdout_bound: 1024,
        };
        conn.run(&step, &[], services_failure).await?;
        changed = true;
    }
    if facts.paths.iter().any(|p| p == LOCK) {
        changed |= delete(conn, LOCK, &points, None).await?;
    }
    let left = observe(conn, &[CLAIM]).await?;
    if left[0].is_some() {
        return Err(integrity());
    }
    Ok(done(changed))
}
