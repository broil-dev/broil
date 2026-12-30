// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    paths::Paths,
    primitive::ParseError,
    step::{Command, Step, q},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub enum Tool {
    Cat,
    Chmod,
    Chown,
    Cp,
    Dd,
    Env,
    Head,
    Install,
    Ln,
    Mkdir,
    Mv,
    Rm,
    Sha256sum,
    Stat,
    Sync,
    Timeout,
    Find,
    Flock,
    Umount,
    Swapoff,
    Getent,
    Gzip,
    Tar,
    Curl,
    Systemctl,
    Timedatectl,
    Modprobe,
    Sysctl,
    Ip,
    Ss,
    Iptables,
    Ip6tables,
    IptablesSave,
    Ipset,
    Nft,
    Sudo,
}

const TABLE: [Tool; 36] = [
    Tool::Cat,
    Tool::Chmod,
    Tool::Chown,
    Tool::Cp,
    Tool::Dd,
    Tool::Env,
    Tool::Head,
    Tool::Install,
    Tool::Ln,
    Tool::Mkdir,
    Tool::Mv,
    Tool::Rm,
    Tool::Sha256sum,
    Tool::Stat,
    Tool::Sync,
    Tool::Timeout,
    Tool::Find,
    Tool::Flock,
    Tool::Umount,
    Tool::Swapoff,
    Tool::Getent,
    Tool::Gzip,
    Tool::Tar,
    Tool::Curl,
    Tool::Systemctl,
    Tool::Timedatectl,
    Tool::Modprobe,
    Tool::Sysctl,
    Tool::Ip,
    Tool::Ss,
    Tool::Iptables,
    Tool::Ip6tables,
    Tool::IptablesSave,
    Tool::Ipset,
    Tool::Nft,
    Tool::Sudo,
];

impl Tool {
    pub fn path(self) -> &'static str {
        match self {
            Tool::Cat => "/usr/bin/cat",
            Tool::Chmod => "/usr/bin/chmod",
            Tool::Chown => "/usr/bin/chown",
            Tool::Cp => "/usr/bin/cp",
            Tool::Dd => "/usr/bin/dd",
            Tool::Env => "/usr/bin/env",
            Tool::Head => "/usr/bin/head",
            Tool::Install => "/usr/bin/install",
            Tool::Ln => "/usr/bin/ln",
            Tool::Mkdir => "/usr/bin/mkdir",
            Tool::Mv => "/usr/bin/mv",
            Tool::Rm => "/usr/bin/rm",
            Tool::Sha256sum => "/usr/bin/sha256sum",
            Tool::Stat => "/usr/bin/stat",
            Tool::Sync => "/usr/bin/sync",
            Tool::Timeout => "/usr/bin/timeout",
            Tool::Find => "/usr/bin/find",
            Tool::Flock => "/usr/bin/flock",
            Tool::Umount => "/usr/bin/umount",
            Tool::Swapoff => "/usr/sbin/swapoff",
            Tool::Getent => "/usr/bin/getent",
            Tool::Gzip => "/usr/bin/gzip",
            Tool::Tar => "/usr/bin/tar",
            Tool::Curl => "/usr/bin/curl",
            Tool::Systemctl => "/usr/bin/systemctl",
            Tool::Timedatectl => "/usr/bin/timedatectl",
            Tool::Modprobe => "/usr/sbin/modprobe",
            Tool::Sysctl => "/usr/sbin/sysctl",
            Tool::Ip => "/usr/bin/ip",
            Tool::Ss => "/usr/bin/ss",
            Tool::Iptables => "/usr/sbin/iptables",
            Tool::Ip6tables => "/usr/sbin/ip6tables",
            Tool::IptablesSave => "/usr/sbin/iptables-save",
            Tool::Ipset => "/usr/sbin/ipset",
            Tool::Nft => "/usr/sbin/nft",
            Tool::Sudo => "/usr/bin/sudo",
        }
    }

    pub fn package(self) -> &'static str {
        match self {
            Tool::Cat
            | Tool::Chmod
            | Tool::Chown
            | Tool::Cp
            | Tool::Dd
            | Tool::Env
            | Tool::Head
            | Tool::Install
            | Tool::Ln
            | Tool::Mkdir
            | Tool::Mv
            | Tool::Rm
            | Tool::Sha256sum
            | Tool::Stat
            | Tool::Sync
            | Tool::Timeout => "coreutils",
            Tool::Find => "findutils",
            Tool::Flock => "util-linux",
            Tool::Umount | Tool::Swapoff => "mount",
            Tool::Getent => "libc-bin",
            Tool::Gzip => "gzip",
            Tool::Tar => "tar",
            Tool::Curl => "curl",
            Tool::Systemctl | Tool::Timedatectl => "systemd",
            Tool::Modprobe => "kmod",
            Tool::Sysctl => "procps",
            Tool::Ip | Tool::Ss => "iproute2",
            Tool::Iptables | Tool::Ip6tables | Tool::IptablesSave => "iptables",
            Tool::Ipset => "ipset",
            Tool::Nft => "nftables",
            Tool::Sudo => "sudo",
        }
    }
}

pub fn table() -> &'static [Tool] {
    &TABLE
}

pub fn required(sudo_route: bool) -> Vec<Tool> {
    TABLE
        .iter()
        .copied()
        .filter(|t| sudo_route || *t != Tool::Sudo)
        .collect()
}

pub fn check(paths: &Paths, sudo_route: bool) -> Step {
    let required = required(sudo_route);
    let commands = required
        .iter()
        .map(|tool| {
            let path = q(&paths.tool(*tool));
            Command::plain(format!(
                "[ -f {path} ] && [ -x {path} ] || printf '%s\\n' {path}"
            ))
        })
        .collect();
    let stdout_bound = TABLE.iter().map(|t| paths.tool(*t).len() + 1).sum();
    Step {
        name: "tools",
        commands,
        stdout_bound,
    }
}

pub fn parse_missing(
    stdout: &[u8],
    paths: &Paths,
    sudo_route: bool,
) -> Result<Vec<Tool>, ParseError> {
    let text = std::str::from_utf8(stdout).map_err(|_| ParseError::Malformed)?;
    if text.is_empty() {
        return Ok(Vec::new());
    }
    let body = text.strip_suffix('\n').ok_or(ParseError::Malformed)?;
    let required = required(sudo_route);
    let mut missing: Vec<Tool> = Vec::new();
    for line in body.split('\n') {
        let tool = required
            .iter()
            .copied()
            .find(|t| paths.tool(*t) == line)
            .ok_or(ParseError::Malformed)?;
        if missing.last().is_some_and(|last| *last >= tool) {
            return Err(ParseError::Malformed);
        }
        missing.push(tool);
    }
    Ok(missing)
}

fn sorted(missing: &[Tool]) -> Vec<Tool> {
    let mut tools = missing.to_vec();
    tools.sort();
    tools.dedup();
    tools
}

fn join(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [init @ .., last] => format!("{} and {last}", init.join(", ")),
    }
}

pub fn refusal_detail(machine: &str, target: &str, missing: &[Tool]) -> String {
    let tools = sorted(missing);
    let lacks: Vec<String> = tools
        .iter()
        .map(|t| format!("{} from package {}", t.path(), t.package()))
        .collect();
    let mut packages: Vec<String> = Vec::new();
    for tool in &tools {
        if !packages.iter().any(|p| p == tool.package()) {
            packages.push(tool.package().to_owned());
        }
    }
    format!(
        "{machine} lacks {}, so add {} to the packages of a remote provision profile of {machine}, run remote provision -m {machine}, then run k3s provision {target} again",
        join(&lacks),
        join(&packages)
    )
}

pub fn missing_tools_fact(missing: &[Tool]) -> serde_json::Value {
    serde_json::Value::Array(
        sorted(missing)
            .iter()
            .map(|t| serde_json::json!({"package": t.package(), "path": t.path()}))
            .collect(),
    )
}
