// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{layout, paths::Paths, tools::Tool};
use broil_core::k3s::Role;

pub const K3S: &str = "/usr/local/libexec/broil-k3s";
pub const CONFIG: &str = "/etc/rancher/k3s/config.yaml";

pub fn unit_path(role: Role) -> &'static str {
    match role {
        Role::Server => "/etc/systemd/system/broil-k3s.service",
        Role::Agent => "/etc/systemd/system/broil-k3s-agent.service",
    }
}

pub fn list_path(owner: &str) -> String {
    layout::owner_path(owner, "service/guard.sha256")
}

pub fn render_unit(paths: &Paths, role: Role, owner: &str) -> String {
    let (description, command) = match role {
        Role::Server => ("server", "server"),
        Role::Agent => ("agent", "agent"),
    };
    let log = paths.at(&layout::owner_path(owner, "service/service.log"));
    format!(
        "[Unit]\nDescription=Broil K3s {description} ({owner})\nAfter=network-online.target\nWants=network-online.target\n\
StartLimitIntervalSec=300s\nStartLimitBurst=5\n\n[Service]\nType=simple\nUMask=0022\n\
ExecStartPre={sha256sum} --check --status {list}\nExecStart={k3s} {command} --config {config}\n\
StandardOutput=append:{log}\nStandardError=append:{log}\nKillMode=process\nDelegate=yes\nLimitNOFILE=1048576\n\
LimitNPROC=infinity\nLimitCORE=0\nTasksMax=infinity\nTimeoutStartSec=0\nRestart=always\nRestartSec=5s\n\n\
[Install]\nWantedBy=multi-user.target\n",
        sha256sum = paths.tool(Tool::Sha256sum),
        list = paths.at(&list_path(owner)),
        k3s = paths.at(K3S),
        config = paths.at(CONFIG),
    )
}

pub fn unit(role: Role, owner: &str) -> String {
    render_unit(&Paths::production(), role, owner)
}

fn sha256(bytes: &[u8]) -> String {
    super::primitive::sha256_hex(bytes)
}

pub fn render_checksum_list(paths: &Paths, role: Role, owner: &str, config: &[u8]) -> String {
    format!(
        "{}  {}\n{}  {}\n{}  {}\n",
        layout::k3s_sha256(),
        paths.at(K3S),
        sha256(config),
        paths.at(CONFIG),
        sha256(render_unit(paths, role, owner).as_bytes()),
        paths.at(unit_path(role)),
    )
}

pub fn checksum_list(role: Role, owner: &str, config: &[u8]) -> String {
    render_checksum_list(&Paths::production(), role, owner, config)
}

pub fn guard_sha256(list: &str) -> String {
    sha256(list.as_bytes())
}
