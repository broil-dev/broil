// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verb(&'static str);

impl Verb {
    pub fn name(self) -> &'static str {
        self.0
    }
    pub fn named(name: &str) -> Option<Self> {
        LEAVES.iter().find(|v| v.0 == name).map(|v| Self(v.0))
    }
    pub fn grammar(self) -> &'static str {
        LEAVES.iter().find(|v| v.0 == self.0).expect("fixed leaf").1
    }
}

pub fn group(name: &str) -> Option<&'static str> {
    GROUPS.iter().find(|v| v.0 == name).map(|v| v.0)
}

pub const LEAVES: &[(&str, &str, &str)] = &[
    (
        "list",
        "",
        "List declared targets in the active environment.",
    ),
    (
        "show",
        "<target>",
        "Inspect one target declaration without external access.",
    ),
    (
        "plan",
        "<target> --action <action> [--member <name>] [--observe]",
        "Preview one action. Live observation requires --observe.",
    ),
    (
        "provision",
        "<target>",
        "Install the pinned K3s executable, action profile and kernel settings on every member's machine.",
    ),
    (
        "create",
        "<target> [--recreate --approve <digest>]",
        "Create and verify the declared cluster and infrastructure.",
    ),
    (
        "reset",
        "<target> --approve <digest>",
        "Delete application namespaces and objects while keeping K3s and its add-ons.",
    ),
    (
        "node join",
        "<target> <member>",
        "Join one declared member through the ordered membership gates.",
    ),
    (
        "node join-agents",
        "<target>",
        "Join remaining declared agents in bounded ordered waves.",
    ),
    (
        "access check",
        "<target>",
        "Verify isolated administrative access to the selected cluster.",
    ),
    (
        "access export",
        "<target> --output <path>",
        "Write explicitly requested private administrator access to a new file.",
    ),
    (
        "operation list",
        "<target>",
        "List this target's recorded infrastructure operations.",
    ),
    (
        "operation show",
        "<target> <operation-id>",
        "Inspect one recorded request and its ordered observations.",
    ),
];

const GROUPS: &[(&str, &str)] = &[
    ("", "Manage declared K3s infrastructure."),
    ("node", "Join declared members to an owned cluster."),
    (
        "access",
        "Verify or explicitly export isolated administrator access.",
    ),
    ("operation", "Inspect recorded infrastructure operations."),
];

pub fn help(path: &str) -> &'static [u8] {
    match path {
        "list" => b"Usage: broil k3s list [--non-interactive] [--format table|json]\n\nList declared targets in the active environment.\n",
        "show" => b"Usage: broil k3s show <target> [--non-interactive] [--format table|json]\n\nInspect one target declaration without external access.\n",
        "plan" => b"Usage: broil k3s plan <target> --action <action> [--member <name>] [--observe] [--non-interactive] [--format table|json]\n\nPreview one action. Live observation requires --observe.\n",
        "provision" => b"Usage: broil k3s provision <target> [--non-interactive] [--format table|json]\n\nInstall the pinned K3s executable, action profile and kernel settings on every member's machine.\n",
        "create" => b"Usage: broil k3s create <target> [--recreate --approve <digest>] [--non-interactive] [--format table|json]\n\nCreate and verify the declared cluster and infrastructure.\n",
        "reset" => b"Usage: broil k3s reset <target> --approve <digest> [--non-interactive] [--format table|json]\n\nDelete application namespaces and objects while keeping K3s and its add-ons.\n",
        "node join" => b"Usage: broil k3s node join <target> <member> [--non-interactive] [--format table|json]\n\nJoin one declared member through the ordered membership gates.\n",
        "node join-agents" => b"Usage: broil k3s node join-agents <target> [--non-interactive] [--format table|json]\n\nJoin remaining declared agents in bounded ordered waves.\n",
        "access check" => b"Usage: broil k3s access check <target> [--non-interactive] [--format table|json]\n\nVerify isolated administrative access to the selected cluster.\n",
        "access export" => b"Usage: broil k3s access export <target> --output <path> [--non-interactive] [--format table|json]\n\nWrite explicitly requested private administrator access to a new file.\n",
        "operation list" => b"Usage: broil k3s operation list <target> [--non-interactive] [--format table|json]\n\nList this target's recorded infrastructure operations.\n",
        "operation show" => b"Usage: broil k3s operation show <target> <operation-id> [--non-interactive] [--format table|json]\n\nInspect one recorded request and its ordered observations.\n",
        "" => b"Usage: broil k3s <command> [args...]\n\nManage declared K3s infrastructure.\n\nCommands:\n  access            Verify or explicitly export isolated administrator access.\n  create            Create and verify the declared cluster and infrastructure.\n  list              List declared targets in the active environment.\n  node              Join declared members to an owned cluster.\n  operation         Inspect recorded infrastructure operations.\n  plan              Preview one action. Live observation requires --observe.\n  provision         Install the pinned K3s executable, action profile and kernel settings on every member's machine.\n  reset             Delete application namespaces and objects while keeping K3s and its add-ons.\n  show              Inspect one target declaration without external access.\n",
        "node" => b"Usage: broil k3s node <command> [args...]\n\nJoin declared members to an owned cluster.\n\nCommands:\n  join              Join one declared member through the ordered membership gates.\n  join-agents       Join remaining declared agents in bounded ordered waves.\n",
        "access" => b"Usage: broil k3s access <command> [args...]\n\nVerify or explicitly export isolated administrator access.\n\nCommands:\n  check             Verify isolated administrative access to the selected cluster.\n  export            Write explicitly requested private administrator access to a new file.\n",
        "operation" => b"Usage: broil k3s operation <command> [args...]\n\nInspect recorded infrastructure operations.\n\nCommands:\n  list              List this target's recorded infrastructure operations.\n  show              Inspect one recorded request and its ordered observations.\n",
        _ => unreachable!("closed K3s help topic"),
    }
}
