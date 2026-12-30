// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use crate::k3s::host::{
    Paths,
    step::{Command, Mark, QuoteError, Step, quote},
    tools::Tool,
};

pub fn names(paths: &Paths, dir: &str, pattern: &str) -> Result<Step, QuoteError> {
    Ok(Step {
        name: "list-names",
        commands: vec![Command::checked(
            format!(
                "{} -P {} -mindepth 1 -maxdepth 1 -name {} -printf '%f\\n'",
                paths.tool(Tool::Find),
                quote(&paths.at(dir))?,
                quote(pattern)?
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 16384,
    })
}

pub fn statfs(paths: &Paths, dir: &str) -> Step {
    Step {
        name: "statfs",
        commands: vec![Command::checked(
            format!(
                "{} -f -c '%a %S' -- {}",
                paths.tool(Tool::Stat),
                crate::k3s::host::step::q(&paths.at(dir))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 64,
    }
}

pub fn parse_statfs(stdout: &[u8]) -> Option<u64> {
    match statfs_fields(stdout, ' ', 2)?.as_slice() {
        [blocks, size] => blocks.checked_mul(*size),
        _ => None,
    }
}

pub(crate) fn statfs_fields(stdout: &[u8], separator: char, count: usize) -> Option<Vec<u64>> {
    let text = std::str::from_utf8(stdout).ok()?.strip_suffix('\n')?;
    let fields = text
        .split(separator)
        .map(|s| {
            (!s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| s.parse::<u64>().ok())
                .flatten()
        })
        .collect::<Option<Vec<u64>>>()?;
    (fields.len() == count).then_some(fields)
}
