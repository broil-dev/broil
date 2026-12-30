// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    Error, FailureClass, LocalImages,
    nerdctl::{self, passthrough, preflight},
    plan::plan,
    process::Processes,
    run::{Host, run},
};
use std::{ffi::OsString, io::Write, os::unix::process::CommandExt, path::Path, process::Command};

pub struct BuildRequest<'a> {
    pub root: &'a Path,
    pub images: &'a LocalImages,
    pub operands: &'a [String],
    pub tag: &'a str,
    pub push: Option<&'a str>,
}

pub fn build(
    request: &BuildRequest<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> Result<(), Error> {
    let plan = plan(
        request.root,
        request.images,
        request.operands,
        request.tag,
        request.push,
    )?;
    let caller: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let facts = nerdctl::facts(&caller)?;
    let mut processes = Processes::new(stderr);
    let route = preflight(&facts, &caller, &mut processes)?;
    let parallelism = std::thread::available_parallelism().map_err(|error| {
        Error::new(
            FailureClass::Capability,
            format!("image build: cannot read this machine's available parallelism: {error}"),
        )
    })?;
    processes.listen().map_err(|error| {
        Error::new(
            FailureClass::Capability,
            format!("image build: cannot install the SIGINT and SIGTERM handler: {error}"),
        )
    })?;
    let host = Host {
        route,
        caller: &caller,
        parallelism,
    };
    run(&plan, &host, &mut processes, stdout)
}

pub fn nerdctl(args: &[OsString]) -> Result<i32, Error> {
    let caller: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let facts = nerdctl::facts(&caller)?;
    let mut stderr = std::io::stderr();
    let route = preflight(&facts, &caller, &mut Processes::new(&mut stderr))?;
    let invocation = passthrough(route, &caller, args);
    let Some((program, rest)) = invocation.argv.split_first() else {
        return Err(Error::new(
            FailureClass::Tool,
            "the nerdctl invocation has no program",
        ));
    };
    let error = Command::new(program)
        .args(rest)
        .envs(invocation.env.iter().map(|(k, v)| (k, v)))
        .exec();
    Err(Error::new(
        FailureClass::Tool,
        format!("cannot run {}: {error}", program.to_string_lossy()),
    ))
}
