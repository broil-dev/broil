// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    Error, FailureClass,
    run::{Executor, Exit, Finished, finish},
};
use std::{
    ffi::{OsStr, OsString},
    io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

pub(crate) const NERDCTL: &str = "/usr/local/libexec/broil-nerdctl/bin/nerdctl";
const BIN: &str = "/usr/local/libexec/broil-nerdctl/bin";
const NERDCTL_TOML: &str = "/usr/local/libexec/broil-nerdctl/nerdctl.toml";
pub(crate) const BUILDKIT: &str = "unix:///run/broil-buildkit/buildkitd.sock";
const SOCKET: &str = "/run/k3s/containerd/containerd.sock";
const GLOBAL: [&str; 10] = [
    "--address",
    SOCKET,
    "--namespace",
    "k8s.io",
    "--data-root",
    "/var/lib/broil-nerdctl",
    "--cni-path",
    "/usr/local/libexec/broil-nerdctl/libexec/cni",
    "--cni-netconfpath",
    "/var/lib/broil-nerdctl/cni/net.d",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Root,
    Sudo,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invocation {
    pub argv: Vec<OsString>,
    pub env: Vec<(OsString, OsString)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Facts {
    pub euid: u32,
    pub sudo_on_path: bool,
    pub installed: Option<Installed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub uid: u32,
    pub mode: u32,
    pub regular: bool,
}

pub fn passthrough(route: Route, caller: &[(OsString, OsString)], args: &[OsString]) -> Invocation {
    nerdctl(route, caller, true, args.iter().cloned())
}

pub(crate) fn build_nerdctl(
    route: Route,
    caller: &[(OsString, OsString)],
    args: impl IntoIterator<Item = OsString>,
) -> Invocation {
    nerdctl(route, caller, false, args)
}

fn nerdctl(
    route: Route,
    caller: &[(OsString, OsString)],
    buildkit: bool,
    args: impl IntoIterator<Item = OsString>,
) -> Invocation {
    let mut program: Vec<OsString> = vec![NERDCTL.into()];
    program.extend(GLOBAL.iter().map(OsString::from));
    program.extend(args);
    routed(route, environment(caller, buildkit), program)
}

const ROOT_SBIN: [&str; 3] = ["/usr/local/sbin", "/usr/sbin", "/sbin"];

fn environment(caller: &[(OsString, OsString)], buildkit: bool) -> Vec<(OsString, OsString)> {
    let mut env = Vec::with_capacity(4);
    let mut path = OsString::from(BIN);
    let inherited = lookup(caller, "PATH").filter(|p| !p.is_empty());
    if let Some(inherited) = inherited {
        path.push(":");
        path.push(inherited);
    }
    for directory in ROOT_SBIN {
        let listed = inherited.is_some_and(|inherited| {
            std::env::split_paths(inherited).any(|entry| entry == Path::new(directory))
        });
        if !listed {
            path.push(":");
            path.push(directory);
        }
    }
    env.push(("PATH".into(), path));
    env.push(("NERDCTL_TOML".into(), NERDCTL_TOML.into()));
    if buildkit && lookup(caller, "BUILDKIT_HOST").is_none() {
        env.push(("BUILDKIT_HOST".into(), BUILDKIT.into()));
    }
    let docker = lookup(caller, "DOCKER_CONFIG")
        .map(OsStr::to_os_string)
        .or_else(|| lookup(caller, "HOME").map(|home| Path::new(home).join(".docker").into()));
    if let Some(docker) = docker {
        env.push(("DOCKER_CONFIG".into(), docker));
    }
    env
}

fn lookup<'a>(caller: &'a [(OsString, OsString)], name: &str) -> Option<&'a OsStr> {
    caller
        .iter()
        .rev()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_os_str())
}

fn routed(route: Route, env: Vec<(OsString, OsString)>, program: Vec<OsString>) -> Invocation {
    match route {
        Route::Root => Invocation { argv: program, env },
        Route::Sudo => {
            let mut argv: Vec<OsString> = ["sudo", "-n", "--preserve-env", "--", "/usr/bin/env"]
                .iter()
                .map(OsString::from)
                .collect();
            argv.extend(env.into_iter().map(|(key, value)| {
                let mut pair = key;
                pair.push("=");
                pair.push(value);
                pair
            }));
            argv.extend(program);
            Invocation {
                argv,
                env: Vec::new(),
            }
        }
    }
}

pub(crate) fn facts(caller: &[(OsString, OsString)]) -> Result<Facts, Error> {
    let installed = match std::fs::symlink_metadata(NERDCTL) {
        Ok(metadata) => Some(Installed {
            uid: metadata.uid(),
            mode: metadata.permissions().mode() & 0o7777,
            regular: metadata.file_type().is_file(),
        }),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            None
        }
        Err(error) => {
            return Err(Error::new(
                FailureClass::Tool,
                format!("cannot check broil's nerdctl at {NERDCTL}: {error}"),
            ));
        }
    };
    let sudo_on_path = lookup(caller, "PATH").is_some_and(|path| {
        std::env::split_paths(path).any(|directory| {
            std::fs::metadata(directory.join("sudo"))
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    });
    Ok(Facts {
        euid: rustix::process::geteuid().as_raw(),
        sudo_on_path,
        installed,
    })
}

pub fn preflight(
    facts: &Facts,
    caller: &[(OsString, OsString)],
    executor: &mut dyn Executor,
) -> Result<Route, Error> {
    let installed = facts
        .installed
        .as_ref()
        .is_some_and(|i| i.regular && i.uid == 0 && i.mode & 0o111 != 0);
    if !installed {
        return Err(Error::new(
            FailureClass::Tool,
            "broil's nerdctl is not installed on this machine. \
             Run broil k3s provision for a target this machine is a member of",
        ));
    }
    let route = if facts.euid == 0 {
        Route::Root
    } else {
        if !facts.sudo_on_path {
            return Err(Error::new(
                FailureClass::Capability,
                "nerdctl needs root and sudo is not installed. Run as root",
            ));
        }
        let sudo = Invocation {
            argv: ["sudo", "-n", "true"].iter().map(OsString::from).collect(),
            env: Vec::new(),
        };
        let finished = check(executor, &sudo, "sudo -n true")?;
        if finished.exit != Exit::Code(0) {
            return Err(Error::new(
                FailureClass::Capability,
                "sudo asks for a password. Allow passwordless sudo for this user, or run as root",
            ));
        }
        Route::Sudo
    };
    let test = routed(
        route,
        environment(caller, false),
        ["test", "-S", SOCKET].iter().map(OsString::from).collect(),
    );
    let finished = check(executor, &test, "test -S")?;
    match finished.exit {
        Exit::Code(0) => Ok(route),
        Exit::Code(1) => Err(Error::new(
            FailureClass::Capability,
            "K3s's containerd is not running on this machine \
             (no /run/k3s/containerd/containerd.sock). \
             Start K3s with broil k3s create, or run this on a member",
        )),
        other => Err(Error::new(
            FailureClass::Capability,
            format!(
                "cannot check K3s's containerd on this machine (test {})",
                other.describe()
            ),
        )),
    }
}

fn check(
    executor: &mut dyn Executor,
    invocation: &Invocation,
    what: &str,
) -> Result<Finished, Error> {
    let job = executor.spawn(invocation, None).map_err(|error| {
        Error::new(
            FailureClass::Capability,
            format!("cannot run {what}: {error}"),
        )
    })?;
    match finish(executor, job) {
        Ok(Ok(finished)) => Ok(finished),
        Ok(Err(signal)) => Err(Error::new(
            FailureClass::Cancellation,
            format!("stopped by {}", signal.name()),
        )),
        Err(error) => Err(Error::new(
            FailureClass::Capability,
            format!("cannot wait for {what}: {error}"),
        )),
    }
}
