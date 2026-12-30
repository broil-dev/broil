// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use crate::k3s::host::{
    Host, HostSession, LockMode, LockName, Paths, Privilege, Room, StepReply,
    primitive::{self, FileType, Stat},
    status::{CodeMap, FailureClass, HostFailure, LockStatus, Outcome},
    step::{Command, Mark, Step, q},
    tools::Tool,
};
use broil_remote::exec::private::session::Nonce;
use tokio::time::Instant;
use zeroize::Zeroizing;

pub(crate) fn nonce() -> String {
    Nonce::random().hex()
}

pub(crate) fn integrity() -> HostFailure {
    HostFailure::integrity()
}

pub(crate) fn failed(class: FailureClass, detail: &str) -> HostFailure {
    HostFailure::failed(class, Some(detail))
}

pub(crate) fn any_code(_code: u8) -> Option<HostFailure> {
    Some(integrity())
}

pub(crate) fn absence(code: u8) -> Option<HostFailure> {
    (code != primitive::ABSENT).then(integrity)
}

pub(crate) fn reported(_code: u8) -> Option<HostFailure> {
    None
}

fn dead() -> HostFailure {
    HostFailure::interrupted(FailureClass::Transport)
}

pub(crate) struct Conn<'h, H: Host> {
    host: &'h mut H,
    privilege: Privilege,
    wide: bool,
    session: Option<H::Session>,
    steps: usize,
    room: Option<Room>,
    host_lock: Option<LockMode>,
    cache_lock: bool,
}

impl<'h, H: Host> Conn<'h, H> {
    pub(crate) async fn open(host: &'h mut H, privilege: Privilege) -> Result<Self, HostFailure> {
        Self::start(host, privilege, false).await
    }

    pub(crate) async fn open_wide(
        host: &'h mut H,
        privilege: Privilege,
    ) -> Result<Self, HostFailure> {
        Self::start(host, privilege, true).await
    }

    async fn start(host: &'h mut H, privilege: Privilege, wide: bool) -> Result<Self, HostFailure> {
        let session = if wide {
            host.open_state_output(privilege).await?
        } else {
            host.open(privilege).await?
        };
        Ok(Conn {
            host,
            privilege,
            wide,
            session: Some(session),
            steps: 0,
            room: None,
            host_lock: None,
            cache_lock: false,
        })
    }

    pub(crate) fn paths(&self) -> Paths {
        self.host.paths().clone()
    }

    fn writing(&self) -> bool {
        self.host_lock == Some(LockMode::Exclusive) || self.cache_lock
    }

    async fn reopen(&mut self) -> Result<(), HostFailure> {
        if let Some(session) = self.session.take() {
            session.close().await?;
        }
        let session = if self.wide {
            self.host.open_state_output(self.privilege).await?
        } else {
            self.host.open(self.privilege).await?
        };
        self.session = Some(session);
        self.steps = 0;
        self.room = None;
        if let Some(mode) = self.host_lock {
            if self.lock_frame(LockName::Host, mode).await? != LockStatus::Taken {
                return Err(integrity());
            }
        }
        if self.cache_lock
            && self
                .lock_frame(LockName::Cache, LockMode::Exclusive)
                .await?
                != LockStatus::Taken
        {
            return Err(integrity());
        }
        Ok(())
    }

    async fn renew(&mut self) -> Result<(), HostFailure> {
        if self.writing() {
            if let Some(session) = self.session.take() {
                session.close().await?;
            }
            return Err(HostFailure::restart());
        }
        self.reopen().await
    }

    async fn room(&mut self, bound: usize) -> Result<(), HostFailure> {
        let session = self.session.as_ref().ok_or_else(dead)?;
        if session.fits(bound) && self.room.as_ref().is_none_or(|room| room.fits(bound)) {
            return Ok(());
        }
        if self.steps == 0 {
            return Err(HostFailure::bound());
        }
        self.renew().await
    }

    async fn refused(&mut self, failure: HostFailure) -> Result<(), HostFailure> {
        if failure != HostFailure::bound() || self.steps == 0 {
            return Err(failure);
        }
        match self.session.take() {
            Some(session) => session.close().await.map_err(|_| failure)?,
            None => return Err(failure),
        }
        if self.writing() {
            return Err(HostFailure::restart());
        }
        self.reopen().await
    }

    fn settle(&mut self, result: &Result<StepReply, HostFailure>) {
        self.steps += 1;
        match result {
            Ok(reply) => self.room = Some(reply.room.clone()),
            Err(failure) if failure.outcome == Outcome::Interrupted => {
                self.session = None;
            }
            Err(_) => {}
        }
    }

    pub(crate) async fn run(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: CodeMap,
    ) -> Result<StepReply, HostFailure> {
        self.room(step.stdout_bound).await?;
        let session = self.session.as_mut().ok_or_else(dead)?;
        let mut result = session.run(step, payload, map).await;
        if let Err(failure) = &result {
            if *failure == HostFailure::bound() && self.steps > 0 {
                self.refused(failure.clone()).await?;
                let session = self.session.as_mut().ok_or_else(dead)?;
                result = session.run(step, payload, map).await;
            }
        }
        self.settle(&result);
        result
    }

    pub(crate) async fn run_by(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: CodeMap,
        deadline: Instant,
    ) -> Result<StepReply, HostFailure> {
        self.room(step.stdout_bound).await?;
        let session = self.session.as_mut().ok_or_else(dead)?;
        let outcome = tokio::time::timeout_at(deadline, session.run(step, payload, map)).await;
        let Ok(result) = outcome else {
            self.session = None;
            return Err(HostFailure::interrupted(FailureClass::Timeout));
        };
        self.settle(&result);
        result
    }

    pub(crate) async fn lock(
        &mut self,
        name: LockName,
        mode: LockMode,
    ) -> Result<LockStatus, HostFailure> {
        self.room(0).await?;
        self.lock_frame(name, mode).await
    }

    async fn lock_frame(
        &mut self,
        name: LockName,
        mode: LockMode,
    ) -> Result<LockStatus, HostFailure> {
        let session = self.session.as_mut().ok_or_else(dead)?;
        let result = session.lock(name, mode).await;
        if let Err(failure) = &result {
            if failure.outcome == Outcome::Interrupted {
                self.session = None;
            }
        }
        if let Ok(LockStatus::Taken) = result {
            match name {
                LockName::Host => self.host_lock = Some(mode),
                LockName::Cache => self.cache_lock = true,
            }
        }
        result
    }

    pub(crate) async fn lock_cache_by(
        &mut self,
        deadline: Instant,
    ) -> Result<Option<LockStatus>, HostFailure> {
        loop {
            if Instant::now() >= deadline {
                self.session = None;
                return Ok(None);
            }
            let attempt =
                tokio::time::timeout_at(deadline, self.lock(LockName::Cache, LockMode::Exclusive))
                    .await;
            match attempt {
                Err(_) => {
                    self.session = None;
                    return Ok(None);
                }
                Ok(Err(failure)) if failure == HostFailure::busy_writer() => continue,
                Ok(other) => return other.map(Some),
            }
        }
    }

    pub(crate) async fn finish<T>(self, result: Result<T, HostFailure>) -> Result<T, HostFailure> {
        let closed = self.close().await;
        let value = result?;
        closed.map(|()| value)
    }

    pub(crate) async fn close(mut self) -> Result<(), HostFailure> {
        match self.session.take() {
            Some(session) => session.close().await,
            None => Ok(()),
        }
    }
}

fn presence(paths: &[String]) -> Step {
    let mut commands = vec![Command::plain("set --")];
    commands.extend(paths.iter().map(|path| {
        let p = q(path);
        Command::plain(format!("[ -e {p} ] || [ -L {p} ] || set -- \"$@\" {p}"))
    }));
    commands.push(Command::plain("[ \"$#\" -eq 0 ] || printf '%s\\n' \"$@\""));
    Step {
        name: "presence",
        commands,
        stdout_bound: paths.iter().map(|p| p.len() + 1).sum(),
    }
}

fn stat_all(paths: &Paths, operands: &[String]) -> Step {
    let quoted: Vec<String> = operands.iter().map(|o| q(o)).collect();
    Step {
        name: "stat",
        commands: vec![Command::checked(
            format!(
                "{} -c '{}' -- {}",
                paths.tool(Tool::Stat),
                primitive::STAT_FORMAT,
                quoted.join(" ")
            ),
            10,
            Mark::None,
        )],
        stdout_bound: operands.iter().map(|o| o.len() + 160).sum(),
    }
}

const OBSERVE_CHUNK: usize = 40;

pub(crate) async fn observe<H: Host>(
    conn: &mut Conn<'_, H>,
    absolute: &[&str],
) -> Result<Vec<Option<Stat>>, HostFailure> {
    let paths = conn.paths();
    let mut out = Vec::with_capacity(absolute.len());
    for chunk in absolute.chunks(OBSERVE_CHUNK) {
        let prefixed: Vec<String> = chunk.iter().map(|p| paths.at(p)).collect();
        let reply = conn.run(&presence(&prefixed), &[], any_code).await?;
        let text = std::str::from_utf8(&reply.stdout).map_err(|_| integrity())?;
        let mut absent = vec![false; prefixed.len()];
        for line in text.lines() {
            let index = prefixed
                .iter()
                .position(|p| p == line)
                .ok_or_else(integrity)?;
            absent[index] = true;
        }
        let present: Vec<String> = prefixed
            .iter()
            .zip(&absent)
            .filter(|(_, a)| !**a)
            .map(|(p, _)| p.clone())
            .collect();
        let mut stats = if present.is_empty() {
            Vec::new()
        } else {
            let reply = conn.run(&stat_all(&paths, &present), &[], any_code).await?;
            let stats =
                primitive::parse_stat(&reply.stdout, present.len()).map_err(|_| integrity())?;
            for (stat, operand) in stats.iter().zip(&present) {
                if &stat.name != operand {
                    return Err(integrity());
                }
            }
            stats
        }
        .into_iter();
        for gone in absent {
            out.push(if gone { None } else { stats.next() });
        }
    }
    Ok(out)
}

pub(crate) async fn observe_one<H: Host>(
    conn: &mut Conn<'_, H>,
    absolute: &str,
) -> Result<Option<Stat>, HostFailure> {
    Ok(observe(conn, &[absolute]).await?.pop().flatten())
}

pub(crate) async fn read<H: Host>(
    conn: &mut Conn<'_, H>,
    absolute: &str,
    bound: usize,
) -> Result<Zeroizing<Vec<u8>>, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(
            &primitive::read_bounded(&paths, absolute, bound),
            &[],
            any_code,
        )
        .await?;
    if reply.stdout.len() > bound {
        return Err(HostFailure::failed(FailureClass::Bound, None));
    }
    Ok(reply.stdout)
}

pub(crate) async fn hash<H: Host>(
    conn: &mut Conn<'_, H>,
    absolute: &str,
) -> Result<String, HostFailure> {
    let paths = conn.paths();
    let reply = conn
        .run(&primitive::hash(&paths, absolute), &[], any_code)
        .await?;
    let digest = primitive::parse_sha256(&reply.stdout).map_err(|_| integrity())?;
    Ok(primitive::hex(&digest))
}

pub(crate) async fn names<H: Host>(
    conn: &mut Conn<'_, H>,
    dir: &str,
    pattern: &str,
) -> Result<Vec<String>, HostFailure> {
    let paths = conn.paths();
    let step = super::super::listing::names(&paths, dir, pattern).map_err(|_| integrity())?;
    let reply = conn.run(&step, &[], any_code).await?;
    let text = std::str::from_utf8(&reply.stdout).map_err(|_| integrity())?;
    let mut out = Vec::new();
    for name in text.lines() {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(integrity());
        }
        out.push(name.to_owned());
    }
    for prefix in [TEMPORARY, PARTIAL] {
        if pattern == format!("{prefix}*") && !out.iter().all(|n| nonce_name(n, prefix)) {
            return Err(integrity());
        }
    }
    out.sort();
    Ok(out)
}

pub(crate) const TEMPORARY: &str = ".broil-tmp-";
pub(crate) const PARTIAL: &str = ".partial-";

pub(crate) fn nonce_name(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|nonce| {
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

pub(crate) fn production(paths: &Paths, printed: &str) -> Option<String> {
    paths.production_path(printed).map(str::to_owned)
}

pub(crate) fn private_dir(stat: &Stat) -> bool {
    stat.kind == FileType::Directory && stat.uid == 0 && stat.mode & 0o022 == 0
}

pub(crate) fn root_file(stat: &Stat, mode: u32) -> bool {
    stat.kind == FileType::Regular && stat.uid == 0 && stat.links == 1 && stat.mode & 0o7777 == mode
}

pub(crate) fn within(path: &str, root: &str) -> bool {
    path == root
        || path
            .strip_prefix(root.trim_end_matches('/'))
            .is_some_and(|rest| rest.starts_with('/'))
}

pub(crate) fn mount_points(paths: &Paths, mountinfo: &[u8]) -> Result<Vec<String>, HostFailure> {
    let text = std::str::from_utf8(mountinfo).map_err(|_| integrity())?;
    let mut points = Vec::new();
    for line in text.lines() {
        let field = line.split(' ').nth(4).ok_or_else(integrity)?;
        let point = unescape(field).ok_or_else(integrity)?;
        if let Some(point) = production(paths, &point) {
            points.push(point);
        }
    }
    Ok(points)
}

pub(crate) fn mount_types(
    paths: &Paths,
    mountinfo: &[u8],
) -> Result<Vec<(String, String)>, HostFailure> {
    let text = std::str::from_utf8(mountinfo).map_err(|_| integrity())?;
    let mut mounts = Vec::new();
    for line in text.lines() {
        let (left, right) = line.split_once(" - ").ok_or_else(integrity)?;
        let field = left.split(' ').nth(4).ok_or_else(integrity)?;
        let point = unescape(field).ok_or_else(integrity)?;
        let kind = right.split(' ').next().ok_or_else(integrity)?;
        if let Some(point) = production(paths, &point) {
            mounts.push((point, kind.to_owned()));
        }
    }
    Ok(mounts)
}

fn unescape(field: &str) -> Option<String> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let digits = bytes.get(i + 1..i + 4)?;
            if !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                return None;
            }
            let value = u32::from(digits[0] - b'0') * 64
                + u32::from(digits[1] - b'0') * 8
                + u32::from(digits[2] - b'0');
            out.push(u8::try_from(value).ok()?);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
