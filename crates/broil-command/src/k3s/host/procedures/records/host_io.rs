// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::super::super::{
    Host, HostSession, LockMode, LockName, Privilege, StepReply,
    paths::Paths,
    primitive::{self, FileType, Stat},
    status::{CodeMap, FailureClass, HostFailure, LockStatus},
    step::{Command, Mark, Step, q},
    tools::Tool,
};
use super::super::assets::kit;
use super::Records;
use crate::k3s::state::canonical;
use broil_remote::exec::private::session::Nonce;
use serde_json::Value;
use zeroize::Zeroizing;

pub(in super::super) const STATE_DIR: &str = "/var/lib/broil/k3s";
pub(in super::super) const CLAIM: &str = "/var/lib/broil/k3s/machine-claim.json";
pub(in super::super) const PROFILE: &str = "/var/lib/broil/k3s/action-profile.json";
const RECORD_BOUND: usize = 16384;

pub(in super::super) fn failed(class: FailureClass) -> HostFailure {
    HostFailure::failed(class, None)
}

pub(in super::super) use super::super::assets::kit::integrity;

pub(in super::super) fn ownership() -> HostFailure {
    failed(FailureClass::Ownership)
}

pub(in super::super) use crate::k3s::host::primitive::sha256_hex;

pub(in super::super) fn codes_integrity(_code: u8) -> Option<HostFailure> {
    Some(integrity())
}

fn inspect_codes(code: u8) -> Option<HostFailure> {
    match code {
        primitive::ABSENT => None,
        _ => Some(integrity()),
    }
}

pub(in super::super) fn no_codes(_code: u8) -> Option<HostFailure> {
    Some(integrity())
}

pub(in super::super) struct Run<'h, H: Host> {
    host: &'h mut H,
    mode: LockMode,
    session: Option<H::Session>,
    steps: usize,
    room: Option<crate::k3s::host::Room>,
    state_output: bool,
}

impl<'h, H: Host> Run<'h, H> {
    pub(in super::super) async fn open(
        host: &'h mut H,
        mode: LockMode,
    ) -> Result<Self, HostFailure> {
        Self::open_as(host, mode, false).await
    }

    pub(in super::super) async fn open_state_output(
        host: &'h mut H,
        mode: LockMode,
    ) -> Result<Self, HostFailure> {
        Self::open_as(host, mode, true).await
    }

    async fn open_as(
        host: &'h mut H,
        mode: LockMode,
        state_output: bool,
    ) -> Result<Self, HostFailure> {
        let mut run = Run {
            host,
            mode,
            session: None,
            state_output,
            steps: 0,
            room: None,
        };
        match run.reopen().await {
            Ok(()) => Ok(run),
            Err(failure) => Err(run.abandon(failure).await),
        }
    }

    pub(in super::super) fn paths(&self) -> &Paths {
        self.host.paths()
    }

    async fn reopen(&mut self) -> Result<(), HostFailure> {
        if let Some(session) = self.session.take() {
            session.close().await?;
        }
        let session = if self.state_output {
            self.host.open_state_output(Privilege::Privileged).await?
        } else {
            self.host.open(Privilege::Privileged).await?
        };
        let session = self.session.insert(session);
        match session.lock(LockName::Host, self.mode).await? {
            LockStatus::Taken => {}
            LockStatus::NoFile => return Err(ownership()),
            LockStatus::Held => return Err(HostFailure::busy_writer()),
        }
        self.steps = 0;
        self.room = None;
        Ok(())
    }

    async fn renew(&mut self) -> Result<(), HostFailure> {
        if self.mode == LockMode::Exclusive {
            if let Some(session) = self.session.take() {
                session.close().await?;
            }
            return Err(HostFailure::restart());
        }
        self.reopen().await
    }

    pub(in super::super) async fn step(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: CodeMap,
    ) -> Result<StepReply, HostFailure> {
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| HostFailure::interrupted(FailureClass::Transport))?;
        let bound = step.stdout_bound;
        if !(session.fits(bound) && self.room.as_ref().is_none_or(|room| room.fits(bound))) {
            if self.steps == 0 {
                return Err(HostFailure::bound());
            }
            self.renew().await?;
        }
        let session = self
            .session
            .as_mut()
            .ok_or_else(|| HostFailure::interrupted(FailureClass::Transport))?;
        let mut reply = session.run(step, payload, map).await;
        if let Err(failure) = &reply {
            if *failure == HostFailure::bound() && self.steps > 0 {
                let failure = failure.clone();
                let session = self.session.take().ok_or_else(|| failure.clone())?;
                session.close().await.map_err(|_| failure)?;
                if self.mode == LockMode::Exclusive {
                    return Err(HostFailure::restart());
                }
                self.reopen().await?;
                let session = self
                    .session
                    .as_mut()
                    .ok_or_else(|| HostFailure::interrupted(FailureClass::Transport))?;
                reply = session.run(step, payload, map).await;
            }
        }
        self.steps += 1;
        if let Ok(reply) = &reply {
            self.room = Some(reply.room.clone());
        }
        reply
    }

    pub(in super::super) async fn finish<T>(
        self,
        result: Result<T, HostFailure>,
    ) -> Result<T, HostFailure> {
        match result {
            Ok(value) => {
                self.close().await?;
                Ok(value)
            }
            Err(failure) => Err(self.abandon(failure).await),
        }
    }

    async fn abandon(self, failure: HostFailure) -> HostFailure {
        if let Err(_secondary) = self.close().await {
        }
        failure
    }

    async fn close(mut self) -> Result<(), HostFailure> {
        match self.session.take() {
            Some(session) => session.close().await,
            None => Ok(()),
        }
    }

    pub(in super::super) async fn stat(&mut self, path: &str) -> Result<Option<Stat>, HostFailure> {
        let step = primitive::inspect(self.paths(), path);
        let reply = self.step(&step, &[], inspect_codes).await?;
        if reply.status == u32::from(primitive::ABSENT) {
            return Ok(None);
        }
        let mut stats = primitive::parse_stat(&reply.stdout, 1).map_err(|_| integrity())?;
        Ok(stats.pop())
    }

    pub(in super::super) async fn stat_components(
        &mut self,
        path: &str,
    ) -> Result<Option<Vec<Stat>>, HostFailure> {
        let step = primitive::inspect_components(self.paths(), path);
        let count = self.paths().components(path).len();
        let reply = self.step(&step, &[], inspect_codes).await?;
        if reply.status == u32::from(primitive::ABSENT) {
            return Ok(None);
        }
        let stats = primitive::parse_stat(&reply.stdout, count).map_err(|_| integrity())?;
        if stats.is_empty()
            || stats[..stats.len() - 1]
                .iter()
                .any(|s| s.kind != FileType::Directory)
        {
            return Err(ownership());
        }
        Ok(Some(stats))
    }

    pub(in super::super) async fn hash(&mut self, path: &str) -> Result<String, HostFailure> {
        let step = primitive::hash(self.paths(), path);
        let reply = self.step(&step, &[], codes_integrity).await?;
        let digest = primitive::parse_sha256(&reply.stdout).map_err(|_| integrity())?;
        Ok(primitive::hex(&digest))
    }

    pub(in super::super) async fn read(
        &mut self,
        path: &str,
        bound: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HostFailure> {
        let step = primitive::read_bounded(self.paths(), path, bound);
        self.read_step(&step, bound).await
    }

    pub(in super::super) async fn read_step(
        &mut self,
        step: &Step,
        bound: usize,
    ) -> Result<Zeroizing<Vec<u8>>, HostFailure> {
        let reply = self.step(step, &[], codes_integrity).await?;
        if reply.stdout.len() > bound {
            return Err(failed(FailureClass::Bound));
        }
        Ok(reply.stdout)
    }

    pub(in super::super) async fn read_private(
        &mut self,
        path: &str,
        mode: u32,
        bound: usize,
    ) -> Result<Option<Zeroizing<Vec<u8>>>, HostFailure> {
        let Some(stat) = self.stat(path).await? else {
            return Ok(None);
        };
        require_file(&stat, mode)?;
        if stat.size > bound as u64 {
            return Err(failed(FailureClass::Bound));
        }
        self.read(path, bound).await.map(Some)
    }

    pub(in super::super) async fn remove_temporaries(
        &mut self,
        dir: &str,
    ) -> Result<(), HostFailure> {
        let target = self.paths().at(dir);
        let step = Step {
            name: "list-temporaries",
            commands: vec![Command::checked(
                format!(
                    "{} -P {} -mindepth 1 -maxdepth 1 -name '.broil-tmp-*' -printf '%y %m %p %l\\n'",
                    self.paths().tool(Tool::Find),
                    q(&target)
                ),
                10,
                Mark::None,
            )],
            stdout_bound: 16384,
        };
        let reply = self.step(&step, &[], codes_integrity).await?;
        let entries = primitive::parse_find(&reply.stdout).map_err(|_| integrity())?;
        let mut doomed = Vec::new();
        for entry in entries {
            let production = self
                .paths()
                .production_path(&entry.path)
                .ok_or_else(integrity)?
                .to_owned();
            let name = production.rsplit('/').next().unwrap_or("");
            if !kit::nonce_name(name, kit::TEMPORARY) {
                return Err(integrity());
            }
            if entry.kind != 'f' || parent(&production) != dir {
                return Err(ownership());
            }
            doomed.push(production);
        }
        for production in doomed {
            let step = primitive::remove_file(self.paths(), &production);
            self.step(&step, &[], codes_integrity).await?;
        }
        Ok(())
    }

    pub(in super::super) async fn make_dir(
        &mut self,
        dir: &str,
        mode: u32,
    ) -> Result<(), HostFailure> {
        let step = primitive::make_dir(self.paths(), dir, mode);
        self.step(&step, &[], codes_integrity).await.map(|_| ())
    }

    pub(in super::super) async fn ensure_dir(
        &mut self,
        dir: &str,
        mode: u32,
    ) -> Result<bool, HostFailure> {
        match self.stat(dir).await? {
            None => {
                self.make_dir(dir, mode).await?;
                let stat = self.stat(dir).await?.ok_or_else(integrity)?;
                require_dir(&stat, mode).map_err(|_| integrity())?;
                Ok(true)
            }
            Some(stat) => require_dir(&stat, mode).map(|()| false),
        }
    }

    pub(in super::super) async fn write(
        &mut self,
        dir: &str,
        name: &str,
        mode: u32,
        bytes: &[u8],
    ) -> Result<(), HostFailure> {
        let nonce = Nonce::random().hex();
        let step = primitive::write_atomic(self.paths(), dir, name, mode, &nonce);
        self.step(&step, bytes, codes_integrity).await?;
        self.verify_file(&format!("{dir}/{name}"), mode, bytes)
            .await
    }

    pub(in super::super) async fn verify_file(
        &mut self,
        path: &str,
        mode: u32,
        bytes: &[u8],
    ) -> Result<(), HostFailure> {
        let stat = self.stat(path).await?.ok_or_else(integrity)?;
        require_file(&stat, mode).map_err(|_| integrity())?;
        if stat.size != bytes.len() as u64 || self.hash(path).await? != sha256_hex(bytes) {
            return Err(integrity());
        }
        Ok(())
    }

    pub(in super::super) async fn compare_file(
        &mut self,
        path: &str,
        mode: u32,
        bytes: &[u8],
    ) -> Result<Option<bool>, HostFailure> {
        let Some(stat) = self.stat(path).await? else {
            return Ok(None);
        };
        require_file(&stat, mode)?;
        if stat.size != bytes.len() as u64 {
            return Ok(Some(false));
        }
        Ok(Some(self.hash(path).await? == sha256_hex(bytes)))
    }

    pub(in super::super) async fn check_records(
        &mut self,
        records: &Records,
        compare: Compare,
    ) -> Result<HostRecords, HostFailure> {
        let owner = owner_of(records)?;
        let ownership_path = owner_file(&owner, "ownership.json");
        let claim = self.record(CLAIM).await?;
        let record = self.record(&ownership_path).await?;
        let matches = match compare {
            Compare::Exact => claim == records.claim && record == records.ownership,
            Compare::Publication => {
                without_publication(&claim, &record)
                    == without_publication(&records.claim, &records.ownership)
            }
        };
        if !matches {
            return Err(ownership());
        }
        let profile = self.stat(PROFILE).await?.ok_or_else(ownership)?;
        require_file(&profile, 0o600)?;
        if self.hash(PROFILE).await? != records.profile_sha256 {
            return Err(ownership());
        }
        Ok(HostRecords {
            owner,
            claim,
            ownership: record,
        })
    }

    async fn record(&mut self, path: &str) -> Result<Value, HostFailure> {
        let bytes = self
            .read_private(path, 0o600, RECORD_BOUND)
            .await?
            .ok_or_else(ownership)?;
        if !crate::k3s::host::strict_json(&bytes, 16) {
            return Err(integrity());
        }
        serde_json::from_slice(&bytes).map_err(|_| integrity())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(in super::super) enum Compare {
    Exact,
    Publication,
}

#[derive(Clone, Debug)]
pub(in super::super) struct HostRecords {
    pub owner: String,
    pub claim: Value,
    pub ownership: Value,
}

impl HostRecords {
    pub fn claim_node_uid(&self) -> Option<&str> {
        self.claim["member"]["node_uid"].as_str()
    }

    pub fn ownership_node_uid(&self) -> Option<&str> {
        self.ownership["machine"]["node_uid"].as_str()
    }
}

fn without_publication(claim: &Value, ownership: &Value) -> (Value, Value) {
    let mut claim = claim.clone();
    let mut ownership = ownership.clone();
    if let Some(member) = claim.get_mut("member").and_then(Value::as_object_mut) {
        member.insert("node_uid".to_owned(), Value::Null);
    }
    if let Some(record) = ownership.as_object_mut() {
        record.insert("cluster".to_owned(), Value::Null);
        record.insert("data".to_owned(), Value::Null);
        if let Some(machine) = record.get_mut("machine").and_then(Value::as_object_mut) {
            machine.insert("node_uid".to_owned(), Value::Null);
        }
    }
    (claim, ownership)
}

pub(in super::super) fn owner_of(records: &Records) -> Result<String, HostFailure> {
    let owner = records.owner();
    if owner.is_empty()
        || owner.len() > 128
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ownership());
    }
    Ok(owner.to_owned())
}

pub(in super::super) fn owner_file(owner: &str, relative: &str) -> String {
    format!("{STATE_DIR}/owners/{owner}/{relative}")
}

pub(in super::super) fn record_bytes(value: &Value) -> Result<Vec<u8>, HostFailure> {
    let mut bytes = canonical(value).map_err(|_| integrity())?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(in super::super) fn parent(path: &str) -> &str {
    match path.rfind('/') {
        Some(0) => "/",
        Some(i) => &path[..i],
        None => path,
    }
}

pub(in super::super) fn require_file(stat: &Stat, mode: u32) -> Result<(), HostFailure> {
    if stat.kind != FileType::Regular || stat.uid != 0 || stat.links != 1 || stat.mode != mode {
        return Err(ownership());
    }
    Ok(())
}

pub(in super::super) fn require_dir(stat: &Stat, mode: u32) -> Result<(), HostFailure> {
    if stat.kind != FileType::Directory || stat.uid != 0 || stat.mode != mode {
        return Err(ownership());
    }
    Ok(())
}

pub(in super::super) fn require_private_dir(stat: &Stat) -> Result<(), HostFailure> {
    if stat.kind != FileType::Directory || stat.uid != 0 || stat.mode & 0o022 != 0 {
        return Err(ownership());
    }
    Ok(())
}
