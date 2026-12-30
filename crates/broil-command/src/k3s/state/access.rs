// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, controller, converge, require, session};
use crate::images::infrastructure_io::{self as supervise, Active, Clock, Permit};
use broil_config::LoadedProject;
use broil_core::secret::path_safety::effective_uid;
use broil_remote::scheduler::CancellationToken;
use rustix::fs::{AtFlags, Mode, OFlags, RenameFlags};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::time::Instant;
use zeroize::Zeroizing;

pub(in crate::k3s) fn supported(verb: &str) -> bool {
    matches!(verb, "access check" | "access export")
}

async fn owned_records(
    context: &controller::Context<'_>,
) -> super::ExecutionResult<(Option<Value>, Vec<super::Snapshot>)> {
    let (owner, mut records) = converge::records(context).await?;
    records.sort_by(converge::record_order);
    if let Some(owner) = &owner {
        require(
            owner["scope"] == context.scope && owner["fingerprints"] == context.owner_fingerprints,
            Failure::Ownership,
        )?;
        let members = owner["members"].as_array().ok_or(Failure::Integrity)?;
        require(
            members.len() == context.selected.declaration.members.len()
                && members
                    .iter()
                    .zip(&context.selected.declaration.members)
                    .all(|(m, d)| {
                        m["machine"] == d.machine
                            && m["member"] == d.name
                            && m["role"]
                                == if d.role == broil_core::k3s::Role::Server {
                                    "server"
                                } else {
                                    "agent"
                                }
                    }),
            Failure::Ownership,
        )?;
    }
    Ok((owner, records))
}

pub(in crate::k3s) struct Prepared<'a> {
    context: controller::Context<'a>,
    verb: String,
    output: Option<PathBuf>,
}

impl<'a> Prepared<'a> {
    pub(in crate::k3s) fn new(
        project: &'a LoadedProject,
        policy: &crate::k3s::Policy,
        target: &str,
        verb: &str,
        consumer: Option<&str>,
        output: Option<&str>,
    ) -> std::result::Result<Self, crate::k3s::commands::Refusal> {
        require(
            supported(verb) && consumer.is_none_or(|c| c == "admin"),
            Failure::Capability,
        )?;
        let context = controller::Context::new(project, super::duplicate(policy)?, target)?;
        let output = output
            .map(|s| {
                let raw = Path::new(s);
                let path = if raw.is_absolute() {
                    raw.to_owned()
                } else {
                    policy.cwd.join(raw)
                };
                require(
                    !path.components().any(|c| matches!(c, Component::ParentDir)),
                    Failure::Configuration,
                )?;
                let path: PathBuf = path
                    .components()
                    .filter(|c| !matches!(c, Component::CurDir))
                    .collect();
                for (key, value) in &policy.environment_snapshot {
                    if key == "HOME" {
                        require(
                            path != Path::new(value).join(".kube/config"),
                            Failure::Ownership,
                        )?;
                    }
                    if key == "KUBECONFIG" {
                        for candidate in std::env::split_paths(value) {
                            let candidate = if candidate.is_absolute() {
                                candidate
                            } else {
                                policy.cwd.join(candidate)
                            };
                            require(path != candidate, Failure::Ownership)?;
                        }
                    }
                }
                Ok::<_, Failure>(path)
            })
            .transpose()?;
        require(
            (verb == "access export") == output.is_some(),
            Failure::Configuration,
        )?;
        Ok(Self {
            context,
            verb: verb.into(),
            output,
        })
    }

    pub(in crate::k3s) async fn run(
        self,
        plan: Option<Value>,
        stop: CancellationToken,
    ) -> super::ExecutionResult<(Value, bool)> {
        require(plan.is_none(), Failure::Integrity)?;
        let context = &self.context;
        let mut observations = Vec::new();
        let mut failure = None;
        let mut cleanup = false;
        let mut unknown = false;
        let mut export = Value::Null;
        let mut recovery = Value::Null;
        let mut missing_cluster = false;
        let mut destination = self
            .output
            .clone()
            .map(|path| Destination::new(path, context))
            .transpose()?;
        let owned = owned_records(context).await;
        let uncreated = matches!(&owned, Ok((owner, _))
            if owner.as_ref().is_none_or(|owner| owner["cluster"].is_null()));
        if let Some(d) = destination.as_mut().filter(|_| !uncreated) {
            if let Err(f) = d.run(context, FileAction::Open, None).await {
                failure = Some(f);
            }
        }
        if failure.is_none() {
            let read = administrator(context, owned, destination.is_some()).await;
            failure = read.failure;
            missing_cluster = read.missing_cluster;
            if missing_cluster {
                let deleting =
                    super::deletion::marker(&context.project.broil_root, &context.scope)?.is_some();
                recovery = json!({"choice":if deleting {"recreate"} else {"create"},
                    "operation":null,"subject":null,"reason":"readiness"});
            }
            cleanup = read.unclean;
            if read.busy.is_some() {
                if let Some(d) = destination.as_mut().filter(|d| d.work.is_some()) {
                    d.run(context, FileAction::Close, None).await?;
                }
                return Err(super::ExecutionFailure {
                    failure: Failure::Busy,
                    snapshot: None,
                    detail: Some("writer"),
                    subject: None,
                });
            }
            unknown |= cleanup
                || read.failure == Some(Failure::Transport)
                    && read.row["transport"]["dispatch"] == "possible";
            observations.push(read.row);
            if let Some(d) = &mut destination {
                if failure.is_none() {
                    if let Err(f) = d.run(context, FileAction::Publish, read.material).await {
                        failure = Some(f);
                    }
                }
            }
        }
        if let Some(d) = &mut destination {
            if d.work.is_some() {
                if let Err(f) = d.run(context, FileAction::Close, None).await {
                    failure.get_or_insert(f);
                    cleanup = true;
                }
            } else {
                cleanup = true;
            }
            if let Err(f) = context.check() {
                failure.get_or_insert(f);
            }
            cleanup |= d.residue.load(Ordering::Acquire);
            unknown |= d.unknown || failure.is_some() && d.publication.load(Ordering::Acquire) != 0;
            export = d.report(failure.is_none() && !cleanup);
            if failure.is_some() && (!missing_cluster || cleanup || unknown) {
                recovery = json!({"choice":"operator-recovery","operation":null,"subject":d.path,"reason":failure.map(Failure::name)});
            }
        }
        if failure.is_none() && stop.is_cancelled() {
            failure = Some(Failure::Cancelled);
        }
        let access = access_evidence(&observations, "admin");
        if access.iter().any(|a| a["state"] != "verified") && failure.is_none() {
            failure = Some(Failure::Readiness);
        }
        let complete = failure.is_none() && !cleanup;
        let failed = failure.map(Failure::name);
        if complete {
            recovery = json!({"choice":"none","operation":null,"subject":null,"reason":null});
        } else if recovery.is_null() {
            recovery = json!({"choice":"operator-recovery","operation":null,"subject":null,"reason":failed});
        }
        let members: Vec<Value> = context
            .selected
            .declaration
            .members
            .iter()
            .filter(|m| m.role == broil_core::k3s::Role::Server)
            .take(1)
            .map(|m| json!({"machine":m.machine,"member":m.name,"role":"server"}))
            .collect();
        Ok((
            json!({"format_version":1,"scope":context.scope,"view":self.verb.replace(' ',"-"),
            "consumer":"admin","references":[],
            "members_requested":members,"observations":observations,"access":access,"execution":null,"export":export,
            "outcome":if complete {"complete"}else if failure==Some(Failure::Cancelled){"cancelled"}
                else if missing_cluster && matches!(recovery["choice"].as_str(), Some("create" | "recreate")) {"refused"}else{"incomplete"},
            "failure":failed,"truncated":false,"recovery":recovery}),
            complete,
        ))
    }
}

fn access_evidence(rows: &[Value], consumer: &str) -> Vec<Value> {
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            let ready =
                row["failure"].is_null() && row["kind"] == consumer && !row["facts"].is_null();
            json!({"subject":row["subject"],"member":row["member"],
                "state":if ready {"verified"} else {"unknown"},"evidence":[index]})
        })
        .collect()
}

struct AccessRead {
    row: Value,
    material: Option<Zeroizing<Vec<u8>>>,
    failure: Option<Failure>,
    unclean: bool,
    missing_cluster: bool,
    busy: Option<String>,
}

async fn administrator(
    context: &controller::Context<'_>,
    owned: super::ExecutionResult<(Option<Value>, Vec<super::Snapshot>)>,
    export: bool,
) -> AccessRead {
    use crate::k3s::host::procedures::access as host_access;
    let mut row = json!({"kind":"admin","subject":null,"member":null,"source":"live","observed_ms":null,
        "operation":null,"facts":null,"readiness":null,
        "failure":null,"transport":null});
    let mut missing_cluster = false;
    let mut busy = None;
    let read: Result<Option<Zeroizing<Vec<u8>>>> = async {
        context.check()?;
        let (owner, history) = owned.map_err(|e| e.failure)?;
        let owner = match owner {
            Some(owner)
                if !owner["cluster"].is_null() && owner["members"][0]["node_uid"].is_string() =>
            {
                owner
            }
            _ => {
                missing_cluster = true;
                return Err(Failure::Readiness);
            }
        };
        let member = owner["members"][0].clone();
        require(member["role"] == "server", Failure::Ownership)?;
        let records = super::join::published_records(context, &owner, &history, &member)?;
        let node = member["member"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let machine = member["machine"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let mode = if export {
            host_access::Mode::Export
        } else {
            host_access::Mode::Check
        };
        let mut host = context.host(&machine, context.procedure_deadline())?;
        let result = host_access::access_read(&mut host, &records, &node, mode).await;
        row["transport"] = match host.last_step() {
            Some(end) => json!({"exit":end.exit,"signal":end.signal}),
            None => Value::Null,
        };
        let verified = match result {
            Ok(verified) => verified,
            Err(failure) => {
                let (class, detail) = session::host_failure(&failure);
                if class == Failure::Busy && detail == Some("writer") {
                    busy = Some(machine);
                }
                return Err(class);
            }
        };
        context.check()?;
        let cluster =
            json!({"uid":verified.verified.cluster_uid,"ca_sha256":verified.verified.ca_sha256});
        require(
            cluster == owner["cluster"] && json!(verified.verified.node_uid) == member["node_uid"],
            Failure::Ownership,
        )?;
        row["member"] = member["member"].clone();
        row["observed_ms"] = json!(session::now()?);
        row["facts"] = json!({"cluster":owner["cluster"],"member":member,
            "api_endpoint":context.selected.declaration.api.endpoint.supplied,
            "credential_identity":null,"expires_ms":null});
        if !export {
            return Ok(None);
        }
        let kubeconfig = verified.export.ok_or(Failure::Integrity)?;
        let source = kubeconfig.bytes();
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(source.len())
            .map_err(|_| Failure::Bound)?;
        bytes.extend_from_slice(source);
        Ok(Some(bytes))
    }
    .await;
    let failure = read.as_ref().err().copied();
    row["failure"] = json!(failure.map(Failure::name));
    AccessRead {
        failure,
        row,
        material: read.ok().flatten(),
        unclean: false,
        missing_cluster,
        busy,
    }
}

#[derive(Clone, Copy)]
enum FileAction {
    Open,
    Publish,
    Close,
}

pub(crate) struct FileWork {
    temporary: String,
    parents: Vec<File>,
    parts: Vec<std::ffi::OsString>,
    action: FileAction,
    material: Option<Zeroizing<Vec<u8>>>,
    publication: Arc<AtomicU8>,
    residue: Arc<AtomicBool>,
    failure: Option<Failure>,
}

impl Drop for FileWork {
    fn drop(&mut self) {
        if !self.parents.is_empty() || self.material.is_some() {
            std::mem::forget(std::mem::take(&mut self.parents));
            std::mem::forget(self.material.take());
        }
    }
}

impl FileWork {
    fn new(path: PathBuf) -> Result<Self> {
        require(
            path.is_absolute()
                && path
                    .to_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 4096 && !s.contains('\0')),
            Failure::Configuration,
        )?;
        let mut parts = Vec::new();
        for part in path.components() {
            match part {
                Component::Normal(p) => parts.push(p.to_owned()),
                Component::RootDir => {}
                _ => return Err(Failure::Configuration),
            }
        }
        require(!parts.is_empty(), Failure::Configuration)?;
        Ok(Self {
            temporary: format!(".broil-access-{}", session::fresh()?),
            parents: Vec::new(),
            parts,
            action: FileAction::Open,
            material: None,
            publication: Arc::new(AtomicU8::new(0)),
            residue: Arc::new(AtomicBool::new(false)),
            failure: None,
        })
    }
    fn identity(file: &File) -> Result<(u64, u64)> {
        let m = file.metadata().map_err(|_| Failure::Storage)?;
        Ok((m.dev(), m.ino()))
    }
    fn recheck(&self, active: &Active) -> Result<()> {
        active.check()?;
        for (i, fd) in self.parents.iter().enumerate() {
            let m = active.io(|| fd.metadata())?;
            require(
                m.is_dir() && (m.uid() == 0 || m.uid() == effective_uid()) && m.mode() & 0o022 == 0,
                Failure::Ownership,
            )?;
            if i > 0 {
                let found = active.sys(|| {
                    rustix::fs::statat(
                        &self.parents[i - 1],
                        &self.parts[i - 1],
                        AtFlags::SYMLINK_NOFOLLOW,
                    )
                })?;
                require(
                    (found.st_dev, found.st_ino) == (m.dev(), m.ino()),
                    Failure::Ownership,
                )?;
            }
        }
        let m = active.io(|| {
            self.parents
                .last()
                .ok_or_else(|| std::io::Error::other("parent"))?
                .metadata()
        })?;
        require(
            m.uid() == effective_uid() && m.mode() & 0o7777 == 0o700,
            Failure::Ownership,
        )
    }
    fn open(&mut self, active: &Active) -> Result<()> {
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        self.parents.push(File::from(
            active.sys(|| rustix::fs::open("/", flags, Mode::empty()))?,
        ));
        for part in &self.parts[..self.parts.len() - 1] {
            self.parents.push(File::from(active.sys(|| {
                rustix::fs::openat(
                    self.parents.last().expect("root"),
                    part,
                    flags,
                    Mode::empty(),
                )
            })?));
        }
        self.recheck(active)?;
        let found = rustix::fs::statat(
            self.parents.last().ok_or(Failure::Integrity)?,
            self.parts.last().ok_or(Failure::Integrity)?,
            AtFlags::SYMLINK_NOFOLLOW,
        );
        active.check()?;
        require(
            matches!(found, Err(rustix::io::Errno::NOENT)),
            Failure::Ownership,
        )
    }
    fn content(file: &File, bytes: &[u8], active: &Active) -> Result<()> {
        use std::io::{Read, Seek};
        let before = active.io(|| file.metadata())?;
        let mut readback = Zeroizing::new(vec![0; bytes.len()]);
        let mut reader = file;
        active.io(|| reader.rewind())?;
        active.io(|| reader.read_exact(&mut readback))?;
        let after = active.io(|| file.metadata())?;
        require(
            readback.as_slice() == bytes
                && before.len() == bytes.len() as u64
                && after.len() == before.len()
                && (
                    after.mtime(),
                    after.mtime_nsec(),
                    after.ctime(),
                    after.ctime_nsec(),
                ) == (
                    before.mtime(),
                    before.mtime_nsec(),
                    before.ctime(),
                    before.ctime_nsec(),
                ),
            Failure::Integrity,
        )
    }
    fn write(&mut self, active: &Active) -> Result<()> {
        self.recheck(active)?;
        let parent = self.parents.last().ok_or(Failure::Integrity)?;
        active.check()?;
        self.residue.store(true, Ordering::Release);
        let file = File::from(
            rustix::fs::openat(
                parent,
                self.temporary.as_str(),
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|error| {
                if error == rustix::io::Errno::EXIST {
                    self.residue.store(false, Ordering::Release);
                }
                Failure::Storage
            })?,
        );
        let identity = Self::identity(&file)?;
        let result = (|| {
            let bytes = self.material.as_ref().ok_or(Failure::Integrity)?;
            require(!bytes.is_empty() && bytes.len() <= 65536, Failure::Bound)?;
            active.io(|| (&file).write_all(bytes))?;
            active.io(|| file.sync_all())?;
            self.recheck(active)?;
            let m = active.io(|| file.metadata())?;
            require(
                m.is_file()
                    && m.uid() == effective_uid()
                    && m.mode() & 0o7777 == 0o600
                    && m.nlink() == 1
                    && m.len() == bytes.len() as u64
                    && (m.dev(), m.ino()) == identity,
                Failure::Ownership,
            )?;
            let found = active.sys(|| {
                rustix::fs::statat(parent, self.temporary.as_str(), AtFlags::SYMLINK_NOFOLLOW)
            })?;
            require((found.st_dev, found.st_ino) == identity, Failure::Ownership)?;
            Self::content(&file, bytes, active)?;
            active.check()?;
            self.publication.store(1, Ordering::Release);
            let renamed = rustix::fs::renameat_with(
                parent,
                self.temporary.as_str(),
                parent,
                self.parts.last().ok_or(Failure::Integrity)?,
                RenameFlags::NOREPLACE,
            );
            if let Err(error) = renamed {
                if matches!(
                    error,
                    rustix::io::Errno::NOSYS | rustix::io::Errno::INVAL | rustix::io::Errno::EXIST
                ) {
                    self.publication.store(0, Ordering::Release);
                }
                return Err(
                    if error == rustix::io::Errno::NOSYS || error == rustix::io::Errno::INVAL {
                        Failure::Capability
                    } else if error == rustix::io::Errno::EXIST {
                        Failure::Ownership
                    } else {
                        Failure::Storage
                    },
                );
            }
            self.residue.store(false, Ordering::Release);
            active.check()?;
            active.io(|| parent.sync_all())?;
            self.recheck(active)?;
            let found = active.sys(|| {
                rustix::fs::statat(
                    parent,
                    self.parts.last().ok_or(rustix::io::Errno::INVAL)?,
                    AtFlags::SYMLINK_NOFOLLOW,
                )
            })?;
            Self::content(&file, bytes, active)?;
            let m = active.io(|| file.metadata())?;
            require(
                (found.st_dev, found.st_ino) == identity
                    && m.uid() == effective_uid()
                    && m.mode() & 0o7777 == 0o600
                    && m.nlink() == 1
                    && m.len() == bytes.len() as u64,
                Failure::Ownership,
            )?;
            Ok(())
        })();
        if result.is_err() && self.publication.load(Ordering::Acquire) == 0 {
            let grace = active.cleanup_grace();
            let cleanup = (|| {
                grace.check()?;
                let found =
                    rustix::fs::statat(parent, self.temporary.as_str(), AtFlags::SYMLINK_NOFOLLOW)
                        .map_err(|_| Failure::Storage)?;
                require((found.st_dev, found.st_ino) == identity, Failure::Ownership)?;
                grace.check()?;
                rustix::fs::unlinkat(parent, self.temporary.as_str(), AtFlags::empty())
                    .map_err(|_| Failure::Storage)?;
                grace.check()?;
                parent.sync_all().map_err(|_| Failure::Storage)?;
                grace.check()?;
                Ok::<_, Failure>(())
            })();
            if cleanup.is_ok() {
                self.residue.store(false, Ordering::Release);
            }
        }
        drop(file);
        self.material = None;
        result
    }
    pub(crate) fn apply(
        &mut self,
        active: &Active,
    ) -> std::result::Result<(), crate::images::Failure> {
        let result = match self.action {
            FileAction::Open => self.open(active),
            FileAction::Publish => self.write(active),
            FileAction::Close => {
                self.material = None;
                self.parents.clear();
                Ok(())
            }
        };
        self.failure = result.as_ref().err().copied();
        result.map_err(|_| crate::images::Failure::Integrity)
    }
}

struct PendingFile(Option<(FileWork, Clock, Arc<Permit>)>);
impl Drop for PendingFile {
    fn drop(&mut self) {
        std::mem::forget(self.0.take());
    }
}

struct Destination {
    work: Option<(FileWork, Clock)>,
    permit: Arc<Permit>,
    cancelled: Arc<AtomicBool>,
    publication: Arc<AtomicU8>,
    residue: Arc<AtomicBool>,
    path: PathBuf,
    temporary: PathBuf,
    unknown: bool,
    publishing: bool,
}

impl Drop for Destination {
    fn drop(&mut self) {
        if let Some((work, clock)) = self.work.take() {
            if !work.parents.is_empty() || work.material.is_some() {
                std::mem::forget((work, clock, self.permit.clone()));
            }
        }
    }
}

impl Destination {
    fn new(path: PathBuf, context: &controller::Context<'_>) -> Result<Self> {
        let work = FileWork::new(path.clone())?;
        let ms = context
            .clock
            .deadline()
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(7_200_000) as u64;
        Ok(Self {
            permit: Permit::acquire()?,
            cancelled: Arc::new(AtomicBool::new(false)),
            publication: work.publication.clone(),
            residue: work.residue.clone(),
            temporary: path.with_file_name(&work.temporary),
            path,
            work: Some((work, Clock::new(ms)?)),
            unknown: false,
            publishing: false,
        })
    }
    async fn run(
        &mut self,
        context: &controller::Context<'_>,
        action: FileAction,
        material: Option<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        if !matches!(action, FileAction::Close) {
            context.check()?;
        }
        let (mut work, mut clock) = self.work.take().ok_or(Failure::Busy)?;
        work.action = action;
        self.publishing |= matches!(action, FileAction::Publish);
        work.material = material;
        work.failure = None;
        let closing = matches!(action, FileAction::Close);
        let until = if closing {
            context
                .clock
                .local_release_deadline(&context.policy.cancellation)
        } else {
            context
                .clock
                .deadline()
                .min(Instant::now() + Duration::from_secs(30))
        };
        if closing {
            clock.end = clock.cleanup(
                until
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(5000) as u64,
            );
            self.cancelled.store(false, Ordering::Release);
        }
        let mut pending = PendingFile(Some((work, clock, self.permit.clone())));
        let cancelled = self.cancelled.clone();
        let mut task = tokio::task::spawn_blocking(move || {
            let (work, mut clock, permit) = pending.0.take().expect("owned export work");
            let (work, result) = supervise::access_local(work, &mut clock, &cancelled, &permit);
            (PendingFile(work.map(|work| (work, clock, permit))), result)
        });
        let completed = tokio::select! {
            biased;
            _=context.policy.cancellation.cancelled(), if !closing => Err(Failure::Cancelled),
            result=tokio::time::timeout_at(until,&mut task)=>match result {
                Ok(Ok(result))=>Ok(result),Ok(Err(_))=>Err(Failure::Storage),Err(_)=>Err(Failure::Timeout),
            }
        };
        match completed {
            Ok((mut pending, result)) => {
                self.work = pending.0.take().map(|(work, clock, _)| (work, clock));
                match self.work.as_ref() {
                    Some((work, _)) => result.map_err(|e| work.failure.unwrap_or(e.into())),
                    None => {
                        self.unknown = true;
                        Err(result
                            .err()
                            .map(Failure::from)
                            .unwrap_or(Failure::Integrity))
                    }
                }
            }
            Err(f) => {
                self.cancelled.store(true, Ordering::Release);
                self.unknown = true;
                context.clock.abort();
                Err(f)
            }
        }
    }
    fn report(&self, complete: bool) -> Value {
        json!({"path":self.path,"publication":if complete {"published"}
            else if self.unknown || self.publication.load(Ordering::Acquire)!=0 {"unknown"}else{"not-published"},
            "temporary_residue":(self.residue.load(Ordering::Acquire) || self.unknown && self.publishing).then_some(&self.temporary)})
    }
}

