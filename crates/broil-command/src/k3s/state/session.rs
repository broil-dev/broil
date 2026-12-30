// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::controller::Context;
use super::{Failure, Result, Snapshot, Store, controller, hash, require};
use crate::k3s::host::{
    SshHost,
    status::{FailureClass, HostFailure, Outcome as HostOutcome},
};
use broil_core::secret::path_safety::sudo_nonce;
use broil_remote::scheduler::CancellationToken;
use serde_json::{Value, json};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub(super) fn fresh() -> Result<String> {
    sudo_nonce().map_err(|_| Failure::Storage)
}
pub(super) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Failure::Storage)?
        .as_millis()
        .try_into()
        .map_err(|_| Failure::Bound)
}

pub(super) struct Local {
    store: Option<Store>,
    cancelled: Arc<AtomicBool>,
    deadline: tokio::time::Instant,
    cancellation: CancellationToken,
    pub(super) step_deadline: Option<tokio::time::Instant>,
    last_snapshot: Option<Snapshot>,
    pub(super) interrupted: bool,
    pub(super) failure_detail: Option<&'static str>,
    pub(super) failure_subject: Option<String>,
}

struct PendingStore(Option<Store>);

impl Drop for PendingStore {
    fn drop(&mut self) {
        std::mem::forget(self.0.take());
    }
}

impl Local {
    pub(super) fn new(
        store: Store,
        cancelled: Arc<AtomicBool>,
        deadline: tokio::time::Instant,
        cancellation: CancellationToken,
    ) -> Self {
        Self {
            store: Some(store),
            cancelled,
            deadline,
            cancellation,
            step_deadline: None,
            last_snapshot: None,
            interrupted: false,
            failure_detail: None,
            failure_subject: None,
        }
    }

    pub(super) fn open(context: &controller::Context<'_>) -> Result<Self> {
        let deadline = context.clock.deadline();
        let remaining = deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .as_millis();
        require(remaining > 0, Failure::Timeout)?;
        let cancelled = Arc::new(AtomicBool::new(context.policy.cancellation.is_cancelled()));
        let mut store = Store::new(
            context.project.broil_root.clone(),
            context.scope.clone(),
            remaining.min(7_200_000) as u64,
            cancelled.clone(),
        )?;
        store.bind_clock(context.clock.clone());
        Ok(Self::new(
            store,
            cancelled,
            deadline,
            context.policy.cancellation.clone(),
        ))
    }

    pub(super) async fn work<T: Send + 'static>(
        &mut self,
        action: impl FnOnce(&mut Store) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        if self.cancellation.is_cancelled() {
            self.cancelled.store(true, Ordering::Release);
            return Err(Failure::Cancelled);
        }
        require(
            tokio::time::Instant::now() < self.deadline,
            Failure::Timeout,
        )?;
        let deadline = self
            .deadline
            .min(self.step_deadline.unwrap_or(self.deadline))
            .min(tokio::time::Instant::now() + Duration::from_secs(30));
        require(tokio::time::Instant::now() < deadline, Failure::Timeout)?;
        let store = self.store.take().ok_or(Failure::Busy)?;
        if let Ok(snapshot) = store.snapshot() {
            self.last_snapshot = Some(snapshot.clone());
        }
        let mut pending = PendingStore(Some(store));
        let task = tokio::task::spawn_blocking(move || {
            let store = pending.0.as_mut().expect("owned store");
            let remaining = deadline
                .saturating_duration_since(tokio::time::Instant::now())
                .as_millis()
                .min(30_000) as u64;
            let result = store.constrain_work(remaining).and_then(|()| action(store));
            (pending, result)
        });
        let completed = tokio::select! {
            biased;
            _=self.cancellation.cancelled()=>Err(Failure::Cancelled),
            result=tokio::time::timeout_at(deadline,task)=>match result {
                Ok(Ok(value))=>Ok(value),Ok(Err(_))=>Err(Failure::Storage),Err(_)=>Err(Failure::Timeout),
            },
        };
        match completed {
            Ok((mut pending, result)) => {
                self.store = pending.0.take();
                if let Ok(snapshot) = self.snapshot() {
                    self.last_snapshot = Some(snapshot.clone());
                }
                result
            }
            Err(failure) => {
                self.cancelled.store(true, Ordering::Release);
                Err(failure)
            }
        }
    }

    pub(super) fn snapshot(&self) -> Result<&Snapshot> {
        self.store.as_ref().ok_or(Failure::Busy)?.snapshot()
    }

    pub(super) async fn finish(
        &mut self,
        clock: &broil_remote::exec::private::ActionClock,
    ) -> Result<()> {
        let until = clock.local_release_deadline(&self.cancellation);
        if until <= tokio::time::Instant::now() {
            let mut store = self.store.take().ok_or(Failure::Busy)?;
            let result = store.dispose();
            drop(store);
            if result.is_err() {
                clock.abort();
            }
            return result;
        }
        let mut pending = PendingStore(Some(self.store.take().ok_or(Failure::Busy)?));
        let mut task = tokio::task::spawn_blocking(move || {
            let result = pending.0.as_mut().expect("owned store").release(until);
            (pending, result)
        });
        let result = async {
            let completed = tokio::select! {
                biased;
                _ = self.cancellation.cancelled() => {
                    clock.abort();
                    tokio::time::timeout_at(until, &mut task).await
                }
                completed = tokio::time::timeout_at(until, &mut task) => completed,
            };
            let (mut pending, result) = completed
                .map_err(|_| Failure::Timeout)?
                .map_err(|_| Failure::Storage)?;
            drop(pending.0.take());
            result
        }
        .await;
        if result.is_err() {
            clock.abort();
        }
        result
    }

    pub(super) async fn failure(
        &mut self,
        failure: Failure,
        clock: &broil_remote::exec::private::ActionClock,
    ) -> super::ExecutionFailure {
        clock.abort();
        let snapshot = self
            .snapshot()
            .ok()
            .cloned()
            .or_else(|| self.last_snapshot.clone())
            .map(Box::new);
        let _release_failure_superseded = self.finish(clock).await;
        super::ExecutionFailure {
            failure,
            snapshot,
            detail: self.failure_detail,
            subject: self.failure_subject.clone(),
        }
    }

    pub(super) async fn complete<T>(
        &mut self,
        result: Result<T>,
        clock: &broil_remote::exec::private::ActionClock,
    ) -> super::ExecutionResult<T> {
        match result {
            Err(failure) => Err(self.failure(failure, clock).await),
            Ok(value) => {
                let snapshot = self
                    .snapshot()
                    .ok()
                    .cloned()
                    .or_else(|| self.last_snapshot.clone())
                    .map(Box::new);
                match self.finish(clock).await {
                    Ok(()) => Ok(value),
                    Err(failure) => Err(super::ExecutionFailure {
                        failure,
                        snapshot,
                        detail: None,
                        subject: None,
                    }),
                }
            }
        }
    }
}

pub(super) fn host_failure(failure: &HostFailure) -> (Failure, Option<&'static str>) {
    let class = match failure.failure {
        FailureClass::Transport => Failure::Transport,
        FailureClass::Authentication => Failure::Authentication,
        FailureClass::Trust => Failure::Trust,
        FailureClass::Credential => Failure::Credential,
        FailureClass::Readiness | FailureClass::Refused => Failure::Readiness,
        FailureClass::Integrity | FailureClass::Asset => Failure::Integrity,
        FailureClass::Bound => Failure::Bound,
        FailureClass::Timeout => Failure::Timeout,
        FailureClass::Cancelled => Failure::Cancelled,
        FailureClass::Busy => Failure::Busy,
        FailureClass::Ownership => Failure::Ownership,
        FailureClass::Configuration => Failure::Configuration,
    };
    let detail = match failure.detail.as_deref() {
        None if failure.failure == FailureClass::Asset => Some("asset"),
        None => None,
        Some(detail) => STAGE_DETAILS.iter().copied().find(|d| *d == detail),
    };
    (class, detail)
}

const STAGE_DETAILS: [&str; 13] = [
    "terminating",
    "tools",
    "writer",
    "privilege",
    "assets",
    "input",
    "asset",
    "foreign",
    "claimed",
    "bootstrap-cache",
    "settling",
    "readiness",
    "cluster",
];

pub(super) struct Opening {
    pub action: &'static str,
    pub members: Value,
    pub cluster: Value,
    pub resources: Value,
    pub rerun: String,
}

pub(super) struct Recorder<'l> {
    pub(super) local: &'l mut Local,
    scope: Value,
    owner: String,
    operation: String,
    attempt: String,
    request_sha256: String,
    rerun: String,
    next_step: u64,
    failed: bool,
    pub(super) subject: Option<String>,
    pub(super) host_failure: Option<HostFailure>,
}

impl<'l> Recorder<'l> {
    pub(super) async fn owner(local: &mut Local) -> Result<Option<Value>> {
        local
            .work(|store| store.history_records().map(|read| read.owner))
            .await
    }

    pub(super) fn new_owner(context: &Context<'_>, members: &Value) -> Result<Value> {
        Ok(
            json!({"schema":1,"kind":"owner","scope":context.scope,"owner":fresh()?,"generation":fresh()?,
            "previous_generation":null,"created_ms":now()?,"members":members,"cluster":null,"resources":[],
            "fingerprints":context.owner_fingerprints,"participants_sha256":super::participants(members)?,
            "lock_identity":[0,0],"writer":null,"removed":[],"maintained":false,
            "recreated":super::deletion::recreated(&context.scope)?}),
        )
    }

    pub(super) async fn begin(
        context: &Context<'_>,
        local: &'l mut Local,
        owner: &Value,
        opening: Opening,
    ) -> Result<Recorder<'l>> {
        let owner_id = owner["owner"]
            .as_str()
            .ok_or(Failure::Integrity)?
            .to_owned();
        let operation = format!("infra-operation-{}", fresh()?);
        let attempt = fresh()?;
        let created = now()?;
        let sequence = local.work(|store| store.next_sequence()).await?;
        let request = json!({"schema":3,"kind":"request","scope":context.scope,"owner":owner_id,
            "operation":operation,"created_ms":created,"sequence":sequence,"action":opening.action,
            "members":opening.members,"cluster":opening.cluster,"resources":opening.resources,
            "config":context.config,"references":context.references,"fingerprints":context.fingerprints,
            "participants_sha256":super::participants(&opening.members)?,
            "operation_timeout_ms":context.selected.operation_timeout.seconds*1000,
            "step_timeout_ms":context.selected.step_timeout.seconds*1000});
        let request_sha256 = hash("broil-infra-request-v1", &request)?;
        let record = json!({"schema":3,"kind":"attempt","scope":context.scope,"owner":owner_id,
            "operation":operation,"attempt":attempt,"created_ms":created,"request_sha256":request_sha256});
        let owned = owner.clone();
        local
            .work(move |store| store.create(owned, request, record))
            .await?;
        Ok(Recorder {
            local,
            scope: context.scope.clone(),
            owner: owner_id,
            operation,
            attempt,
            request_sha256,
            rerun: opening.rerun,
            next_step: 1,
            failed: false,
            subject: None,
            host_failure: None,
        })
    }

    pub(super) fn operation(&self) -> &str {
        &self.operation
    }

    pub(super) fn attempt(&self) -> &str {
        &self.attempt
    }

    fn observation(
        &self,
        step: Option<&Value>,
        machine: Option<&str>,
        event: Value,
    ) -> Result<Value> {
        Ok(
            json!({"schema":3,"kind":"observation","scope":self.scope,"owner":self.owner,
            "operation":self.operation,"sequence":1,"recorded_ms":now()?,"producer_ms":null,
            "source":{"kind":if machine.is_some() {"host"} else {"controller"},"machine":machine},
            "attempt":self.attempt,
            "step":step.map_or(Value::Null, |s| s["step"].clone()),"event":event}),
        )
    }

    pub(super) async fn event(&mut self, event: Value) -> Result<()> {
        let observation = self.observation(None, None, event)?;
        self.local
            .work(move |store| store.append(observation))
            .await
    }

    pub(super) async fn step(&mut self, member: &Value, action: &str) -> Result<Value> {
        let step = json!({"schema":3,"kind":"step","scope":self.scope,"owner":self.owner,
            "operation":self.operation,"attempt":self.attempt,"step":self.next_step,"created_ms":now()?,
            "action":action,"recipient":member,"resource":null,"request_sha256":self.request_sha256});
        let record = step.clone();
        self.local.work(move |store| store.step(record)).await?;
        self.next_step += 1;
        Ok(step)
    }

    pub(super) async fn observe(
        &mut self,
        step: &Value,
        member: &Value,
        event: Value,
    ) -> Result<()> {
        let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
        let observation = self.observation(Some(step), Some(machine), event)?;
        self.local
            .work(move |store| store.append(observation))
            .await
    }

    pub(super) async fn facts(&mut self, step: &Value, member: &Value, facts: Value) -> Result<()> {
        let procedure = step["action"]
            .as_str()
            .and_then(|a| a.strip_prefix("host:").or_else(|| a.strip_prefix("api:")))
            .ok_or(Failure::Integrity)?
            .to_owned();
        self.observe(
            step,
            member,
            json!({"type":"host","member":member,"procedure":procedure,"facts":facts}),
        )
        .await
    }

    pub(super) async fn fail(
        &mut self,
        step: &Value,
        member: &Value,
        failure: HostFailure,
    ) -> Failure {
        let (class, detail) = host_failure(&failure);
        let interrupted = failure.outcome == HostOutcome::Interrupted;
        self.local.interrupted |= interrupted;
        self.local.failure_detail = detail;
        self.subject = member["member"].as_str().map(str::to_owned);
        self.host_failure = Some(failure);
        let event = json!({"type":"failure","failure":class.name(),
            "outcome":if interrupted {"interrupted"} else {"failed"}});
        let recorded = match self.observation(Some(step), None, event) {
            Ok(observation) => {
                self.local
                    .work(move |store| store.append(observation))
                    .await
            }
            Err(failure) => Err(failure),
        };
        self.failed = true;
        match recorded {
            Ok(()) => class,
            Err(store) => store,
        }
    }

    pub(super) async fn procedure<T>(
        &mut self,
        context: &Context<'_>,
        member: &Value,
        procedure: &str,
        run: impl AsyncFnOnce(&mut SshHost) -> std::result::Result<T, HostFailure>,
    ) -> Result<(Value, T)> {
        context.check()?;
        let step = self.step(member, &format!("host:{procedure}")).await?;
        let machine = member["machine"].as_str().ok_or(Failure::Integrity)?;
        let mut host = match context.host(machine, context.procedure_deadline()) {
            Ok(host) => host,
            Err(failure) => {
                let failure = HostFailure::failed(host_class(failure), None);
                return Err(self.fail(&step, member, failure).await);
            }
        };
        match run(&mut host).await {
            Ok(value) => Ok((step, value)),
            Err(failure) => Err(self.fail(&step, member, failure).await),
        }
    }

    pub(super) async fn end<T>(&mut self, result: &Result<T>) -> Result<()> {
        if let Err(failure) = result {
            if !self.failed {
                let outcome = match failure {
                    Failure::Cancelled => "cancelled",
                    Failure::Transport | Failure::Timeout => {
                        self.local.interrupted = true;
                        "interrupted"
                    }
                    _ => "failed",
                };
                self.event(json!({"type":"failure","failure":failure.name(),"outcome":outcome}))
                    .await?;
                self.failed = true;
            }
        }
        let rerun = result.is_err()
            && (self.local.interrupted
                || (result.as_ref().err() == Some(&Failure::Busy)
                    && self.local.failure_detail == Some("writer")));
        self.event(if rerun {
            json!({"type":"recovery","choice":"rerun","command":self.rerun})
        } else {
            json!({"type":"recovery","choice":"none","command":null})
        })
        .await
    }
}

fn host_class(failure: Failure) -> FailureClass {
    match failure {
        Failure::Credential => FailureClass::Credential,
        Failure::Authentication => FailureClass::Authentication,
        Failure::Trust => FailureClass::Trust,
        Failure::Timeout => FailureClass::Timeout,
        Failure::Cancelled => FailureClass::Cancelled,
        _ => FailureClass::Configuration,
    }
}

pub(super) fn selection(snapshot: &Snapshot) -> Result<(Vec<Value>, Value)> {
    let members = snapshot.request["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .clone();
    let excepted = matches!(
        snapshot.request["action"].as_str(),
        Some("node-drain" | "node-remove")
    );
    let recipe = snapshot
        .observations
        .iter()
        .find(|o| o["event"]["type"] == "member-recipe")
        .map(|o| &o["event"]["recipe"]);
    let Some(recipe) = recipe.filter(|r| excepted && r["reachability"] == "unreachable") else {
        return Ok((members, Value::Null));
    };
    let member = members
        .iter()
        .find(|m| m["member"] == recipe["member"]["member"])
        .cloned()
        .ok_or(Failure::Integrity)?;
    let acquired = members.into_iter().filter(|m| *m != member).collect();
    Ok((acquired, json!({"member":member,"reason":"unreachable"})))
}

pub(super) fn replacement_host(snapshot: &Snapshot) -> Result<Option<Value>> {
    let request = &snapshot.request;
    let resources = request["resources"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let [resource] = resources else {
        return Ok(None);
    };
    if request["action"] != "prepare-hosts"
        || request["cluster"].is_null()
        || resource["kind"] != "bootstrap-assets"
    {
        return Ok(None);
    }
    request["members"]
        .as_array()
        .ok_or(Failure::Integrity)?
        .iter()
        .find(|m| m["machine"] == resource["machine"])
        .cloned()
        .map(Some)
        .ok_or(Failure::Integrity)
}
