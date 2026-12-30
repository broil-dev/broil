// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    HostSession, Room, StepReply, Transport,
    status::{self, CodeMap, FailureClass, FrameEnd, HostFailure, LockStatus},
    step::Step,
};
use broil_remote::exec::private::session::{
    Frame, LockMode, LockName, Nonce, Reply, SCRIPT_MAX, SessionFailure, encode_frame, payload_max,
};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

const LOCK_WAIT: Duration = Duration::from_secs(30);
const LOCK_POLL: Duration = Duration::from_secs(1);
pub const SESSION_LIFETIME: Duration = Duration::from_secs(600);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StepEnd {
    pub exit: Option<u32>,
    pub signal: Option<&'static str>,
}

pub type StepRecord = Arc<Mutex<Option<StepEnd>>>;

pub struct FramedSession<T: Transport> {
    transport: Option<T>,
    deadline: Instant,
    opened: Instant,
    first_frame: bool,
    ended: Option<HostFailure>,
    record: Option<StepRecord>,
}

impl<T: Transport> FramedSession<T> {
    pub fn new(transport: T, deadline: Instant) -> Self {
        FramedSession {
            transport: Some(transport),
            deadline,
            opened: Instant::now(),
            first_frame: true,
            ended: None,
            record: None,
        }
    }

    pub fn recording(mut self, record: StepRecord) -> Self {
        self.record = Some(record);
        self
    }

    fn note(&self, end: StepEnd) {
        if let Some(record) = &self.record {
            *record.lock().unwrap_or_else(|p| p.into_inner()) = Some(end);
        }
    }

    fn usable(&mut self) -> Result<&mut T, HostFailure> {
        if let Some(failure) = &self.ended {
            return Err(failure.clone());
        }
        self.transport
            .as_mut()
            .ok_or_else(|| HostFailure::interrupted(FailureClass::Transport))
    }

    async fn exchange(
        &mut self,
        frame: Zeroizing<Vec<u8>>,
        nonce: Nonce,
        stdout_bound: usize,
    ) -> Result<Reply, FrameEnd> {
        let deadline = self.deadline;
        let transport = match self.transport.as_mut() {
            Some(transport) => transport,
            None => {
                return Err(FrameEnd::NoTrailer {
                    status: None,
                    signal_kill: false,
                    at_deadline: false,
                });
            }
        };
        match tokio::time::timeout_at(deadline, transport.exchange(frame, nonce, stdout_bound))
            .await
        {
            Err(_) => Err(FrameEnd::ControllerDeadline),
            Ok(Ok(reply)) => {
                self.first_frame = false;
                Ok(reply)
            }
            Ok(Err(failure)) => Err(frame_end(failure, deadline)),
        }
    }

    fn end(&mut self, failure: HostFailure) -> HostFailure {
        self.ended = Some(failure.clone());
        drop(self.transport.take());
        failure
    }
}

fn frame_end(failure: SessionFailure, deadline: Instant) -> FrameEnd {
    match failure {
        SessionFailure::Connect(broil_remote::FailureClass::Sudo) => FrameEnd::PrivilegeRefused,
        SessionFailure::Connect(class) => FrameEnd::BeforeFirstFrame(class),
        SessionFailure::Ended {
            status,
            signal_kill,
        } => FrameEnd::NoTrailer {
            status,
            signal_kill,
            at_deadline: Instant::now() >= deadline,
        },
        SessionFailure::Reply(error) => FrameEnd::Reply(error),
        SessionFailure::Deadline => FrameEnd::ControllerDeadline,
        SessionFailure::Cancelled => FrameEnd::Cancelled,
    }
}

pub(super) fn open_failure(failure: SessionFailure, deadline: Instant) -> HostFailure {
    match status::classify_lock(frame_end(failure, deadline), true) {
        Ok(_) => HostFailure::integrity(),
        Err(failure) => failure,
    }
}

impl<T: Transport> HostSession for FramedSession<T> {
    async fn lock(&mut self, lock: LockName, mode: LockMode) -> Result<LockStatus, HostFailure> {
        let give_up = Instant::now() + LOCK_WAIT;
        loop {
            self.usable()?;
            if !self.fits(0) {
                return Err(HostFailure::bound());
            }
            let nonce = Nonce::random();
            let frame = encode_frame(&Frame::Lock { nonce, lock, mode })
                .map_err(|_| HostFailure::integrity())?;
            let first = self.first_frame;
            let status = match self.exchange(frame, nonce, 0).await {
                Ok(reply) if !reply.stdout.is_empty() => {
                    return Err(self.end(HostFailure::integrity()));
                }
                Ok(reply) => status::classify_lock(FrameEnd::Status(reply.status), false),
                Err(end) => match status::classify_lock(end, first) {
                    Ok(_) => Err(HostFailure::integrity()),
                    Err(failure) => Err(failure),
                }
                .map_err(|failure| self.end(failure)),
            }?;
            if status != LockStatus::Held {
                return Ok(status);
            }
            let next = Instant::now() + LOCK_POLL;
            if next > give_up {
                return Err(HostFailure::busy_writer());
            }
            if next >= self.deadline {
                return Err(HostFailure::interrupted(FailureClass::Timeout));
            }
            tokio::time::sleep_until(next).await;
        }
    }

    async fn run(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: CodeMap,
    ) -> Result<StepReply, HostFailure> {
        let script = step.script();
        if script.len() > SCRIPT_MAX || payload.len() > payload_max(script.len()) {
            return Err(HostFailure::bound());
        }
        self.usable()?;
        if !self.fits(step.stdout_bound) {
            return Err(HostFailure::bound());
        }
        let nonce = Nonce::random();
        let frame = encode_frame(&Frame::Step {
            nonce,
            script: script.as_bytes(),
            payload,
        })
        .map_err(|_| HostFailure::bound())?;
        let first = self.first_frame;
        let reply = self.exchange(frame, nonce, step.stdout_bound).await;
        self.note(match &reply {
            Ok(reply) => StepEnd {
                exit: Some(reply.status),
                signal: None,
            },
            Err(FrameEnd::NoTrailer {
                status,
                signal_kill,
                ..
            }) => StepEnd {
                exit: *status,
                signal: signal_kill.then_some("KILL"),
            },
            Err(_) => StepEnd::default(),
        });
        match reply {
            Ok(reply) => {
                if reply.stdout.len() > step.stdout_bound {
                    return Err(self.end(HostFailure::bound()));
                }
                let status =
                    status::classify_step(step, map, FrameEnd::Status(reply.status), false)?;
                let budget = self.transport.as_ref().map(|t| t.budget().clone());
                let budget = budget.ok_or_else(HostFailure::integrity)?;
                Ok(StepReply {
                    status,
                    stdout: reply.stdout,
                    room: Room::new(budget, self.opened + SESSION_LIFETIME),
                })
            }
            Err(end) => {
                let failure = match status::classify_step(step, map, end, first) {
                    Ok(_) => HostFailure::integrity(),
                    Err(failure) => failure,
                };
                Err(self.end(failure))
            }
        }
    }

    fn fits(&self, stdout_bound: usize) -> bool {
        self.ended.is_none()
            && self.opened.elapsed() < SESSION_LIFETIME
            && self
                .transport
                .as_ref()
                .is_some_and(|transport| transport.budget().fits(stdout_bound))
    }

    async fn close(mut self) -> Result<(), HostFailure> {
        if let Some(failure) = self.ended.take() {
            return Err(failure);
        }
        let Some(transport) = self.transport.take() else {
            return Err(HostFailure::interrupted(FailureClass::Transport));
        };
        let first = self.first_frame;
        let end = match tokio::time::timeout_at(self.deadline, transport.close()).await {
            Err(_) => FrameEnd::ControllerDeadline,
            Ok(Ok(end)) if end.residue => {
                return Err(HostFailure::interrupted(FailureClass::Transport));
            }
            Ok(Ok(end)) if end.status == Some(0) && !end.signal_kill => return Ok(()),
            Ok(Ok(end)) => FrameEnd::NoTrailer {
                status: end.status,
                signal_kill: end.signal_kill,
                at_deadline: Instant::now() >= self.deadline,
            },
            Ok(Err(failure)) => frame_end(failure, self.deadline),
        };
        Err(match status::classify_lock(end, first) {
            Ok(_) => HostFailure::integrity(),
            Err(failure) => failure,
        })
    }
}
