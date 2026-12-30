// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use std::sync::Mutex;

#[derive(Clone)]
pub struct ActionClock(Arc<Mutex<ClockState>>);

struct ClockState {
    deadline: tokio::time::Instant,
    cleanup: Arc<Mutex<Option<tokio::time::Instant>>>,
    parent: Option<ActionClock>,
    stopped: CancellationToken,
    closed: bool,
}

pub struct CredentialClock {
    pub(super) clock: ActionClock,
    completed: bool,
}

impl CredentialClock {
    pub fn deadline(&self) -> tokio::time::Instant {
        self.clock.deadline()
    }

    pub fn check(&self, cancellation: &CancellationToken) -> Result<(), FailureClass> {
        self.clock.check(cancellation)
    }

    pub fn complete(&mut self) -> Result<(), FailureClass> {
        self.clock.check(&CancellationToken::default())?;
        self.clock.0.lock().expect("action clock").closed = true;
        self.completed = true;
        Ok(())
    }

    pub fn abort(&self) -> tokio::time::Instant {
        self.clock.terminal(None)
    }

    pub fn stop_signal(&self) -> CancellationToken {
        self.clock.0.lock().expect("action clock").stopped.clone()
    }

    pub async fn stopped(&self) {
        self.clock.stopped().await;
    }
}

impl Drop for CredentialClock {
    fn drop(&mut self) {
        if !self.completed {
            self.clock.terminal(None);
        }
    }
}

impl ActionClock {
    pub fn new(deadline: tokio::time::Instant) -> Self {
        Self(Arc::new(Mutex::new(ClockState {
            deadline,
            cleanup: Arc::new(Mutex::new(None)),
            parent: None,
            stopped: CancellationToken::default(),
            closed: false,
        })))
    }

    pub fn deadline(&self) -> tokio::time::Instant {
        let state = self.0.lock().expect("action clock");
        state.parent.as_ref().map_or(state.deadline, |parent| {
            state.deadline.min(parent.deadline())
        })
    }

    pub fn abort(&self) {
        self.terminal(None);
    }

    pub fn terminal_deadline(&self) -> tokio::time::Instant {
        self.terminal(None)
    }

    pub fn local_release_deadline(&self, cancellation: &CancellationToken) -> tokio::time::Instant {
        if self.check(cancellation).is_err() {
            self.terminal(None)
        } else {
            self.deadline()
                .min(tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT)
        }
    }

    pub fn for_state_rpc(&self, step_deadline: tokio::time::Instant) -> Self {
        let state = self.0.lock().expect("action clock");
        Self(Arc::new(Mutex::new(ClockState {
            deadline: step_deadline.min(tokio::time::Instant::now() + Duration::from_secs(30)),
            cleanup: state.cleanup.clone(),
            parent: Some(self.clone()),
            stopped: state.stopped.clone(),
            closed: false,
        })))
    }

    pub fn for_credential_action(&self, deadline: tokio::time::Instant) -> CredentialClock {
        let state = self.0.lock().expect("action clock");
        CredentialClock {
            clock: Self(Arc::new(Mutex::new(ClockState {
                deadline,
                cleanup: state.cleanup.clone(),
                parent: Some(self.clone()),
                stopped: state.stopped.clone(),
                closed: false,
            }))),
            completed: false,
        }
    }

    pub(super) fn terminal(&self, observed: Option<tokio::time::Instant>) -> tokio::time::Instant {
        let state = self.0.lock().expect("action clock");
        let mut cleanup = state.cleanup.lock().expect("action cleanup");
        let candidate =
            observed.unwrap_or_else(|| tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT);
        let until = cleanup.map_or(candidate, |old| old.min(candidate));
        *cleanup = Some(until);
        state.stopped.cancel();
        until
    }

    pub(super) async fn stopped(&self) {
        let token = self.0.lock().expect("action clock").stopped.clone();
        token.cancelled().await;
    }

    pub(super) fn check(&self, cancel: &CancellationToken) -> Result<(), FailureClass> {
        if cancel.is_cancelled() {
            self.terminal(None);
            return Err(FailureClass::Cancellation);
        }
        let expired = tokio::time::Instant::now() >= self.deadline();
        if expired {
            self.terminal(None);
            return Err(FailureClass::IndeterminateAfterDispatch);
        }
        let state = self.0.lock().expect("action clock");
        if state.closed || state.cleanup.lock().expect("action cleanup").is_some() {
            return Err(FailureClass::IndeterminateAfterDispatch);
        }
        Ok(())
    }
}
