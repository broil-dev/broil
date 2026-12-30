// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod curl;
mod framed;
pub mod guard;
pub mod layout;
pub mod paths;
pub mod primitive;
pub mod procedures;
pub mod reader;
mod ssh;
pub mod status;
pub mod step;
pub mod tools;

pub use broil_remote::exec::private::session::{LockMode, LockName, Privilege};
pub use framed::{FramedSession, StepEnd};
pub use paths::Paths;
pub use ssh::SshHost;

use broil_remote::exec::private::session::{Budget, Nonce, Reply, SessionEnd, SessionFailure};
use status::{CodeMap, HostFailure, LockStatus};
use step::Step;
use zeroize::Zeroizing;

pub(crate) fn strict_json(bytes: &[u8], depth: usize) -> bool {
    crate::images::infrastructure_io::json::Value::parse_bounded(bytes, bytes.len(), depth).is_ok()
}

pub struct StepReply {
    pub status: u32,
    pub stdout: Zeroizing<Vec<u8>>,
    pub(crate) room: Room,
}

#[derive(Clone)]
pub(crate) struct Room {
    budget: Budget,
    until: tokio::time::Instant,
}

impl Room {
    pub(crate) fn new(budget: Budget, until: tokio::time::Instant) -> Room {
        Room { budget, until }
    }

    pub(crate) fn fits(&self, stdout_bound: usize) -> bool {
        tokio::time::Instant::now() < self.until && self.budget.fits(stdout_bound)
    }
}

impl std::fmt::Debug for StepReply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepReply")
            .field("status", &self.status)
            .field("stdout_len", &self.stdout.len())
            .finish()
    }
}

#[allow(async_fn_in_trait)]
pub trait Host {
    type Session: HostSession;
    fn paths(&self) -> &Paths;
    async fn open(&mut self, privilege: Privilege) -> Result<Self::Session, HostFailure>;
    async fn open_state_output(
        &mut self,
        privilege: Privilege,
    ) -> Result<Self::Session, HostFailure> {
        self.open(privilege).await
    }
}

#[allow(async_fn_in_trait)]
pub trait HostSession {
    async fn lock(&mut self, lock: LockName, mode: LockMode) -> Result<LockStatus, HostFailure>;
    async fn run(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: CodeMap,
    ) -> Result<StepReply, HostFailure>;
    async fn close(self) -> Result<(), HostFailure>;
    fn fits(&self, stdout_bound: usize) -> bool {
        let _ = stdout_bound;
        true
    }
}

#[allow(async_fn_in_trait)]
pub trait Transport {
    async fn exchange(
        &mut self,
        frame: Zeroizing<Vec<u8>>,
        nonce: Nonce,
        stdout_bound: usize,
    ) -> Result<Reply, SessionFailure>;
    fn budget(&self) -> &Budget;
    async fn close(self) -> Result<SessionEnd, SessionFailure>;
}
