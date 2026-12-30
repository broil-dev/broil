// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    FramedSession, Host, Transport,
    framed::{self, StepEnd, StepRecord},
    paths::Paths,
    reader,
    status::{FailureClass, HostFailure},
};
use broil_remote::{
    EffectiveInventory,
    exec::{
        RusshExecBackend,
        private::session::{
            self as remote, Budget, Nonce, Output, Privilege, Reply, SessionEnd, SessionFailure,
            SessionRequest,
        },
    },
    scheduler::CancellationToken,
};
use std::path::{Path, PathBuf};
use tokio::time::Instant;
use zeroize::Zeroizing;

pub struct SshHost {
    root: PathBuf,
    inventory: EffectiveInventory,
    machine: String,
    route: Option<String>,
    backend: RusshExecBackend,
    paths: Paths,
    deadline: Instant,
    cancellation: CancellationToken,
    opened: bool,
    last: StepRecord,
}

impl SshHost {
    pub fn new(
        root: &Path,
        inventory: &EffectiveInventory,
        machine: &str,
        route: Option<&str>,
        backend: RusshExecBackend,
        deadline: Instant,
        cancellation: CancellationToken,
    ) -> SshHost {
        SshHost {
            root: root.to_path_buf(),
            inventory: inventory.clone(),
            machine: machine.to_owned(),
            route: route.map(str::to_owned),
            backend,
            paths: Paths::production(),
            deadline,
            cancellation,
            opened: false,
            last: StepRecord::default(),
        }
    }

    pub fn last_step(&self) -> Option<StepEnd> {
        self.opened.then(|| {
            self.last
                .lock()
                .map_or_else(|p| *p.into_inner(), |end| *end)
                .unwrap_or_default()
        })
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn route(&self) -> Option<&str> {
        self.route.as_deref()
    }

    async fn session(
        &mut self,
        privilege: Privilege,
        output: Output,
    ) -> Result<FramedSession<remote::HostSession>, HostFailure> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(HostFailure::interrupted(FailureClass::Timeout));
        }
        if self.cancellation.is_cancelled() {
            return Err(HostFailure::interrupted(FailureClass::Cancelled));
        }
        let seconds = (self.deadline - now).as_secs().max(1);
        let request = SessionRequest {
            reader: reader::READER,
            interpreter: reader::interpreter(&Paths::production(), seconds),
            privilege,
            output,
            deadline: self.deadline,
            cancellation: &self.cancellation,
        };
        let route = match privilege {
            Privilege::Privileged => self.route.as_deref(),
            Privilege::UnprivilegedReadOnly => None,
        };
        match remote::open(
            &self.root,
            &self.inventory,
            &self.machine,
            route,
            self.backend.clone(),
            request,
        )
        .await
        {
            Ok(session) => {
                self.opened = true;
                Ok(FramedSession::new(session, self.deadline).recording(self.last.clone()))
            }
            Err(failure) => Err(framed::open_failure(failure, self.deadline)),
        }
    }
}

impl Host for SshHost {
    type Session = FramedSession<remote::HostSession>;

    fn paths(&self) -> &Paths {
        &self.paths
    }

    async fn open(&mut self, privilege: Privilege) -> Result<Self::Session, HostFailure> {
        self.session(privilege, Output::Ordinary).await
    }

    async fn open_state_output(
        &mut self,
        privilege: Privilege,
    ) -> Result<Self::Session, HostFailure> {
        self.session(privilege, Output::StateOutput).await
    }
}

impl Transport for remote::HostSession {
    async fn exchange(
        &mut self,
        frame: Zeroizing<Vec<u8>>,
        nonce: Nonce,
        stdout_bound: usize,
    ) -> Result<Reply, SessionFailure> {
        remote::HostSession::exchange(self, frame, nonce, stdout_bound).await
    }

    fn budget(&self) -> &Budget {
        remote::HostSession::budget(self)
    }

    async fn close(self) -> Result<SessionEnd, SessionFailure> {
        remote::HostSession::close(self).await
    }
}
