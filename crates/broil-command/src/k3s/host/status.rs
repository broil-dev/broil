// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{reader, step::Step, tools::Tool};
use broil_remote::exec::private::session::ReplyError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Outcome {
    Failed,
    Interrupted,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FailureClass {
    Transport,
    Authentication,
    Trust,
    Credential,
    Readiness,
    Integrity,
    Bound,
    Timeout,
    Cancelled,
    Busy,
    Ownership,
    Asset,
    Refused,
    Configuration,
}

impl FailureClass {
    pub fn name(self) -> &'static str {
        match self {
            FailureClass::Transport => "transport",
            FailureClass::Authentication => "authentication",
            FailureClass::Trust => "trust",
            FailureClass::Credential => "credential",
            FailureClass::Readiness => "readiness",
            FailureClass::Integrity => "integrity",
            FailureClass::Bound => "bound",
            FailureClass::Timeout => "timeout",
            FailureClass::Cancelled => "cancelled",
            FailureClass::Busy => "busy",
            FailureClass::Ownership => "ownership",
            FailureClass::Asset => "asset",
            FailureClass::Refused => "refused",
            FailureClass::Configuration => "configuration",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFailure {
    pub outcome: Outcome,
    pub failure: FailureClass,
    pub detail: Option<String>,
    pub missing_tools: Vec<Tool>,
}

impl HostFailure {
    pub fn failed(failure: FailureClass, detail: Option<&str>) -> HostFailure {
        HostFailure {
            outcome: Outcome::Failed,
            failure,
            detail: detail.map(str::to_owned),
            missing_tools: Vec::new(),
        }
    }

    pub fn interrupted(failure: FailureClass) -> HostFailure {
        HostFailure {
            outcome: Outcome::Interrupted,
            failure,
            detail: None,
            missing_tools: Vec::new(),
        }
    }

    pub fn tools(missing: &[Tool]) -> HostFailure {
        let mut missing = missing.to_vec();
        missing.sort();
        missing.dedup();
        HostFailure {
            outcome: Outcome::Failed,
            failure: FailureClass::Readiness,
            detail: Some("tools".to_owned()),
            missing_tools: missing,
        }
    }

    pub fn busy_writer() -> HostFailure {
        HostFailure::failed(FailureClass::Busy, Some("writer"))
    }

    pub fn integrity() -> HostFailure {
        HostFailure::failed(FailureClass::Integrity, None)
    }

    pub fn bound() -> HostFailure {
        HostFailure::failed(FailureClass::Bound, None)
    }

    pub(crate) fn restart() -> HostFailure {
        HostFailure {
            outcome: Outcome::Interrupted,
            failure: FailureClass::Bound,
            detail: Some("session".to_owned()),
            missing_tools: Vec::new(),
        }
    }

    pub(crate) fn is_restart(&self) -> bool {
        *self == HostFailure::restart()
    }
}

pub(crate) const RESTARTS: usize = 16;

pub(crate) fn restarted<T>(
    result: Result<T, HostFailure>,
    attempts: &mut usize,
) -> Option<Result<T, HostFailure>> {
    match result {
        Err(failure) if failure.is_restart() => {
            *attempts += 1;
            (*attempts > RESTARTS).then(|| Err(HostFailure::bound()))
        }
        other => Some(other),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameEnd {
    Status(u32),
    NoTrailer {
        status: Option<u32>,
        signal_kill: bool,
        at_deadline: bool,
    },
    BeforeFirstFrame(broil_remote::FailureClass),
    PrivilegeRefused,
    Reply(ReplyError),
    Cancelled,
    ControllerDeadline,
}

pub type CodeMap = fn(code: u8) -> Option<HostFailure>;

const READER_TOOLS: [Tool; 5] = [Tool::Cat, Tool::Dd, Tool::Env, Tool::Head, Tool::Timeout];

fn before_first_frame(class: broil_remote::FailureClass) -> HostFailure {
    use broil_remote::FailureClass as T;
    match class {
        T::UnknownHostKey | T::ChangedHostKey => HostFailure::failed(FailureClass::Trust, None),
        T::AuthenticationRejected
        | T::AuthenticationLocallyUnavailable
        | T::AuthenticationTimeout => HostFailure::failed(FailureClass::Authentication, None),
        T::SecretUnavailable => HostFailure::failed(FailureClass::Credential, None),
        T::Configuration | T::Selector => HostFailure::failed(FailureClass::Configuration, None),
        T::Sudo => HostFailure::failed(FailureClass::Readiness, Some("privilege")),
        T::Cancellation => HostFailure::interrupted(FailureClass::Cancelled),
        _ => HostFailure::failed(FailureClass::Transport, None),
    }
}

fn ended(end: FrameEnd, first_frame: bool) -> HostFailure {
    match end {
        FrameEnd::Status(_) => HostFailure::failed(FailureClass::Integrity, None),
        FrameEnd::NoTrailer {
            status,
            at_deadline,
            ..
        } => match status {
            Some(s)
                if first_frame && (s == reader::STATUS_READER_TOOLS || s == 126 || s == 127) =>
            {
                HostFailure::tools(&READER_TOOLS)
            }
            Some(s) if s == reader::STATUS_SCRIPT_READ || s == reader::STATUS_BAD_FRAME => {
                HostFailure::failed(FailureClass::Integrity, None)
            }
            _ if at_deadline => HostFailure::interrupted(FailureClass::Timeout),
            _ => HostFailure::interrupted(FailureClass::Transport),
        },
        FrameEnd::BeforeFirstFrame(class) => before_first_frame(class),
        FrameEnd::PrivilegeRefused => {
            HostFailure::failed(FailureClass::Readiness, Some("privilege"))
        }
        FrameEnd::Reply(ReplyError::Bound) => HostFailure::failed(FailureClass::Bound, None),
        FrameEnd::Reply(ReplyError::Integrity | ReplyError::Incomplete) => {
            HostFailure::failed(FailureClass::Integrity, None)
        }
        FrameEnd::Cancelled => HostFailure::interrupted(FailureClass::Cancelled),
        FrameEnd::ControllerDeadline => HostFailure::interrupted(FailureClass::Timeout),
    }
}

pub fn classify_step(
    step: &Step,
    map: CodeMap,
    end: FrameEnd,
    first_frame: bool,
) -> Result<u32, HostFailure> {
    match end {
        FrameEnd::Status(0) => Ok(0),
        FrameEnd::Status(124) => Err(HostFailure::interrupted(FailureClass::Timeout)),
        FrameEnd::Status(status) => match u8::try_from(status) {
            Ok(code) if step.codes().contains(&code) => match map(code) {
                Some(failure) => Err(failure),
                None => Ok(status),
            },
            _ => Err(HostFailure::failed(FailureClass::Integrity, None)),
        },
        other => Err(ended(other, first_frame)),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockStatus {
    Taken,
    Held,
    NoFile,
}

pub fn classify_lock(end: FrameEnd, first_frame: bool) -> Result<LockStatus, HostFailure> {
    match end {
        FrameEnd::Status(0) => Ok(LockStatus::Taken),
        FrameEnd::Status(1) => Ok(LockStatus::Held),
        FrameEnd::Status(2) => Ok(LockStatus::NoFile),
        FrameEnd::Status(126 | 127) => Err(HostFailure::tools(&[Tool::Flock])),
        other => Err(ended(other, first_frame)),
    }
}
