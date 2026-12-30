// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use std::path::{Component, Path, PathBuf};

pub type Result<T> = std::result::Result<T, Failure>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Failure {
    Policy,
    Credential,
    Authentication,
    Trust,
    CacheMiss,
    Protocol,
    Integrity,
    Storage,
    Limit,
    Timeout,
    Cancellation,
    Indeterminate,
    Capacity,
    Tool,
}

pub(crate) fn require(ok: bool, failure: Failure) -> Result<()> {
    if ok { Ok(()) } else { Err(failure) }
}

pub(crate) fn monotonic_ns() -> u64 {
    let time = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    (time.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(time.tv_nsec as u64)
}

pub(crate) fn before(deadline: u64) -> Result<()> {
    require(monotonic_ns() < deadline, Failure::Timeout)
}

pub(crate) fn deadline(start: u64, milliseconds: u64) -> Result<u64> {
    start
        .checked_add(milliseconds.checked_mul(1_000_000).ok_or(Failure::Limit)?)
        .ok_or(Failure::Limit)
}

pub(crate) fn valid_path(path: &Path) -> bool {
    let Some(text) = path.to_str() else {
        return false;
    };
    if !path.is_absolute() || text.len() > 4096 || text.contains('\0') {
        return false;
    }
    let mut normalized = PathBuf::new();
    for part in path.components() {
        match part {
            Component::RootDir => normalized.push("/"),
            Component::Normal(part) if part.len() <= 255 => normalized.push(part),
            _ => return false,
        }
    }
    normalized.as_os_str() == path.as_os_str()
}
