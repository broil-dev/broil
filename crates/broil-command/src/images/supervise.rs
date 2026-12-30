// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::common::*;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

static OPERATIONS: AtomicUsize = AtomicUsize::new(0);

pub(crate) struct Permit {
    occupied: AtomicBool,
}

impl Permit {
    pub(crate) fn acquire() -> Result<Arc<Self>> {
        OPERATIONS
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < 4).then_some(n + 1)
            })
            .map_err(|_| Failure::Capacity)?;
        Ok(Arc::new(Self {
            occupied: AtomicBool::new(false),
        }))
    }
}

pub(crate) struct Task {
    permit: Option<Arc<Permit>>,
}
impl Task {
    pub(crate) fn begin(permit: &Arc<Permit>) -> Result<Self> {
        require(
            !permit.occupied.swap(true, Ordering::AcqRel),
            Failure::Indeterminate,
        )?;
        Ok(Self {
            permit: Some(permit.clone()),
        })
    }
    pub(crate) fn observed(mut self) {
        if let Some(permit) = self.permit.take() {
            permit.occupied.store(false, Ordering::Release);
        }
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        if let Some(permit) = self.permit.take() {
            std::mem::forget(permit);
        }
    }
}

pub(crate) struct Active {
    end: u64,
    cancelled: Arc<AtomicBool>,
    abandoned: Arc<AtomicBool>,
    cleanup: Arc<AtomicU64>,
    cleanup_ms: u64,
}

pub(crate) struct Grace(u64);

impl Grace {
    pub(crate) fn check(&self) -> Result<()> {
        before(self.0)
    }
}

impl Active {
    pub(crate) fn check(&self) -> Result<()> {
        before(self.end)?;
        require(
            !self.cancelled.load(Ordering::Acquire) && !self.abandoned.load(Ordering::Acquire),
            Failure::Cancellation,
        )
    }
    pub(crate) fn cleanup_grace(&self) -> Grace {
        let until = monotonic_ns()
            .min(self.end)
            .saturating_add(self.cleanup_ms * 1_000_000);
        Grace(
            self.cleanup
                .compare_exchange(0, until, Ordering::AcqRel, Ordering::Acquire)
                .err()
                .unwrap_or(until),
        )
    }
    pub(crate) fn io<T>(&self, call: impl FnOnce() -> std::io::Result<T>) -> Result<T> {
        self.check()?;
        let result = call().map_err(|_| Failure::Storage);
        self.check()?;
        result
    }
    pub(crate) fn sys<T>(&self, call: impl FnOnce() -> rustix::io::Result<T>) -> Result<T> {
        self.io(|| call().map_err(Into::into))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        OPERATIONS.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct Clock {
    pub end: u64,
    pub cleanup_end: Option<u64>,
    pub cleanup_limit_ms: u64,
    shared_cleanup: Arc<AtomicU64>,
}

enum LocalWork {
    Access(crate::k3s::state::access::FileWork),
    Public(Box<dyn PublicAction>),
}

enum LocalLease {
    Access(crate::k3s::state::access::FileWork),
    Public(Box<dyn PublicAction>),
}

pub(crate) trait PublicAction: Send {
    fn apply(&mut self, active: &Active) -> Result<()>;
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any>;
}

impl LocalWork {
    fn retained(self) -> LocalLease {
        match self {
            Self::Access(work) => LocalLease::Access(work),
            Self::Public(work) => LocalLease::Public(work),
        }
    }
    fn apply(self, active: &Active) -> (LocalLease, Result<()>) {
        match self {
            Self::Access(mut work) => {
                let result = active.check().and_then(|_| work.apply(active));
                (LocalLease::Access(work), result)
            }
            Self::Public(mut work) => {
                let result = active.check().and_then(|_| work.apply(active));
                (LocalLease::Public(work), result)
            }
        }
    }
}

pub(crate) fn access_local(
    work: crate::k3s::state::access::FileWork,
    clock: &mut Clock,
    cancelled: &Arc<AtomicBool>,
    permit: &Arc<Permit>,
) -> (Option<crate::k3s::state::access::FileWork>, Result<()>) {
    let (work, result) = local_work(LocalWork::Access(work), clock, cancelled, permit);
    (
        work.and_then(|work| match work {
            LocalLease::Access(work) => Some(work),
            _ => None,
        }),
        result,
    )
}

pub(crate) fn public_local<W: PublicAction + 'static>(
    work: W,
    clock: &mut Clock,
    cancelled: &Arc<AtomicBool>,
    permit: &Arc<Permit>,
) -> (Option<W>, Result<()>) {
    let (lease, result) = local_work(LocalWork::Public(Box::new(work)), clock, cancelled, permit);
    (
        lease.and_then(|lease| match lease {
            LocalLease::Public(work) => work.into_any().downcast::<W>().ok().map(|work| *work),
            _ => None,
        }),
        result,
    )
}

fn local_work(
    work: LocalWork,
    clock: &mut Clock,
    cancelled: &Arc<AtomicBool>,
    permit: &Arc<Permit>,
) -> (Option<LocalLease>, Result<()>) {
    if let Err(failure) = before(clock.end)
        .and_then(|_| require(!cancelled.load(Ordering::Acquire), Failure::Cancellation))
    {
        return (Some(work.retained()), Err(failure));
    }
    let task = match Task::begin(permit) {
        Ok(task) => task,
        Err(error) => return (Some(work.retained()), Err(error)),
    };
    let abandoned = Arc::new(AtomicBool::new(false));
    let active = Active {
        end: clock.end,
        cancelled: cancelled.clone(),
        abandoned: abandoned.clone(),
        cleanup: clock.shared_cleanup.clone(),
        cleanup_ms: clock.cleanup_limit_ms,
    };
    let (sender, receiver) = mpsc::sync_channel(1);
    let spawned = thread::Builder::new()
        .name("broil-local-work".into())
        .spawn(move || {
            let (lease, result) = work.apply(&active);
            let result = active.check().and(result);
            let _ = sender.try_send((lease, result));
        });
    if spawned.is_err() {
        return (None, Err(Failure::Capacity));
    }
    loop {
        let failure = if cancelled.load(Ordering::Acquire) {
            Some(Failure::Cancellation)
        } else if monotonic_ns() >= clock.end {
            Some(Failure::Timeout)
        } else {
            None
        };
        if let Some(failure) = failure {
            abandoned.store(true, Ordering::Release);
            return (None, Err(failure));
        }
        match receiver.try_recv() {
            Ok((lease, result)) => {
                if cancelled.load(Ordering::Acquire) || monotonic_ns() >= clock.end {
                    abandoned.store(true, Ordering::Release);
                    return (
                        None,
                        Err(if cancelled.load(Ordering::Acquire) {
                            Failure::Cancellation
                        } else {
                            Failure::Timeout
                        }),
                    );
                }
                task.observed();
                return (Some(lease), result);
            }
            Err(mpsc::TryRecvError::Disconnected) => return (None, Err(Failure::Indeterminate)),
            Err(mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(1)),
        }
    }
}

impl Clock {
    pub(crate) fn new(milliseconds: u64) -> Result<Self> {
        let start = monotonic_ns();
        Ok(Self {
            end: deadline(start, milliseconds)?,
            cleanup_end: None,
            cleanup_limit_ms: 5000,
            shared_cleanup: Arc::new(AtomicU64::new(0)),
        })
    }
    pub(crate) fn cleanup(&mut self, milliseconds: u64) -> u64 {
        let milliseconds = milliseconds.min(self.cleanup_limit_ms);
        let until = monotonic_ns()
            .min(self.end)
            .saturating_add(milliseconds * 1_000_000);
        let old =
            self.shared_cleanup
                .compare_exchange(0, until, Ordering::AcqRel, Ordering::Acquire);
        let until = old.err().unwrap_or(until);
        self.cleanup_end = Some(until);
        until
    }
}
