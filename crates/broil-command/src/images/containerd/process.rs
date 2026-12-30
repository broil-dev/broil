// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    nerdctl::{Invocation, Route},
    run::{Event, Executor, Exit, Job, OUTPUT_TAIL, Signal},
};
use rustix::process::{Pid, WaitId, WaitIdOptions};
use std::{
    collections::BTreeMap,
    io::{self, BufRead, BufReader, Read, Write},
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, ExitStatus, Stdio},
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel},
    },
    time::{Duration, Instant},
};

const LINE_LIMIT: u64 = 65536;
const DRAIN: Duration = Duration::from_secs(2);
const QUEUED: usize = 64;

enum Message {
    Output(Job, Vec<u8>),
    Done(Job, io::Result<()>, io::Result<ExitStatus>),
    Signal(Signal),
}

struct Slot {
    child: Child,
    reaped: bool,
}

struct Process {
    label: Option<String>,
    slot: Arc<Mutex<Slot>>,
    tail: Vec<u8>,
}

pub(super) struct Processes<'a> {
    stderr: &'a mut dyn Write,
    sender: SyncSender<Message>,
    receiver: Receiver<Message>,
    jobs: BTreeMap<Job, Process>,
    next: Job,
    started: Instant,
    signals: Option<Signals>,
    route: Route,
}

impl<'a> Processes<'a> {
    pub(super) fn new(stderr: &'a mut dyn Write) -> Self {
        let (sender, receiver) = sync_channel(QUEUED);
        let route = if rustix::process::geteuid().is_root() {
            Route::Root
        } else {
            Route::Sudo
        };
        Self {
            stderr,
            sender,
            receiver,
            jobs: BTreeMap::new(),
            next: 1,
            started: Instant::now(),
            signals: None,
            route,
        }
    }

    pub(super) fn listen(&mut self) -> io::Result<()> {
        if self.signals.is_none() {
            self.signals = Some(Signals::install(self.sender.clone())?);
        }
        Ok(())
    }

    fn output(&mut self, job: Job, bytes: Vec<u8>) -> io::Result<()> {
        let Some(process) = self.jobs.get_mut(&job) else {
            return Err(io::Error::other(format!("output of an unknown job {job}")));
        };
        if let Some(label) = &process.label {
            let mut line = Vec::with_capacity(label.len() + 3 + bytes.len() + 1);
            line.extend_from_slice(label.as_bytes());
            line.extend_from_slice(b" | ");
            line.extend_from_slice(&bytes);
            if !line.ends_with(b"\n") {
                line.push(b'\n');
            }
            self.stderr.write_all(&line)?;
            self.stderr.flush()?;
        }
        process.tail.extend_from_slice(&bytes);
        let excess = process.tail.len().saturating_sub(OUTPUT_TAIL);
        process.tail.drain(..excess);
        Ok(())
    }

    fn event(&mut self, message: Message) -> io::Result<Option<Event>> {
        match message {
            Message::Output(job, bytes) => {
                self.output(job, bytes)?;
                Ok(None)
            }
            Message::Done(job, read, status) => {
                let Some(process) = self.jobs.remove(&job) else {
                    return Err(io::Error::other(format!("an unknown job {job} ended")));
                };
                read.map_err(|error| {
                    io::Error::new(
                        error.kind(),
                        format!("cannot read the output of job {job}: {error}"),
                    )
                })?;
                let status = status.map_err(|error| {
                    io::Error::new(error.kind(), format!("cannot wait for job {job}: {error}"))
                })?;
                let exit = match (status.code(), status.signal()) {
                    (Some(code), _) => Exit::Code(code),
                    (None, Some(signal)) => Exit::Signal(signal),
                    (None, None) => {
                        return Err(io::Error::other(format!(
                            "job {job} ended with neither an exit code nor a signal"
                        )));
                    }
                };
                Ok(Some(Event::Finished {
                    job,
                    exit,
                    output: process.tail,
                }))
            }
            Message::Signal(signal) => Ok(Some(Event::Signal(signal))),
        }
    }
}

fn closed(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("the job channel closed: {error}"))
}

impl Executor for Processes<'_> {
    fn spawn(&mut self, invocation: &Invocation, label: Option<&str>) -> io::Result<Job> {
        let Some((program, args)) = invocation.argv.split_first() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an invocation without a program",
            ));
        };
        let (reader, writer) = io::pipe()?;
        let mut command = Command::new(program);
        command
            .args(args)
            .envs(invocation.env.iter().map(|(k, v)| (k, v)))
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(writer.try_clone()?)
            .stderr(writer);
        let child = command.spawn()?;
        drop(command);
        let pid = Pid::from_child(&child);
        let job = self.next;
        self.next += 1;
        let slot = Arc::new(Mutex::new(Slot {
            child,
            reaped: false,
        }));
        let open = Arc::new(Mutex::new(true));
        let (read_sender, read_receiver) = sync_channel(1);
        let reading = {
            let open = Arc::clone(&open);
            let sender = self.sender.clone();
            std::thread::Builder::new()
                .name("image-build-output".into())
                .spawn(move || {
                    let read = copy(job, reader, &open, &sender);
                    let _ = read_sender.send(read);
                })
        };
        let watching = reading.and_then(|_| {
            let watched = Arc::clone(&slot);
            let sender = self.sender.clone();
            std::thread::Builder::new()
                .name("image-build-job".into())
                .spawn(move || watch(job, pid, &watched, &read_receiver, &open, &sender))
        });
        if let Err(error) = watching {
            let mut slot = lock(&slot)?;
            signal_group(self.route, pid)
                .map_err(|stop| io::Error::new(error.kind(), format!("{error}; and {stop}")))?;
            slot.child.wait()?;
            slot.reaped = true;
            return Err(error);
        }
        self.jobs.insert(
            job,
            Process {
                label: label.map(Into::into),
                slot,
                tail: Vec::new(),
            },
        );
        Ok(job)
    }

    fn wait(&mut self) -> io::Result<Event> {
        loop {
            let message = self.receiver.recv().map_err(closed)?;
            if let Some(event) = self.event(message)? {
                return Ok(event);
            }
        }
    }

    fn wait_for(&mut self, bound: Duration) -> io::Result<Option<Event>> {
        let until = Instant::now() + bound;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            let message = match self.receiver.recv_timeout(left) {
                Ok(message) => message,
                Err(RecvTimeoutError::Timeout) => return Ok(None),
                Err(error @ RecvTimeoutError::Disconnected) => return Err(closed(error)),
            };
            if let Some(event) = self.event(message)? {
                return Ok(Some(event));
            }
        }
    }

    fn terminate(&mut self, job: Job) -> io::Result<()> {
        let Some(process) = self.jobs.get(&job) else {
            return Ok(());
        };
        let slot = lock(&process.slot)?;
        if slot.reaped {
            return Ok(());
        }
        signal_group(self.route, Pid::from_child(&slot.child))
    }

    fn now(&self) -> Duration {
        self.started.elapsed()
    }
}

fn signal_group(route: Route, leader: Pid) -> io::Result<()> {
    match route {
        Route::Root => rustix::process::kill_process_group(leader, rustix::process::Signal::TERM)
            .map_err(|errno| {
                io::Error::new(
                    io::Error::from(errno).kind(),
                    format!(
                        "cannot send SIGTERM to process group {}: {errno}",
                        leader.as_raw_nonzero()
                    ),
                )
            }),
        Route::Sudo => {
            let group = format!("-{}", leader.as_raw_nonzero());
            let what = format!("sudo -n kill -TERM -- {group}");
            let output = Command::new("sudo")
                .args(["-n", "kill", "-TERM", "--", &group])
                .stdin(Stdio::null())
                .output()
                .map_err(|error| {
                    io::Error::new(error.kind(), format!("cannot run {what}: {error}"))
                })?;
            if output.status.success() {
                return Ok(());
            }
            let ended = match (output.status.code(), output.status.signal()) {
                (Some(code), _) => format!("exited {code}"),
                (None, Some(signal)) => format!("was killed by signal {signal}"),
                (None, None) => "ended without an exit status".into(),
            };
            let mut said = String::from_utf8_lossy(&output.stderr).into_owned();
            said.push_str(&String::from_utf8_lossy(&output.stdout));
            let said = said.trim();
            Err(io::Error::other(if said.is_empty() {
                format!("{what} {ended}")
            } else {
                format!("{what} {ended}: {said}")
            }))
        }
    }
}

fn lock<T>(mutex: &Mutex<T>) -> io::Result<MutexGuard<'_, T>> {
    mutex
        .lock()
        .map_err(|_| io::Error::other("a job's process state was poisoned"))
}

fn send(sender: &SyncSender<Message>, message: Message) {
    let _ = sender.send(message);
}

fn copy(
    job: Job,
    reader: io::PipeReader,
    open: &Mutex<bool>,
    sender: &SyncSender<Message>,
) -> io::Result<()> {
    let mut reader = BufReader::new(reader);
    loop {
        let mut line = Vec::new();
        match (&mut reader).take(LINE_LIMIT).read_until(b'\n', &mut line) {
            Ok(0) => return Ok(()),
            Ok(_) => {
                let open = lock(open)?;
                if !*open {
                    return Ok(());
                }
                send(sender, Message::Output(job, line));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

fn watch(
    job: Job,
    pid: Pid,
    slot: &Mutex<Slot>,
    read: &Receiver<io::Result<()>>,
    open: &Mutex<bool>,
    sender: &SyncSender<Message>,
) {
    let exited = loop {
        match rustix::process::waitid(
            WaitId::Pid(pid),
            WaitIdOptions::EXITED | WaitIdOptions::NOWAIT,
        ) {
            Ok(_) => break Ok(()),
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => break Err(io::Error::from(errno)),
        }
    };
    let status = exited.and_then(|()| {
        let mut slot = lock(slot)?;
        let status = slot.child.wait();
        slot.reaped = true;
        status
    });
    let read = match read.recv_timeout(DRAIN) {
        Ok(read) => read,
        Err(RecvTimeoutError::Timeout) => lock(open).map(|mut open| *open = false),
        Err(RecvTimeoutError::Disconnected) => {
            Err(io::Error::other("the output reader ended without a result"))
        }
    };
    send(sender, Message::Done(job, read, status));
}

struct Signals(Option<tokio::sync::oneshot::Sender<()>>);

impl Signals {
    fn install(sender: SyncSender<Message>) -> io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let entered = runtime.enter();
        let mut interrupt =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        drop(entered);
        let (stop, mut stopped) = tokio::sync::oneshot::channel();
        std::thread::Builder::new()
            .name("image-build-signals".into())
            .spawn(move || {
                runtime.block_on(async move {
                    loop {
                        tokio::select! {
                            _ = &mut stopped => break,
                            _ = interrupt.recv() => send(&sender, Message::Signal(Signal::Interrupt)),
                            _ = terminate.recv() => send(&sender, Message::Signal(Signal::Terminate)),
                        }
                    }
                })
            })?;
        Ok(Self(Some(stop)))
    }
}

impl Drop for Signals {
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            let _ = stop.send(());
        }
    }
}
