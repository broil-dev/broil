// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    Error, FailureClass, last_part,
    nerdctl::{BUILDKIT, Invocation, Route, build_nerdctl},
    plan::Plan,
    summary::{self, Line, Outcome, PushFailure},
};
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{self, Write},
    num::NonZeroUsize,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub const OUTPUT_TAIL: usize = 65536;

pub type Job = u64;

const ABANDON_WAIT: Duration = Duration::from_secs(10);

const BASEIMAGE_DOCKERFILE: &str = "\
FROM phusion/baseimage:jammy-1.0.1@sha256:7faf4efcd96870fe090d969703ef8e727cc9de4f465c8442047ffd26f8094e6b

ENV LC_CTYPE=C.UTF-8
ENV PYTHONIOENCODING=utf-8:surrogateescape

RUN sed -i 's/deb-src/#deb-src/g' /etc/apt/sources.list

RUN apt-get update && \\
    apt-get install -yq apt-transport-https less vim psmisc zip unzip wget \\
    curl git grep iputils-ping net-tools sudo dnsutils tcptrack && \\
    rm -rf /var/lib/apt/lists

ENV TERM=xterm-256color
";
const BASEIMAGE_TAG: &str = "docker.io/broil/baseimage:latest";
pub(crate) const BASEIMAGE_REFERENCE: &str = "broil/baseimage:latest";
const BASEIMAGE_NAME: &str = "broil/baseimage";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    Interrupt,
    Terminate,
}

impl Signal {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Interrupt => "SIGINT",
            Self::Terminate => "SIGTERM",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

impl Exit {
    pub(crate) fn describe(self) -> String {
        match self {
            Self::Code(code) => format!("exited {code}"),
            Self::Signal(signal) => format!("was killed by {}", signal_name(signal)),
        }
    }
}

fn signal_name(signal: i32) -> String {
    let name = match signal {
        1 => "SIGHUP",
        2 => "SIGINT",
        3 => "SIGQUIT",
        4 => "SIGILL",
        5 => "SIGTRAP",
        6 => "SIGABRT",
        7 => "SIGBUS",
        8 => "SIGFPE",
        9 => "SIGKILL",
        10 => "SIGUSR1",
        11 => "SIGSEGV",
        12 => "SIGUSR2",
        13 => "SIGPIPE",
        14 => "SIGALRM",
        15 => "SIGTERM",
        _ => return format!("signal {signal}"),
    };
    name.into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    Finished {
        job: Job,
        exit: Exit,
        output: Vec<u8>,
    },
    Signal(Signal),
}

pub trait Executor {
    fn spawn(&mut self, invocation: &Invocation, label: Option<&str>) -> io::Result<Job>;
    fn wait(&mut self) -> io::Result<Event>;
    fn wait_for(&mut self, _bound: Duration) -> io::Result<Option<Event>> {
        self.wait().map(Some)
    }
    fn terminate(&mut self, job: Job) -> io::Result<()>;
    fn now(&self) -> Duration;
}

pub struct Host<'a> {
    pub route: Route,
    pub caller: &'a [(OsString, OsString)],
    pub parallelism: NonZeroUsize,
}

pub(crate) struct Finished {
    pub(crate) exit: Exit,
    pub(crate) output: Vec<u8>,
}

pub(crate) fn finish(
    executor: &mut dyn Executor,
    job: Job,
) -> io::Result<Result<Finished, Signal>> {
    let mut stopped = None;
    loop {
        match executor.wait()? {
            Event::Finished {
                job: ended,
                exit,
                output,
            } if ended == job => {
                return Ok(match stopped {
                    Some(signal) => Err(signal),
                    None => Ok(Finished { exit, output }),
                });
            }
            Event::Finished { job: other, .. } => {
                return Err(io::Error::other(format!(
                    "job {other} ended while only job {job} ran"
                )));
            }
            Event::Signal(signal) => {
                if stopped.is_none() {
                    stopped = Some(signal);
                    executor.terminate(job)?;
                }
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Build,
    Tag,
    Push,
}

#[derive(Clone, PartialEq, Eq)]
enum State {
    Pending,
    Building { started: Duration },
    Built,
    Failed,
    Stopped,
    Skipped,
}

#[derive(Clone, PartialEq, Eq)]
enum Push {
    None,
    Running,
    Pushed,
    Failed,
    Stopped,
}

struct Node {
    name: String,
    reference: String,
    tag: String,
    label: String,
    local: bool,
    context: PathBuf,
    contexts: Vec<OsString>,
    dependencies: Vec<usize>,
    pushed: Option<String>,
    state: State,
    push: Push,
}

enum Failure {
    Build { name: String, exit: Exit },
    Push(PushFailure),
}

pub fn run(
    plan: &Plan,
    host: &Host<'_>,
    executor: &mut dyn Executor,
    stdout: &mut dyn Write,
) -> Result<(), Error> {
    let not_started = plan.images.len();
    let systemctl = Invocation {
        argv: ["systemctl", "is-active", "broil-buildkit.service"]
            .iter()
            .map(OsString::from)
            .collect(),
        env: Vec::new(),
    };
    let inactive = || {
        Error::new(
            FailureClass::Capability,
            "broil-buildkit.service is not running. It starts with K3s, \
             so check systemctl status broil-buildkit",
        )
    };
    let Ok(job) = executor.spawn(&systemctl, None) else {
        return Err(inactive());
    };
    let finished = checked(executor, job, "systemctl is-active", not_started)?;
    if finished.exit != Exit::Code(0)
        || String::from_utf8_lossy(&finished.output).trim() != "active"
    {
        return Err(inactive());
    }
    for unselected in &plan.unselected {
        let reference = format!("{}:{}", unselected.parent, plan.tag);
        let inspect = build_nerdctl(
            host.route,
            host.caller,
            [
                "image",
                "inspect",
                "--format",
                "{{.Id}}",
                reference.as_str(),
            ]
            .iter()
            .map(OsString::from),
        );
        let job = executor.spawn(&inspect, None).map_err(|error| {
            Error::new(
                FailureClass::Tool,
                format!("image build: cannot run nerdctl image inspect {reference}: {error}"),
            )
        })?;
        let what = format!("nerdctl image inspect {reference}");
        let finished = checked(executor, job, &what, not_started)?;
        if finished.exit == Exit::Code(0) {
            continue;
        }
        if matches!(finished.exit, Exit::Code(_))
            && String::from_utf8_lossy(&finished.output).contains("no such image")
        {
            let group = unselected
                .group
                .as_ref()
                .map(|g| format!(" (it is in group {g})"))
                .unwrap_or_default();
            return Err(Error::configuration(format!(
                "{} builds FROM {reference}, which is not in K3s's containerd. \
                 Select it too{group}, or build it first",
                unselected.image
            )));
        }
        return Err(Error::new(
            FailureClass::Tool,
            format!("image build: {what} {}", finished.exit.describe()),
        ));
    }
    let base = if plan.baseimage {
        Some(base_context()?)
    } else {
        None
    };
    let result = schedule(
        plan,
        host,
        executor,
        stdout,
        base.as_ref().map(|dir| dir.path()),
    );
    match base.map(tempfile::TempDir::close) {
        Some(Err(error)) => {
            let removal = format!("cannot remove the broil/baseimage context: {error}");
            match result {
                Ok(()) => Err(Error::new(
                    FailureClass::Storage,
                    format!("image build: {removal}"),
                )),
                Err(mut failure) => {
                    failure.message.push_str(&format!("; and {removal}"));
                    Err(failure)
                }
            }
        }
        _ => result,
    }
}

fn checked(
    executor: &mut dyn Executor,
    job: Job,
    what: &str,
    not_started: usize,
) -> Result<Finished, Error> {
    match finish(executor, job) {
        Ok(Ok(finished)) => Ok(finished),
        Ok(Err(signal)) => Err(cancellation(signal, 0, 0, not_started)),
        Err(error) => Err(Error::new(
            FailureClass::Tool,
            format!("image build: cannot wait for {what}: {error}"),
        )),
    }
}

fn cancellation(signal: Signal, built: usize, stopped: usize, not_started: usize) -> Error {
    let images = if built == 1 { "image" } else { "images" };
    Error::new(
        FailureClass::Cancellation,
        format!(
            "image build: stopped by {}. {built} {images} built, {stopped} stopped, \
             {not_started} not started",
            signal.name()
        ),
    )
}

fn base_context() -> Result<tempfile::TempDir, Error> {
    let failed = |error: io::Error| {
        Error::new(
            FailureClass::Storage,
            format!("image build: cannot create the broil/baseimage context: {error}"),
        )
    };
    let dir = tempfile::Builder::new()
        .prefix("broil-baseimage.")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .map_err(failed)?;
    std::fs::write(dir.path().join("Dockerfile"), BASEIMAGE_DOCKERFILE).map_err(failed)?;
    Ok(dir)
}

fn nodes(plan: &Plan, base: Option<&Path>) -> Vec<Node> {
    let mut nodes = Vec::with_capacity(plan.images.len() + 1);
    if let Some(base) = base {
        nodes.push(Node {
            name: BASEIMAGE_NAME.into(),
            reference: BASEIMAGE_REFERENCE.into(),
            tag: BASEIMAGE_TAG.into(),
            label: "baseimage".into(),
            local: false,
            context: base.to_path_buf(),
            contexts: Vec::new(),
            dependencies: Vec::new(),
            pushed: None,
            state: State::Pending,
            push: Push::None,
        });
    }
    let offset = nodes.len();
    for image in &plan.images {
        let mut contexts = Vec::new();
        if let Some(name) = &plan.root_context {
            let mut value = OsString::from(format!("{name}="));
            value.push(&plan.root);
            contexts.push(value);
        }
        let mut dependencies = Vec::new();
        if image.baseimage && base.is_some() {
            dependencies.push(0);
        }
        for parent in &image.parents {
            contexts.push(OsString::from(format!(
                "{}=docker-image://{}:{}",
                parent.context, parent.image, plan.tag
            )));
            if let Some(index) = plan.images.iter().position(|i| i.name == parent.image) {
                if !dependencies.contains(&(index + offset)) {
                    dependencies.push(index + offset);
                }
            }
        }
        let pushed = plan.push.as_ref().map(|host| {
            format!(
                "{host}/{}:{}",
                image.name.split_once('/').map_or(&*image.name, |(_, r)| r),
                plan.tag
            )
        });
        nodes.push(Node {
            name: image.name.clone(),
            reference: format!("{}:{}", image.name, plan.tag),
            tag: format!("{}:{}", image.name, plan.tag),
            label: last_part(&image.name).into(),
            local: true,
            context: image.context.clone(),
            contexts,
            dependencies,
            pushed,
            state: State::Pending,
            push: Push::None,
        });
    }
    nodes
}

struct Scheduler<'a> {
    plan: &'a Plan,
    host: &'a Host<'a>,
    executor: &'a mut dyn Executor,
    stdout: &'a mut dyn Write,
    nodes: Vec<Node>,
    width: usize,
    jobs: BTreeMap<Job, (usize, Step)>,
    terminated: Vec<Job>,
    stopping: Option<Signal>,
    failures: Vec<Failure>,
}

fn schedule(
    plan: &Plan,
    host: &Host<'_>,
    executor: &mut dyn Executor,
    stdout: &mut dyn Write,
    base: Option<&Path>,
) -> Result<(), Error> {
    let nodes = nodes(plan, base);
    let width = nodes
        .iter()
        .flat_map(|n| std::iter::once(n.reference.len()).chain(n.pushed.as_ref().map(String::len)))
        .max()
        .unwrap_or(0)
        + 2;
    let mut scheduler = Scheduler {
        plan,
        host,
        executor,
        stdout,
        nodes,
        width,
        jobs: BTreeMap::new(),
        terminated: Vec::new(),
        stopping: None,
        failures: Vec::new(),
    };
    scheduler.drive()?;
    scheduler.conclude()
}

impl Scheduler<'_> {
    fn drive(&mut self) -> Result<(), Error> {
        loop {
            if self.stopping.is_none() {
                self.start_ready()?;
            }
            if self.jobs.is_empty() {
                return Ok(());
            }
            let event = match self.executor.wait() {
                Ok(event) => event,
                Err(error) => {
                    return Err(self.abandon(
                        FailureClass::Tool,
                        format!("cannot wait for nerdctl: {error}"),
                    ));
                }
            };
            match event {
                Event::Signal(signal) => self.signal(signal)?,
                Event::Finished { job, exit, output } => {
                    let Some((node, step)) = self.jobs.remove(&job) else {
                        return Err(
                            self.abandon(FailureClass::Tool, format!("an unknown job {job} ended"))
                        );
                    };
                    let stopped = self.terminated.contains(&job);
                    match step {
                        Step::Build => self.built(node, exit, stopped)?,
                        Step::Tag => self.tagged(node, exit, &output, stopped)?,
                        Step::Push => self.pushed(node, exit, &output, stopped)?,
                    }
                }
            }
        }
    }

    fn running_builds(&self) -> usize {
        self.jobs
            .values()
            .filter(|(_, s)| *s == Step::Build)
            .count()
    }

    fn start_ready(&mut self) -> Result<(), Error> {
        while self.running_builds() < self.host.parallelism.get() {
            let Some(index) = self.nodes.iter().position(|n| {
                n.state == State::Pending
                    && n.dependencies
                        .iter()
                        .all(|&d| self.nodes[d].state == State::Built)
            }) else {
                return Ok(());
            };
            let node = &self.nodes[index];
            let dockerfile = node.context.join("Dockerfile");
            let mut args: Vec<OsString> = [
                "build",
                "--buildkit-host",
                BUILDKIT,
                "--pull=false",
                "--progress=plain",
                "--tag",
                &node.tag,
                "--file",
            ]
            .iter()
            .map(OsString::from)
            .collect();
            args.push(dockerfile.into());
            for context in &node.contexts {
                args.push("--build-context".into());
                args.push(context.clone());
            }
            args.push(node.context.clone().into());
            let invocation = build_nerdctl(self.host.route, self.host.caller, args);
            let label = node.label.clone();
            let started = self.executor.now();
            let job = self.spawn(&invocation, &label, "nerdctl build", index)?;
            self.jobs.insert(job, (index, Step::Build));
            self.nodes[index].state = State::Building { started };
        }
        Ok(())
    }

    fn spawn(
        &mut self,
        invocation: &Invocation,
        label: &str,
        what: &str,
        index: usize,
    ) -> Result<Job, Error> {
        match self.executor.spawn(invocation, Some(label)) {
            Ok(job) => Ok(job),
            Err(error) => {
                let name = self.nodes[index].name.clone();
                Err(self.abandon(
                    FailureClass::Tool,
                    format!("cannot run {what} for {name}: {error}"),
                ))
            }
        }
    }

    fn abandon(&mut self, class: FailureClass, message: String) -> Error {
        let mut message = format!("image build: {message}");
        let running: Vec<Job> = self.jobs.keys().copied().collect();
        for &job in &running {
            if self.terminated.contains(&job) {
                continue;
            }
            match self.executor.terminate(job) {
                Ok(()) => self.terminated.push(job),
                Err(error) => message.push_str(&format!("; and cannot stop job {job}: {error}")),
            }
        }
        let until = self.executor.now() + ABANDON_WAIT;
        while !self.jobs.is_empty() {
            let left = until.saturating_sub(self.executor.now());
            match self.executor.wait_for(left) {
                Ok(Some(Event::Finished { job, .. })) => {
                    self.jobs.remove(&job);
                }
                Ok(Some(Event::Signal(_))) => {}
                Ok(None) => {
                    let jobs: Vec<String> = self.jobs.keys().map(ToString::to_string).collect();
                    message.push_str(&format!(
                        "; and job {} did not end within {} s",
                        jobs.join(", "),
                        ABANDON_WAIT.as_secs()
                    ));
                    break;
                }
                Err(error) => {
                    message.push_str(&format!("; and cannot wait for the stopped jobs: {error}"));
                    break;
                }
            }
        }
        Error::new(class, message)
    }

    fn print(&mut self, line: Line<'_>) -> Result<(), Error> {
        writeln!(self.stdout, "{}", summary::line(&line, self.width))
            .and_then(|()| self.stdout.flush())
            .map_err(|error| {
                self.abandon(
                    FailureClass::Storage,
                    format!("cannot write the build output: {error}"),
                )
            })
    }

    fn signal(&mut self, signal: Signal) -> Result<(), Error> {
        if self.stopping.is_some() {
            return Ok(());
        }
        self.stopping = Some(signal);
        let running: Vec<Job> = self.jobs.keys().copied().collect();
        for job in running {
            if let Err(error) = self.executor.terminate(job) {
                return Err(self.abandon(
                    FailureClass::Tool,
                    format!("cannot stop job {job}: {error}"),
                ));
            }
            self.terminated.push(job);
        }
        for index in 0..self.nodes.len() {
            if self.nodes[index].state == State::Pending {
                self.nodes[index].state = State::Skipped;
                let reference = self.nodes[index].reference.clone();
                self.print(Line::Skipped {
                    reference: &reference,
                    needs: None,
                })?;
            }
        }
        Ok(())
    }

    fn built(&mut self, index: usize, exit: Exit, stopped: bool) -> Result<(), Error> {
        let State::Building { started } = self.nodes[index].state else {
            return Err(self.abandon(
                FailureClass::Tool,
                "a build ended that was not running".into(),
            ));
        };
        let elapsed = self.executor.now().saturating_sub(started);
        let reference = self.nodes[index].reference.clone();
        if exit == Exit::Code(0) {
            self.nodes[index].state = State::Built;
            self.print(Line::Built {
                reference: &reference,
                elapsed,
            })?;
            if self.stopping.is_none() {
                if let Some(pushed) = self.nodes[index].pushed.clone() {
                    self.start_push(index, &pushed)?;
                }
            }
            return Ok(());
        }
        if stopped {
            self.nodes[index].state = State::Stopped;
            return self.print(Line::Failed {
                reference: &reference,
                detail: summary::Detail::Stopped,
            });
        }
        self.nodes[index].state = State::Failed;
        self.print(Line::Failed {
            reference: &reference,
            detail: summary::Detail::Elapsed(elapsed),
        })?;
        let name = self.nodes[index].name.clone();
        self.failures.push(Failure::Build {
            name: name.clone(),
            exit,
        });
        let mut doomed = vec![false; self.nodes.len()];
        doomed[index] = true;
        let mut changed = true;
        while changed {
            changed = false;
            for i in 0..self.nodes.len() {
                if !doomed[i]
                    && self.nodes[i].state == State::Pending
                    && self.nodes[i].dependencies.iter().any(|&d| doomed[d])
                {
                    doomed[i] = true;
                    changed = true;
                }
            }
        }
        let skipped: Vec<usize> = (0..self.nodes.len())
            .filter(|&i| doomed[i] && i != index)
            .collect();
        for i in skipped {
            self.nodes[i].state = State::Skipped;
            let reference = self.nodes[i].reference.clone();
            self.print(Line::Skipped {
                reference: &reference,
                needs: Some(&name),
            })?;
        }
        Ok(())
    }

    fn start_push(&mut self, index: usize, pushed: &str) -> Result<(), Error> {
        let node = &self.nodes[index];
        let label = node.label.clone();
        self.nodes[index].push = Push::Running;
        if pushed != self.nodes[index].tag {
            let args = ["tag", self.nodes[index].tag.as_str(), pushed]
                .iter()
                .map(OsString::from)
                .collect::<Vec<_>>();
            let invocation = build_nerdctl(self.host.route, self.host.caller, args);
            let job = self.spawn(&invocation, &label, "nerdctl tag", index)?;
            self.jobs.insert(job, (index, Step::Tag));
            return Ok(());
        }
        self.start_push_only(index, pushed)
    }

    fn start_push_only(&mut self, index: usize, pushed: &str) -> Result<(), Error> {
        let label = self.nodes[index].label.clone();
        let host = self
            .plan
            .push
            .as_deref()
            .expect("a push starts only for a run with --push");
        let mut args: Vec<OsString> = Vec::new();
        if summary::loopback(host) {
            args.push("--insecure-registry".into());
        }
        args.push("push".into());
        args.push(pushed.into());
        let invocation = build_nerdctl(self.host.route, self.host.caller, args);
        let job = self.spawn(&invocation, &label, "nerdctl push", index)?;
        self.jobs.insert(job, (index, Step::Push));
        Ok(())
    }

    fn tagged(
        &mut self,
        index: usize,
        exit: Exit,
        output: &[u8],
        stopped: bool,
    ) -> Result<(), Error> {
        let pushed = self.nodes[index]
            .pushed
            .clone()
            .expect("a tag runs only for an image with a pushed name");
        if exit == Exit::Code(0) {
            if self.stopping.is_some() {
                self.nodes[index].push = Push::Stopped;
                return Ok(());
            }
            return self.start_push_only(index, &pushed);
        }
        self.push_failed(index, Step::Tag, exit, output, stopped)
    }

    fn pushed(
        &mut self,
        index: usize,
        exit: Exit,
        output: &[u8],
        stopped: bool,
    ) -> Result<(), Error> {
        if exit == Exit::Code(0) {
            self.nodes[index].push = Push::Pushed;
            let pushed = self.nodes[index]
                .pushed
                .clone()
                .expect("a push runs only for an image with a pushed name");
            return self.print(Line::Pushed { reference: &pushed });
        }
        self.push_failed(index, Step::Push, exit, output, stopped)
    }

    fn push_failed(
        &mut self,
        index: usize,
        step: Step,
        exit: Exit,
        output: &[u8],
        stopped: bool,
    ) -> Result<(), Error> {
        if stopped {
            self.nodes[index].push = Push::Stopped;
            return Ok(());
        }
        self.nodes[index].push = Push::Failed;
        let host = self
            .plan
            .push
            .clone()
            .expect("a push fails only in a run with --push");
        let name = &self.nodes[index].name;
        let image = name.split_once('/').map_or(name.as_str(), |(_, r)| r);
        let failure = match step {
            Step::Tag => {
                PushFailure::other(&host, image, format!("nerdctl tag {}", exit.describe()))
            }
            _ => PushFailure::classify(&host, image, exit, output),
        };
        let reference = self.nodes[index].reference.clone();
        self.print(Line::Failed {
            reference: &reference,
            detail: summary::Detail::PushRefused(&failure.reason),
        })?;
        self.failures.push(Failure::Push(failure));
        Ok(())
    }

    fn conclude(self) -> Result<(), Error> {
        let local = || self.nodes.iter().filter(|n| n.local);
        let count = |state: State| local().filter(|n| n.state == state).count();
        let outcome = Outcome {
            built: count(State::Built),
            pushed: local().filter(|n| n.push == Push::Pushed).count(),
            failed: count(State::Failed) + count(State::Stopped),
            skipped: count(State::Skipped),
            push_failed: local().filter(|n| n.push == Push::Failed).count(),
            host: self.plan.push.as_deref(),
        };
        let stopped = count(State::Stopped);
        let total = summary::total(&outcome);
        writeln!(self.stdout, "{total}")
            .and_then(|()| self.stdout.flush())
            .map_err(|error| {
                Error::new(
                    FailureClass::Storage,
                    format!("image build: cannot write the build output: {error}"),
                )
            })?;
        if let Some(signal) = self.stopping {
            return Err(cancellation(
                signal,
                outcome.built,
                stopped,
                outcome.skipped,
            ));
        }
        let builds_failed = self
            .failures
            .iter()
            .any(|f| matches!(f, Failure::Build { .. }));
        match self.failures.as_slice() {
            [] => Ok(()),
            [Failure::Build { name, exit }] => Err(Error::new(
                FailureClass::Tool,
                format!(
                    "image build: {name} failed (nerdctl build {}). Its BuildKit output is above",
                    exit.describe()
                ),
            )),
            [Failure::Push(failure)] => Err(failure.error()),
            several => {
                let class = if builds_failed {
                    FailureClass::Tool
                } else {
                    several
                        .iter()
                        .find_map(|f| match f {
                            Failure::Push(p) => Some(p.class),
                            Failure::Build { .. } => None,
                        })
                        .unwrap_or(FailureClass::Tool)
                };
                Err(Error::new(
                    class,
                    format!(
                        "image build: {} images failed. Their BuildKit output is above",
                        several.len()
                    ),
                ))
            }
        }
    }
}
