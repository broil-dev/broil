// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::*;
use russh::client::private::{
    PrivateInput, PrivateInputUse, PrivateMessage, PrivateRead, PrivateWrite,
};

pub const FRAME_MAX: usize = 1_048_576;
pub const SCRIPT_MAX: usize = 65_536;
pub const SESSION_STDOUT: usize = 65_536;
pub const SESSION_STDERR: usize = 65_536;
pub const SESSION_MESSAGES: usize = 4_096;
pub const STATE_OUTPUT_STDOUT: usize = 1_048_576;

const TRAILER_TAG: &[u8] = b"\nBROIL-END ";
pub const TRAILER_MAX: usize = TRAILER_TAG.len() + 32 + 1 + 10 + 1;
const MESSAGE_RESERVE: usize = 32;
const STAGING_MESSAGES: usize = 8;
const ESTIMATED_PACKET: usize = 4_096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Nonce(pub [u8; 16]);

impl Nonce {
    pub fn random() -> Nonce {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes).expect("the system random source failed");
        Nonce(bytes)
    }

    pub fn hex(&self) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = String::with_capacity(32);
        for byte in self.0 {
            text.push(char::from(DIGITS[usize::from(byte >> 4)]));
            text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
        }
        text
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockName {
    Host,
    Cache,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockMode {
    Exclusive,
    Shared,
}

pub enum Frame<'a> {
    Step {
        nonce: Nonce,
        script: &'a [u8],
        payload: &'a [u8],
    },
    Lock {
        nonce: Nonce,
        lock: LockName,
        mode: LockMode,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrameError {
    ScriptTooLong,
    FrameTooLong,
}

fn decimal_len(mut value: usize) -> usize {
    let mut digits = 1;
    while value >= 10 {
        value /= 10;
        digits += 1;
    }
    digits
}

fn step_header_len(script_len: usize, payload_len: usize) -> usize {
    "BROIL-STEP ".len() + 32 + 1 + decimal_len(script_len) + 1 + decimal_len(payload_len) + 1
}

pub fn payload_max(script_len: usize) -> usize {
    let room = FRAME_MAX - SCRIPT_MAX;
    let mut payload = room.saturating_sub(step_header_len(script_len, 0));
    while payload > 0 && payload + step_header_len(script_len, payload) > room {
        payload -= 1;
    }
    payload
}

pub fn encode_frame(frame: &Frame<'_>) -> Result<Zeroizing<Vec<u8>>, FrameError> {
    match frame {
        Frame::Step {
            nonce,
            script,
            payload,
        } => {
            if script.len() > SCRIPT_MAX {
                return Err(FrameError::ScriptTooLong);
            }
            if payload.len() > payload_max(script.len()) {
                return Err(FrameError::FrameTooLong);
            }
            let header = format!(
                "BROIL-STEP {} {} {}\n",
                nonce.hex(),
                script.len(),
                payload.len()
            );
            let total = header.len() + script.len() + payload.len();
            if total > FRAME_MAX {
                return Err(FrameError::FrameTooLong);
            }
            let mut bytes = Zeroizing::new(Vec::new());
            bytes
                .try_reserve_exact(total)
                .map_err(|_| FrameError::FrameTooLong)?;
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(script);
            bytes.extend_from_slice(payload);
            Ok(bytes)
        }
        Frame::Lock { nonce, lock, mode } => {
            let line = format!(
                "BROIL-LOCK {} {} {}\n",
                nonce.hex(),
                match lock {
                    LockName::Host => "host",
                    LockName::Cache => "cache",
                },
                match mode {
                    LockMode::Exclusive => "x",
                    LockMode::Shared => "s",
                }
            );
            let mut bytes = Zeroizing::new(Vec::new());
            bytes
                .try_reserve_exact(line.len())
                .map_err(|_| FrameError::FrameTooLong)?;
            bytes.extend_from_slice(line.as_bytes());
            Ok(bytes)
        }
    }
}

pub struct Reply {
    pub status: u32,
    pub stdout: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Reply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reply")
            .field("status", &self.status)
            .field("stdout_len", &self.stdout.len())
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ReplyError {
    Incomplete,
    Integrity,
    Bound,
}

fn trailer_marker(nonce: &Nonce) -> Vec<u8> {
    let mut marker = Vec::with_capacity(TRAILER_TAG.len() + 33);
    marker.extend_from_slice(TRAILER_TAG);
    marker.extend_from_slice(nonce.hex().as_bytes());
    marker.push(b' ');
    marker
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn status(digits: &[u8]) -> Option<u32> {
    if digits.is_empty()
        || digits.len() > 10
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

fn stdout_floor(bytes: &[u8], marker: &[u8]) -> usize {
    let start = bytes.len().saturating_sub(marker.len() - 1);
    (start..bytes.len())
        .find(|&at| marker.starts_with(&bytes[at..]))
        .unwrap_or(bytes.len())
}

pub fn parse_reply(bytes: &[u8], nonce: &Nonce, stdout_bound: usize) -> Result<Reply, ReplyError> {
    let marker = trailer_marker(nonce);
    let Some(at) = find(bytes, &marker) else {
        return Err(if stdout_floor(bytes, &marker) > stdout_bound {
            ReplyError::Bound
        } else {
            ReplyError::Incomplete
        });
    };
    if at > stdout_bound {
        return Err(ReplyError::Bound);
    }
    let rest = &bytes[at + marker.len()..];
    let Some(end) = rest.iter().position(|&b| b == b'\n') else {
        return Err(if rest.len() <= 10 && rest.iter().all(u8::is_ascii_digit) {
            ReplyError::Incomplete
        } else {
            ReplyError::Integrity
        });
    };
    let status = status(&rest[..end]).ok_or(ReplyError::Integrity)?;
    if end + 1 != rest.len() {
        return Err(ReplyError::Integrity);
    }
    let mut stdout = Zeroizing::new(Vec::new());
    stdout
        .try_reserve_exact(at)
        .map_err(|_| ReplyError::Bound)?;
    stdout.extend_from_slice(&bytes[..at]);
    Ok(Reply { status, stdout })
}

#[derive(Clone, Debug)]
pub struct Budget {
    stdout_limit: usize,
    stdout: usize,
    stderr: usize,
    messages: usize,
}

impl Budget {
    pub fn ordinary() -> Budget {
        Budget {
            stdout_limit: SESSION_STDOUT,
            stdout: 0,
            stderr: 0,
            messages: 0,
        }
    }

    pub fn state_output() -> Budget {
        Budget {
            stdout_limit: STATE_OUTPUT_STDOUT,
            ..Budget::ordinary()
        }
    }

    pub fn stdout_remaining(&self) -> usize {
        self.stdout_limit - self.stdout
    }

    pub fn messages_remaining(&self) -> usize {
        SESSION_MESSAGES - self.messages
    }

    pub fn fits(&self, stdout_bound: usize) -> bool {
        stdout_bound
            .checked_add(TRAILER_MAX)
            .is_some_and(|need| need <= self.stdout_remaining())
            && self.messages_remaining() > MESSAGE_RESERVE
    }

    pub fn charge_stdout(&mut self, bytes: usize) -> Result<(), ReplyError> {
        self.stdout = self
            .stdout
            .checked_add(bytes)
            .filter(|n| *n <= self.stdout_limit)
            .ok_or(ReplyError::Bound)?;
        Ok(())
    }

    fn charge_stderr(&mut self, bytes: usize) -> Result<(), ReplyError> {
        self.stderr = self
            .stderr
            .checked_add(bytes)
            .filter(|n| *n <= SESSION_STDERR)
            .ok_or(ReplyError::Bound)?;
        Ok(())
    }

    fn charge_messages(&mut self, count: usize) -> Result<(), ReplyError> {
        self.messages = self
            .messages
            .checked_add(count)
            .filter(|n| *n <= SESSION_MESSAGES)
            .ok_or(ReplyError::Bound)?;
        Ok(())
    }

    fn charge_staging(
        &mut self,
        outcome: &Outcome,
        dispatch_stdout: bool,
    ) -> Result<(), ReplyError> {
        let stdout = outcome.stdout.received;
        let stderr = outcome.stderr.received;
        if dispatch_stdout {
            self.charge_stdout(stdout)?;
        }
        self.charge_stderr(stderr)?;
        self.charge_messages(
            STAGING_MESSAGES
                + stdout.div_ceil(ESTIMATED_PACKET)
                + stderr.div_ceil(ESTIMATED_PACKET),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Privilege {
    Privileged,
    UnprivilegedReadOnly,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Output {
    Ordinary,
    StateOutput,
}

pub struct SessionRequest<'a> {
    pub reader: &'static [u8],
    pub interpreter: Vec<Vec<u8>>,
    pub privilege: Privilege,
    pub output: Output,
    pub deadline: tokio::time::Instant,
    pub cancellation: &'a CancellationToken,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionEnd {
    pub status: Option<u32>,
    pub signal_kill: bool,
    pub residue: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionFailure {
    Connect(FailureClass),
    Ended {
        status: Option<u32>,
        signal_kill: bool,
    },
    Reply(ReplyError),
    Deadline,
    Cancelled,
}

pub struct HostSession {
    session: client::Handle<StrictHandler>,
    read: PrivateRead,
    write: PrivateWrite,
    uses: Vec<PrivateInputUse>,
    budget: Budget,
    shared_stdout: bool,
    launcher: Option<String>,
    residue: bool,
    deadline: tokio::time::Instant,
    cancellation: CancellationToken,
    status: Option<u32>,
    signal: Option<russh::Sig>,
    closed: bool,
    lost: bool,
    in_flight: bool,
    failed: Option<SessionFailure>,
}

pub async fn open(
    root: &Path,
    inventory: &EffectiveInventory,
    machine: &str,
    route: Option<&str>,
    backend: RusshExecBackend,
    request: SessionRequest<'_>,
) -> Result<HostSession, SessionFailure> {
    let target = inventory
        .machines
        .iter()
        .find(|m| m.name == machine)
        .ok_or(SessionFailure::Connect(FailureClass::Configuration))?;
    let sudo_route = match request.privilege {
        Privilege::Privileged if target.canonical_user == "root" => None,
        Privilege::Privileged => {
            Some(route.ok_or(SessionFailure::Connect(FailureClass::Configuration))?)
        }
        Privilege::UnprivilegedReadOnly if route.is_some() => {
            return Err(SessionFailure::Connect(FailureClass::Configuration));
        }
        Privilege::UnprivilegedReadOnly => None,
    };
    if crate::staging::body_has_shebang(request.reader)
        || request.reader.len() > OUTPUT_LIMIT
        || request.interpreter.is_empty()
    {
        return Err(SessionFailure::Connect(FailureClass::Configuration));
    }
    let cancellation = request.cancellation.clone();
    let deadline = request.deadline;
    if cancellation.is_cancelled() {
        return Err(SessionFailure::Cancelled);
    }
    let opening = open_staged(
        root,
        inventory,
        target,
        sudo_route,
        backend,
        &request,
        deadline,
        &cancellation,
    );
    tokio::select! {
        biased;
        _ = cancellation.cancelled() => Err(SessionFailure::Cancelled),
        result = tokio::time::timeout_at(deadline, opening) => match result {
            Ok(opened) => opened,
            Err(_) => Err(SessionFailure::Deadline),
        },
    }
}

fn connect_failure(class: FailureClass) -> SessionFailure {
    match class {
        FailureClass::Cancellation => SessionFailure::Cancelled,
        class => SessionFailure::Connect(class),
    }
}

fn budget_failure(error: ReplyError) -> SessionFailure {
    SessionFailure::Reply(error)
}

#[allow(clippy::too_many_arguments)]
async fn open_staged(
    root: &Path,
    inventory: &EffectiveInventory,
    machine: &EffectiveMachine,
    sudo_route: Option<&str>,
    backend: RusshExecBackend,
    request: &SessionRequest<'_>,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<HostSession, SessionFailure> {
    let target = plan_targets(root, inventory, &[machine])
        .map_err(|e| SessionFailure::Connect(e.class))?
        .remove(0);
    let command = RemoteScriptCommand {
        body: request.reader.to_vec(),
        interpreter: Some(request.interpreter.clone()),
        cwd: None,
        cwd_display: None,
        cwd_nonce: String::new(),
        env: BTreeMap::new(),
        args: Vec::new(),
    };
    let remaining = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .as_secs()
        .max(1);
    let options = TargetExecOptions {
        command: Arc::new(ExecCommand::Script(command.clone())),
        stdin: StaticStdin::empty(),
        forward_stdin: false,
        live_streams: None,
        pty: false,
        local_terminal: LocalTerminal::default(),
        privilege: sudo_route.map(str::to_string),
        dispatch_timeout_seconds: Some(remaining),
        cancel: cancellation.clone(),
    };
    let verified_host = backend
        .pinned_key(&target.target_alias, FailureClass::UnknownHostKey)
        .map_err(|e| connect_failure(e.class))?;
    let verified_jump = match &target.route {
        ExecRoute::Direct => None,
        ExecRoute::ViaJump(jump) => Some(
            backend
                .pinned_key(&jump.alias, FailureClass::UnknownHostKey)
                .map_err(|e| connect_failure(e.class))?,
        ),
    };
    let mut session = backend
        .connect_bound(
            &target,
            &options,
            Some(&VerifiedKeys {
                target: verified_host,
                jump: verified_jump,
            }),
        )
        .await
        .map_err(|e| connect_failure(e.class))?;
    let mut budget = match request.output {
        Output::Ordinary => Budget::ordinary(),
        Output::StateOutput => Budget::state_output(),
    };
    let shared_stdout = request.output == Output::Ordinary;
    let mut staged = None;
    let result = stage(
        &mut session,
        &backend,
        &command,
        sudo_route,
        request.output,
        &mut budget,
        shared_stdout,
        &mut staged,
        deadline,
        cancellation,
    )
    .await;
    match result {
        Ok((read, write, uses)) => Ok(HostSession {
            session,
            read,
            write,
            uses,
            budget,
            shared_stdout,
            launcher: staged.map(|s: crate::staging::StagedLauncher| s.launcher),
            residue: false,
            deadline,
            cancellation: cancellation.clone(),
            status: None,
            signal: None,
            closed: false,
            lost: false,
            in_flight: false,
            failed: None,
        }),
        Err(failure) => {
            if let Some(staged) = staged {
                let until = deadline.max(tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT);
                let _unproved = remove_staging(&mut session, &staged.launcher, until).await;
            }
            disconnect(&mut session).await;
            Err(failure)
        }
    }
}

type Channel = (PrivateRead, PrivateWrite, Vec<PrivateInputUse>);

#[allow(clippy::too_many_arguments)]
async fn stage(
    session: &mut client::Handle<StrictHandler>,
    backend: &RusshExecBackend,
    command_body: &RemoteScriptCommand,
    sudo_route: Option<&str>,
    output: Output,
    budget: &mut Budget,
    shared_stdout: bool,
    staged_result: &mut Option<crate::staging::StagedLauncher>,
    deadline: tokio::time::Instant,
    cancellation: &CancellationToken,
) -> Result<Channel, SessionFailure> {
    let mut sudo = None;
    if let Some(route) = sudo_route {
        let profile = backend
            .privilege_context
            .profile(route)
            .map_err(|e| connect_failure(e.class))?
            .clone();
        let preflight = crate::staging::shell_join(&crate::sudo::sudo_preflight_argv());
        let result = command(
            session,
            &preflight,
            None,
            empty_frames(),
            payload(Zeroizing::new(Vec::new())),
            deadline,
            cancellation,
        )
        .await
        .map_err(connect_failure)?;
        budget
            .charge_staging(&result, shared_stdout)
            .map_err(budget_failure)?;
        if let Some(failure) = result.observation.failure {
            return Err(connect_failure(failure));
        }
        sudo = Some(match result.observation.remote_status {
            Some(0) => PendingSudo::passwordless().map_err(|e| connect_failure(e.class))?,
            Some(126 | 127) => return Err(SessionFailure::Connect(FailureClass::Sudo)),
            Some(_) if profile.password.is_some() => {
                PendingSudo::password(profile).map_err(|e| connect_failure(e.class))?
            }
            _ => return Err(SessionFailure::Connect(FailureClass::Sudo)),
        });
    }
    let interpreter = command_body.interpreter.as_deref();
    let launcher = crate::staging::launcher_for_script(
        false,
        interpreter,
        None,
        &command_body.cwd_nonce,
        &command_body.env,
        &command_body.args,
    );
    let staged_input = crate::staging::staging_input(
        &launcher,
        Some(&command_body.body),
        sudo.as_ref().map(|s| s.control_frame_contents.as_slice()),
    );
    let result = command(
        session,
        &crate::staging::receiver_command(),
        None,
        empty_frames(),
        payload(staged_input),
        deadline,
        cancellation,
    )
    .await
    .map_err(connect_failure)?;
    budget
        .charge_staging(&result, shared_stdout)
        .map_err(budget_failure)?;
    helper_ok(&result).map_err(connect_failure)?;
    let raw = result.stdout.bytes();
    let path =
        std::str::from_utf8(raw).map_err(|_| SessionFailure::Connect(FailureClass::Protocol))?;
    let path = path
        .strip_suffix('\n')
        .ok_or(SessionFailure::Connect(FailureClass::Protocol))?;
    if path.len() > 4096 || path.contains(['\n', '\r']) || !path.starts_with('/') {
        return Err(SessionFailure::Connect(FailureClass::Protocol));
    }
    let staged = crate::staging::parse_receiver_stdout(path.as_bytes(), true, sudo.is_some())
        .map_err(|e| connect_failure(e.class))?;
    *staged_result = Some(staged.clone());
    let chmod = crate::staging::make_launcher_executable_command(&staged.launcher)
        .map_err(|e| connect_failure(e.class))?;
    let result = command(
        session,
        &chmod,
        None,
        empty_frames(),
        payload(Zeroizing::new(Vec::new())),
        deadline,
        cancellation,
    )
    .await
    .map_err(connect_failure)?;
    budget
        .charge_staging(&result, shared_stdout)
        .map_err(budget_failure)?;
    helper_ok(&result).map_err(connect_failure)?;
    let argv = vec![staged.launcher];
    let dispatch = match sudo.as_mut() {
        Some(sudo) => sudo
            .finalize(&backend.privilege_context, &argv, cancellation)
            .await
            .map_err(|e| connect_failure(e.class))?,
        None => DispatchCommand {
            command: crate::staging::shell_join(&argv),
            password_stdin: None,
            sudo_nonce: None,
        },
    };
    let channel = match output {
        Output::Ordinary => session.channel_open_private_session().await,
        Output::StateOutput => session.channel_open_private_state_session().await,
    }
    .map_err(|_| SessionFailure::Connect(FailureClass::Protocol))?;
    budget.charge_messages(1).map_err(budget_failure)?;
    let (mut read, write) = channel.split();
    write
        .exec(dispatch.command.as_bytes().to_vec())
        .await
        .map_err(|_| SessionFailure::Connect(FailureClass::Protocol))?;
    let mut uses = Vec::new();
    if let Some(password) = dispatch.password_stdin {
        send(&write, password, &mut uses)
            .await
            .map_err(connect_failure)?;
    }
    if let Some(nonce) = dispatch.sudo_nonce.as_deref() {
        await_sudo_frame(&mut read, nonce, budget).await?;
    }
    Ok((read, write, uses))
}

async fn await_sudo_frame(
    read: &mut PrivateRead,
    nonce: &str,
    budget: &mut Budget,
) -> Result<(), SessionFailure> {
    let mut stderr = super::Output::new().map_err(connect_failure)?;
    let mut frames = Frames {
        sudo: Some(nonce),
        cwd: None,
        anchor: 0,
        cwd_failed: false,
    };
    let mut exited = false;
    while frames.sudo.is_some() {
        let message = read
            .wait()
            .await
            .map_err(|_| SessionFailure::Connect(FailureClass::Protocol))?;
        budget.charge_messages(1).map_err(budget_failure)?;
        match message {
            Some(PrivateMessage::Stderr(data)) => {
                budget
                    .charge_stderr(data.as_ref().len())
                    .map_err(budget_failure)?;
                stderr
                    .append(data.as_ref())
                    .map_err(|_| SessionFailure::Connect(FailureClass::Sudo))?;
                frames
                    .inspect(&mut stderr)
                    .map_err(|_| SessionFailure::Connect(FailureClass::Sudo))?;
            }
            Some(PrivateMessage::Data(_)) => {
                return Err(SessionFailure::Connect(FailureClass::Protocol));
            }
            Some(PrivateMessage::ExitStatus(_) | PrivateMessage::ExitSignal(_)) => exited = true,
            Some(PrivateMessage::Close) | None => {
                return Err(SessionFailure::Connect(if exited {
                    FailureClass::Sudo
                } else {
                    FailureClass::IndeterminateAfterDispatch
                }));
            }
            Some(PrivateMessage::Failure) => {
                return Err(SessionFailure::Connect(FailureClass::Protocol));
            }
            Some(_) => {}
        }
    }
    Ok(())
}

async fn remove_staging(
    session: &mut client::Handle<StrictHandler>,
    launcher: &str,
    until: tokio::time::Instant,
) -> Option<Outcome> {
    let cleanup = crate::staging::cleanup_command(launcher).ok()?;
    match tokio::time::timeout_at(
        until,
        command(
            session,
            &cleanup,
            None,
            empty_frames(),
            payload(Zeroizing::new(Vec::new())),
            until,
            &CancellationToken::default(),
        ),
    )
    .await
    {
        Ok(Ok(outcome)) => Some(outcome),
        _ => None,
    }
}

async fn disconnect(session: &mut client::Handle<StrictHandler>) {
    let until = tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT;
    if tokio::time::timeout_at(
        until,
        session.disconnect(russh::Disconnect::ByApplication, "", ""),
    )
    .await
    .is_ok_and(|sent| sent.is_ok())
    {
        let _ended = tokio::time::timeout_at(until, &mut *session).await;
    }
}

fn collect_reply(
    buffer: &[u8],
    overflow: bool,
    nonce: &Nonce,
    stdout_bound: usize,
) -> Result<Option<Reply>, SessionFailure> {
    match (parse_reply(buffer, nonce, stdout_bound), overflow) {
        (Ok(reply), false) => Ok(Some(reply)),
        (Ok(_), true) => Err(SessionFailure::Reply(ReplyError::Integrity)),
        (Err(ReplyError::Incomplete), false) => Ok(None),
        (Err(ReplyError::Incomplete), true) => Err(SessionFailure::Reply(ReplyError::Bound)),
        (Err(error), _) => Err(SessionFailure::Reply(error)),
    }
}

impl HostSession {
    pub async fn exchange(
        &mut self,
        frame: Zeroizing<Vec<u8>>,
        nonce: Nonce,
        stdout_bound: usize,
    ) -> Result<Reply, SessionFailure> {
        if let Some(failure) = self.failed {
            return Err(failure);
        }
        if self.in_flight {
            return Err(self.fail(SessionFailure::Reply(ReplyError::Integrity)));
        }
        if self.closed {
            return Err(self.ended());
        }
        if !self.budget.fits(stdout_bound) {
            return Err(SessionFailure::Reply(ReplyError::Bound));
        }
        if self.cancellation.is_cancelled() {
            return Err(self.fail(SessionFailure::Cancelled));
        }
        if tokio::time::Instant::now() >= self.deadline {
            let failure = self.fail(SessionFailure::Deadline);
            disconnect(&mut self.session).await;
            return Err(failure);
        }
        self.drain()?;
        self.released().await?;
        let input = PrivateInput::new(frame)
            .map_err(|_| self.fail(SessionFailure::Reply(ReplyError::Integrity)))?;
        self.uses.push(input.use_state());
        self.in_flight = true;
        let result = self.round(input, nonce, stdout_bound).await;
        self.in_flight = false;
        match result {
            Ok(reply) => Ok(reply),
            Err(failure) => {
                let failure = self.fail(failure);
                if self.closed {
                    self.unstage(tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT)
                        .await;
                }
                if matches!(
                    failure,
                    SessionFailure::Deadline | SessionFailure::Cancelled
                ) {
                    disconnect(&mut self.session).await;
                }
                Err(failure)
            }
        }
    }

    async fn unstage(&mut self, until: tokio::time::Instant) {
        let Some(launcher) = self.launcher.take() else {
            return;
        };
        self.residue = true;
        if self.lost {
            return;
        }
        let outcome = remove_staging(&mut self.session, &launcher, until).await;
        let charged = match &outcome {
            Some(outcome) => self.budget.charge_staging(outcome, self.shared_stdout),
            None => self.budget.charge_messages(STAGING_MESSAGES),
        };
        self.residue = outcome.as_ref().is_none_or(|o| helper_ok(o).is_err());
        if let Err(bound) = charged {
            self.fail(SessionFailure::Reply(bound));
        }
    }

    async fn round(
        &mut self,
        input: PrivateInput,
        nonce: Nonce,
        stdout_bound: usize,
    ) -> Result<Reply, SessionFailure> {
        let capacity = stdout_bound
            .checked_add(TRAILER_MAX)
            .ok_or(SessionFailure::Reply(ReplyError::Bound))?;
        let mut buffer = Zeroizing::new(Vec::new());
        buffer
            .try_reserve_exact(capacity)
            .map_err(|_| SessionFailure::Reply(ReplyError::Bound))?;
        let Self {
            read,
            write,
            budget,
            deadline,
            cancellation,
            status,
            signal,
            closed,
            lost,
            ..
        } = self;
        let sending = write.data(input);
        tokio::pin!(sending);
        let mut sent = false;
        let mut overflow = false;
        loop {
            let message = tokio::select! {
                biased;
                _ = cancellation.cancelled() => return Err(SessionFailure::Cancelled),
                _ = tokio::time::sleep_until(*deadline) => return Err(SessionFailure::Deadline),
                written = &mut sending, if !sent => {
                    sent = true;
                    if written.is_err() {
                        *lost = true;
                    }
                    continue;
                }
                message = read.wait() => message,
            };
            let message = match message {
                Ok(message) => message,
                Err(_) => {
                    *closed = true;
                    *lost = true;
                    return Err(SessionFailure::Ended {
                        status: *status,
                        signal_kill: matches!(*signal, Some(russh::Sig::KILL)),
                    });
                }
            };
            budget.charge_messages(1).map_err(SessionFailure::Reply)?;
            match receive(message, &mut buffer, &mut overflow, budget, status, signal)? {
                Received::Data => {
                    if let Some(reply) = collect_reply(&buffer, overflow, &nonce, stdout_bound)? {
                        return Ok(reply);
                    }
                }
                Received::Other => {}
                Received::End => {
                    *closed = true;
                    return Err(SessionFailure::Ended {
                        status: *status,
                        signal_kill: matches!(*signal, Some(russh::Sig::KILL)),
                    });
                }
                Received::Lost => {
                    *closed = true;
                    *lost = true;
                    return Err(SessionFailure::Ended {
                        status: *status,
                        signal_kill: matches!(*signal, Some(russh::Sig::KILL)),
                    });
                }
            }
        }
    }

    fn drain(&mut self) -> Result<(), SessionFailure> {
        loop {
            let polled = {
                let waiting = self.read.wait();
                tokio::pin!(waiting);
                let waker = std::task::Waker::noop();
                let mut context = std::task::Context::from_waker(waker);
                waiting.as_mut().poll(&mut context)
            };
            let message = match polled {
                Poll::Pending => return Ok(()),
                Poll::Ready(Ok(message)) => message,
                Poll::Ready(Err(_)) => {
                    self.closed = true;
                    self.lost = true;
                    return Err(self.fail(self.ended()));
                }
            };
            self.budget
                .charge_messages(1)
                .map_err(|e| self.fail(SessionFailure::Reply(e)))?;
            let mut scratch = Zeroizing::new(Vec::new());
            let mut overflow = false;
            match receive(
                message,
                &mut scratch,
                &mut overflow,
                &mut self.budget,
                &mut self.status,
                &mut self.signal,
            ) {
                Err(failure) => return Err(self.fail(failure)),
                Ok(Received::Data) => {
                    return Err(self.fail(SessionFailure::Reply(ReplyError::Integrity)));
                }
                Ok(Received::Other) => {}
                Ok(Received::End) => {
                    self.closed = true;
                    return Err(self.fail(self.ended()));
                }
                Ok(Received::Lost) => {
                    self.closed = true;
                    self.lost = true;
                    return Err(self.fail(self.ended()));
                }
            }
        }
    }

    async fn released(&mut self) -> Result<(), SessionFailure> {
        while !self.uses.iter().all(PrivateInputUse::released) {
            if self.cancellation.is_cancelled() {
                return Err(self.fail(SessionFailure::Cancelled));
            }
            if tokio::time::Instant::now() >= self.deadline {
                return Err(self.fail(SessionFailure::Deadline));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        self.uses.clear();
        Ok(())
    }

    fn ended(&self) -> SessionFailure {
        SessionFailure::Ended {
            status: self.status,
            signal_kill: matches!(self.signal, Some(russh::Sig::KILL)),
        }
    }

    fn fail(&mut self, failure: SessionFailure) -> SessionFailure {
        *self.failed.get_or_insert(failure)
    }

    pub fn budget(&self) -> &Budget {
        &self.budget
    }

    pub fn cancel(self) {
        drop(self);
    }

    pub async fn close(mut self) -> Result<SessionEnd, SessionFailure> {
        match self.failed {
            Some(SessionFailure::Deadline) => {
                disconnect(&mut self.session).await;
                return Err(SessionFailure::Deadline);
            }
            Some(SessionFailure::Cancelled) => {
                disconnect(&mut self.session).await;
                return Err(SessionFailure::Cancelled);
            }
            _ => {}
        }
        let mut stray = self.in_flight;
        if !self.closed {
            let waited = tokio::time::timeout_at(self.deadline, self.finish()).await;
            match waited {
                Ok(Ok(extra)) => stray |= extra,
                Ok(Err(failure)) => {
                    disconnect(&mut self.session).await;
                    return Err(failure);
                }
                Err(_) => {
                    disconnect(&mut self.session).await;
                    return Err(SessionFailure::Deadline);
                }
            }
        }
        let until = self
            .deadline
            .max(tokio::time::Instant::now() + CANCEL_CLEANUP_TIMEOUT);
        self.unstage(until).await;
        disconnect(&mut self.session).await;
        if stray {
            return Err(SessionFailure::Reply(ReplyError::Integrity));
        }
        Ok(SessionEnd {
            status: self.status,
            signal_kill: matches!(self.signal, Some(russh::Sig::KILL)),
            residue: self.residue,
        })
    }

    async fn finish(&mut self) -> Result<bool, SessionFailure> {
        let _channel_gone = self.write.eof().await.is_err();
        let mut stray = false;
        loop {
            let message = tokio::select! {
                biased;
                _ = self.cancellation.cancelled() => return Err(SessionFailure::Cancelled),
                message = self.read.wait() => message,
            };
            let Ok(message) = message else {
                self.closed = true;
                self.lost = true;
                return Ok(stray);
            };
            let charged = self.budget.charge_messages(1);
            let mut scratch = Zeroizing::new(Vec::new());
            let mut overflow = false;
            match receive(
                message,
                &mut scratch,
                &mut overflow,
                &mut self.budget,
                &mut self.status,
                &mut self.signal,
            ) {
                Ok(Received::Data) => stray = true,
                Ok(Received::Other) => {}
                Ok(Received::End) => {
                    self.closed = true;
                    return Ok(stray || charged.is_err());
                }
                Ok(Received::Lost) => {
                    self.closed = true;
                    self.lost = true;
                    return Ok(stray);
                }
                Err(_) => stray = true,
            }
        }
    }
}

enum Received {
    Data,
    Other,
    End,
    Lost,
}

fn receive(
    message: Option<PrivateMessage>,
    buffer: &mut Zeroizing<Vec<u8>>,
    overflow: &mut bool,
    budget: &mut Budget,
    status: &mut Option<u32>,
    signal: &mut Option<russh::Sig>,
) -> Result<Received, SessionFailure> {
    match message {
        Some(PrivateMessage::Data(data)) => {
            let bytes = data.as_ref();
            budget
                .charge_stdout(bytes.len())
                .map_err(SessionFailure::Reply)?;
            let room = buffer.capacity() - buffer.len();
            if bytes.len() > room {
                buffer.extend_from_slice(&bytes[..room]);
                *overflow = true;
            } else {
                buffer.extend_from_slice(bytes);
            }
            Ok(Received::Data)
        }
        Some(PrivateMessage::Stderr(data)) => {
            budget
                .charge_stderr(data.as_ref().len())
                .map_err(SessionFailure::Reply)?;
            Ok(Received::Other)
        }
        Some(PrivateMessage::ExitStatus(code)) => {
            if status.is_some() || signal.is_some() {
                return Err(SessionFailure::Reply(ReplyError::Integrity));
            }
            *status = Some(code);
            Ok(Received::Other)
        }
        Some(PrivateMessage::ExitSignal(sig)) => {
            if status.is_some() || signal.is_some() {
                return Err(SessionFailure::Reply(ReplyError::Integrity));
            }
            *signal = Some(sig);
            Ok(Received::Other)
        }
        Some(PrivateMessage::Close) => Ok(Received::End),
        Some(PrivateMessage::Failure) => Err(SessionFailure::Reply(ReplyError::Integrity)),
        Some(PrivateMessage::Eof | PrivateMessage::Success | PrivateMessage::WindowAdjusted) => {
            Ok(Received::Other)
        }
        None => Ok(Received::Lost),
    }
}

