// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::records::host_io::{
    Compare, HostRecords, Run, failed, integrity, owner_file, ownership, require_file, sha256_hex,
};
use super::{Effect, Records};
use crate::k3s::host::{
    Host, LockMode,
    paths::Paths,
    primitive,
    status::{FailureClass, HostFailure, restarted},
    step::Step,
};
use zeroize::Zeroizing;

pub const READ_BOUND: usize = 4096;
pub const SERVER_TOKEN: &str = "/var/lib/rancher/k3s/server/token";
pub const AGENT_TOKEN: &str = "/var/lib/rancher/k3s/server/agent-token";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenFile {
    ServerToken,
    AgentToken,
}

impl TokenFile {
    fn name(self) -> &'static str {
        match self {
            TokenFile::ServerToken => "server-token",
            TokenFile::AgentToken => "agent-token",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Supply {
    pub server_token: Option<Effect>,
    pub agent_token: Effect,
}

fn credential() -> HostFailure {
    failed(FailureClass::Credential)
}

fn is_hex64(bytes: &[u8]) -> bool {
    bytes.len() == 64 && bytes.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_secure(token: &[u8], ca_sha256: &str, role: &str) -> bool {
    let head = format!("K10{ca_sha256}::{role}:");
    is_hex64(ca_sha256.as_bytes())
        && token.len() == head.len() + 64
        && token.starts_with(head.as_bytes())
        && is_hex64(&token[head.len()..])
}

pub struct InitialTokens {
    server: Zeroizing<Vec<u8>>,
    agent: Zeroizing<Vec<u8>>,
}

impl InitialTokens {
    pub fn new(
        server: Zeroizing<Vec<u8>>,
        agent: Zeroizing<Vec<u8>>,
    ) -> Result<InitialTokens, HostFailure> {
        if !is_hex64(&server) || !is_hex64(&agent) || server[..] == agent[..] {
            return Err(credential());
        }
        Ok(InitialTokens { server, agent })
    }

    pub fn matches(&self, file: TokenFile, size: u64, sha256: &str) -> bool {
        let value = match file {
            TokenFile::ServerToken => &self.server,
            TokenFile::AgentToken => &self.agent,
        };
        size == value.len() as u64 && sha256 == sha256_hex(value)
    }
}

pub struct ServerJoinMaterial {
    server: Zeroizing<Vec<u8>>,
    agent: Zeroizing<Vec<u8>>,
}

impl ServerJoinMaterial {
    pub fn check(
        server_token: Zeroizing<Vec<u8>>,
        agent_token: Zeroizing<Vec<u8>>,
        ca_sha256: &str,
    ) -> Result<ServerJoinMaterial, HostFailure> {
        if !is_secure(&server_token, ca_sha256, "server")
            || !is_hex64(&agent_token)
            || server_token[server_token.len() - 64..] == agent_token[..]
        {
            return Err(credential());
        }
        Ok(ServerJoinMaterial {
            server: server_token,
            agent: agent_token,
        })
    }
}

pub struct AgentToken {
    token: Zeroizing<Vec<u8>>,
}

impl AgentToken {
    pub fn check(token: Zeroizing<Vec<u8>>, ca_sha256: &str) -> Result<AgentToken, HostFailure> {
        if !is_secure(&token, ca_sha256, "node") {
            return Err(credential());
        }
        Ok(AgentToken { token })
    }
}

pub fn write_step(paths: &Paths, owner: &str, file: TokenFile, nonce: &str) -> Step {
    primitive::write_atomic(paths, &active_dir(owner), file.name(), 0o600, nonce)
}

pub fn read_step(paths: &Paths, path: &str) -> Step {
    primitive::read_bounded(paths, path, READ_BOUND)
}

fn active_dir(owner: &str) -> String {
    owner_file(owner, "active")
}

pub async fn prepare_state<H: Host>(
    host: &mut H,
    records: &Records,
    tokens: &InitialTokens,
) -> Result<Supply, HostFailure> {
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = run.check_records(records, Compare::Publication).await?;
            let server = supply_file(
                &mut run,
                &host_records,
                TokenFile::ServerToken,
                &tokens.server,
            )
            .await?;
            let agent = supply_file(
                &mut run,
                &host_records,
                TokenFile::AgentToken,
                &tokens.agent,
            )
            .await?;
            Ok(Supply {
                server_token: Some(server),
                agent_token: agent,
            })
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            return result;
        }
    }
}

pub async fn supply_server_join<H: Host>(
    host: &mut H,
    records: &Records,
    material: ServerJoinMaterial,
) -> Result<Supply, HostFailure> {
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = published(&mut run, records).await?;
            let server = supply_file(
                &mut run,
                &host_records,
                TokenFile::ServerToken,
                &material.server,
            )
            .await?;
            let agent = supply_file(
                &mut run,
                &host_records,
                TokenFile::AgentToken,
                &material.agent,
            )
            .await?;
            Ok(Supply {
                server_token: Some(server),
                agent_token: agent,
            })
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            drop(material);
            return result;
        }
    }
}

pub async fn supply_agent_join<H: Host>(
    host: &mut H,
    records: &Records,
    token: AgentToken,
) -> Result<Supply, HostFailure> {
    let mut attempts = 0;
    loop {
        let mut run = Run::open(host, LockMode::Exclusive).await?;
        let result = async {
            let host_records = published(&mut run, records).await?;
            let server = active_dir(&host_records.owner) + "/server-token";
            if run.stat(&server).await?.is_some() {
                return Err(ownership());
            }
            let agent =
                supply_file(&mut run, &host_records, TokenFile::AgentToken, &token.token).await?;
            Ok(Supply {
                server_token: None,
                agent_token: agent,
            })
        }
        .await;
        if let Some(result) = restarted(run.finish(result).await, &mut attempts) {
            drop(token);
            return result;
        }
    }
}

pub async fn read_server_join<H: Host>(
    host: &mut H,
    records: &Records,
) -> Result<ServerJoinMaterial, HostFailure> {
    let ca = cluster_ca(records)?;
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Exact).await?;
        let server = read_k3s_token(&mut run, SERVER_TOKEN).await?;
        let configured = active_dir(&host_records.owner) + "/agent-token";
        let agent = run
            .read_private(&configured, 0o600, READ_BOUND)
            .await?
            .ok_or_else(|| failed(FailureClass::Readiness))?;
        Ok((server, agent))
    }
    .await;
    let (server, agent) = run.finish(result).await?;
    ServerJoinMaterial::check(server, agent, &ca)
}

pub async fn read_agent_join<H: Host>(
    host: &mut H,
    records: &Records,
) -> Result<AgentToken, HostFailure> {
    let ca = cluster_ca(records)?;
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        run.check_records(records, Compare::Exact).await?;
        read_k3s_token(&mut run, AGENT_TOKEN).await
    }
    .await;
    let token = run.finish(result).await?;
    AgentToken::check(token, &ca)
}

fn cluster_ca(records: &Records) -> Result<String, HostFailure> {
    records.ownership["cluster"]["ca_sha256"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(ownership)
}

async fn published<H: Host>(
    run: &mut Run<'_, H>,
    records: &Records,
) -> Result<HostRecords, HostFailure> {
    cluster_ca(records)?;
    run.check_records(records, Compare::Exact).await
}

async fn read_k3s_token<H: Host>(
    run: &mut Run<'_, H>,
    path: &str,
) -> Result<Zeroizing<Vec<u8>>, HostFailure> {
    let stat = run
        .stat(path)
        .await?
        .ok_or_else(|| failed(FailureClass::Readiness))?;
    if stat.kind != primitive::FileType::Regular || stat.uid != 0 || stat.mode & 0o077 != 0 {
        return Err(ownership());
    }
    let step = read_step(run.paths(), path);
    let mut bytes = run.read_step(&step, READ_BOUND).await?;
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    Ok(bytes)
}

async fn supply_file<H: Host>(
    run: &mut Run<'_, H>,
    host_records: &HostRecords,
    file: TokenFile,
    value: &[u8],
) -> Result<Effect, HostFailure> {
    let dir = active_dir(&host_records.owner);
    let created = run.ensure_dir(&dir, 0o700).await?;
    let path = format!("{dir}/{}", file.name());
    if !created {
        if let Some(stat) = run.stat(&path).await? {
            require_file(&stat, 0o600)?;
            if stat.size == value.len() as u64 && run.hash(&path).await? == sha256_hex(value) {
                return Ok(Effect::Unchanged);
            }
            return Err(integrity());
        }
        run.remove_temporaries(&dir).await?;
    }
    run.write(&dir, file.name(), 0o600, value).await?;
    Ok(Effect::Done)
}
