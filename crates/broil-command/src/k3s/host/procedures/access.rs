// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::assets::kit::Conn;
use super::records::host_io::{
    Compare, Run, failed, integrity, owner_file, ownership, require_file,
};
use super::{Part, Records, parts, records::PART_SUFFIX};
use crate::k3s::host::{
    Host, LockMode, Privilege,
    paths::Paths,
    primitive,
    status::{FailureClass, HostFailure},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use base64ct::{Base64, Encoding};
use serde_json::Value;
use zeroize::Zeroizing;

pub const ADMIN_BOUND: usize = 65_536;
pub const RAW_ENDPOINT: &str = "https://127.0.0.1:6443";
const SCALAR_BOUND: usize = 16384;
pub(super) const K3S: &str = "/usr/local/libexec/broil-k3s";
pub(super) const SERVER_CA: &str = "/var/lib/rancher/k3s/server/tls/server-ca.crt";
const VERIFY_BOUND: usize = 49152;

pub(super) fn kubectl(paths: &Paths) -> String {
    format!(
        "{} kubectl --kubeconfig=/dev/stdin --request-timeout=10s",
        paths.at(K3S)
    )
}

pub(super) fn kubectl_part(paths: &Paths, len: usize, args: &str) -> Command {
    Command::plain(format!(
        "{} -c {len} | {} {args}{PART_SUFFIX}",
        paths.tool(Tool::Head),
        kubectl(paths)
    ))
}

pub(super) fn ca_part(paths: &Paths) -> Command {
    Command::plain(format!(
        "{} < {}{PART_SUFFIX}",
        paths.tool(Tool::Sha256sum),
        q(&paths.at(SERVER_CA))
    ))
}

pub struct Kubeconfig {
    bytes: Zeroizing<Vec<u8>>,
    server: String,
    ca_sha256: String,
    managed: bool,
    scalars: [(usize, usize); 3],
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn literal(&mut self, text: &str) -> Result<(), HostFailure> {
        let end = self.at + text.len();
        if self.bytes.get(self.at..end) != Some(text.as_bytes()) {
            return Err(integrity());
        }
        self.at = end;
        Ok(())
    }

    fn optional(&mut self, text: &str) -> bool {
        let end = self.at + text.len();
        if self.bytes.get(self.at..end) == Some(text.as_bytes()) {
            self.at = end;
            true
        } else {
            false
        }
    }

    fn until(&mut self, stop: u8) -> Result<(usize, usize), HostFailure> {
        let start = self.at;
        let len = self.bytes[start..]
            .iter()
            .position(|b| *b == stop)
            .ok_or_else(integrity)?;
        if len == 0 {
            return Err(integrity());
        }
        self.at = start + len;
        Ok((start, start + len))
    }

    fn end(&self) -> Result<(), HostFailure> {
        if self.at != self.bytes.len() {
            return Err(integrity());
        }
        Ok(())
    }
}

fn scalar(text: &[u8]) -> Result<String, HostFailure> {
    if text.is_empty() || text.len() > SCALAR_BOUND || !text.len().is_multiple_of(4) {
        return Err(integrity());
    }
    let mut decoded = Zeroizing::new(vec![0u8; text.len() / 4 * 3]);
    let len = Base64::decode(text, &mut decoded)
        .map_err(|_| integrity())?
        .len();
    if len == 0 {
        return Err(integrity());
    }
    let mut again = Zeroizing::new(vec![0u8; text.len()]);
    let encoded = Base64::encode(&decoded[..len], &mut again).map_err(|_| integrity())?;
    if encoded.as_bytes() != text {
        return Err(integrity());
    }
    Ok(primitive::sha256_hex(&decoded[..len]))
}

fn endpoint_ok(endpoint: &str) -> bool {
    endpoint.starts_with("https://")
        && endpoint.len() > "https://".len()
        && endpoint.len() <= 2048
        && endpoint
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\')
}

const MANAGED_HEAD: &str =
    "{\"apiVersion\":\"v1\",\"clusters\":[{\"cluster\":{\"certificate-authority-data\":\"";
const MANAGED_SERVER: &str = "\",\"server\":\"";
const MANAGED_MIDDLE: &str = "\"},\"name\":\"default\"}],\"contexts\":[{\"context\":{\"cluster\":\"default\",\"user\":\"default\"},\"name\":\"default\"}],\"current-context\":\"default\",\"kind\":\"Config\",\"preferences\":{},\"users\":[{\"name\":\"default\",\"user\":{\"client-certificate-data\":\"";
const MANAGED_KEY: &str = "\",\"client-key-data\":\"";
const MANAGED_TAIL: &str = "\"}}]}\n";

impl Kubeconfig {
    pub fn decode(bytes: Zeroizing<Vec<u8>>) -> Result<Kubeconfig, HostFailure> {
        if bytes.len() > ADMIN_BOUND {
            return Err(HostFailure::bound());
        }
        if bytes.first() == Some(&b'{') {
            Self::decode_managed(bytes)
        } else {
            Self::decode_raw(bytes)
        }
    }

    fn decode_raw(bytes: Zeroizing<Vec<u8>>) -> Result<Kubeconfig, HostFailure> {
        let mut c = Cursor {
            bytes: &bytes,
            at: 0,
        };
        c.literal("apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: ")?;
        let ca = c.until(b'\n')?;
        c.literal("\n    server: ")?;
        c.literal(RAW_ENDPOINT)?;
        c.literal("\n  name: default\ncontexts:\n- context:\n    cluster: default\n    user: default\n  name: default\ncurrent-context: default\nkind: Config\n")?;
        c.optional("preferences: {}\n");
        c.literal("users:\n- name: default\n  user:\n    client-certificate-data: ")?;
        let cert = c.until(b'\n')?;
        c.literal("\n    client-key-data: ")?;
        let key = c.until(b'\n')?;
        c.literal("\n")?;
        c.end()?;
        Self::admit(bytes, RAW_ENDPOINT.to_owned(), false, [ca, cert, key])
    }

    fn decode_managed(bytes: Zeroizing<Vec<u8>>) -> Result<Kubeconfig, HostFailure> {
        let mut c = Cursor {
            bytes: &bytes,
            at: 0,
        };
        c.literal(MANAGED_HEAD)?;
        let ca = c.until(b'"')?;
        c.literal(MANAGED_SERVER)?;
        let server = c.until(b'"')?;
        c.literal(MANAGED_MIDDLE)?;
        let cert = c.until(b'"')?;
        c.literal(MANAGED_KEY)?;
        let key = c.until(b'"')?;
        c.literal(MANAGED_TAIL)?;
        c.end()?;
        let server = std::str::from_utf8(&bytes[server.0..server.1])
            .map_err(|_| integrity())?
            .to_owned();
        if !endpoint_ok(&server) {
            return Err(integrity());
        }
        Self::admit(bytes, server, true, [ca, cert, key])
    }

    fn admit(
        bytes: Zeroizing<Vec<u8>>,
        server: String,
        managed: bool,
        scalars: [(usize, usize); 3],
    ) -> Result<Kubeconfig, HostFailure> {
        let ca_sha256 = scalar(&bytes[scalars[0].0..scalars[0].1])?;
        scalar(&bytes[scalars[1].0..scalars[1].1])?;
        scalar(&bytes[scalars[2].0..scalars[2].1])?;
        Ok(Kubeconfig {
            bytes,
            server,
            ca_sha256,
            managed,
            scalars,
        })
    }

    pub fn server(&self) -> &str {
        &self.server
    }

    pub fn ca_sha256(&self) -> String {
        self.ca_sha256.clone()
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_managed(&self) -> bool {
        self.managed
    }

    pub fn render_managed(&self, endpoint: &str) -> Result<Kubeconfig, HostFailure> {
        if !endpoint_ok(endpoint) {
            return Err(failed(FailureClass::Configuration));
        }
        let field = |i: usize| &self.bytes[self.scalars[i].0..self.scalars[i].1];
        let mut out = Zeroizing::new(Vec::with_capacity(self.bytes.len() + 512));
        out.extend_from_slice(MANAGED_HEAD.as_bytes());
        out.extend_from_slice(field(0));
        out.extend_from_slice(MANAGED_SERVER.as_bytes());
        out.extend_from_slice(endpoint.as_bytes());
        out.extend_from_slice(MANAGED_MIDDLE.as_bytes());
        out.extend_from_slice(field(1));
        out.extend_from_slice(MANAGED_KEY.as_bytes());
        out.extend_from_slice(field(2));
        out.extend_from_slice(MANAGED_TAIL.as_bytes());
        Kubeconfig::decode(out)
    }

    pub(super) fn payload(&self, count: usize) -> Result<Zeroizing<Vec<u8>>, HostFailure> {
        let total = self
            .bytes
            .len()
            .checked_mul(count)
            .ok_or_else(HostFailure::bound)?;
        let mut out = Zeroizing::new(Vec::with_capacity(total));
        for _ in 0..count {
            out.extend_from_slice(&self.bytes);
        }
        Ok(out)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Check,
    Export,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub cluster_uid: String,
    pub node_uid: String,
    pub ca_sha256: String,
}

pub struct AccessRead {
    pub verified: Verified,
    pub export: Option<Kubeconfig>,
}

pub fn verify_step(paths: &Paths, kubeconfig_len: usize, node: &str) -> Result<Step, QuoteError> {
    let node = quote(node)?;
    Ok(Step {
        name: "verify",
        commands: vec![
            kubectl_part(paths, kubeconfig_len, "get namespace kube-system -o json"),
            kubectl_part(paths, kubeconfig_len, &format!("get node {node} -o json")),
            ca_part(paths),
        ],
        stdout_bound: VERIFY_BOUND,
    })
}

fn readiness() -> HostFailure {
    failed(FailureClass::Readiness)
}

pub(super) fn namespace_uid(stdout: &[u8]) -> Result<String, HostFailure> {
    let value: Value = serde_json::from_slice(stdout).map_err(|_| readiness())?;
    if value["kind"] != "Namespace" || value["metadata"]["name"] != "kube-system" {
        return Err(readiness());
    }
    match value["metadata"]["uid"].as_str() {
        Some(uid) if !uid.is_empty() => Ok(uid.to_owned()),
        _ => Err(readiness()),
    }
}

pub(super) fn node_object(stdout: &[u8], node: &str) -> Result<Value, HostFailure> {
    let value: Value = serde_json::from_slice(stdout).map_err(|_| readiness())?;
    if value["kind"] != "Node" {
        return Err(readiness());
    }
    if value["metadata"]["name"] != node {
        return Err(integrity());
    }
    match value["metadata"]["uid"].as_str() {
        Some(uid) if !uid.is_empty() => Ok(value),
        _ => Err(readiness()),
    }
}

pub(super) fn ca_hash(part: &Part) -> Result<String, HostFailure> {
    if part.status != 0 {
        return Err(integrity());
    }
    primitive::parse_sha256(&part.stdout)
        .map(|digest| primitive::hex(&digest))
        .map_err(|_| integrity())
}

pub fn parse_verify(parts: &[Part], node: &str, ca_sha256: &str) -> Result<Verified, HostFailure> {
    let [namespace, node_part, ca] = parts else {
        return Err(integrity());
    };
    if namespace.status != 0 || node_part.status != 0 {
        return Err(readiness());
    }
    if ca_hash(ca)? != ca_sha256 {
        return Err(integrity());
    }
    let cluster_uid = namespace_uid(&namespace.stdout)?;
    let object = node_object(&node_part.stdout, node)?;
    Ok(Verified {
        cluster_uid,
        node_uid: object["metadata"]["uid"].as_str().unwrap_or("").to_owned(),
        ca_sha256: ca_sha256.to_owned(),
    })
}

const STAMP_FORMAT: &str = "%d|%i|%s|%Y|%Z";

fn stamp_step(paths: &Paths, path: &str) -> Step {
    Step {
        name: "stamp",
        commands: vec![Command::checked(
            format!(
                "{} -c '{STAMP_FORMAT}' -- {}",
                paths.tool(Tool::Stat),
                q(&paths.at(path))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 128,
    }
}

async fn stamp<H: Host>(run: &mut Run<'_, H>, path: &str) -> Result<Vec<u8>, HostFailure> {
    let step = stamp_step(run.paths(), path);
    let reply = run
        .step(&step, &[], super::records::host_io::codes_integrity)
        .await?;
    Ok(reply.stdout.to_vec())
}

async fn snapshot<H: Host>(
    run: &mut Run<'_, H>,
    path: &str,
) -> Result<(Zeroizing<Vec<u8>>, Vec<u8>), HostFailure> {
    let stats = run.stat_components(path).await?.ok_or_else(readiness)?;
    let stat = stats.last().ok_or_else(integrity)?;
    require_file(stat, 0o600)?;
    if stat.size > ADMIN_BOUND as u64 {
        return Err(HostFailure::bound());
    }
    let size = usize::try_from(stat.size).map_err(|_| HostFailure::bound())?;
    let before = stamp(run, path).await?;
    let first = run.read(path, size).await?;
    let second = run.read(path, size).await?;
    let after = stamp(run, path).await?;
    if first.len() != size || first[..] != second[..] || before != after {
        return Err(integrity());
    }
    drop(second);
    Ok((first, after))
}

pub(super) async fn verify_live<H: Host>(
    run: &mut Run<'_, H>,
    kubeconfig: &Kubeconfig,
    node: &str,
) -> Result<Verified, HostFailure> {
    let step = verify_step(run.paths(), kubeconfig.bytes().len(), node)
        .map_err(|_| failed(FailureClass::Configuration))?;
    let payload = kubeconfig.payload(2)?;
    let reply = run
        .step(&step, &payload, super::records::host_io::no_codes)
        .await?;
    drop(payload);
    let split = parts(&reply.stdout, 3)?;
    parse_verify(&split, node, &kubeconfig.ca_sha256())
}

const CONFIG: &str = "/etc/rancher/k3s/config.yaml";

pub async fn access_read<H: Host>(
    host: &mut H,
    records: &Records,
    node: &str,
    mode: Mode,
) -> Result<AccessRead, HostFailure> {
    let cluster_uid = records.ownership["cluster"]["uid"]
        .as_str()
        .ok_or_else(ownership)?
        .to_owned();
    let ca_sha256 = records.ownership["cluster"]["ca_sha256"]
        .as_str()
        .ok_or_else(ownership)?
        .to_owned();
    let node_uid = records.claim["member"]["node_uid"]
        .as_str()
        .ok_or_else(ownership)?
        .to_owned();
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Exact).await?;
        let config = run.stat(CONFIG).await?.ok_or_else(ownership)?;
        require_file(&config, 0o600)?;
        let path = owner_file(&host_records.owner, "admin.yaml");
        let (bytes, stamp_after_read) = snapshot(&mut run, &path).await?;
        let kubeconfig = Kubeconfig::decode(bytes)?;
        if !kubeconfig.is_managed() {
            return Err(integrity());
        }
        if kubeconfig.ca_sha256() != ca_sha256 {
            return Err(ownership());
        }
        let verified = verify_live(&mut run, &kubeconfig, node).await?;
        if verified.cluster_uid != cluster_uid || verified.node_uid != node_uid {
            return Err(ownership());
        }
        if stamp(&mut run, &path).await? != stamp_after_read {
            return Err(integrity());
        }
        Ok(AccessRead {
            verified,
            export: match mode {
                Mode::Check => None,
                Mode::Export => Some(kubeconfig),
            },
        })
    }
    .await;
    run.finish(result).await
}

pub async fn read_raw<H: Host>(host: &mut H, records: &Records) -> Result<Kubeconfig, HostFailure> {
    let mut run = Run::open(host, LockMode::Shared).await?;
    let result = async {
        let host_records = run.check_records(records, Compare::Publication).await?;
        let path = owner_file(&host_records.owner, "admin-raw.yaml");
        let (bytes, _) = snapshot(&mut run, &path).await?;
        let kubeconfig = Kubeconfig::decode(bytes)?;
        if kubeconfig.is_managed() {
            return Err(integrity());
        }
        Ok(kubeconfig)
    }
    .await;
    run.finish(result).await
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveIdentity {
    pub ca_sha256: String,
    pub namespace_uid: Option<String>,
    pub node_uid: String,
}

const AGENT_CA: &str = "/var/lib/rancher/k3s/agent/server-ca.crt";
const KUBELET_KUBECONFIG: &str = "/var/lib/rancher/k3s/agent/kubelet.kubeconfig";

fn kubectl_at(paths: &Paths, kubeconfig: &str) -> String {
    format!(
        "{} kubectl --kubeconfig={} --request-timeout=10s",
        paths.at(K3S),
        q(&paths.at(kubeconfig))
    )
}

pub fn server_identity_step(paths: &Paths, owner: &str, node: &str) -> Result<Step, QuoteError> {
    let node = quote(node)?;
    let kubectl = kubectl_at(paths, &owner_file(owner, "admin.yaml"));
    Ok(Step {
        name: "server-identity",
        commands: vec![
            Command::plain(format!(
                "{kubectl} config view --raw -o {}{PART_SUFFIX}",
                q("jsonpath={.clusters[0].cluster.certificate-authority-data}")
            )),
            Command::plain(format!(
                "{kubectl} get namespace kube-system -o json{PART_SUFFIX}"
            )),
            Command::plain(format!("{kubectl} get node {node} -o json{PART_SUFFIX}")),
        ],
        stdout_bound: VERIFY_BOUND,
    })
}

pub fn agent_identity_step(paths: &Paths, node: &str) -> Result<Step, QuoteError> {
    let node = quote(node)?;
    Ok(Step {
        name: "agent-identity",
        commands: vec![
            Command::plain(format!(
                "{} < {}{PART_SUFFIX}",
                paths.tool(Tool::Sha256sum),
                q(&paths.at(AGENT_CA))
            )),
            Command::plain(format!(
                "{} get node {node} -o json{PART_SUFFIX}",
                kubectl_at(paths, KUBELET_KUBECONFIG)
            )),
        ],
        stdout_bound: VERIFY_BOUND,
    })
}

pub enum IdentityRead {
    None,
    Server { owner: String, node: String },
    Agent { node: String },
}

pub struct Observed {
    pub facts: super::inspect::HostFacts,
    pub identity: Option<Result<LiveIdentity, HostFailure>>,
}

pub async fn observe_member<H: Host>(
    host: &mut H,
    input: &super::inspect::InspectInput,
    decide: impl FnOnce(&super::inspect::HostFacts) -> IdentityRead,
) -> Result<Observed, HostFailure> {
    super::inspect::check_storage_paths(&input.storage_paths)?;
    let mut conn = Conn::open_wide(host, Privilege::Privileged).await?;
    let result = async {
        let facts = super::inspect::inspect_in(&mut conn, input).await?;
        let identity = match decide(&facts) {
            IdentityRead::None => None,
            IdentityRead::Server { owner, node } => {
                Some(server_identity(&mut conn, &owner, &node).await)
            }
            IdentityRead::Agent { node } => Some(agent_identity(&mut conn, &node).await),
        };
        Ok(Observed { facts, identity })
    }
    .await;
    conn.finish(result).await
}

async fn server_identity<H: Host>(
    conn: &mut Conn<'_, H>,
    owner: &str,
    node: &str,
) -> Result<LiveIdentity, HostFailure> {
    let step = server_identity_step(&conn.paths(), owner, node)
        .map_err(|_| failed(FailureClass::Configuration))?;
    let reply = conn
        .run(&step, &[], super::records::host_io::no_codes)
        .await?;
    let split = parts(&reply.stdout, 3)?;
    let [ca, namespace, node_part] = &split[..] else {
        return Err(integrity());
    };
    if ca.status != 0 || namespace.status != 0 || node_part.status != 0 {
        return Err(readiness());
    }
    let ca_sha256 = scalar(ca.stdout.trim_ascii())?;
    let namespace_uid = namespace_uid(&namespace.stdout)?;
    let object = node_object(&node_part.stdout, node)?;
    Ok(LiveIdentity {
        ca_sha256,
        namespace_uid: Some(namespace_uid),
        node_uid: object["metadata"]["uid"].as_str().unwrap_or("").to_owned(),
    })
}

async fn agent_identity<H: Host>(
    conn: &mut Conn<'_, H>,
    node: &str,
) -> Result<LiveIdentity, HostFailure> {
    let step = agent_identity_step(&conn.paths(), node)
        .map_err(|_| failed(FailureClass::Configuration))?;
    let reply = conn
        .run(&step, &[], super::records::host_io::no_codes)
        .await?;
    let split = parts(&reply.stdout, 2)?;
    let ca_sha256 = ca_hash(&split[0])?;
    if split[1].status != 0 {
        return Err(readiness());
    }
    let object = node_object(&split[1].stdout, node)?;
    Ok(LiveIdentity {
        ca_sha256,
        namespace_uid: None,
        node_uid: object["metadata"]["uid"].as_str().unwrap_or("").to_owned(),
    })
}
