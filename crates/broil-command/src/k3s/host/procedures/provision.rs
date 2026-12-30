// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

mod cache;
mod files;

use super::assets::kit::{self, Conn, any_code, integrity, observe, root_file};
use super::inspect::{self, BUILDKIT_PATH, CACHE, LIBEXEC, NERDCTL, entry_ok};
use super::{Asset, EffectOutcome};
use crate::k3s::host::{
    Host, LockMode, LockName, Paths, Privilege, curl, primitive,
    primitive::{FileType, Stat},
    status::{FailureClass, HostFailure, LockStatus, Outcome},
    step::{Command, Mark, QuoteError, Step, q, quote},
    tools::Tool,
};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    Modules,
    Sysctl,
    Swap,
    Ntp,
    Cache,
    Executable,
    Profile,
    Nerdctl,
    Buildkit,
}

impl Effect {
    pub const ALL: [Effect; 9] = [
        Effect::Modules,
        Effect::Sysctl,
        Effect::Swap,
        Effect::Ntp,
        Effect::Cache,
        Effect::Executable,
        Effect::Profile,
        Effect::Nerdctl,
        Effect::Buildkit,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Effect::Modules => "modules",
            Effect::Sysctl => "sysctl",
            Effect::Swap => "swap",
            Effect::Ntp => "ntp",
            Effect::Cache => "cache",
            Effect::Executable => "executable",
            Effect::Profile => "profile",
            Effect::Nerdctl => "nerdctl",
            Effect::Buildkit => "buildkit",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EffectRow {
    pub effect: Effect,
    pub outcome: EffectOutcome,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AssetSource {
    Cache,
    Download,
}

impl AssetSource {
    pub fn name(self) -> &'static str {
        match self {
            AssetSource::Cache => "cache",
            AssetSource::Download => "download",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssetRow {
    pub id: String,
    pub origin: String,
    pub path: String,
    pub outcome: EffectOutcome,
    pub source: Option<AssetSource>,
    pub reason: Option<String>,
}

pub struct ProvisionInput {
    pub version: String,
    pub assets: Vec<Asset>,
    pub profile: Vec<u8>,
    pub step_timeout: Duration,
    pub step_timeout_text: String,
    pub operation_deadline: Instant,
    pub operation_timeout_text: String,
    pub machine: String,
    pub target: String,
}

#[derive(Debug)]
pub struct ProvisionResult {
    pub effects: Vec<EffectRow>,
    pub assets: Vec<AssetRow>,
    pub failure: Option<HostFailure>,
}

pub const NERDCTL_MEMBERS: [&str; 23] = [
    "bin/nerdctl",
    "bin/buildctl",
    "bin/buildkitd",
    "libexec/cni/LICENSE",
    "libexec/cni/README.md",
    "libexec/cni/bandwidth",
    "libexec/cni/bridge",
    "libexec/cni/dhcp",
    "libexec/cni/dummy",
    "libexec/cni/firewall",
    "libexec/cni/host-device",
    "libexec/cni/host-local",
    "libexec/cni/ipvlan",
    "libexec/cni/loopback",
    "libexec/cni/macvlan",
    "libexec/cni/portmap",
    "libexec/cni/ptp",
    "libexec/cni/sbr",
    "libexec/cni/static",
    "libexec/cni/tap",
    "libexec/cni/tuning",
    "libexec/cni/vlan",
    "libexec/cni/vrf",
];

const DOCUMENTS: [&str; 2] = ["libexec/cni/LICENSE", "libexec/cni/README.md"];

pub const BUILDKIT_UNIT: &str = "[Unit]
Description=Broil BuildKit for containerd builds
After=broil-k3s.service broil-k3s-agent.service
PartOf=broil-k3s.service broil-k3s-agent.service

[Service]
Type=simple
ExecStartPre=/bin/sh -c 'for i in $$(seq 60); do [ -S /run/k3s/containerd/containerd.sock ] && exit 0; sleep 1; done; exit 1'
ExecStart=/usr/local/libexec/broil-nerdctl/bin/buildkitd --config /usr/local/libexec/broil-nerdctl/buildkitd.toml --root /var/lib/broil-buildkit --addr unix:///run/broil-buildkit/buildkitd.sock --oci-worker=false --containerd-worker=true --containerd-worker-addr /run/k3s/containerd/containerd.sock --containerd-worker-namespace k8s.io --containerd-worker-snapshotter overlayfs --containerd-worker-net host
RuntimeDirectory=broil-buildkit
RuntimeDirectoryMode=0700
Restart=on-failure
RestartSec=5

[Install]
WantedBy=broil-k3s.service broil-k3s-agent.service
";

pub const MODULES_CONF: &[u8] = b"overlay\nbr_netfilter\n";
pub const SYSCTL_CONF: &[u8] = b"net.ipv4.ip_forward = 1\n";

pub(crate) const MODULES_DIR: &str = "/etc/modules-load.d";
pub(crate) const MODULES_FILE: &str = "/etc/modules-load.d/broil-k3s.conf";
pub(crate) const SYSCTL_DIR: &str = "/etc/sysctl.d";
pub(crate) const SYSCTL_FILE: &str = "/etc/sysctl.d/90-broil-k3s.conf";
const FORWARD: &str = "/proc/sys/net/ipv4/ip_forward";
const SWAPS: &str = "/proc/swaps";


fn checked(text: String, code: u8, mark: Mark) -> Command {
    Command::checked(text, code, mark)
}

pub fn modprobe(paths: &Paths) -> Step {
    let tool = paths.tool(Tool::Modprobe);
    Step {
        name: "modprobe",
        commands: vec![
            checked(format!("{tool} overlay"), 10, Mark::None),
            checked(format!("{tool} br_netfilter"), 11, Mark::None),
        ],
        stdout_bound: 1024,
    }
}

pub fn sysctl_load(paths: &Paths) -> Step {
    Step {
        name: "sysctl-load",
        commands: vec![checked(
            format!(
                "{} -p {}",
                paths.tool(Tool::Sysctl),
                q(&paths.at(SYSCTL_FILE))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 4096,
    }
}

pub fn swap_units(paths: &Paths) -> Step {
    Step {
        name: "swap-units",
        commands: vec![checked(
            format!(
                "{} list-unit-files --type=swap --no-legend --no-pager",
                paths.tool(Tool::Systemctl)
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 16384,
    }
}

pub fn swap_off(paths: &Paths, devices: &[String], units: &[String]) -> Result<Step, QuoteError> {
    let mut commands = Vec::new();
    let mut code = 10u8;
    for device in devices {
        commands.push(checked(
            format!("{} -- {}", paths.tool(Tool::Swapoff), quote(device)?),
            code,
            Mark::None,
        ));
        code += 1;
    }
    for unit in units {
        commands.push(checked(
            format!("{} mask -- {}", paths.tool(Tool::Systemctl), quote(unit)?),
            code,
            Mark::None,
        ));
        code += 1;
    }
    Ok(Step {
        name: "swap-off",
        commands,
        stdout_bound: 4096,
    })
}

pub fn ntp_read(paths: &Paths) -> Step {
    let tool = paths.tool(Tool::Timedatectl);
    Step {
        name: "ntp-read",
        commands: vec![
            checked(format!("{tool} show -p NTP --value"), 10, Mark::None),
            checked(
                format!("{tool} show -p NTPSynchronized --value"),
                11,
                Mark::None,
            ),
        ],
        stdout_bound: 64,
    }
}

pub fn ntp_enable(paths: &Paths) -> Step {
    Step {
        name: "ntp-enable",
        commands: vec![checked(
            format!("{} set-ntp true", paths.tool(Tool::Timedatectl)),
            10,
            Mark::None,
        )],
        stdout_bound: 1024,
    }
}

fn partial_of(version_dir: &str, nonce: &str) -> String {
    format!("{version_dir}/.partial-{nonce}")
}

pub fn curl_first_hop(
    paths: &Paths,
    version_dir: &str,
    nonce: &str,
    remaining_secs: u64,
    pinned_size: u64,
) -> Step {
    curl::hop(
        paths,
        &partial_of(version_dir, nonce),
        true,
        remaining_secs,
        pinned_size,
    )
}

pub fn curl_hop(paths: &Paths, partial: &str, remaining_secs: u64, pinned_size: u64) -> Step {
    curl::hop(paths, partial, false, remaining_secs, pinned_size)
}

pub fn curl_payload(url: &str) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(curl::hop_payload(url).expect("a URL that curl's config form carries"))
}

pub fn cache_publish(paths: &Paths, partial: &str, entry: &str, version_dir: &str) -> Step {
    let p = q(&paths.at(partial));
    Step {
        name: "cache-publish",
        commands: vec![
            checked(
                format!("{} 0644 -- {p}", paths.tool(Tool::Chmod)),
                10,
                Mark::None,
            ),
            checked(
                format!("{} root:root -- {p}", paths.tool(Tool::Chown)),
                11,
                Mark::None,
            ),
            checked(format!("{} -- {p}", paths.tool(Tool::Sync)), 12, Mark::None),
            checked(
                format!("{} -T -- {p} {}", paths.tool(Tool::Mv), q(&paths.at(entry))),
                13,
                Mark::Rename,
            ),
            checked(
                format!(
                    "{} -- {}",
                    paths.tool(Tool::Sync),
                    q(&paths.at(version_dir))
                ),
                14,
                Mark::DirSync,
            ),
        ],
        stdout_bound: 1024,
    }
}

pub fn executable_copy(paths: &Paths, entry: &str, nonce: &str) -> Step {
    Step {
        name: "executable-copy",
        stdout_bound: 1024,
        ..primitive::copy_to_temporary(paths, entry, LIBEXEC, nonce)
    }
}

pub fn executable_publish(paths: &Paths, nonce: &str) -> Step {
    Step {
        name: "executable-publish",
        stdout_bound: 1024,
        ..primitive::publish_temporary(paths, LIBEXEC, nonce, "broil-k3s", 0o755)
    }
}

pub fn profile_private(paths: &Paths) -> Step {
    Step {
        name: "profile-private",
        commands: vec![checked(
            format!(
                "{} 0700 -- {}",
                paths.tool(Tool::Chmod),
                q(&paths.at(inspect::BROIL))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 1024,
    }
}

fn nerdctl_prefix(paths: &Paths, nonce: &str) -> String {
    paths.at(&format!("{LIBEXEC}/.broil-tmp-{nonce}"))
}

pub fn nerdctl_extract(paths: &Paths, entry: &str, nonce: &str) -> Step {
    let members: Vec<String> = NERDCTL_MEMBERS.iter().map(|m| q(m)).collect();
    Step {
        name: "nerdctl-extract",
        commands: vec![checked(
            format!(
                "{} -xzf {} -C {} --no-same-owner --no-same-permissions -- {}",
                paths.tool(Tool::Tar),
                q(&paths.at(entry)),
                q(&nerdctl_prefix(paths, nonce)),
                members.join(" ")
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 1024,
    }
}

pub fn nerdctl_list(paths: &Paths, nonce: &str) -> Step {
    Step {
        name: "nerdctl-list",
        commands: vec![checked(
            format!(
                "LC_ALL=C {} -P {} -printf '%y %m %p %l\\n'",
                paths.tool(Tool::Find),
                q(&nerdctl_prefix(paths, nonce))
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 16384,
    }
}

pub fn nerdctl_modes(paths: &Paths, nonce: &str) -> Step {
    let prefix = nerdctl_prefix(paths, nonce);
    let mut executables: Vec<String> = ["", "/bin", "/libexec", "/libexec/cni"]
        .iter()
        .map(|d| q(&format!("{prefix}{d}")))
        .collect();
    executables.extend(
        NERDCTL_MEMBERS
            .iter()
            .filter(|m| !DOCUMENTS.contains(m))
            .map(|m| q(&format!("{prefix}/{m}"))),
    );
    let documents: Vec<String> = DOCUMENTS
        .iter()
        .map(|m| q(&format!("{prefix}/{m}")))
        .collect();
    Step {
        name: "nerdctl-modes",
        commands: vec![
            checked(
                format!("{} -R root:root -- {}", paths.tool(Tool::Chown), q(&prefix)),
                10,
                Mark::None,
            ),
            checked(
                format!(
                    "{} 0755 -- {}",
                    paths.tool(Tool::Chmod),
                    executables.join(" ")
                ),
                11,
                Mark::None,
            ),
            checked(
                format!(
                    "{} 0644 -- {}",
                    paths.tool(Tool::Chmod),
                    documents.join(" ")
                ),
                12,
                Mark::None,
            ),
        ],
        stdout_bound: 1024,
    }
}

pub fn nerdctl_configs(paths: &Paths, nonce: &str, sha256: &str) -> Step {
    let prefix = nerdctl_prefix(paths, nonce);
    let file = |name: &str| q(&format!("{prefix}/{name}"));
    let files = format!(
        "{} {} {}",
        file("buildkitd.toml"),
        file("nerdctl.toml"),
        file("archive.sha256")
    );
    Step {
        name: "nerdctl-configs",
        commands: vec![
            Command::plain("set -C"),
            checked(
                format!(
                    "{} </dev/null > {}",
                    paths.tool(Tool::Cat),
                    file("buildkitd.toml")
                ),
                10,
                Mark::Create,
            ),
            checked(
                format!(
                    "{} </dev/null > {}",
                    paths.tool(Tool::Cat),
                    file("nerdctl.toml")
                ),
                11,
                Mark::Create,
            ),
            checked(
                format!("printf '%s\\n' {} > {}", q(sha256), file("archive.sha256")),
                12,
                Mark::Create,
            ),
            checked(
                format!("{} 0644 -- {files}", paths.tool(Tool::Chmod)),
                13,
                Mark::None,
            ),
            checked(
                format!("{} root:root -- {files}", paths.tool(Tool::Chown)),
                14,
                Mark::None,
            ),
            checked(paths.tool(Tool::Sync), 15, Mark::None),
        ],
        stdout_bound: 1024,
    }
}

pub fn nerdctl_swap(paths: &Paths, nonce: &str, old: Option<&str>) -> Step {
    let mv = paths.tool(Tool::Mv);
    let installed = q(&paths.at(NERDCTL));
    let mut commands = Vec::new();
    let mut code = 10u8;
    if let Some(old) = old {
        commands.push(checked(
            format!("{mv} -T -- {installed} {}", q(&nerdctl_prefix(paths, old))),
            code,
            Mark::Rename,
        ));
        code += 1;
    }
    commands.push(checked(
        format!(
            "{mv} -T -- {} {installed}",
            q(&nerdctl_prefix(paths, nonce))
        ),
        code,
        Mark::Rename,
    ));
    commands.push(checked(
        format!("{} -- {}", paths.tool(Tool::Sync), q(&paths.at(LIBEXEC))),
        code + 1,
        Mark::DirSync,
    ));
    Step {
        name: "nerdctl-swap",
        commands,
        stdout_bound: 1024,
    }
}

pub fn buildkit_link(paths: &Paths, wants_dir: &str) -> Step {
    Step {
        name: "buildkit-link",
        commands: vec![checked(
            format!(
                "{} -s -- {} {}",
                paths.tool(Tool::Ln),
                q(&paths.at(BUILDKIT_PATH)),
                q(&paths.at(&format!("{wants_dir}/{}", inspect::BUILDKIT)))
            ),
            10,
            Mark::Enable,
        )],
        stdout_bound: 1024,
    }
}

pub fn daemon_reload(paths: &Paths) -> Step {
    Step {
        name: "daemon-reload",
        commands: vec![checked(
            format!("{} daemon-reload", paths.tool(Tool::Systemctl)),
            10,
            Mark::None,
        )],
        stdout_bound: 1024,
    }
}

pub fn buildkit_active(paths: &Paths) -> Step {
    Step {
        name: "buildkit-active",
        commands: vec![checked(
            format!(
                "{} is-active -- 'broil-k3s.service' 'broil-k3s-agent.service'",
                paths.tool(Tool::Systemctl)
            ),
            10,
            Mark::None,
        )],
        stdout_bound: 1024,
    }
}

pub fn buildkit_restart(paths: &Paths) -> Step {
    Step {
        name: "buildkit-restart",
        commands: vec![checked(
            format!(
                "{} restart -- 'broil-buildkit.service'",
                paths.tool(Tool::Systemctl)
            ),
            10,
            Mark::Start,
        )],
        stdout_bound: 1024,
    }
}

pub mod codes {
    use crate::k3s::host::status::{FailureClass, HostFailure};

    fn asset() -> Option<HostFailure> {
        Some(HostFailure::failed(FailureClass::Integrity, Some("asset")))
    }

    fn readiness(detail: &str) -> Option<HostFailure> {
        Some(HostFailure::failed(FailureClass::Readiness, Some(detail)))
    }

    fn integrity() -> Option<HostFailure> {
        Some(HostFailure::failed(FailureClass::Integrity, None))
    }

    pub fn modprobe(_code: u8) -> Option<HostFailure> {
        readiness("modules")
    }

    pub fn sysctl_load(_code: u8) -> Option<HostFailure> {
        readiness("sysctl")
    }

    pub fn swap_units(_code: u8) -> Option<HostFailure> {
        None
    }

    pub fn swap_off(_code: u8) -> Option<HostFailure> {
        readiness("swap")
    }

    pub fn ntp_read(_code: u8) -> Option<HostFailure> {
        readiness("ntp")
    }

    pub fn ntp_enable(_code: u8) -> Option<HostFailure> {
        readiness("ntp")
    }

    pub fn curl_first_hop(code: u8) -> Option<HostFailure> {
        match code {
            20 => None,
            _ => asset(),
        }
    }

    pub fn curl_hop(code: u8) -> Option<HostFailure> {
        match code {
            20 => None,
            _ => asset(),
        }
    }

    pub fn cache_publish(_code: u8) -> Option<HostFailure> {
        asset()
    }

    pub fn executable_copy(_code: u8) -> Option<HostFailure> {
        asset()
    }

    pub fn executable_publish(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn profile_private(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn nerdctl_extract(_code: u8) -> Option<HostFailure> {
        asset()
    }

    pub fn nerdctl_list(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn nerdctl_modes(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn nerdctl_configs(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn nerdctl_swap(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn buildkit_link(_code: u8) -> Option<HostFailure> {
        integrity()
    }

    pub fn daemon_reload(_code: u8) -> Option<HostFailure> {
        readiness("buildkit")
    }

    pub fn buildkit_active(_code: u8) -> Option<HostFailure> {
        None
    }

    pub fn buildkit_restart(_code: u8) -> Option<HostFailure> {
        readiness("buildkit")
    }
}


pub(crate) fn storage() -> HostFailure {
    HostFailure::failed(FailureClass::Integrity, Some("storage"))
}

pub(crate) struct Run<'a, 'h, H: Host> {
    pub conn: Conn<'h, H>,
    pub input: &'a ProvisionInput,
    pub paths: Paths,
    pub deadline: Instant,
    pub step_limit: bool,
    pub rows: Vec<AssetRow>,
}

impl<H: Host> Run<'_, '_, H> {
    pub(crate) async fn step(
        &mut self,
        step: &Step,
        payload: &[u8],
        map: crate::k3s::host::status::CodeMap,
    ) -> Result<crate::k3s::host::StepReply, HostFailure> {
        self.conn.run_by(step, payload, map, self.deadline).await
    }

    pub(crate) async fn observe(
        &mut self,
        absolute: &[&str],
    ) -> Result<Vec<Option<Stat>>, HostFailure> {
        observe(&mut self.conn, absolute).await
    }

    pub(crate) fn asset(&self, id: &str) -> Result<Asset, HostFailure> {
        self.input
            .assets
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(integrity)
    }

    pub(crate) fn entry(&self, asset: &Asset) -> String {
        format!("{CACHE}/{}/{}", self.input.version, asset.filename)
    }

    pub(crate) fn row(&mut self, id: &str) -> Option<&mut AssetRow> {
        self.rows.iter_mut().find(|r| r.id == id)
    }

    pub(crate) fn fail_row(&mut self, id: &str, reason: String, source: Option<AssetSource>) {
        if let Some(row) = self.row(id) {
            row.outcome = EffectOutcome::Failed;
            row.reason = Some(reason);
            if source.is_some() {
                row.source = source;
            }
        }
    }

    pub(crate) fn again(&self) -> String {
        format!(
            ", so delete it and run k3s provision {} again",
            self.input.target
        )
    }

    pub(crate) fn rule_break(&self, asset: &Asset) -> String {
        format!(
            "{}: the entry must be a regular file owned by root with one link, mode 0644 or 0600 and {} bytes{}",
            self.entry(asset),
            asset.size,
            self.again()
        )
    }

    pub(crate) fn other_bytes(&self, asset: &Asset, digest: &str) -> String {
        format!(
            "{}: the entry has SHA-256 {digest}, and the pin is {}{}",
            self.entry(asset),
            asset.sha256,
            self.again()
        )
    }

    pub(crate) fn timeout_reason(&self, asset: &Asset, got: u64) -> String {
        let (name, value) = if self.step_limit {
            ("step_timeout", self.input.step_timeout_text.as_str())
        } else {
            (
                "operation_timeout",
                self.input.operation_timeout_text.as_str(),
            )
        };
        format!(
            "{}: the cache effect reached {name} ({value}) after {got} of {} bytes, so raise {name} or fill the cache offline",
            asset.origin, asset.size
        )
    }

    pub(crate) async fn clean(&mut self, dir: &str, libexec: bool) -> Result<(), HostFailure> {
        let pattern = if libexec { ".broil-*" } else { ".broil-tmp-*" };
        let names = kit::names(&mut self.conn, dir, pattern).await?;
        if libexec
            && names
                .iter()
                .any(|n| n.starts_with(kit::TEMPORARY) && !kit::nonce_name(n, kit::TEMPORARY))
        {
            return Err(integrity());
        }
        let doomed: Vec<String> = names
            .into_iter()
            .filter(|n| !libexec || inspect::libexec_temporary(n))
            .map(|n| format!("{dir}/{n}"))
            .collect();
        if doomed.is_empty() {
            return Ok(());
        }
        let names: Vec<&str> = doomed.iter().map(String::as_str).collect();
        let stats = self.observe(&names).await?;
        for (path, stat) in doomed.iter().zip(stats) {
            let step = match stat {
                None => continue,
                Some(s) if s.kind == FileType::Directory => {
                    primitive::remove_tree(&self.paths, path)
                }
                Some(_) => primitive::remove_file(&self.paths, path),
            };
            self.step(&step, &[], any_code).await?;
        }
        Ok(())
    }
}

pub async fn provision_host<H: Host>(host: &mut H, input: &ProvisionInput) -> ProvisionResult {
    let mut attempts = 0;
    let mut done: Vec<Effect> = Vec::new();
    loop {
        let mut result = provision_once(host, input).await;
        for row in &mut result.effects {
            if row.outcome == EffectOutcome::Unchanged && done.contains(&row.effect) {
                row.outcome = EffectOutcome::Done;
            }
        }
        match result.failure.clone() {
            Some(failure) if failure.is_restart() => {
                attempts += 1;
                if attempts > crate::k3s::host::status::RESTARTS {
                    return ProvisionResult {
                        failure: Some(HostFailure::bound()),
                        ..result
                    };
                }
                done.extend(
                    result
                        .effects
                        .iter()
                        .filter(|row| row.outcome == EffectOutcome::Done)
                        .map(|row| row.effect),
                );
            }
            _ => return result,
        }
    }
}

async fn provision_once<H: Host>(host: &mut H, input: &ProvisionInput) -> ProvisionResult {
    let mut effects: Vec<EffectRow> = Effect::ALL
        .iter()
        .map(|e| EffectRow {
            effect: *e,
            outcome: EffectOutcome::NotRun,
        })
        .collect();
    let rows: Vec<AssetRow> = input
        .assets
        .iter()
        .map(|a| AssetRow {
            id: a.id.clone(),
            origin: a.origin.clone(),
            path: format!("{CACHE}/{}/{}", input.version, a.filename),
            outcome: EffectOutcome::NotRun,
            source: None,
            reason: None,
        })
        .collect();
    let conn = match Conn::open(host, Privilege::Privileged).await {
        Ok(conn) => conn,
        Err(failure) => {
            return ProvisionResult {
                effects,
                assets: rows,
                failure: Some(failure),
            };
        }
    };
    let paths = conn.paths();
    let mut run = Run {
        conn,
        input,
        paths,
        deadline: input.operation_deadline,
        step_limit: false,
        rows,
    };
    let mut failure = match run.conn.lock(LockName::Host, LockMode::Exclusive).await {
        Ok(LockStatus::Taken | LockStatus::NoFile) => None,
        Ok(LockStatus::Held) => Some(HostFailure::busy_writer()),
        Err(failure) => Some(failure),
    };
    for row in &mut effects {
        if failure.is_some() {
            break;
        }
        let started = Instant::now();
        if started >= input.operation_deadline {
            failure = Some(HostFailure::interrupted(FailureClass::Timeout));
            break;
        }
        let by_step = started + input.step_timeout;
        run.step_limit = by_step <= input.operation_deadline;
        run.deadline = by_step.min(input.operation_deadline);
        let result = match row.effect {
            Effect::Modules => files::modules(&mut run).await,
            Effect::Sysctl => files::sysctl(&mut run).await,
            Effect::Swap => files::swap(&mut run).await,
            Effect::Ntp => files::ntp(&mut run).await,
            Effect::Cache => cache::cache(&mut run).await,
            Effect::Executable => files::executable(&mut run).await,
            Effect::Profile => files::profile(&mut run).await,
            Effect::Nerdctl => files::nerdctl(&mut run).await,
            Effect::Buildkit => files::buildkit(&mut run).await,
        };
        match result {
            Ok(outcome) => row.outcome = outcome,
            Err(cut) => {
                row.outcome = if cut.outcome == Outcome::Interrupted {
                    EffectOutcome::Interrupted
                } else {
                    EffectOutcome::Failed
                };
                failure = Some(cut);
            }
        }
    }
    let Run { conn, rows, .. } = run;
    let failure = conn.finish(failure.map_or(Ok(()), Err)).await.err();
    ProvisionResult {
        effects,
        assets: rows,
        failure,
    }
}

pub(crate) async fn checked_entry<H: Host>(
    run: &mut Run<'_, '_, H>,
    asset: &Asset,
) -> Result<Stat, HostFailure> {
    let cache = inspect::cache_paths(&run.input.version, std::slice::from_ref(asset));
    let names: Vec<&str> = cache.iter().map(String::as_str).collect();
    let stats = run.observe(&names).await?;
    let entry = stats[6].clone();
    let fine = inspect::cache_violation(&run.input.version, &stats)
        .is_none_or(|v| v == inspect::CACHE_LOCK)
        && stats[2..5].iter().all(Option::is_some);
    match entry {
        Some(entry) if fine && entry_ok(&entry, asset.size) => Ok(entry),
        _ => {
            let reason = run.rule_break(asset);
            run.fail_row(&asset.id, reason, None);
            Err(kit::failed(FailureClass::Integrity, "asset"))
        }
    }
}

pub(crate) async fn publish_file<H: Host>(
    run: &mut Run<'_, '_, H>,
    dir: &str,
    name: &str,
    mode: u32,
    bytes: &[u8],
) -> Result<(), HostFailure> {
    let path = format!("{dir}/{name}");
    let stats = run.observe(&[dir, path.as_str()]).await?;
    if !stats[0].as_ref().is_some_and(kit::private_dir) {
        return Err(storage());
    }
    if stats[1]
        .as_ref()
        .is_some_and(|s| s.kind != FileType::Regular)
    {
        return Err(storage());
    }
    run.clean(dir, false).await?;
    let nonce = kit::nonce();
    let step = primitive::write_atomic(&run.paths, dir, name, mode, &nonce);
    run.step(&step, bytes, any_code).await?;
    let after = run.observe(&[path.as_str()]).await?;
    let fine = after[0]
        .as_ref()
        .is_some_and(|s| root_file(s, mode) && s.size == bytes.len() as u64);
    if !fine {
        return Err(integrity());
    }
    if kit::hash(&mut run.conn, &path).await? != inspect::sha256_hex(bytes) {
        return Err(integrity());
    }
    Ok(())
}

pub(crate) async fn holds<H: Host>(
    run: &mut Run<'_, '_, H>,
    path: &str,
    stat: Option<&Stat>,
    bytes: &[u8],
) -> Result<bool, HostFailure> {
    match stat {
        Some(s) if s.kind == FileType::Regular && s.size == bytes.len() as u64 => {
            Ok(kit::read(&mut run.conn, path, bytes.len().max(1)).await?[..] == *bytes)
        }
        _ => Ok(false),
    }
}
