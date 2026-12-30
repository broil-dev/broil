// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    BUILDKIT_UNIT, DOCUMENTS, FORWARD, MODULES_CONF, MODULES_DIR, MODULES_FILE, NERDCTL_MEMBERS,
    Run, SWAPS, SYSCTL_CONF, SYSCTL_DIR, SYSCTL_FILE, buildkit_active, buildkit_link,
    buildkit_restart, checked_entry, codes, daemon_reload, executable_copy, executable_publish,
    holds, modprobe, nerdctl_configs, nerdctl_extract, nerdctl_list, nerdctl_modes, nerdctl_swap,
    ntp_enable, ntp_read, profile_private, publish_file, storage, swap_off, swap_units,
    sysctl_load,
};
use crate::k3s::host::{
    Host, primitive,
    primitive::{FileType, Stat},
    procedures::{
        Asset, EffectOutcome,
        assets::kit::{self, any_code, integrity, private_dir, root_file},
        inspect::{
            self, BROIL, BUILDKIT_PATH, K3S, LIBEXEC, NERDCTL, PROFILE, ROOT, UNITS, WANTS,
            WANTS_DIRS,
        },
    },
    status::{FailureClass, HostFailure, Outcome},
};

use EffectOutcome::{Done, Unchanged};

pub(super) async fn modules<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let stats = run
        .observe(&[
            MODULES_FILE,
            "/sys/module/overlay",
            "/sys/module/br_netfilter",
        ])
        .await?;
    let written = holds(run, MODULES_FILE, stats[0].as_ref(), MODULES_CONF).await?
        && stats[0].as_ref().is_some_and(|s| root_file(s, 0o644));
    if written && stats[1].is_some() && stats[2].is_some() {
        return Ok(Unchanged);
    }
    if !written {
        publish_file(run, MODULES_DIR, "broil-k3s.conf", 0o644, MODULES_CONF).await?;
    }
    let step = modprobe(&run.paths);
    run.step(&step, &[], codes::modprobe).await?;
    Ok(Done)
}

pub(super) async fn sysctl<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let stats = run.observe(&[SYSCTL_FILE]).await?;
    let written = holds(run, SYSCTL_FILE, stats[0].as_ref(), SYSCTL_CONF).await?
        && stats[0].as_ref().is_some_and(|s| root_file(s, 0o644));
    let forward = kit::read(&mut run.conn, FORWARD, 64).await?;
    if written && forward[..] == *b"1\n" {
        return Ok(Unchanged);
    }
    if !written {
        publish_file(run, SYSCTL_DIR, "90-broil-k3s.conf", 0o644, SYSCTL_CONF).await?;
    }
    let step = sysctl_load(&run.paths);
    run.step(&step, &[], codes::sysctl_load).await?;
    Ok(Done)
}

fn swap_field(field: &str) -> Option<String> {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let digits = bytes.get(i + 1..i + 4)?;
            if !digits.iter().all(|b| (b'0'..=b'7').contains(b)) {
                return None;
            }
            let value = u32::from(digits[0] - b'0') * 64
                + u32::from(digits[1] - b'0') * 8
                + u32::from(digits[2] - b'0');
            out.push(u8::try_from(value).ok()?);
            i += 4;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

fn swap_devices(text: &[u8]) -> Result<Vec<String>, HostFailure> {
    let text = std::str::from_utf8(text).map_err(|_| integrity())?;
    let mut lines = text.lines();
    let header = lines.next().unwrap_or("");
    if !header.is_empty() && !header.starts_with("Filename") {
        return Err(integrity());
    }
    lines
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let field = l.split_whitespace().next().ok_or_else(integrity)?;
            swap_field(field).ok_or_else(integrity)
        })
        .collect()
}

fn unmasked_units(text: &[u8]) -> Result<Vec<String>, HostFailure> {
    let text = std::str::from_utf8(text).map_err(|_| integrity())?;
    let mut out = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let mut fields = line.split_whitespace();
        let unit = fields.next().ok_or_else(integrity)?;
        let state = fields.next().ok_or_else(integrity)?;
        if !unit.ends_with(".swap") {
            return Err(integrity());
        }
        if state != "masked" && state != "masked-runtime" {
            out.push(unit.to_owned());
        }
    }
    Ok(out)
}

pub(super) async fn swap<H: Host>(run: &mut Run<'_, '_, H>) -> Result<EffectOutcome, HostFailure> {
    let swaps = kit::read(&mut run.conn, SWAPS, 32768).await?;
    let devices = swap_devices(&swaps)?;
    let step = swap_units(&run.paths);
    let reply = run.step(&step, &[], codes::swap_units).await?;
    let units = unmasked_units(&reply.stdout)?;
    if devices.is_empty() && units.is_empty() {
        return Ok(Unchanged);
    }
    let step = swap_off(&run.paths, &devices, &units).map_err(|_| integrity())?;
    run.step(&step, &[], codes::swap_off).await?;
    Ok(Done)
}

pub(super) async fn ntp<H: Host>(run: &mut Run<'_, '_, H>) -> Result<EffectOutcome, HostFailure> {
    let step = ntp_read(&run.paths);
    let reply = run.step(&step, &[], codes::ntp_read).await?;
    let text = std::str::from_utf8(&reply.stdout).map_err(|_| integrity())?;
    if text.lines().any(|l| l.trim() == "yes") {
        return Ok(Unchanged);
    }
    let step = ntp_enable(&run.paths);
    run.step(&step, &[], codes::ntp_enable).await?;
    Ok(Done)
}

fn identity(stat: &Stat) -> (u64, u64, u64) {
    (stat.device, stat.inode, stat.size)
}

impl<H: Host> Run<'_, '_, H> {
    fn asset_failure(&mut self, asset: &Asset, reason: String) -> HostFailure {
        self.fail_row(&asset.id, reason, None);
        kit::failed(FailureClass::Integrity, "asset")
    }

    fn note_interruption(&mut self, asset: &Asset, failure: &HostFailure) {
        if failure.outcome == Outcome::Interrupted {
            if let Some(row) = self.row(&asset.id) {
                row.outcome = EffectOutcome::Interrupted;
            }
        }
    }

    async fn unchanged_entry(&mut self, asset: &Asset, before: &Stat) -> Result<bool, HostFailure> {
        let entry = self.entry(asset);
        let after = kit::observe_one(&mut self.conn, &entry).await?;
        Ok(after
            .is_some_and(|a| identity(&a) == identity(before) && inspect::entry_ok(&a, asset.size)))
    }

    async fn discard(&mut self, path: &str, tree: bool) -> Result<(), HostFailure> {
        let step = if tree {
            primitive::remove_tree(&self.paths, path)
        } else {
            primitive::remove_file(&self.paths, path)
        };
        self.conn.run(&step, &[], any_code).await.map(|_| ())
    }
}

pub(super) async fn executable<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let asset = run.asset("k3s")?;
    let installed = kit::observe_one(&mut run.conn, K3S).await?;
    let fact = inspect::executable_fact(&mut run.conn, installed.as_ref(), &asset).await?;
    if fact.state == inspect::FileState::Matching {
        return Ok(Unchanged);
    }
    if installed
        .as_ref()
        .is_some_and(|s| s.kind != FileType::Regular)
    {
        return Err(storage());
    }
    let result = copy_executable(run, &asset).await;
    if let Err(failure) = &result {
        run.note_interruption(&asset, failure);
    }
    result
}

async fn libexec_dir<H: Host>(run: &mut Run<'_, '_, H>) -> Result<(), HostFailure> {
    match kit::observe_one(&mut run.conn, LIBEXEC).await? {
        None => {
            let step = primitive::make_dir(&run.paths, LIBEXEC, 0o755);
            run.step(&step, &[], any_code).await?;
        }
        Some(dir) if private_dir(&dir) => {}
        Some(_) => return Err(storage()),
    }
    Ok(())
}

async fn copy_executable<H: Host>(
    run: &mut Run<'_, '_, H>,
    asset: &Asset,
) -> Result<EffectOutcome, HostFailure> {
    libexec_dir(run).await?;
    run.clean(LIBEXEC, true).await?;
    let before = checked_entry(run, asset).await?;
    let nonce = kit::nonce();
    let tmp = format!("{LIBEXEC}/.broil-tmp-{nonce}");
    let entry = run.entry(asset);
    let step = executable_copy(&run.paths, &entry, &nonce);
    if let Err(failure) = run.step(&step, &[], codes::executable_copy).await {
        if failure.outcome == Outcome::Failed {
            run.discard(&tmp, false).await?;
            let reason = run.rule_break(asset);
            return Err(run.asset_failure(asset, reason));
        }
        return Err(failure);
    }
    if !run.unchanged_entry(asset, &before).await? {
        run.discard(&tmp, false).await?;
        let reason = run.rule_break(asset);
        return Err(run.asset_failure(asset, reason));
    }
    let copy = kit::observe_one(&mut run.conn, &tmp).await?;
    let digest = kit::hash(&mut run.conn, &tmp).await?;
    if !copy.is_some_and(|c| c.kind == FileType::Regular && c.size == asset.size)
        || digest != asset.sha256
    {
        run.discard(&tmp, false).await?;
        let reason = run.other_bytes(asset, &digest);
        return Err(run.asset_failure(asset, reason));
    }
    let step = executable_publish(&run.paths, &nonce);
    run.step(&step, &[], codes::executable_publish).await?;
    let published = kit::observe_one(&mut run.conn, K3S).await?;
    if !published.is_some_and(|p| root_file(&p, 0o755) && p.size == asset.size) {
        return Err(integrity());
    }
    Ok(Done)
}

pub(super) async fn profile<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let stats = run.observe(&[BROIL, ROOT, PROFILE]).await?;
    let broil = stats[0].clone();
    let fact = inspect::profile_fact(
        &mut run.conn,
        stats[1].as_ref(),
        stats[2].as_ref(),
        &run.input.profile,
    )
    .await?;
    let broil_private = broil
        .as_ref()
        .is_some_and(|b| b.kind == FileType::Directory && b.uid == 0 && b.mode & 0o7777 == 0o700);
    if fact.state == inspect::FileState::Matching && broil_private {
        return Ok(Unchanged);
    }
    match &broil {
        None => {
            let step = primitive::make_dir(&run.paths, BROIL, 0o700);
            run.step(&step, &[], any_code).await?;
        }
        Some(b) if b.kind == FileType::Directory && b.uid == 0 => {
            if b.mode & 0o7777 != 0o700 {
                let step = profile_private(&run.paths);
                run.step(&step, &[], codes::profile_private).await?;
            }
        }
        Some(_) => return Err(storage()),
    }
    match &stats[1] {
        None => {
            let step = primitive::make_dir(&run.paths, ROOT, 0o700);
            run.step(&step, &[], any_code).await?;
        }
        Some(root) if private_dir(root) => {}
        Some(_) => return Err(storage()),
    }
    if fact.state != inspect::FileState::Matching {
        let profile = run.input.profile.clone();
        publish_file(run, ROOT, "action-profile.json", 0o600, &profile).await?;
    }
    Ok(Done)
}

fn libexec_temporary(nonce: &str) -> String {
    format!("{LIBEXEC}/.broil-tmp-{nonce}")
}

fn tree_matches(prefix: &str, listing: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(listing) else {
        return false;
    };
    let mut want: Vec<(String, char)> = ["", "/bin", "/libexec", "/libexec/cni"]
        .iter()
        .map(|d| (format!("{prefix}{d}"), 'd'))
        .collect();
    want.extend(
        NERDCTL_MEMBERS
            .iter()
            .map(|m| (format!("{prefix}/{m}"), 'f')),
    );
    want.sort();
    let mut got = Vec::new();
    for line in text.lines() {
        let mut fields = line.splitn(4, ' ');
        let (Some(kind), Some(_mode), Some(path)) = (fields.next(), fields.next(), fields.next())
        else {
            return false;
        };
        let mut kinds = kind.chars();
        let (Some(kind), None) = (kinds.next(), kinds.next()) else {
            return false;
        };
        got.push((path.to_owned(), kind));
    }
    got.sort();
    got == want
}

pub(super) async fn nerdctl<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let asset = run.asset("nerdctl")?;
    let installed = kit::observe_one(&mut run.conn, NERDCTL).await?;
    let fact = inspect::nerdctl_fact(&mut run.conn, installed.as_ref(), &asset.sha256).await?;
    if fact == inspect::FileState::Matching {
        return Ok(Unchanged);
    }
    if installed
        .as_ref()
        .is_some_and(|s| s.kind != FileType::Directory)
    {
        return Err(storage());
    }
    let result = extract_nerdctl(run, &asset, installed.is_some()).await;
    if let Err(failure) = &result {
        run.note_interruption(&asset, failure);
    }
    result
}

async fn extract_nerdctl<H: Host>(
    run: &mut Run<'_, '_, H>,
    asset: &Asset,
    replace: bool,
) -> Result<EffectOutcome, HostFailure> {
    libexec_dir(run).await?;
    run.clean(LIBEXEC, true).await?;
    let before = checked_entry(run, asset).await?;
    let entry = run.entry(asset);
    let digest = kit::hash(&mut run.conn, &entry).await?;
    if digest != asset.sha256 {
        let reason = run.other_bytes(asset, &digest);
        return Err(run.asset_failure(asset, reason));
    }
    let nonce = kit::nonce();
    let prefix = libexec_temporary(&nonce);
    let step = primitive::make_dir(&run.paths, &prefix, 0o700);
    run.step(&step, &[], any_code).await?;
    let step = nerdctl_extract(&run.paths, &entry, &nonce);
    if let Err(failure) = run.step(&step, &[], codes::nerdctl_extract).await {
        if failure.outcome == Outcome::Failed {
            run.discard(&prefix, true).await?;
            let reason = run.rule_break(asset);
            run.fail_row(&asset.id, reason, None);
        }
        return Err(failure);
    }
    let printed = run.paths.at(&prefix);
    let step = nerdctl_list(&run.paths, &nonce);
    let listing = run.step(&step, &[], codes::nerdctl_list).await?;
    let fine =
        run.unchanged_entry(asset, &before).await? && tree_matches(&printed, &listing.stdout);
    if !fine {
        run.discard(&prefix, true).await?;
        let reason = run.rule_break(asset);
        return Err(run.asset_failure(asset, reason));
    }
    let step = nerdctl_modes(&run.paths, &nonce);
    run.step(&step, &[], codes::nerdctl_modes).await?;
    let step = nerdctl_configs(&run.paths, &nonce, &asset.sha256);
    run.step(&step, &[], codes::nerdctl_configs).await?;
    let old = replace.then(kit::nonce);
    let step = nerdctl_swap(&run.paths, &nonce, old.as_deref());
    run.step(&step, &[], codes::nerdctl_swap).await?;
    if let Some(old) = old {
        let step = primitive::remove_tree(&run.paths, &libexec_temporary(&old));
        run.step(&step, &[], any_code).await?;
    }
    let installed = kit::observe_one(&mut run.conn, NERDCTL).await?;
    if inspect::nerdctl_fact(&mut run.conn, installed.as_ref(), &asset.sha256).await?
        != inspect::FileState::Matching
    {
        return Err(integrity());
    }
    let documents: Vec<String> = DOCUMENTS.iter().map(|d| format!("{NERDCTL}/{d}")).collect();
    let names: Vec<&str> = documents.iter().map(String::as_str).collect();
    let stats = run.observe(&names).await?;
    if !stats
        .iter()
        .all(|s| s.as_ref().is_some_and(|s| root_file(s, 0o644)))
    {
        return Err(integrity());
    }
    Ok(Done)
}

pub(super) async fn buildkit<H: Host>(
    run: &mut Run<'_, '_, H>,
) -> Result<EffectOutcome, HostFailure> {
    let stats = run
        .observe(&[
            BUILDKIT_PATH,
            WANTS_DIRS[0],
            WANTS_DIRS[1],
            WANTS[0],
            WANTS[1],
        ])
        .await?;
    let fact = inspect::buildkit_fact(
        &mut run.conn,
        stats[0].as_ref(),
        [stats[3].as_ref(), stats[4].as_ref()],
    )
    .await?;
    if fact == inspect::FileState::Matching {
        return Ok(Unchanged);
    }
    let unit_written = match &stats[0] {
        None => false,
        Some(s) if s.kind == FileType::Regular => {
            root_file(s, 0o644)
                && holds(run, BUILDKIT_PATH, Some(s), BUILDKIT_UNIT.as_bytes()).await?
        }
        Some(_) => return Err(storage()),
    };
    if stats[3..5]
        .iter()
        .flatten()
        .any(|l| l.kind != FileType::Symlink)
        || stats[1..3].iter().flatten().any(|d| !private_dir(d))
    {
        return Err(storage());
    }
    if !unit_written {
        publish_file(
            run,
            UNITS,
            inspect::BUILDKIT,
            0o644,
            BUILDKIT_UNIT.as_bytes(),
        )
        .await?;
    }
    let target = run.paths.at(BUILDKIT_PATH);
    for i in 0..2 {
        if stats[1 + i].is_none() {
            let step = primitive::make_dir(&run.paths, WANTS_DIRS[i], 0o755);
            run.step(&step, &[], any_code).await?;
        }
        if stats[3 + i].is_some() {
            if inspect::link_target(&mut run.conn, WANTS[i]).await? == target {
                continue;
            }
            let step = primitive::remove_file(&run.paths, WANTS[i]);
            run.step(&step, &[], any_code).await?;
        }
        let step = buildkit_link(&run.paths, WANTS_DIRS[i]);
        run.step(&step, &[], codes::buildkit_link).await?;
    }
    let step = daemon_reload(&run.paths);
    run.step(&step, &[], codes::daemon_reload).await?;
    let step = buildkit_active(&run.paths);
    let reply = run.step(&step, &[], codes::buildkit_active).await?;
    let text = std::str::from_utf8(&reply.stdout).map_err(|_| integrity())?;
    if text.lines().any(|l| l.trim() == "active") {
        let step = buildkit_restart(&run.paths);
        run.step(&step, &[], codes::buildkit_restart).await?;
    }
    let after = run.observe(&[BUILDKIT_PATH, WANTS[0], WANTS[1]]).await?;
    if inspect::buildkit_fact(
        &mut run.conn,
        after[0].as_ref(),
        [after[1].as_ref(), after[2].as_ref()],
    )
    .await?
        != inspect::FileState::Matching
    {
        return Err(integrity());
    }
    Ok(Done)
}
