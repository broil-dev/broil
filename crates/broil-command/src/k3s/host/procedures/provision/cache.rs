// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{AssetSource, Run, cache_publish, codes, curl_first_hop, curl_hop};
use crate::k3s::host::{
    Host, curl, primitive,
    primitive::{FileType, Stat},
    procedures::{
        Asset, EffectOutcome,
        assets::kit::{self, any_code, integrity, private_dir},
        inspect::{self, CACHE, CACHE_LOCK, CACHE_ROOT, entry_ok, lock_ok},
    },
    status::{FailureClass, HostFailure, LockStatus, Outcome},
};
use std::time::Duration;
use tokio::time::Instant;

const HOP_GRACE: Duration = Duration::from_secs(15);

impl<H: Host> Run<'_, '_, H> {
    fn version_dir(&self) -> String {
        format!("{CACHE}/{}", self.input.version)
    }

    fn set_row(&mut self, id: &str, outcome: EffectOutcome, source: AssetSource) {
        if let Some(row) = self.row(id) {
            row.outcome = outcome;
            row.source = Some(source);
        }
    }

    fn directory_reason(&self, path: &str) -> String {
        if path == CACHE_LOCK {
            format!(
                "{CACHE_LOCK}: the lock file must be a regular file owned by root with one link and mode 0600, so delete it and run k3s provision {} again",
                self.input.target
            )
        } else {
            format!(
                "{path}: must be a directory owned by root that group and other cannot write, so make it a root-owned directory with mode 0755, then run k3s provision {} again",
                self.input.target
            )
        }
    }

    fn first_missing(&self, missing: &[Asset]) -> String {
        missing
            .first()
            .or_else(|| self.input.assets.first())
            .map(|a| a.id.clone())
            .unwrap_or_default()
    }

    fn cache_rule_break(&mut self, path: &str, missing: &[Asset]) -> HostFailure {
        let id = self.first_missing(missing);
        let reason = self.directory_reason(path);
        self.fail_row(&id, reason, None);
        kit::failed(FailureClass::Integrity, "asset")
    }

    async fn check_entry(&mut self, asset: &Asset, stat: &Stat) -> Result<(), HostFailure> {
        if !entry_ok(stat, asset.size) {
            let reason = self.rule_break(asset);
            self.fail_row(&asset.id, reason, Some(AssetSource::Cache));
            return Err(kit::failed(FailureClass::Integrity, "asset"));
        }
        let entry = self.entry(asset);
        let digest = kit::hash(&mut self.conn, &entry).await?;
        if digest != asset.sha256 {
            let reason = self.other_bytes(asset, &digest);
            self.fail_row(&asset.id, reason, Some(AssetSource::Cache));
            return Err(kit::failed(FailureClass::Integrity, "asset"));
        }
        self.set_row(&asset.id, EffectOutcome::Unchanged, AssetSource::Cache);
        Ok(())
    }

    async fn check_entries(&mut self, assets: &[Asset]) -> Result<Vec<Asset>, HostFailure> {
        let entries: Vec<String> = assets.iter().map(|a| self.entry(a)).collect();
        let names: Vec<&str> = entries.iter().map(String::as_str).collect();
        let stats = self.observe(&names).await?;
        let mut missing = Vec::new();
        for (asset, stat) in assets.iter().zip(stats) {
            match stat {
                None => missing.push(asset.clone()),
                Some(stat) => self.check_entry(asset, &stat).await?,
            }
        }
        Ok(missing)
    }

    async fn cache_dir(&mut self, path: &str, missing: &[Asset]) -> Result<(), HostFailure> {
        match kit::observe_one(&mut self.conn, path).await? {
            None => {
                let step = primitive::make_dir(&self.paths, path, 0o755);
                self.step(&step, &[], any_code).await?;
                let made = kit::observe_one(&mut self.conn, path).await?;
                if !made.as_ref().is_some_and(private_dir) {
                    return Err(self.cache_rule_break(path, missing));
                }
                Ok(())
            }
            Some(stat) if private_dir(&stat) => Ok(()),
            Some(_) => Err(self.cache_rule_break(path, missing)),
        }
    }

    fn limit(&self) -> curl::Limit<'_> {
        if self.step_limit {
            curl::Limit::StepTimeout(&self.input.step_timeout_text)
        } else {
            curl::Limit::OperationTimeout(&self.input.operation_timeout_text)
        }
    }

    fn deadline_failure(&mut self, asset: &Asset, got: u64) -> HostFailure {
        let reason = self.timeout_reason(asset, got);
        self.fail_row(&asset.id, reason, Some(AssetSource::Download));
        kit::failed(FailureClass::Timeout, "download")
    }
}

pub(super) async fn cache<H: Host>(run: &mut Run<'_, '_, H>) -> Result<EffectOutcome, HostFailure> {
    let assets = run.input.assets.clone();
    let version_dir = run.version_dir();
    let walk = inspect::cache_paths(&run.input.version, &assets);
    let names: Vec<&str> = walk.iter().map(String::as_str).collect();
    let stats = run.observe(&names).await?;
    if let Some(path) = inspect::cache_violation(&run.input.version, &stats) {
        return Err(run.cache_rule_break(&path, &assets));
    }
    let mut missing = Vec::new();
    for (asset, stat) in assets.iter().zip(&stats[6..]) {
        match stat {
            None => missing.push(asset.clone()),
            Some(stat) => {
                run.check_entry(asset, stat).await?;
            }
        }
    }
    let version_present = stats[4].is_some();
    let partials = if version_present {
        kit::names(&mut run.conn, &version_dir, ".partial-*").await?
    } else {
        Vec::new()
    };
    if missing.is_empty() && partials.is_empty() {
        return Ok(EffectOutcome::Unchanged);
    }

    run.cache_dir(CACHE_ROOT, &missing).await?;
    run.cache_dir(CACHE, &missing).await?;
    if kit::observe_one(&mut run.conn, CACHE_LOCK).await?.is_none() {
        let step = primitive::create_exclusive_empty(&run.paths, CACHE_LOCK, 0o600);
        run.step(&step, &[], kit::absence).await?;
    }
    let lock = kit::observe_one(&mut run.conn, CACHE_LOCK).await?;
    if !lock.as_ref().is_some_and(lock_ok) {
        return Err(run.cache_rule_break(CACHE_LOCK, &missing));
    }
    match run.conn.lock_cache_by(run.deadline).await? {
        None => {
            let first = missing
                .first()
                .cloned()
                .unwrap_or_else(|| assets[0].clone());
            return Err(run.deadline_failure(&first, 0));
        }
        Some(LockStatus::Taken) => {}
        Some(LockStatus::NoFile | LockStatus::Held) => return Err(integrity()),
    }

    run.cache_dir(&version_dir, &missing).await?;
    let mut changed = false;
    let partials = kit::names(&mut run.conn, &version_dir, ".partial-*").await?;
    for name in partials {
        let path = format!("{version_dir}/{name}");
        match kit::observe_one(&mut run.conn, &path).await? {
            None => continue,
            Some(stat) if stat.kind == FileType::Directory => return Err(integrity()),
            Some(_) => {
                let step = primitive::remove_file(&run.paths, &path);
                run.step(&step, &[], any_code).await?;
                changed = true;
            }
        }
    }
    let missing = run.check_entries(&missing).await?;
    for asset in &missing {
        download(run, asset).await?;
        changed = true;
    }
    Ok(if changed {
        EffectOutcome::Done
    } else {
        EffectOutcome::Unchanged
    })
}

async fn download<H: Host>(run: &mut Run<'_, '_, H>, asset: &Asset) -> Result<(), HostFailure> {
    let version_dir = run.version_dir();
    let nonce = kit::nonce();
    let partial = format!("{version_dir}/.partial-{nonce}");
    if let Some(row) = run.row(&asset.id) {
        row.source = Some(AssetSource::Download);
    }
    let result = fetch(run, asset, &version_dir, &nonce, &partial).await;
    match result {
        Ok(()) => {
            run.set_row(&asset.id, EffectOutcome::Done, AssetSource::Download);
            Ok(())
        }
        Err(failure) if failure.outcome == Outcome::Interrupted => {
            if let Some(row) = run.row(&asset.id) {
                row.outcome = EffectOutcome::Interrupted;
            }
            Err(failure)
        }
        Err(failure) => {
            if let Err(_cleanup) = remove_partial(run, &partial).await {
            }
            Err(failure)
        }
    }
}

async fn remove_partial<H: Host>(
    run: &mut Run<'_, '_, H>,
    partial: &str,
) -> Result<(), HostFailure> {
    if kit::observe_one(&mut run.conn, partial).await?.is_some() {
        let step = primitive::remove_file(&run.paths, partial);
        run.conn.run(&step, &[], any_code).await?;
    }
    Ok(())
}

async fn fetch<H: Host>(
    run: &mut Run<'_, '_, H>,
    asset: &Asset,
    version_dir: &str,
    nonce: &str,
    partial: &str,
) -> Result<(), HostFailure> {
    let mut url = asset.origin.clone();
    let mut redirects = 0;
    let size = loop {
        let started = Instant::now();
        let remaining = run.deadline.saturating_duration_since(started).as_secs();
        if remaining == 0 {
            return Err(run.deadline_failure(asset, 0));
        }
        let step = if redirects == 0 {
            curl_first_hop(&run.paths, version_dir, nonce, remaining, asset.size)
        } else {
            curl_hop(&run.paths, partial, remaining, asset.size)
        };
        let payload = curl::hop_payload(&url).map_err(|_| integrity())?;
        let map = if redirects == 0 {
            codes::curl_first_hop
        } else {
            codes::curl_hop
        };
        let reply = run
            .conn
            .run_by(
                &step,
                &payload,
                map,
                started + Duration::from_secs(remaining) + HOP_GRACE,
            )
            .await?;
        let out = curl::parse_write_out(&reply.stdout).map_err(|_| integrity())?;
        if (reply.status == 0) != (out.exitcode == 0) {
            return Err(integrity());
        }
        let ctx = curl::HopContext {
            origin: &asset.origin,
            url: &url,
            redirects,
            pinned_size: asset.size,
            deadline_reached: started.elapsed() + Duration::from_secs(1)
                >= Duration::from_secs(remaining),
            limit: run.limit(),
        };
        match curl::next(&ctx, &out) {
            curl::Hop::Redirect(location) => {
                url = location;
                redirects += 1;
            }
            curl::Hop::Complete { size } => break size,
            curl::Hop::Failed(failure) => {
                run.fail_row(&asset.id, failure.reason, Some(AssetSource::Download));
                return Err(kit::failed(failure.failure, failure.detail));
            }
        }
    };
    let ends = |run: &mut Run<'_, '_, H>, reason: String| {
        run.fail_row(&asset.id, reason, Some(AssetSource::Download));
        kit::failed(FailureClass::Integrity, "asset")
    };
    let got = kit::observe_one(&mut run.conn, partial).await?;
    let Some(got) = got.filter(|g| g.kind == FileType::Regular && g.uid == 0 && g.links == 1)
    else {
        return Err(integrity());
    };
    if got.size < asset.size || size < asset.size {
        let reason = format!(
            "{}: the download ended after {} of {} bytes",
            asset.origin,
            got.size.min(size),
            asset.size
        );
        return Err(ends(run, reason));
    }
    if got.size > asset.size {
        let reason = format!(
            "{}: the download passed the pinned {} bytes",
            asset.origin, asset.size
        );
        return Err(ends(run, reason));
    }
    let digest = kit::hash(&mut run.conn, partial).await?;
    if digest != asset.sha256 {
        let reason = format!(
            "{}: the download has SHA-256 {digest}, and the pin is {}",
            asset.origin, asset.sha256
        );
        return Err(ends(run, reason));
    }
    let entry = run.entry(asset);
    if let Some(present) = kit::observe_one(&mut run.conn, &entry).await? {
        let step = primitive::remove_file(&run.paths, partial);
        run.step(&step, &[], any_code).await?;
        run.check_entry(asset, &present).await?;
        return Ok(());
    }
    let step = cache_publish(&run.paths, partial, &entry, version_dir);
    run.step(&step, &[], codes::cache_publish).await?;
    let published = kit::observe_one(&mut run.conn, &entry).await?;
    if !published.is_some_and(|p| entry_ok(&p, asset.size) && p.mode & 0o7777 == 0o644) {
        return Err(kit::failed(FailureClass::Integrity, "asset"));
    }
    Ok(())
}
