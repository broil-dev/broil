// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::Asset;
use super::assets::kit::{self, Conn, any_code, integrity, observe, private_dir, root_file};
use super::inspect::{self, CLAIM, ClaimRead, entry_ok};
use crate::k3s::host::{
    Host, LockMode, LockName, Privilege,
    primitive::{self, FileType},
    status::{FailureClass, HostFailure, LockStatus, restarted},
};
use serde_json::Value;

pub const IMAGES_DIR: &str = "/var/lib/rancher/k3s/agent/images";

const DIRS: [(&str, u32); 4] = [
    ("/var/lib/rancher", 0o755),
    ("/var/lib/rancher/k3s", 0o700),
    ("/var/lib/rancher/k3s/agent", 0o700),
    (IMAGES_DIR, 0o700),
];

pub struct ImagesInput {
    pub scope: Value,
    pub owner: String,
    pub version: String,
    pub airgap: Asset,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImagesOutcome {
    Copied,
    Unchanged,
}

fn asset() -> HostFailure {
    HostFailure::failed(FailureClass::Integrity, Some("asset"))
}

pub async fn place_images<H: Host>(
    host: &mut H,
    input: &ImagesInput,
) -> Result<ImagesOutcome, HostFailure> {
    let mut attempts = 0;
    loop {
        let mut conn = Conn::open(host, Privilege::Privileged).await?;
        let outcome = place(&mut conn, input).await;
        if let Some(outcome) = restarted(conn.finish(outcome).await, &mut attempts) {
            return outcome;
        }
    }
}

async fn place<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &ImagesInput,
) -> Result<ImagesOutcome, HostFailure> {
    let claimed = || HostFailure::failed(FailureClass::Ownership, Some("claimed"));
    match conn.lock(LockName::Host, LockMode::Exclusive).await? {
        LockStatus::Taken => {}
        LockStatus::NoFile => return Err(claimed()),
        LockStatus::Held => return Err(HostFailure::busy_writer()),
    }
    let claim = kit::observe_one(conn, CLAIM).await?;
    match inspect::read_claim(conn, claim.as_ref()).await? {
        ClaimRead::Readable(c) if c.scope == input.scope && c.owner == input.owner => {}
        _ => return Err(claimed()),
    }

    let airgap = &input.airgap;
    let file = format!("{IMAGES_DIR}/{}", airgap.filename);
    let mut wanted: Vec<&str> = DIRS.iter().map(|(d, _)| *d).collect();
    wanted.push(&file);
    let stats = observe(conn, &wanted).await?;
    for stat in stats[..4].iter().flatten() {
        if !private_dir(stat) {
            return Err(asset());
        }
    }
    if let Some(present) = &stats[4] {
        if !(root_file(present, 0o600) && present.size == airgap.size) {
            return Err(asset());
        }
        if kit::hash(conn, &file).await? != airgap.sha256 {
            return Err(asset());
        }
        return Ok(ImagesOutcome::Unchanged);
    }

    let paths = conn.paths();
    if stats[3].is_some() {
        for name in kit::names(conn, IMAGES_DIR, ".broil-tmp-*").await? {
            let path = format!("{IMAGES_DIR}/{name}");
            let step = match kit::observe_one(conn, &path).await? {
                None => continue,
                Some(s) if s.kind == FileType::Directory => primitive::remove_tree(&paths, &path),
                Some(_) => primitive::remove_file(&paths, &path),
            };
            conn.run(&step, &[], any_code).await?;
        }
    }
    for ((dir, mode), stat) in DIRS.iter().zip(&stats[..4]) {
        if stat.is_none() {
            let step = primitive::make_dir(&paths, dir, *mode);
            conn.run(&step, &[], any_code).await?;
        }
    }

    let walk = inspect::cache_paths(&input.version, std::slice::from_ref(airgap));
    let names: Vec<&str> = walk.iter().map(String::as_str).collect();
    let cache = observe(conn, &names).await?;
    let directories = cache[..2]
        .iter()
        .all(|s| s.as_ref().is_some_and(|s| s.kind == FileType::Directory))
        && cache[2..5]
            .iter()
            .all(|s| s.as_ref().is_some_and(private_dir));
    let Some(before) = cache[6]
        .clone()
        .filter(|e| directories && entry_ok(e, airgap.size))
    else {
        return Err(asset());
    };
    let entry = walk[6].clone();
    let nonce = kit::nonce();
    let tmp = format!("{IMAGES_DIR}/.broil-tmp-{nonce}");
    let discard = primitive::remove_file(&paths, &tmp);
    let copy = primitive::copy_to_temporary(&paths, &entry, IMAGES_DIR, &nonce);
    if let Err(failure) = conn.run(&copy, &[], kit::any_code).await {
        if failure.outcome == crate::k3s::host::status::Outcome::Failed {
            conn.run(&discard, &[], any_code).await?;
            return Err(asset());
        }
        return Err(failure);
    }
    let after = kit::observe_one(conn, &entry).await?;
    let same = after.is_some_and(|a| {
        (a.device, a.inode, a.size) == (before.device, before.inode, before.size)
            && entry_ok(&a, airgap.size)
    });
    let copied = kit::observe_one(conn, &tmp).await?;
    let digest = kit::hash(conn, &tmp).await?;
    let checked = copied.is_some_and(|c| c.kind == FileType::Regular && c.size == airgap.size)
        && digest == airgap.sha256;
    if !same || !checked {
        conn.run(&discard, &[], any_code).await?;
        return Err(asset());
    }
    if kit::observe_one(conn, &file).await?.is_some() {
        conn.run(&discard, &[], any_code).await?;
        return Err(asset());
    }
    let publish = primitive::publish_temporary(&paths, IMAGES_DIR, &nonce, &airgap.filename, 0o600);
    conn.run(&publish, &[], any_code).await?;
    let published = kit::observe_one(conn, &file).await?;
    if !published.is_some_and(|p| root_file(&p, 0o600) && p.size == airgap.size) {
        return Err(integrity());
    }
    Ok(ImagesOutcome::Copied)
}
