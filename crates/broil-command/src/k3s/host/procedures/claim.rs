// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::assets::kit::{self, Conn, any_code, integrity, observe, private_dir, root_file};
use super::inspect::{self, BROIL, CLAIM, ClaimRead, LOCK, OWNERS, ROOT};
use crate::k3s::{
    host::{
        Host, LockMode, LockName, Privilege,
        primitive::{self, FileType},
        status::{FailureClass, HostFailure, LockStatus, restarted},
    },
    state,
};
use serde_json::{Value, json};

pub struct ClaimInput {
    pub scope: Value,
    pub owner: String,
    pub member: Value,
    pub participants_sha256: String,
    pub machine: Value,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimOutcome {
    Created,
    Unchanged,
}

fn record(value: &Value) -> Vec<u8> {
    let mut bytes =
        state::canonical(value).expect("a JSON value of strings, numbers and objects encodes");
    bytes.push(b'\n');
    bytes
}

pub fn claim_bytes(input: &ClaimInput) -> Vec<u8> {
    record(&json!({
        "schema": 1,
        "kind": "machine-claim",
        "scope": input.scope,
        "owner": input.owner,
        "member": input.member,
        "participants_sha256": input.participants_sha256,
    }))
}

pub fn ownership_bytes(input: &ClaimInput) -> Vec<u8> {
    record(&json!({
        "schema": 1,
        "owner": input.owner,
        "scope": {
            "project": input.scope["project"],
            "environment": input.scope["environment"],
            "target": input.scope["target"],
        },
        "machine": input.machine,
        "cluster": Value::Null,
        "data": Value::Null,
    }))
}

fn claimed() -> HostFailure {
    HostFailure::failed(FailureClass::Ownership, Some("claimed"))
}

fn check_claim(read: &ClaimRead, input: &ClaimInput) -> Result<bool, HostFailure> {
    match read {
        ClaimRead::Absent => Ok(false),
        ClaimRead::Readable(claim) if claim.scope == input.scope && claim.owner == input.owner => {
            Ok(true)
        }
        ClaimRead::Readable(_) => Err(claimed()),
        ClaimRead::Unreadable => Err(HostFailure::failed(FailureClass::Integrity, Some("claim"))),
    }
}

pub async fn claim_host<H: Host>(
    host: &mut H,
    input: &ClaimInput,
) -> Result<ClaimOutcome, HostFailure> {
    if !inspect::hex32(&Value::from(input.owner.as_str())) || !inspect::valid_scope(&input.scope) {
        return Err(integrity());
    }
    let mut attempts = 0;
    loop {
        let mut conn = Conn::open(host, Privilege::Privileged).await?;
        let outcome = claim(&mut conn, input).await;
        if let Some(outcome) = restarted(conn.finish(outcome).await, &mut attempts) {
            return outcome;
        }
    }
}

async fn claim<H: Host>(
    conn: &mut Conn<'_, H>,
    input: &ClaimInput,
) -> Result<ClaimOutcome, HostFailure> {
    let stats = observe(conn, &[BROIL, ROOT, LOCK, CLAIM]).await?;
    let read = inspect::read_claim(conn, stats[3].as_ref()).await?;
    check_claim(&read, input)?;
    let mut created = false;
    for (path, stat) in [BROIL, ROOT].iter().zip(&stats[..2]) {
        match stat {
            None => {
                let step = primitive::make_dir(&conn.paths(), path, 0o700);
                let reply = conn.run(&step, &[], kit::absence).await?;
                if reply.status == 0 {
                    created = true;
                } else if !kit::observe_one(conn, path)
                    .await?
                    .is_some_and(|s| private_dir(&s))
                {
                    return Err(HostFailure::failed(
                        FailureClass::Integrity,
                        Some("storage"),
                    ));
                }
            }
            Some(s) if private_dir(s) => {}
            Some(_) => {
                return Err(HostFailure::failed(
                    FailureClass::Integrity,
                    Some("storage"),
                ));
            }
        }
    }
    if stats[2].is_none() {
        let step = primitive::create_exclusive_empty(&conn.paths(), LOCK, 0o600);
        let reply = conn.run(&step, &[], kit::absence).await?;
        created |= reply.status == 0;
    }
    match conn.lock(LockName::Host, LockMode::Exclusive).await? {
        LockStatus::Taken => {}
        LockStatus::NoFile | LockStatus::Held => return Err(integrity()),
    }
    let lock = kit::observe_one(conn, LOCK).await?;
    if !lock.is_some_and(|l| root_file(&l, 0o600)) {
        return Err(integrity());
    }

    let owner_dir = format!("{OWNERS}/{}", input.owner);
    let ownership = format!("{owner_dir}/ownership.json");
    let stats = observe(
        conn,
        &[CLAIM, OWNERS, owner_dir.as_str(), ownership.as_str()],
    )
    .await?;
    let read = inspect::read_claim(conn, stats[0].as_ref()).await?;
    let present = check_claim(&read, input)?;
    let paths = conn.paths();
    if !present {
        clean(conn, ROOT).await?;
        let step =
            primitive::write_atomic(&paths, ROOT, "machine-claim.json", 0o600, &kit::nonce());
        conn.run(&step, &claim_bytes(input), any_code).await?;
        verify(conn, CLAIM, &claim_bytes(input)).await?;
        created = true;
    }
    for (dir, stat) in [OWNERS, owner_dir.as_str()].iter().zip(&stats[1..3]) {
        match stat {
            None => {
                let step = primitive::make_dir(&paths, dir, 0o700);
                conn.run(&step, &[], any_code).await?;
                created = true;
            }
            Some(s) if private_dir(s) => {}
            Some(_) => return Err(HostFailure::failed(FailureClass::Ownership, None)),
        }
    }
    let bytes = ownership_bytes(input);
    match &stats[3] {
        None => {
            clean(conn, &owner_dir).await?;
            let step =
                primitive::write_atomic(&paths, &owner_dir, "ownership.json", 0o600, &kit::nonce());
            conn.run(&step, &bytes, any_code).await?;
            verify(conn, &ownership, &bytes).await?;
            created = true;
        }
        Some(stat) => {
            if !root_file(stat, 0o600) || stat.size > 16384 {
                return Err(HostFailure::failed(FailureClass::Ownership, None));
            }
            let found = kit::read(conn, &ownership, 16384).await?;
            let found: Value = serde_json::from_slice(&found)
                .map_err(|_| HostFailure::failed(FailureClass::Ownership, None))?;
            let want: Value = serde_json::from_slice(&bytes).map_err(|_| integrity())?;
            let same = ["schema", "owner", "scope"]
                .iter()
                .all(|k| found.get(*k) == want.get(*k))
                && found.as_object().is_some_and(|o| o.len() == 6);
            if !same {
                return Err(HostFailure::failed(FailureClass::Ownership, None));
            }
        }
    }
    Ok(if created {
        ClaimOutcome::Created
    } else {
        ClaimOutcome::Unchanged
    })
}

async fn clean<H: Host>(conn: &mut Conn<'_, H>, dir: &str) -> Result<(), HostFailure> {
    let paths = conn.paths();
    for name in kit::names(conn, dir, ".broil-tmp-*").await? {
        let path = format!("{dir}/{name}");
        let Some(stat) = kit::observe_one(conn, &path).await? else {
            continue;
        };
        let step = if stat.kind == FileType::Directory {
            primitive::remove_tree(&paths, &path)
        } else {
            primitive::remove_file(&paths, &path)
        };
        conn.run(&step, &[], any_code).await?;
    }
    Ok(())
}

async fn verify<H: Host>(
    conn: &mut Conn<'_, H>,
    path: &str,
    bytes: &[u8],
) -> Result<(), HostFailure> {
    let stat = kit::observe_one(conn, path).await?;
    if !stat.is_some_and(|s| root_file(&s, 0o600) && s.size == bytes.len() as u64) {
        return Err(integrity());
    }
    if kit::hash(conn, path).await? != inspect::sha256_hex(bytes) {
        return Err(integrity());
    }
    Ok(())
}
