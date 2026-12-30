// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, canonical, require, schema};
use broil_core::secret::path_safety::sudo_nonce;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};

const OWNER: &str = "owner.json";
const LOCK: &str = "mutation.lock";
const RECORD_LIMIT: u64 = 65_536;
const RELEASE_RECORD_LIMIT: u64 = 1_048_576;
const ENTRY_LIMIT: usize = 1_048_576;

pub(in crate::k3s) fn target_directory(root: &Path, scope: &Value) -> Result<PathBuf> {
    Ok(root
        .join("state/infrastructure/targets")
        .join(scope["hash"].as_str().ok_or(Failure::Integrity)?))
}

fn kind(path: &Path) -> Result<Option<std::fs::FileType>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata.file_type())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Failure::Storage),
    }
}

fn directory(path: &Path) -> Result<bool> {
    match kind(path)? {
        None => Ok(false),
        Some(t) if t.is_dir() => Ok(true),
        Some(_) => Err(Failure::Integrity),
    }
}

fn read_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    match kind(path)? {
        None => return Ok(None),
        Some(t) if t.is_file() => {}
        Some(t) if t.is_symlink() || t.is_fifo() || t.is_socket() => {
            return Err(Failure::Integrity);
        }
        Some(_) => return Err(Failure::Integrity),
    }
    let file = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )
    .map_err(|_| Failure::Storage)?;
    let mut bytes = Vec::new();
    File::from(file)
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Failure::Storage)?;
    require(bytes.len() as u64 <= limit, Failure::Bound)?;
    Ok(Some(bytes))
}

fn entries(path: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(path).map_err(|_| Failure::Storage)? {
        let entry = entry.map_err(|_| Failure::Storage)?;
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| Failure::Integrity)?;
        require(names.len() < ENTRY_LIMIT, Failure::Bound)?;
        names.push(name);
    }
    names.sort();
    Ok(names)
}

fn parse_marker(bytes: &[u8]) -> Result<Option<Value>> {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        return Ok(None);
    };
    if value["kind"] != "recreate-deletion" {
        return Ok(None);
    }
    let raw = bytes.strip_suffix(b"\n").ok_or(Failure::Integrity)?;
    schema::validate(raw, "recreate-deletion", RECORD_LIMIT as usize)?;
    Ok(Some(value))
}

pub(in crate::k3s) fn marker(root: &Path, scope: &Value) -> Result<Option<Value>> {
    let path = target_directory(root, scope)?.join(OWNER);
    match read_file(&path, RECORD_LIMIT)? {
        Some(bytes) => parse_marker(&bytes),
        None => Ok(None),
    }
}

pub(in crate::k3s) fn busy_detail(marker: &Value, target: &str) -> String {
    let owner = marker["owner"].as_str().unwrap_or("null");
    format!(
        "the records of owner {owner} of target {target} are partly deleted, so run k3s plan {target} --action recreate --observe and recreate to finish"
    )
}

fn parse_owner(bytes: &[u8], scope: &Value) -> Option<Value> {
    let raw = bytes.strip_suffix(b"\n")?;
    schema::decode(raw, "owner", RECORD_LIMIT as usize)
        .ok()
        .filter(|owner| owner["scope"] == *scope)
}

fn parse_old_owner(bytes: &[u8], scope: &Value) -> Option<Value> {
    if let Some(owner) = parse_owner(bytes, scope) {
        return Some(owner);
    }
    let raw = bytes.strip_suffix(b"\n")?;
    let value: Value = serde_json::from_slice(raw).ok()?;
    let nonce = |v: &Value| {
        v.as_str().is_some_and(|s| {
            s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    let hash = |v: &Value| {
        v.as_str().is_some_and(|s| {
            s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
    };
    let shaped = canonical(&value).ok()?.as_slice() == raw
        && value["schema"] == 1
        && value["kind"] == "owner"
        && value["scope"] == *scope
        && nonce(&value["owner"])
        && nonce(&value["generation"])
        && value["fingerprints"].is_object()
        && hash(&value["fingerprints"]["config_sha256"])
        && value["resources"].is_array();
    shaped.then_some(value)
}

pub(in crate::k3s) fn uncreated(root: &Path, scope: &Value) -> Result<bool> {
    let target = target_directory(root, scope)?;
    Ok(directory(&target)? && kind(&target.join(OWNER))?.is_none())
}

pub(in crate::k3s) fn owner(root: &Path, scope: &Value) -> Result<Option<Value>> {
    let path = target_directory(root, scope)?.join(OWNER);
    Ok(read_file(&path, RECORD_LIMIT)?.and_then(|bytes| parse_owner(&bytes, scope)))
}

fn release_rows(root: &Path, scope: &Value) -> Result<Vec<Value>> {
    let stores = super::history::release_stores(root, scope)?;
    let mut counts: BTreeMap<(Option<String>, Option<String>), u64> = BTreeMap::new();
    for store in stores {
        for name in entries(&store)? {
            if !name.starts_with("release-") {
                continue;
            }
            let release = store.join(&name);
            if !directory(&release)? {
                continue;
            }
            let record = read_file(&release.join("release.json"), RELEASE_RECORD_LIMIT)
                .ok()
                .flatten()
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok());
            let key = match record {
                Some(value)
                    if value["scope"]["environment"].is_string()
                        && value["application"].is_string() =>
                {
                    (
                        value["scope"]["environment"].as_str().map(str::to_owned),
                        value["application"].as_str().map(str::to_owned),
                    )
                }
                _ => (None, None),
            };
            *counts.entry(key).or_default() += 1;
        }
    }
    Ok(counts
        .into_iter()
        .map(|((environment, application), records)| {
            json!({"application":application,"environment":environment,"records":records})
        })
        .collect())
}

pub(in crate::k3s) struct OldStore {
    pub old: Value,
    pub owner: Option<Value>,
    pub marker: Option<Value>,
    pub predecessor: Option<(u64, u64)>,
}

fn identity(path: &Path) -> Result<Option<(u64, u64)>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(Failure::Storage),
    }
}

pub(in crate::k3s) fn old_store(
    root: &Path,
    scope: &Value,
    _profile_sha256: &str,
) -> Result<OldStore> {
    let target = target_directory(root, scope)?;
    let empty = json!({"owner":null,"marker":null,"operations":0,"releases":[]});
    if !directory(&target)? {
        let mut old = empty;
        old["releases"] = json!(release_rows(root, scope)?);
        return Ok(OldStore {
            old,
            owner: None,
            marker: None,
            predecessor: None,
        });
    }
    let predecessor = identity(&target.join(OWNER))?;
    let bytes = read_file(&target.join(OWNER), RECORD_LIMIT)?;
    if let Some(marker) = bytes.as_deref().map(parse_marker).transpose()?.flatten() {
        let old = json!({"owner":null,"marker":{"owner":marker["owner"]},
            "operations":marker["operations"],"releases":marker["releases"]});
        return Ok(OldStore {
            old,
            owner: None,
            marker: Some(marker),
            predecessor,
        });
    }
    let owner = bytes.as_deref().and_then(|b| parse_old_owner(b, scope));
    let operations_path = target.join("operations");
    let operations = if directory(&operations_path)? {
        entries(&operations_path)?
    } else {
        Vec::new()
    };
    let old = json!({"owner":owner.as_ref().map(|o| json!({"owner":o["owner"],
            "config_sha256":o["fingerprints"]["config_sha256"]})),
        "marker":null,"operations":operations.len(),
        "releases":release_rows(root, scope)?});
    Ok(OldStore {
        old,
        owner,
        marker: None,
        predecessor,
    })
}

pub(in crate::k3s) fn recorded_replica(owner: &Value, machine: &str) -> Option<String> {
    owner["resources"]
        .as_array()?
        .iter()
        .find(|r| r["kind"] == "replica" && r["machine"] == machine)
        .and_then(|r| r["path"].as_str())
        .map(str::to_owned)
}

fn open_directory(path: &Path) -> Result<File> {
    rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .map_err(|_| Failure::Storage)
}

fn sync(directory: &File) -> Result<()> {
    directory.sync_all().map_err(|_| Failure::Storage)
}

fn dir_names(directory: &File) -> Result<Vec<String>> {
    let handle = directory.try_clone().map_err(|_| Failure::Storage)?;
    let mut names = Vec::new();
    for entry in rustix::fs::Dir::read_from(&handle).map_err(|_| Failure::Storage)? {
        let entry = entry.map_err(|_| Failure::Storage)?;
        let name = entry.file_name().to_str().map_err(|_| Failure::Integrity)?;
        if matches!(name, "." | "..") {
            continue;
        }
        require(names.len() < ENTRY_LIMIT, Failure::Bound)?;
        names.push(name.to_owned());
    }
    names.sort();
    Ok(names)
}

fn remove_tree(parent: &File, name: &str, device: u64) -> Result<()> {
    let stat = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|_| Failure::Storage)?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::Directory {
        return rustix::fs::unlinkat(parent, name, AtFlags::empty()).map_err(|_| Failure::Storage);
    }
    require(stat.st_dev == device, Failure::Storage)?;
    let directory = File::from(
        rustix::fs::openat(
            parent,
            name,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| Failure::Storage)?,
    );
    for entry in dir_names(&directory)? {
        remove_tree(&directory, &entry, device)?;
    }
    sync(&directory)?;
    rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR).map_err(|_| Failure::Storage)
}

fn exists_at(parent: &File, name: &str) -> Result<bool> {
    match rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(_) => Err(Failure::Storage),
    }
}

fn rename_into(from: &File, name: &str, to: &File, target: &str) -> Result<()> {
    rustix::fs::renameat_with(from, name, to, target, rustix::fs::RenameFlags::NOREPLACE)
        .map_err(|_| Failure::Storage)?;
    sync(to)?;
    sync(from)
}

fn trash_name() -> Result<String> {
    Ok(format!(
        ".trash-{}",
        sudo_nonce().map_err(|_| Failure::Storage)?
    ))
}

pub(in crate::k3s) struct Deletion<'d> {
    pub scope: &'d Value,
    pub owner: Value,
    pub approval: &'d str,
    pub config_sha256: Value,
    pub operations: u64,
    pub releases: Value,
    pub recorded_ms: u64,
    pub predecessor: Option<(u64, u64)>,
}

pub(in crate::k3s) fn delete(root: &Path, deletion: &Deletion<'_>) -> Result<()> {
    let target_path = target_directory(root, deletion.scope)?;
    let target = open_directory(&target_path)?;
    let device = target.metadata().map_err(|_| Failure::Storage)?.dev();
    let releases_parent_path = root.join("state/releases");
    let hash = deletion.scope["hash"]
        .as_str()
        .ok_or(Failure::Integrity)?
        .to_owned();
    let existing = marker(root, deletion.scope)?;
    let marker = match existing {
        Some(marker) => marker,
        None => {
            let others = dir_names(&target)?
                .into_iter()
                .any(|n| n != LOCK && n != OWNER);
            let releases = directory(&releases_parent_path.join(&hash))?;
            let marker = json!({"schema":1,"kind":"recreate-deletion","scope":deletion.scope,
                "owner":deletion.owner,"approval":deletion.approval,
                "config_sha256":deletion.config_sha256,"operations":deletion.operations,
                "releases":deletion.releases,
                "trash":{"target":if others {json!(trash_name()?)} else {Value::Null},
                    "releases":if releases {json!(trash_name()?)} else {Value::Null}},
                "recorded_ms":deletion.recorded_ms});
            let mut bytes = canonical(&marker)?;
            schema::validate(&bytes, "recreate-deletion", RECORD_LIMIT as usize)?;
            bytes.push(b'\n');
            let temporary = format!(".tmp-{}", sudo_nonce().map_err(|_| Failure::Storage)?);
            let file = File::from(
                rustix::fs::openat(
                    &target,
                    temporary.as_str(),
                    OFlags::WRONLY
                        | OFlags::CREATE
                        | OFlags::EXCL
                        | OFlags::NOFOLLOW
                        | OFlags::CLOEXEC,
                    Mode::RUSR | Mode::WUSR,
                )
                .map_err(|_| Failure::Storage)?,
            );
            use std::io::Write;
            (&file).write_all(&bytes).map_err(|_| Failure::Storage)?;
            file.sync_all().map_err(|_| Failure::Storage)?;
            let published = match deletion.predecessor {
                None => rustix::fs::renameat_with(
                    &target,
                    temporary.as_str(),
                    &target,
                    OWNER,
                    rustix::fs::RenameFlags::NOREPLACE,
                ),
                Some(expected) => {
                    if identity(&target_path.join(OWNER))? != Some(expected) {
                        rustix::fs::unlinkat(&target, temporary.as_str(), AtFlags::empty())
                            .map_err(|_| Failure::Storage)?;
                        return Err(Failure::Ownership);
                    }
                    rustix::fs::renameat(&target, temporary.as_str(), &target, OWNER)
                }
            };
            if let Err(error) = published {
                rustix::fs::unlinkat(&target, temporary.as_str(), AtFlags::empty())
                    .map_err(|_| Failure::Storage)?;
                return Err(if error == rustix::io::Errno::EXIST {
                    Failure::Ownership
                } else {
                    Failure::Storage
                });
            }
            sync(&target)?;
            marker
        }
    };
    if let Some(trash) = marker["trash"]["target"].as_str() {
        if !exists_at(&target, trash)? {
            rustix::fs::mkdirat(&target, trash, Mode::RWXU).map_err(|_| Failure::Storage)?;
            sync(&target)?;
        }
        let bin = File::from(
            rustix::fs::openat(
                &target,
                trash,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(|_| Failure::Storage)?,
        );
        for name in dir_names(&target)? {
            if name == LOCK || name == OWNER || name == trash {
                continue;
            }
            rename_into(&target, &name, &bin, &name)?;
        }
    }
    if let Some(trash) = marker["trash"]["releases"].as_str() {
        if directory(&releases_parent_path)? {
            let parent = open_directory(&releases_parent_path)?;
            if exists_at(&parent, &hash)? {
                rename_into(&parent, &hash, &parent, trash)?;
            }
            if exists_at(&parent, trash)? {
                remove_tree(&parent, trash, device)?;
                sync(&parent)?;
            }
        }
    }
    if let Some(trash) = marker["trash"]["target"].as_str() {
        if exists_at(&target, trash)? {
            remove_tree(&target, trash, device)?;
            sync(&target)?;
        }
    }
    require(
        dir_names(&target)?.iter().all(|n| n == LOCK || n == OWNER),
        Failure::Integrity,
    )?;
    rustix::fs::unlinkat(&target, OWNER, AtFlags::empty()).map_err(|_| Failure::Storage)?;
    sync(&target)
}

static RECREATED: std::sync::Mutex<Option<(Value, Value)>> = std::sync::Mutex::new(None);

pub(super) struct Recreated(());

impl Recreated {
    pub(super) fn pending(scope: &Value, recreated: Value) -> Result<Self> {
        let mut slot = RECREATED.lock().map_err(|_| Failure::Integrity)?;
        require(slot.is_none(), Failure::Busy)?;
        *slot = Some((scope.clone(), recreated));
        Ok(Self(()))
    }
}

impl Drop for Recreated {
    fn drop(&mut self) {
        let mut slot = RECREATED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *slot = None;
    }
}

pub(super) fn recreated(scope: &Value) -> Result<Value> {
    let slot = RECREATED.lock().map_err(|_| Failure::Integrity)?;
    Ok(match slot.as_ref() {
        Some((pending, recreated)) if pending == scope => recreated.clone(),
        _ => Value::Null,
    })
}
