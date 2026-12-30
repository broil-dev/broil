// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Refusal, record, sha256_hex};

const MANIFEST_LIMIT: usize = 4_194_304;
use broil_core::secret::path_safety::effective_uid;
use rustix::fs::{Mode, OFlags};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

pub const RELEASE_LIMIT: usize = 16_384;
const RECORD: &str = "release.json";
const MANIFESTS: &str = "manifests.yaml";
const TRASH: &str = ".trash";
const ENVIRONMENTS: &str = "environments";

fn storage(detail: impl Into<String>) -> Refusal {
    Refusal::new("storage", "release", detail)
}

fn integrity(detail: impl Into<String>) -> Refusal {
    Refusal::new("integrity", "release", detail)
}

const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn owned(file: &File, directory: bool) -> Result<(), Refusal> {
    let m = file
        .metadata()
        .map_err(|_| storage("the release store is unreadable"))?;
    let shape = if directory {
        m.is_dir()
    } else {
        m.is_file() && m.nlink() == 1
    };
    if m.uid() == effective_uid()
        && m.mode() & 0o7777 == if directory { 0o700 } else { 0o600 }
        && shape
    {
        Ok(())
    } else {
        Err(integrity(
            "a release store entry is not the user's private file",
        ))
    }
}

fn open_store(path: &Path) -> Result<File, Refusal> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
    {
        return Err(storage("the release store path is not absolute"));
    }
    let mut file = File::from(
        rustix::fs::open("/", DIRECTORY, Mode::empty())
            .map_err(|_| storage("the release store is unreadable"))?,
    );
    for part in path.components() {
        if let Component::Normal(name) = part {
            let m = file
                .metadata()
                .map_err(|_| storage("the release store is unreadable"))?;
            if !((m.uid() == 0 || m.uid() == effective_uid())
                && (m.mode() & 0o022 == 0 || m.mode() & 0o1000 != 0))
            {
                return Err(storage("an ancestor of the release store is not trusted"));
            }
            file = File::from(
                rustix::fs::openat(&file, name, DIRECTORY, Mode::empty())
                    .map_err(|_| storage("the release store is unreadable"))?,
            );
        }
    }
    owned(&file, true)?;
    Ok(file)
}

fn child_directory(parent: &File, name: &str) -> Result<Option<File>, Refusal> {
    match rustix::fs::openat(parent, name, DIRECTORY, Mode::empty()) {
        Ok(fd) => {
            let file = File::from(fd);
            owned(&file, true)?;
            Ok(Some(file))
        }
        Err(rustix::io::Errno::NOENT) => Ok(None),
        Err(_) => Err(integrity(format!("{name} is not a private directory"))),
    }
}

fn names(directory: &File, limit: usize) -> Result<Vec<String>, Refusal> {
    let handle = directory
        .try_clone()
        .map_err(|_| storage("the release store is unreadable"))?;
    let mut result = Vec::new();
    for entry in rustix::fs::Dir::read_from(&handle)
        .map_err(|_| storage("the release store is unreadable"))?
    {
        let entry = entry.map_err(|_| storage("the release store is unreadable"))?;
        let name = entry
            .file_name()
            .to_str()
            .map_err(|_| integrity("a release store name is not UTF-8"))?;
        if matches!(name, "." | "..") {
            continue;
        }
        if result.len() == limit {
            return Err(Refusal::new(
                "bound",
                "store-full",
                format!("the release store holds more than {limit} entries"),
            ));
        }
        result.push(name.to_owned());
    }
    result.sort();
    Ok(result)
}

fn read(directory: &File, name: &str, limit: u64) -> Result<Vec<u8>, Refusal> {
    let mut file = File::from(
        rustix::fs::openat(
            directory,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|_| integrity(format!("{name} is missing or not a regular file")))?,
    );
    owned(&file, false)?;
    let size = file
        .metadata()
        .map_err(|_| storage("the release store is unreadable"))?
        .len();
    if size > limit {
        return Err(integrity(format!("{name} exceeds its bound")));
    }
    let mut bytes = vec![0; size as usize];
    file.read_exact(&mut bytes)
        .map_err(|_| storage("the release store is unreadable"))?;
    let mut extra = [0];
    if file
        .read(&mut extra)
        .map_err(|_| storage("the release store is unreadable"))?
        != 0
    {
        return Err(integrity(format!("{name} changed while read")));
    }
    Ok(bytes)
}

fn valid_release_name(name: &str) -> bool {
    name.strip_prefix("release-").is_some_and(|nonce| {
        nonce.len() == 32
            && nonce
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn nested(store: &Path) -> bool {
    store
        .parent()
        .and_then(Path::file_name)
        .is_some_and(|name| name == ENVIRONMENTS)
}

fn admit_environments(directory: &File) -> Result<(), Refusal> {
    let Some(environments) = child_directory(directory, ENVIRONMENTS)? else {
        return Err(integrity(format!(
            "{ENVIRONMENTS} vanished during enumeration"
        )));
    };
    for name in names(&environments, RELEASE_LIMIT)? {
        if !(name.len() == 64 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) {
            return Err(integrity(format!(
                "the release store holds an unexplained entry {ENVIRONMENTS}/{name}"
            )));
        }
        child_directory(&environments, &name)?;
    }
    Ok(())
}

pub fn enumerate(store: &Path) -> Result<Vec<Value>, Refusal> {
    let directory = open_store(store)?;
    let mut releases = Vec::new();
    for name in names(&directory, RELEASE_LIMIT + 1)? {
        if name == TRASH {
            child_directory(&directory, TRASH)?;
            continue;
        }
        if name == ENVIRONMENTS && !nested(store) {
            admit_environments(&directory)?;
            continue;
        }
        if !valid_release_name(&name) {
            return Err(integrity(format!(
                "the release store holds an unexplained entry {name}"
            )));
        }
        if releases.len() == RELEASE_LIMIT {
            return Err(Refusal::new(
                "bound",
                "store-full",
                format!("the release store holds more than {RELEASE_LIMIT} releases"),
            ));
        }
        let child = child_directory(&directory, &name)?
            .ok_or_else(|| integrity(format!("{name} vanished during enumeration")))?;
        let children: BTreeSet<String> = names(&child, 3)?.into_iter().collect();
        if children != BTreeSet::from([RECORD.to_owned(), MANIFESTS.to_owned()]) {
            return Err(integrity(format!(
                "{name} does not hold exactly its two files"
            )));
        }
        let value = record::decode(&read(&child, RECORD, record::RECORD_LIMIT as u64)?)?;
        if value["release"] != name.as_str() {
            return Err(integrity(format!("{name} holds another release's record")));
        }
        let manifests = read(&child, MANIFESTS, MANIFEST_LIMIT as u64)?;
        if value["manifests"]["bytes"].as_u64() != Some(manifests.len() as u64)
            || value["manifests"]["sha256"].as_str() != Some(sha256_hex(&[&manifests]).as_str())
        {
            return Err(integrity(format!(
                "{name}'s manifest bytes differ from its record"
            )));
        }
        releases.push(value);
    }
    Ok(releases)
}
