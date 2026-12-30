// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    Error, FailureClass, LocalImage, LocalImages, last_part,
    scan::{DOCKERFILE_LIMIT, Parent, REFERENCE_LIMIT, ScanError, scan},
};
use rustix::fs::{Mode, OFlags};
use std::{
    fs::File,
    io::{self, Read},
    path::{Component, Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub root: PathBuf,
    pub root_context: Option<String>,
    pub tag: String,
    pub push: Option<String>,
    pub images: Vec<Image>,
    pub baseimage: bool,
    pub unselected: Vec<Unselected>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    pub name: String,
    pub context: PathBuf,
    pub parents: Vec<Parent>,
    pub baseimage: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unselected {
    pub parent: String,
    pub image: String,
    pub group: Option<String>,
}

pub fn plan(
    root: &Path,
    images: &LocalImages,
    operands: &[String],
    tag: &str,
    push: Option<&str>,
) -> Result<Plan, Error> {
    if images.images.is_empty() {
        return Err(Error::configuration(
            "this project declares no local_images",
        ));
    }
    let mut selected = vec![false; images.images.len()];
    for operand in operands {
        let mut found = false;
        for (index, image) in images.images.iter().enumerate() {
            if image.name == *operand {
                selected[index] = true;
                found = true;
            }
        }
        if !found {
            for (index, image) in images.images.iter().enumerate() {
                if image.groups.iter().any(|g| g == operand) {
                    selected[index] = true;
                    found = true;
                }
            }
        }
        if !found {
            return Err(Error::configuration(format!(
                "{operand} is not an image or a group of local_images"
            )));
        }
    }
    let chosen: Vec<&LocalImage> = images
        .images
        .iter()
        .zip(&selected)
        .filter_map(|(image, selected)| selected.then_some(image))
        .collect();
    let canonical_root = std::fs::canonicalize(root).map_err(|error| {
        Error::new(
            FailureClass::Storage,
            format!("image build: cannot resolve {}: {error}", root.display()),
        )
    })?;
    let mut files = Vec::with_capacity(chosen.len());
    for image in &chosen {
        files.push(open_dockerfile(root, &canonical_root, image)?);
    }
    let mut planned = Vec::with_capacity(chosen.len());
    for (image, mut file) in chosen.iter().zip(files) {
        let dockerfile = image.context.join("Dockerfile");
        let mut bytes = Vec::new();
        (&mut file)
            .take(DOCKERFILE_LIMIT as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                Error::new(
                    FailureClass::Storage,
                    format!("image build: cannot read {}: {error}", dockerfile.display()),
                )
            })?;
        let scanned = scan(&bytes, images).map_err(|error| match error {
            ScanError::Variable { line, instruction } => Error::configuration(format!(
                "{} line {line} has {instruction}. Name the base image directly",
                dockerfile.display()
            )),
            ScanError::Reserved { reference } => Error::configuration(format!(
                "{} builds FROM {reference}, and broil ships only broil/baseimage",
                image.name
            )),
            ScanError::TooLarge => Error::configuration(format!(
                "{} is larger than {DOCKERFILE_LIMIT} bytes",
                dockerfile.display()
            )),
            ScanError::TooManyReferences => Error::configuration(format!(
                "{} has more than {REFERENCE_LIMIT} references",
                dockerfile.display()
            )),
        })?;
        planned.push(Image {
            name: image.name.clone(),
            context: absolute(root, &image.context),
            parents: scanned.parents,
            baseimage: scanned.baseimage,
        });
    }
    if let Some(cycle) = cycle(&planned) {
        return Err(Error::configuration(cycle));
    }
    let mut unselected: Vec<Unselected> = Vec::new();
    for image in &planned {
        for parent in &image.parents {
            if planned.iter().any(|p| p.name == parent.image)
                || unselected.iter().any(|u| u.parent == parent.image)
            {
                continue;
            }
            let group = images
                .images
                .iter()
                .find(|i| i.name == parent.image)
                .and_then(|i| i.groups.first().cloned());
            unselected.push(Unselected {
                parent: parent.image.clone(),
                image: image.name.clone(),
                group,
            });
        }
    }
    Ok(Plan {
        root: root.to_path_buf(),
        root_context: images.root_context.clone(),
        tag: tag.into(),
        push: push.map(Into::into),
        baseimage: planned.iter().any(|i| i.baseimage),
        images: planned,
        unselected,
    })
}

fn absolute(root: &Path, context: &Path) -> PathBuf {
    let mut path = root.to_path_buf();
    path.extend(
        context
            .components()
            .filter(|c| !matches!(c, Component::CurDir)),
    );
    path
}

fn open_dockerfile(root: &Path, canonical_root: &Path, image: &LocalImage) -> Result<File, Error> {
    let declared = image.context.join("Dockerfile");
    let missing = || {
        Error::configuration(format!(
            "{} has no Dockerfile at {}",
            image.name,
            declared.display()
        ))
    };
    let unreadable = |error: io::Error| {
        Error::new(
            FailureClass::Storage,
            format!("image build: cannot read {}: {error}", declared.display()),
        )
    };
    let absent = |error: &io::Error| {
        matches!(
            error.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        ) || error.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
    };
    let resolved = match std::fs::canonicalize(absolute(root, &declared)) {
        Ok(resolved) => resolved,
        Err(error) if absent(&error) => return Err(missing()),
        Err(error) => return Err(unreadable(error)),
    };
    if !resolved.starts_with(canonical_root) {
        return Err(missing());
    }
    let fd = match rustix::fs::open(
        &resolved,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(errno) => {
            let error = io::Error::from(errno);
            return Err(if absent(&error) {
                missing()
            } else {
                unreadable(error)
            });
        }
    };
    let file = File::from(fd);
    let metadata = file.metadata().map_err(unreadable)?;
    if !metadata.is_file() {
        return Err(missing());
    }
    Ok(file)
}

fn cycle(images: &[Image]) -> Option<String> {
    let edges: Vec<Vec<usize>> = images
        .iter()
        .map(|image| {
            let mut targets = Vec::new();
            for parent in &image.parents {
                if let Some(target) = images.iter().position(|i| i.name == parent.image) {
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
            }
            targets
        })
        .collect();
    for start in 0..images.len() {
        let mut path = vec![start];
        let mut visited = vec![false; images.len()];
        if back_to(start, start, &edges, &mut visited, &mut path) {
            let mut members: Vec<usize> = path[..path.len() - 1].to_vec();
            members.sort_unstable();
            members.dedup();
            let names: Vec<&str> = members.iter().map(|&m| images[m].name.as_str()).collect();
            let parts: Vec<&str> = path.iter().map(|&m| last_part(&images[m].name)).collect();
            let parts = parts.join(", ");
            return Some(match names.as_slice() {
                [one] => format!("{one} references itself ({parts})"),
                [rest @ .., last] => format!(
                    "{} and {last} reference each other ({parts})",
                    rest.join(", ")
                ),
                [] => unreachable!("a cycle has a member"),
            });
        }
    }
    None
}

fn back_to(
    start: usize,
    at: usize,
    edges: &[Vec<usize>],
    visited: &mut [bool],
    path: &mut Vec<usize>,
) -> bool {
    for &next in &edges[at] {
        if next == start {
            path.push(start);
            return true;
        }
        if visited[next] {
            continue;
        }
        visited[next] = true;
        path.push(next);
        if back_to(start, next, edges, visited, path) {
            return true;
        }
        path.pop();
    }
    false
}
