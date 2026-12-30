// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{BuiltinLeaf, BuiltinMatch, Context, HelpLeaf};
use broil_command::{help, images::containerd};
use broil_core::error::UsageError;
use std::{ffi::OsString, io::Write};

pub(super) struct Leaf<'a> {
    pub operands: &'a [OsString],
}

pub(super) fn resolve(tokens: &[OsString], topic: bool) -> BuiltinMatch<'_> {
    let help_leaf =
        |topic, operands| BuiltinMatch::Complete(BuiltinLeaf::Help(HelpLeaf { topic, operands }));
    let Some((first, rest)) = tokens.split_first() else {
        return if topic {
            help_leaf(Ok(help::Topic::Image("")), tokens)
        } else {
            BuiltinMatch::Partial(UsageError::ImagePartial {
                path: "image".into(),
                unknown: false,
            })
        };
    };
    if first == "build" {
        if topic {
            return help_leaf(Ok(help::Topic::Image("build")), rest);
        }
        if rest.first().is_some_and(|token| token == "--help") {
            return help_leaf(Ok(help::Topic::Image("build")), &rest[1..]);
        }
        return BuiltinMatch::Complete(BuiltinLeaf::Image(Leaf { operands: rest }));
    }
    if !topic && first == "--help" {
        return help_leaf(Ok(help::Topic::Image("")), rest);
    }
    let path = format!("image {}", first.to_string_lossy());
    if topic {
        help_leaf(Err(path), rest)
    } else {
        BuiltinMatch::Partial(UsageError::ImagePartial {
            path,
            unknown: true,
        })
    }
}

fn valid_tag(value: &str) -> bool {
    let bytes = value.as_bytes();
    let word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    (1..=128).contains(&bytes.len())
        && bytes.first().is_some_and(word)
        && bytes[1..]
            .iter()
            .all(|b| word(b) || matches!(b, b'.' | b'-'))
}

fn valid_push_host(value: &str) -> bool {
    let (host, port) = if let Some(rest) = value.strip_prefix('[') {
        let Some((address, after)) = rest.split_once(']') else {
            return false;
        };
        if address.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let port = match after {
            "" => None,
            _ => match after.strip_prefix(':') {
                Some(port) => Some(port),
                None => return false,
            },
        };
        (None, port)
    } else {
        match value.split_once(':') {
            Some((host, port)) => (Some(host), Some(port)),
            None => (Some(value), None),
        }
    };
    if let Some(host) = host {
        let labels_valid = host.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
        if !labels_valid || !(host.contains('.') || port.is_some() || host == "localhost") {
            return false;
        }
    }
    port.is_none_or(|port| {
        (1..=5).contains(&port.len())
            && port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
    })
}

struct Build {
    operands: Vec<String>,
    tag: Option<String>,
    push: Option<String>,
}

fn parse(tokens: &[OsString]) -> Result<Build, UsageError> {
    let mut build = Build {
        operands: Vec::new(),
        tag: None,
        push: None,
    };
    let (mut index, mut ended) = (0, false);
    while let Some(token) = tokens.get(index) {
        index += 1;
        if !ended && token == "--" {
            ended = true;
            continue;
        }
        if ended || !token.as_encoded_bytes().starts_with(b"-") {
            build.operands.push(token.to_string_lossy().into_owned());
            continue;
        }
        let (slot, valid): (&mut Option<String>, fn(&str) -> bool) = match token.to_str() {
            Some("--tag") => (&mut build.tag, valid_tag),
            Some("--push") => (&mut build.push, valid_push_host),
            _ => {
                return Err(UsageError::ImageUnknownOption {
                    path: "build".into(),
                    token: token.to_string_lossy().into_owned(),
                });
            }
        };
        let option = token.to_string_lossy().into_owned();
        if slot.is_some() {
            return Err(UsageError::ImageRepeatedOption { option });
        }
        let Some(value) = tokens
            .get(index)
            .filter(|value| !value.as_encoded_bytes().starts_with(b"--"))
        else {
            return Err(UsageError::ImageMissingValue { option });
        };
        index += 1;
        match value.to_str().filter(|value| valid(value)) {
            Some(value) => *slot = Some(value.to_owned()),
            None => {
                return Err(UsageError::ImageInvalidValue {
                    option,
                    value: value.to_string_lossy().into_owned(),
                });
            }
        }
    }
    if build.operands.is_empty() {
        return Err(UsageError::ImageMissingOperand {
            path: "build".into(),
            operand: "<image-or-group>".into(),
        });
    }
    Ok(build)
}

pub(super) fn dispatch(
    leaf: Leaf<'_>,
    context: &Context<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    match parse(leaf.operands) {
        Ok(build) => containerd_build(
            &build.operands,
            build.tag.as_deref().unwrap_or("latest"),
            build.push.as_deref(),
            context,
            stdout,
            stderr,
        ),
        Err(error) => super::usage(stderr, &error),
    }
}

fn containerd_build(
    operands: &[String],
    tag: &str,
    push: Option<&str>,
    context: &Context<'_>,
    stdout: &mut dyn Write,
    stderr: &mut dyn Write,
) -> i32 {
    drop(context.credentials.take());
    let declared = &context.project.config.local_images;
    let images = containerd::LocalImages {
        root_context: declared.root_context.clone(),
        images: declared
            .images
            .iter()
            .map(|image| containerd::LocalImage {
                name: image.name.clone(),
                groups: image.groups.clone(),
                context: image.context.clone().into(),
            })
            .collect(),
    };
    let request = containerd::command::BuildRequest {
        root: &context.project.broil_root,
        images: &images,
        operands,
        tag,
        push,
    };
    match containerd::command::build(&request, stdout, stderr) {
        Ok(()) => 0,
        Err(error) => super::report(stderr, &error, 1),
    }
}
