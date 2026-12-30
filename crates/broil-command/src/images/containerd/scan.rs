// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::LocalImages;

pub const DOCKERFILE_LIMIT: usize = 1_048_576;
pub const REFERENCE_LIMIT: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Parent {
    pub image: String,
    pub context: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scan {
    pub parents: Vec<Parent>,
    pub baseimage: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScanError {
    Variable {
        line: usize,
        instruction: String,
    },
    Reserved {
        reference: String,
    },
    TooLarge,
    TooManyReferences,
}

struct Instruction {
    line: usize,
    text: String,
}

pub fn scan(dockerfile: &[u8], images: &LocalImages) -> Result<Scan, ScanError> {
    if dockerfile.len() > DOCKERFILE_LIMIT {
        return Err(ScanError::TooLarge);
    }
    let text = String::from_utf8_lossy(dockerfile);
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut classifier = Classifier {
        images,
        stages: Vec::new(),
        count: 0,
        scan: Scan {
            parents: Vec::new(),
            baseimage: false,
        },
    };
    for instruction in instructions(text) {
        classifier.instruction(&instruction)?;
    }
    Ok(classifier.scan)
}

fn instructions(text: &str) -> Vec<Instruction> {
    let lines: Vec<&str> = text
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let mut escape = '\\';
    let mut at = 0;
    while at < lines.len() {
        let Some((name, value)) = directive(lines[at]) else {
            break;
        };
        if name.eq_ignore_ascii_case("escape") && (value == "\\" || value == "`") {
            escape = if value == "`" { '`' } else { '\\' };
        }
        at += 1;
    }
    let mut found = Vec::new();
    while at < lines.len() {
        let first = lines[at].trim_start_matches([' ', '\t']);
        at += 1;
        let start = at;
        if first.is_empty() || first.starts_with('#') {
            continue;
        }
        let (mut text, mut ended) = continuation(first, escape);
        while !ended && at < lines.len() {
            let next = lines[at];
            at += 1;
            let trimmed = next.trim_start_matches([' ', '\t']);
            if trimmed.starts_with('#') || trimmed.trim_end_matches([' ', '\t']).is_empty() {
                continue;
            }
            let (more, end) = continuation(next, escape);
            text.push_str(&more);
            ended = end;
        }
        for (strip_tabs, delimiter) in heredocs(&text) {
            while at < lines.len() {
                let body = lines[at];
                at += 1;
                let body = if strip_tabs {
                    body.trim_start_matches('\t')
                } else {
                    body
                };
                if body == delimiter {
                    break;
                }
            }
        }
        found.push(Instruction {
            line: start,
            text: text.trim_end_matches([' ', '\t']).to_string(),
        });
    }
    found
}

fn directive(line: &str) -> Option<(&str, &str)> {
    let rest = line.trim_start_matches([' ', '\t']).strip_prefix('#')?;
    let (name, value) = rest.split_once('=')?;
    let name = name.trim_matches([' ', '\t']);
    let mut chars = name.chars();
    if !chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        || !chars.all(|c| c.is_ascii_alphanumeric())
    {
        return None;
    }
    let value = value.trim_matches([' ', '\t']);
    (!value.is_empty()).then_some((name, value))
}

fn continuation(line: &str, escape: char) -> (String, bool) {
    let trimmed = line.trim_end_matches([' ', '\t']);
    match trimmed.strip_suffix(escape) {
        Some(rest) => (rest.to_string(), false),
        None => (line.to_string(), true),
    }
}

fn heredocs(text: &str) -> Vec<(bool, String)> {
    let mut words = text.split_whitespace();
    let Some(mut command) = words.next().map(str::to_ascii_lowercase) else {
        return Vec::new();
    };
    if command == "onbuild" {
        match words.next() {
            Some(inner) => command = inner.to_ascii_lowercase(),
            None => return Vec::new(),
        }
    }
    if !matches!(command.as_str(), "run" | "copy" | "add") {
        return Vec::new();
    }
    words
        .filter_map(|word| {
            let word = word.trim_start_matches(|c: char| c.is_ascii_digit());
            let rest = word.strip_prefix("<<")?;
            let (strip, rest) = match rest.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, rest),
            };
            let delimiter = ['\'', '"']
                .iter()
                .find_map(|q| rest.strip_prefix(*q).and_then(|r| r.strip_suffix(*q)))
                .unwrap_or(rest);
            (!delimiter.is_empty() && !delimiter.contains('<'))
                .then(|| (strip, delimiter.to_string()))
        })
        .collect()
}

struct Classifier<'a> {
    images: &'a LocalImages,
    stages: Vec<String>,
    count: usize,
    scan: Scan,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    From,
    Other,
}

impl Classifier<'_> {
    fn instruction(&mut self, instruction: &Instruction) -> Result<(), ScanError> {
        let mut words = instruction.text.split_whitespace();
        let Some(command) = words.next() else {
            return Ok(());
        };
        match command.to_ascii_lowercase().as_str() {
            "from" => {
                let mut rest = words.skip_while(|w| w.starts_with("--"));
                let Some(image) = rest.next() else {
                    return Ok(());
                };
                self.reference(image, Source::From, instruction)?;
                if rest.next().is_some_and(|w| w.eq_ignore_ascii_case("as")) {
                    if let Some(stage) = rest.next() {
                        self.stages.push(stage.to_ascii_lowercase());
                    }
                }
            }
            "copy" => {
                for flag in words.take_while(|w| w.starts_with("--")) {
                    if let Some(reference) = flag.strip_prefix("--from=") {
                        self.reference(reference, Source::Other, instruction)?;
                    }
                }
            }
            "run" => {
                for flag in words.take_while(|w| w.starts_with("--")) {
                    let Some(options) = flag.strip_prefix("--mount=") else {
                        continue;
                    };
                    for (key, value) in options.split(',').filter_map(|o| o.split_once('=')) {
                        if key.eq_ignore_ascii_case("from") {
                            self.reference(value, Source::Other, instruction)?;
                        }
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn reference(
        &mut self,
        reference: &str,
        source: Source,
        instruction: &Instruction,
    ) -> Result<(), ScanError> {
        self.count += 1;
        if self.count > REFERENCE_LIMIT {
            return Err(ScanError::TooManyReferences);
        }
        let lowered = reference.to_ascii_lowercase();
        if self.stages.contains(&lowered)
            || (!reference.is_empty() && reference.bytes().all(|b| b.is_ascii_digit()))
            || self.images.root_context.as_deref() == Some(reference)
            || reference == "scratch"
        {
            return Ok(());
        }
        if reference.contains('$') {
            return match source {
                Source::From => Err(ScanError::Variable {
                    line: instruction.line,
                    instruction: instruction.text.clone(),
                }),
                Source::Other => Ok(()),
            };
        }
        if reference.contains('@') {
            return Ok(());
        }
        let (name, tag) = split_tag(reference);
        let normalized = normalize(name);
        if let Some(reserved) = normalized.strip_prefix("docker.io/broil/") {
            if reserved == "baseimage" && matches!(tag, None | Some("latest")) {
                self.scan.baseimage = true;
                return Ok(());
            }
            return Err(ScanError::Reserved {
                reference: reference.into(),
            });
        }
        let Some(image) = self
            .images
            .images
            .iter()
            .find(|i| normalize(&i.name) == normalized)
        else {
            return Ok(());
        };
        let parent = Parent {
            image: image.name.clone(),
            context: familiar(&normalized, tag),
        };
        if !self.scan.parents.contains(&parent) {
            self.scan.parents.push(parent);
        }
        Ok(())
    }
}

fn split_tag(reference: &str) -> (&str, Option<&str>) {
    let slash = reference.rfind('/').map_or(0, |i| i + 1);
    match reference[slash..].rfind(':') {
        Some(colon) => (
            &reference[..slash + colon],
            Some(&reference[slash + colon + 1..]),
        ),
        None => (reference, None),
    }
}

fn normalize(name: &str) -> String {
    let (domain, path) = match name.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            (first, rest.to_string())
        }
        _ => ("docker.io", name.to_string()),
    };
    let domain = if domain == "index.docker.io" {
        "docker.io"
    } else {
        domain
    };
    let path = if domain == "docker.io" && !path.contains('/') {
        format!("library/{path}")
    } else {
        path
    };
    format!("{domain}/{path}")
}

fn familiar(normalized: &str, tag: Option<&str>) -> String {
    let name = match normalized.strip_prefix("docker.io/") {
        Some(path) => match path.strip_prefix("library/") {
            Some(short) if !short.contains('/') => short,
            _ => path,
        },
        None => normalized,
    };
    match tag {
        Some(tag) if tag != "latest" => format!("{name}:{tag}"),
        _ => name.to_string(),
    }
}
