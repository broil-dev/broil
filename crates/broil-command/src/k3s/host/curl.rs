// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{
    paths::Paths,
    primitive::ParseError,
    status::FailureClass,
    step::{Command, Mark, Step, q},
    tools::Tool,
};

pub const WRITE_OUT_BOUND: usize = 16384;
pub const MAX_REDIRECTS: usize = 5;

pub fn hop(
    paths: &Paths,
    partial: &str,
    first: bool,
    max_time_secs: u64,
    max_filesize: u64,
) -> Step {
    let partial = q(&paths.at(partial));
    let mut commands = Vec::new();
    if first {
        commands.push(Command::plain("set -C"));
        commands.push(Command::checked(
            format!("{} </dev/null > {partial}", paths.tool(Tool::Cat)),
            10,
            Mark::Create,
        ));
    }
    commands.push(Command::checked(
        format!(
            "{} -q --silent --show-error --max-redirs 0 --proto =https --tlsv1.2 --connect-timeout 30 \
--speed-limit 1 --speed-time 30 --max-time {max_time_secs} --max-filesize {max_filesize} \
-H 'Accept-Encoding: identity' -A 'broil-k3s-host/1' --noproxy '*' --output {partial} \
--write-out '%{{exitcode}}\\n%{{http_code}}\\n%header{{location}}\\n%header{{content-length}}\\n%{{size_download}}\\n' \
--config -",
            paths.tool(Tool::Curl)
        ),
        20,
        Mark::Write,
    ));
    Step {
        name: if first { "curl-first-hop" } else { "curl-hop" },
        commands,
        stdout_bound: WRITE_OUT_BOUND,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UrlError {
    Unquotable,
}

pub fn hop_payload(url: &str) -> Result<Vec<u8>, UrlError> {
    if url.is_empty() || url.contains(['"', '\\', '\n', '\r', '\0']) {
        return Err(UrlError::Unquotable);
    }
    Ok(format!("url = \"{url}\"\n").into_bytes())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteOut {
    pub exitcode: u32,
    pub http_code: u16,
    pub location: Option<String>,
    pub content_length: Option<u64>,
    pub size_download: u64,
}

fn number<T: std::str::FromStr>(field: &str) -> Result<T, ParseError> {
    if field.is_empty() || !field.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseError::Malformed);
    }
    field.parse().map_err(|_| ParseError::Malformed)
}

pub fn parse_write_out(stdout: &[u8]) -> Result<WriteOut, ParseError> {
    let text = std::str::from_utf8(stdout).map_err(|_| ParseError::Malformed)?;
    let body = text.strip_suffix('\n').ok_or(ParseError::Malformed)?;
    let fields: Vec<&str> = body.split('\n').collect();
    let [exitcode, http, location, length, size] = fields[..] else {
        return Err(ParseError::Malformed);
    };
    Ok(WriteOut {
        exitcode: number(exitcode)?,
        http_code: number(http)?,
        location: (!location.is_empty()).then(|| location.to_owned()),
        content_length: if length.is_empty() {
            None
        } else {
            Some(number(length)?)
        },
        size_download: number(size)?,
    })
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Limit<'a> {
    StepTimeout(&'a str),
    OperationTimeout(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopContext<'a> {
    pub origin: &'a str,
    pub url: &'a str,
    pub redirects: usize,
    pub pinned_size: u64,
    pub deadline_reached: bool,
    pub limit: Limit<'a>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownloadFailure {
    pub failure: FailureClass,
    pub detail: &'static str,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hop {
    Redirect(String),
    Complete { size: u64 },
    Failed(DownloadFailure),
}

fn dns_name(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    host.len() <= 253
        && labels.iter().all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
        && labels
            .last()
            .is_some_and(|last| !last.bytes().all(|b| b.is_ascii_digit()))
}

enum Location {
    Follow,
    NoHttps,
    NotHttps,
}

fn authority(rest: &str) -> &str {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    &rest[..end]
}

fn scheme(url: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = url.split_once("://")?;
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    valid.then_some((scheme, rest))
}

fn host_of(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn check_location(location: &str) -> Location {
    let Some((scheme, rest)) = scheme(location) else {
        return Location::NoHttps;
    };
    if !scheme.eq_ignore_ascii_case("https") {
        return Location::NotHttps;
    }
    let authority = authority(rest);
    if authority.contains('@') {
        return Location::NotHttps;
    }
    if dns_name(host_of(authority)) {
        Location::Follow
    } else {
        Location::NoHttps
    }
}

fn hop_host(url: &str) -> &str {
    match scheme(url) {
        Some((_, rest)) => host_of(authority(rest)),
        None => url,
    }
}

pub fn next(ctx: &HopContext<'_>, out: &WriteOut) -> Hop {
    let host = hop_host(ctx.url);
    let pin = ctx.pinned_size;
    let fail = |failure: FailureClass, detail: &'static str, reason: String| {
        Hop::Failed(DownloadFailure {
            failure,
            detail,
            reason: format!("{}: {reason}", ctx.origin),
        })
    };
    let transport = |reason: String| fail(FailureClass::Transport, "download", reason);
    let asset = |reason: String| fail(FailureClass::Integrity, "asset", reason);
    match out.exitcode {
        0 => match out.http_code {
            200 => Hop::Complete {
                size: out.size_download,
            },
            301 | 302 | 303 | 307 | 308 => {
                if ctx.redirects >= MAX_REDIRECTS {
                    return transport(format!("it redirects more than {MAX_REDIRECTS} times"));
                }
                let location = out.location.as_deref().unwrap_or("");
                match check_location(location) {
                    Location::Follow => Hop::Redirect(location.to_owned()),
                    Location::NoHttps => {
                        transport(format!("the redirect from {host} named no https location"))
                    }
                    Location::NotHttps => transport(format!(
                        "redirect {} leads to a URL that is not https or carries a user name or password",
                        ctx.redirects + 1
                    )),
                }
            }
            other => transport(format!("{host} answered HTTP {other}")),
        },
        60 => transport(format!("the certificate of {host} does not verify")),
        28 if ctx.deadline_reached => {
            let (name, value) = match ctx.limit {
                Limit::StepTimeout(value) => ("step_timeout", value),
                Limit::OperationTimeout(value) => ("operation_timeout", value),
            };
            fail(
                FailureClass::Timeout,
                "download",
                format!(
                    "the cache effect reached {name} ({value}) after {} of {pin} bytes, so raise {name} or fill the cache offline",
                    out.size_download
                ),
            )
        }
        28 => transport(format!("{host} sent nothing for 30 seconds")),
        63 => match out.content_length {
            Some(length) if length > pin => asset(format!(
                "{host} announced {length} bytes, and the pin is {pin}"
            )),
            _ => asset(format!("the download passed the pinned {pin} bytes")),
        },
        18 | 23 | 56 => asset(format!(
            "the download ended after {} of {pin} bytes",
            out.size_download
        )),
        _ => transport(format!("connecting to {host} failed")),
    }
}
