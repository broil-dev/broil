// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Error, FailureClass, run::Exit};
use std::time::Duration;

pub(super) enum Detail<'a> {
    Elapsed(Duration),
    PushRefused(&'a str),
    Stopped,
}

pub(super) enum Line<'a> {
    Built {
        reference: &'a str,
        elapsed: Duration,
    },
    Pushed {
        reference: &'a str,
    },
    Failed {
        reference: &'a str,
        detail: Detail<'a>,
    },
    Skipped {
        reference: &'a str,
        needs: Option<&'a str>,
    },
}

pub(super) fn line(line: &Line<'_>, width: usize) -> String {
    let (word, reference, detail) = match line {
        Line::Built { reference, elapsed } => {
            ("built", reference, format!("{:>5}", time(*elapsed)))
        }
        Line::Pushed { reference } => return format!("{:<8}{reference}", "pushed"),
        Line::Failed { reference, detail } => (
            "failed",
            reference,
            match detail {
                Detail::Elapsed(elapsed) => format!("{:>5}", time(*elapsed)),
                Detail::PushRefused(reason) => format!("(push refused: {reason})"),
                Detail::Stopped => "(stopped)".into(),
            },
        ),
        Line::Skipped { reference, needs } => (
            "skipped",
            reference,
            match needs {
                Some(image) => format!("(needs {image})"),
                None => "(stopped)".into(),
            },
        ),
    };
    format!("{word:<8}{reference:<width$}{detail}")
}

fn time(elapsed: Duration) -> String {
    let seconds = elapsed.as_secs();
    if seconds < 60 {
        format!("{seconds}s")
    } else if seconds < 3600 {
        format!("{}m{:02}s", seconds / 60, seconds % 60)
    } else {
        format!(
            "{}h{:02}m{:02}s",
            seconds / 3600,
            seconds % 3600 / 60,
            seconds % 60
        )
    }
}

pub(super) struct Outcome<'a> {
    pub(super) built: usize,
    pub(super) pushed: usize,
    pub(super) failed: usize,
    pub(super) skipped: usize,
    pub(super) push_failed: usize,
    pub(super) host: Option<&'a str>,
}

pub(super) fn total(outcome: &Outcome<'_>) -> String {
    let images = if outcome.built == 1 {
        "image"
    } else {
        "images"
    };
    let mut total = format!("{} {images} built into K3s's containerd", outcome.built);
    if let Some(host) = outcome.host {
        if outcome.pushed == outcome.built
            && outcome.failed == 0
            && outcome.skipped == 0
            && outcome.push_failed == 0
        {
            total.push_str(&format!(" and pushed to {host}"));
            return total;
        }
        if outcome.pushed != 0 {
            total.push_str(&format!(", {} pushed to {host}", outcome.pushed));
        }
    }
    for (count, part) in [
        (outcome.failed, "failed"),
        (outcome.skipped, "skipped"),
        (outcome.push_failed, "push failed"),
    ] {
        if count != 0 {
            total.push_str(&format!(", {count} {part}"));
        }
    }
    total
}

pub(super) fn loopback(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.as_str();
    let name = if host.starts_with('[') {
        host.split_inclusive(']').next().unwrap_or(host)
    } else {
        host.split(':').next().unwrap_or(host)
    };
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

pub(super) struct PushFailure {
    pub(super) class: FailureClass,
    pub(super) reason: String,
    message: String,
}

impl PushFailure {
    pub(super) fn classify(host: &str, image: &str, exit: Exit, output: &[u8]) -> Self {
        let output = String::from_utf8_lossy(output);
        if let Some(reason) = ["401 Unauthorized", "403 Forbidden"]
            .into_iter()
            .find(|r| output.contains(r))
        {
            return Self {
                class: FailureClass::Credential,
                reason: reason.into(),
                message: format!(
                    "image build: {host} refused the push of {image} ({reason}). \
                     Log in with broil nerdctl login {host}"
                ),
            };
        }
        if let Some(reason) = [
            "connection refused",
            "no such host",
            "i/o timeout",
            "connection reset",
        ]
        .into_iter()
        .find(|r| output.contains(r))
        {
            return Self {
                class: FailureClass::Publication,
                reason: reason.into(),
                message: format!(
                    "image build: {host} did not answer the push of {image} ({reason})"
                ),
            };
        }
        Self::other(host, image, format!("nerdctl push {}", exit.describe()))
    }

    pub(super) fn other(host: &str, image: &str, reason: String) -> Self {
        Self {
            class: FailureClass::Publication,
            message: format!(
                "image build: the push of {image} to {host} failed ({reason}). \
                 Its nerdctl output is above"
            ),
            reason,
        }
    }

    pub(super) fn error(&self) -> Error {
        Error::new(self.class, self.message.clone())
    }
}
