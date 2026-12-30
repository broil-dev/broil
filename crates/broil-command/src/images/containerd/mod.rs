// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod command;
pub mod nerdctl;
pub mod plan;
mod process;
pub mod run;
pub mod scan;
mod summary;

use std::{fmt, path::PathBuf};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalImages {
    pub root_context: Option<String>,
    pub images: Vec<LocalImage>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalImage {
    pub name: String,
    pub groups: Vec<String>,
    pub context: PathBuf,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum FailureClass {
    Configuration,
    Capability,
    Credential,
    Tool,
    Publication,
    Cancellation,
    Storage,
}

impl FailureClass {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Configuration => "configuration",
            Self::Capability => "capability",
            Self::Credential => "credential",
            Self::Tool => "tool",
            Self::Publication => "publication",
            Self::Cancellation => "cancellation",
            Self::Storage => "storage",
        }
    }
}

#[derive(Debug)]
pub struct Error {
    class: FailureClass,
    message: String,
}

impl Error {
    fn new(class: FailureClass, message: impl Into<String>) -> Self {
        Self {
            class,
            message: message.into(),
        }
    }

    fn configuration(message: impl fmt::Display) -> Self {
        Self::new(
            FailureClass::Configuration,
            format!("image build: {message}"),
        )
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.class.name(), self.message)
    }
}

impl std::error::Error for Error {}

fn last_part(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}
