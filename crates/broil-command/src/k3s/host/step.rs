// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mark {
    None,
    Create,
    Rename,
    DirSync,
    UnitPublished,
    Enable,
    Start,
    Removal,
    Write,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Command {
    pub text: String,
    pub code: Option<u8>,
    pub mark: Mark,
}

impl Command {
    pub fn checked(body: impl AsRef<str>, code: u8, mark: Mark) -> Command {
        Command {
            text: format!("{} || exit {code}", body.as_ref()),
            code: Some(code),
            mark,
        }
    }

    pub fn plain(text: impl Into<String>) -> Command {
        Command {
            text: text.into(),
            code: None,
            mark: Mark::None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    pub name: &'static str,
    pub commands: Vec<Command>,
    pub stdout_bound: usize,
}

impl Step {
    pub fn script(&self) -> String {
        self.prefix_script(self.commands.len())
    }

    pub fn prefix_script(&self, n: usize) -> String {
        let mut script = String::new();
        for command in self.commands.iter().take(n) {
            script.push_str(&command.text);
            script.push('\n');
        }
        script
    }

    pub fn codes(&self) -> Vec<u8> {
        self.commands.iter().filter_map(|c| c.code).collect()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum QuoteError {
    Nul,
    Newline,
}

pub fn quote(value: &str) -> Result<String, QuoteError> {
    if value.contains('\0') {
        return Err(QuoteError::Nul);
    }
    if value.contains('\n') {
        return Err(QuoteError::Newline);
    }
    Ok(format!("'{}'", value.replace('\'', r"'\''")))
}

pub(crate) fn q(value: &str) -> String {
    quote(value).expect("a Broil-generated operand holds no NUL or LF")
}
