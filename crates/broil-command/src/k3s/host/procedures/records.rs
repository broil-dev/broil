// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub(super) mod host_io;

use super::super::status::HostFailure;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect {
    Done,
    Unchanged,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Records {
    pub claim: Value,
    pub ownership: Value,
    pub profile_sha256: String,
}

impl Records {
    pub fn owner(&self) -> &str {
        self.ownership["owner"].as_str().unwrap_or("")
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub stdout: Vec<u8>,
    pub status: u32,
}

pub(super) const PART_SUFFIX: &str = "; printf '\\036%s\\n' \"$?\"";

const RS: u8 = 0x1e;

pub fn parts(stdout: &[u8], count: usize) -> Result<Vec<Part>, HostFailure> {
    let mut out = Vec::with_capacity(count);
    let mut rest = stdout;
    for _ in 0..count {
        let rs = rest
            .iter()
            .position(|b| *b == RS)
            .ok_or_else(HostFailure::integrity)?;
        let output = &rest[..rs];
        let after = &rest[rs + 1..];
        let lf = after
            .iter()
            .position(|b| *b == b'\n')
            .ok_or_else(HostFailure::integrity)?;
        let digits = &after[..lf];
        if digits.is_empty() || digits.len() > 10 || !digits.iter().all(u8::is_ascii_digit) {
            return Err(HostFailure::integrity());
        }
        let status = std::str::from_utf8(digits)
            .map_err(|_| HostFailure::integrity())?
            .parse::<u32>()
            .map_err(|_| HostFailure::integrity())?;
        out.push(Part {
            stdout: output.to_vec(),
            status,
        });
        rest = &after[lf + 1..];
    }
    if !rest.is_empty() {
        return Err(HostFailure::integrity());
    }
    Ok(out)
}
