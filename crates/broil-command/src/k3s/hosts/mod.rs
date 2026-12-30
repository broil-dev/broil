// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub(crate) mod index;
mod upstream;

pub(crate) use super::state::{Failure, Result};

fn require(condition: bool, failure: Failure) -> Result<()> {
    if condition { Ok(()) } else { Err(failure) }
}
