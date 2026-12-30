// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub(super) mod kit;

use crate::k3s::hosts::index;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asset {
    pub id: String,
    pub filename: String,
    pub size: u64,
    pub sha256: String,
    pub origin: String,
}

pub fn index_assets() -> Vec<Asset> {
    let embedded = index::embedded().expect("the compiled-in bootstrap index decodes");
    embedded
        .index
        .assets
        .iter()
        .map(|a| Asset {
            id: a.id.clone(),
            filename: a.filename.clone(),
            size: a.size,
            sha256: a.sha256.clone(),
            origin: a.origin.clone(),
        })
        .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectOutcome {
    Done,
    Unchanged,
    Failed,
    Interrupted,
    NotRun,
}

impl EffectOutcome {
    pub fn name(self) -> &'static str {
        match self {
            EffectOutcome::Done => "done",
            EffectOutcome::Unchanged => "unchanged",
            EffectOutcome::Failed => "failed",
            EffectOutcome::Interrupted => "interrupted",
            EffectOutcome::NotRun => "not-run",
        }
    }
}
