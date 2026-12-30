// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0
//! The `local_images` declarations, secret references and the image-reference
//! syntax. These types contain references, never acquired secrets.

pub mod reference;

/// Root `local_images`, images in declaration order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocalImagesDefinition {
    pub root_context: Option<String>,
    pub images: Vec<LocalImageDefinition>,
}

/// One local image. `groups` lists each group once, in first-listed order;
/// `context` is the declared relative path, or the image name when absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalImageDefinition {
    pub name: String,
    pub groups: Vec<String>,
    pub context: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretReference {
    pub set: String,
    pub key: String,
}

pub fn valid_name(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-".contains(&c))
}
