// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use std::collections::BTreeSet;

use broil_core::error::{ConfigError, SchemaError};
use broil_core::images::*;
use broil_core::secrets::{valid_key, valid_set};

use crate::raw::RawValue;

fn invalid(path: &str, expected: &str) -> ConfigError {
    ConfigError::Schema(SchemaError::InvalidImageValue {
        key_path: path.into(),
        expected: expected.into(),
    })
}

fn pairs<'a>(
    value: &'a RawValue,
    path: &str,
    nullable: bool,
) -> Result<&'a [(RawValue, RawValue)], ConfigError> {
    match value {
        RawValue::Map(pairs) => Ok(pairs),
        RawValue::Null if nullable => Ok(&[]),
        _ => Err(invalid(
            path,
            if nullable {
                "a mapping or null"
            } else {
                "a non-null mapping"
            },
        )),
    }
}

fn key<'a>(value: &'a RawValue, path: &str) -> Result<&'a str, ConfigError> {
    match value {
        RawValue::Str(s) if !s.contains('\0') => Ok(s),
        _ => Err(invalid(path, "a mapping with NUL-free string keys")),
    }
}

fn text(value: &RawValue, path: &str) -> Result<String, ConfigError> {
    match value {
        RawValue::Str(s) if !s.contains('\0') => Ok(s.clone()),
        _ => Err(invalid(path, "a NUL-free string")),
    }
}

fn nonempty(value: &RawValue, path: &str) -> Result<String, ConfigError> {
    let s = text(value, path)?;
    if s.is_empty() {
        return Err(invalid(path, "a non-empty string"));
    }
    Ok(s)
}

fn required<T>(value: Option<T>, path: &str) -> Result<T, ConfigError> {
    value.ok_or_else(|| invalid(path, "present (required field)"))
}

fn unknown(path: &str) -> ConfigError {
    ConfigError::Schema(SchemaError::UnknownKey {
        key_path: path.into(),
    })
}

fn sequence<'a>(value: &'a RawValue, path: &str) -> Result<&'a [RawValue], ConfigError> {
    match value {
        RawValue::Seq(s) => Ok(s),
        _ => Err(invalid(path, "a sequence")),
    }
}

pub(crate) fn secret_reference(
    value: &RawValue,
    path: &str,
) -> Result<SecretReference, ConfigError> {
    let (mut set, mut secret_key) = (None, None);
    for (k, v) in pairs(value, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "set" => {
                let s = nonempty(v, &p)?;
                if !valid_set(&s, true) {
                    return Err(invalid(&p, "an explicit project/set reference"));
                }
                set = Some(s);
            }
            "key" => {
                let s = nonempty(v, &p)?;
                if !valid_key(&s) {
                    return Err(invalid(&p, "an addressable literal secret key"));
                }
                secret_key = Some(s);
            }
            _ => return Err(unknown(&p)),
        }
    }
    Ok(SecretReference {
        set: required(set, &format!("{path}.set"))?,
        key: required(secret_key, &format!("{path}.key"))?,
    })
}

const LOCAL_IMAGES_BOUND: usize = 256;

pub(crate) fn local_images(
    value: &RawValue,
    path: &str,
) -> Result<LocalImagesDefinition, ConfigError> {
    let entries = pairs(value, path, true)?;
    let declared = entries
        .iter()
        .filter(|(k, _)| !matches!(k, RawValue::Str(name) if name == "root_context"))
        .count();
    if declared > LOCAL_IMAGES_BOUND {
        return Err(invalid(
            path,
            &format!("at most {LOCAL_IMAGES_BOUND} local images"),
        ));
    }
    let mut result = LocalImagesDefinition::default();
    let mut seen = BTreeSet::new();
    for (k, v) in entries {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        if !seen.insert(k) {
            return Err(invalid(&p, "a unique mapping key"));
        }
        if k == "root_context" {
            let name = local_string(v, &p)?;
            if !valid_local_name(&name) {
                return Err(invalid(&p, "a context name"));
            }
            result.root_context = Some(name);
            continue;
        }
        if let Some(expected) = image_name_rejection(k) {
            return Err(invalid(&p, expected));
        }
        result.images.push(local_image(k, v, &p)?);
    }
    Ok(result)
}

fn local_image(
    name: &str,
    value: &RawValue,
    path: &str,
) -> Result<LocalImageDefinition, ConfigError> {
    let RawValue::Map(fields) = value else {
        return Err(invalid(path, "a mapping"));
    };
    let (mut groups, mut context) = (Vec::<String>::new(), None);
    for (k, v) in fields {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "groups" => {
                let values = sequence(v, &p)?;
                if values.is_empty() {
                    return Err(invalid(&p, "a non-empty sequence"));
                }
                for (i, v) in values.iter().enumerate() {
                    let p = format!("{p}.{i}");
                    let group = local_string(v, &p)?;
                    if !valid_local_name(&group) {
                        return Err(invalid(&p, "a group name"));
                    }
                    if !groups.contains(&group) {
                        groups.push(group);
                    }
                }
            }
            "context" => {
                let declared = local_string(v, &p)?;
                if !stays_inside_root(&declared) {
                    return Err(invalid(&p, "a directory inside the project root"));
                }
                context = Some(declared);
            }
            _ => return Err(unknown(&p)),
        }
    }
    Ok(LocalImageDefinition {
        name: name.into(),
        groups,
        context: context.unwrap_or_else(|| name.into()),
    })
}

fn local_string(value: &RawValue, path: &str) -> Result<String, ConfigError> {
    match value {
        RawValue::Str(s) => Ok(s.clone()),
        _ => Err(ConfigError::Schema(SchemaError::NonStringValue {
            key_path: path.into(),
        })),
    }
}

fn valid_local_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn stays_inside_root(context: &str) -> bool {
    if context.is_empty() || context.starts_with('/') || context.contains('\0') {
        return false;
    }
    let mut depth = 0usize;
    for segment in context.split('/') {
        match segment {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return false,
            },
            _ => depth += 1,
        }
    }
    true
}

fn image_name_rejection(name: &str) -> Option<&'static str> {
    const TAG: &str = "an image name without a tag or digest. Pass the tag with --tag";
    const LOWERCASE: &str = "a lowercase image name";
    const HOST: &str =
        "an image name whose first part is a registry host, such as registry.example.com/hello";
    let last = name.rsplit('/').next().unwrap_or(name);
    if name.contains('@') || last.contains(':') {
        return Some(TAG);
    }
    if name.bytes().any(|b| b.is_ascii_uppercase()) {
        return Some(LOWERCASE);
    }
    let Some((host, path)) = name.split_once('/') else {
        return Some(HOST);
    };
    if !(host.contains('.') || host.contains(':') || host == "localhost") {
        return Some(HOST);
    }
    if name.len() > 255
        || name.starts_with("docker.io/broil/")
        || !valid_registry_host(host)
        || !path.split('/').all(valid_name_component)
    {
        return Some(LOWERCASE);
    }
    None
}

fn valid_registry_host(host: &str) -> bool {
    let (name, port) = match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    };
    let name_valid = name == "localhost"
        || name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    name_valid && port.is_none_or(valid_port)
}

fn valid_port(port: &str) -> bool {
    (1..=5).contains(&port.len())
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
}

fn valid_name_component(component: &str) -> bool {
    let bytes = component.as_bytes();
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    let mut i = 0;
    loop {
        let start = i;
        while i < bytes.len() && alphanumeric(bytes[i]) {
            i += 1;
        }
        if i == start {
            return false;
        }
        if i == bytes.len() {
            return true;
        }
        match bytes[i] {
            b'.' => i += 1,
            b'_' => {
                i += 1;
                if bytes.get(i) == Some(&b'_') {
                    i += 1;
                }
            }
            b'-' => {
                while bytes.get(i) == Some(&b'-') {
                    i += 1;
                }
            }
            _ => return false,
        }
    }
}
