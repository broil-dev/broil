// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use serde_json::{Value, json};

pub const EFFECTS: [&str; 9] = [
    "modules",
    "sysctl",
    "swap",
    "ntp",
    "cache",
    "executable",
    "profile",
    "nerdctl",
    "buildkit",
];

const ASSETS: [&str; 2] = ["executable", "nerdctl"];

const CACHE_ROOT: &str = "/var/cache/broil";
const K3S_CACHE: &str = "/var/cache/broil/k3s";
const CACHE_LOCK: &str = "/var/cache/broil/k3s/.lock";
const GIB: u64 = 1_073_741_824;
const RESERVE_MS: u64 = 300_000;
const STEP_DEFAULT: &str = "15m";
const OPERATION_DEFAULT: &str = "2h";

pub fn assets() -> Value {
    match super::hosts::index::embedded() {
        Ok(embedded) => Value::Array(
            embedded
                .index
                .assets
                .iter()
                .map(|a| {
                    json!({"id":a.id,"filename":a.filename,"size":a.size,"sha256":a.sha256,
                        "origin":a.origin})
                })
                .collect(),
        ),
        Err(_) => Value::Null,
    }
}

fn version_directory() -> Option<String> {
    let embedded = super::hosts::index::embedded().ok()?;
    Some(format!("{K3S_CACHE}/{}", embedded.index.version))
}

pub(crate) fn cache_paths() -> Option<Vec<(String, String, String)>> {
    let embedded = super::hosts::index::embedded().ok()?;
    let directory = version_directory()?;
    Some(
        embedded
            .index
            .assets
            .iter()
            .map(|a| {
                (
                    a.id.clone(),
                    a.origin.clone(),
                    format!("{directory}/{}", a.filename),
                )
            })
            .collect(),
    )
}

fn pinned_size(id: &str) -> Option<u64> {
    let embedded = super::hosts::index::embedded().ok()?;
    embedded.index.asset(id).map(|a| a.size)
}

fn refusal(failure: &str, boundary: &str, detail: String) -> Value {
    json!({"failure":failure,"boundary":boundary,"detail":detail})
}

fn cache_fact_valid(cache: &Value) -> bool {
    let directory_valid = match &cache["directory"] {
        Value::Null => true,
        Value::String(directory) => {
            directory == CACHE_ROOT
                || directory == K3S_CACHE
                || directory == CACHE_LOCK
                || version_directory().is_some_and(|v| v == *directory)
        }
        _ => false,
    };
    let (Some(entries), Some(paths)) = (cache["entries"].as_array(), cache_paths()) else {
        return false;
    };
    directory_valid
        && entries.len() == paths.len()
        && entries.iter().zip(&paths).all(|(entry, (id, _, path))| {
            entry["id"] == id.as_str()
                && entry["path"] == path.as_str()
                && matches!(
                    entry["status"].as_str(),
                    Some("absent" | "present" | "differing")
                )
        })
}

pub fn cache_refusal(input: &Value) -> Value {
    let machine = input["machine"].as_str().unwrap_or("");
    let target = input["target"].as_str().unwrap_or("");
    let cache = &input["cache"];
    if !cache.is_null() && !cache_fact_valid(cache) {
        return json!({"failure":"integrity","boundary":null,"detail":null});
    }
    if let Some(directory) = cache["directory"].as_str() {
        let detail = if directory == CACHE_LOCK {
            format!(
                "{directory} on {machine} must be a regular file owned by root with one link and mode 0600, so delete it and run k3s provision {target} again"
            )
        } else {
            format!(
                "{directory} on {machine} must be a directory owned by root that group and other cannot write, so make it a root-owned directory with mode 0755, then run k3s provision {target} again"
            )
        };
        return refusal("integrity", "cache", detail);
    }
    let entries = cache["entries"].as_array().map_or(&[][..], Vec::as_slice);
    for entry in entries {
        if entry["status"] == "differing" {
            let size = entry["id"].as_str().and_then(pinned_size);
            let size = size.map_or_else(|| "its pinned".to_owned(), |s| s.to_string());
            return refusal(
                "integrity",
                "cache",
                format!(
                    "{} on {machine} must be a regular file owned by root with one link, mode 0644 or 0600 and {size} bytes, so delete it and run k3s provision {target} again",
                    entry["path"].as_str().unwrap_or("")
                ),
            );
        }
    }
    let missing: Vec<u64> = entries
        .iter()
        .filter(|e| e["status"] == "absent")
        .map(|e| e["id"].as_str().and_then(pinned_size).unwrap_or(u64::MAX))
        .collect();
    if missing.is_empty() {
        return Value::Null;
    }
    let need = missing.iter().fold(0u64, |sum, s| sum.saturating_add(*s));
    let available = cache["available_bytes"].as_u64().unwrap_or(0);
    if available >= need.saturating_add(GIB) {
        return Value::Null;
    }
    let count = missing.len();
    let (noun, verb) = if count == 1 {
        ("asset", "needs")
    } else {
        ("assets", "need")
    };
    refusal(
        "readiness",
        "capacity",
        format!(
            "{machine} has {} MB free for {K3S_CACHE}, and its {count} missing {noun} {verb} {} MB with 1 GiB left free, so free space there, then run k3s provision {target} again",
            available / 1_000_000,
            need.div_ceil(1_000_000)
        ),
    )
}

fn supported(host: &Value) -> bool {
    host["os"] == "ubuntu"
        && host["release"] == "24.04"
        && host["architecture"] == "amd64"
        && host["init"] == "systemd"
}

fn tools_detail(machine: &str, target: &str, missing: &[Value]) -> String {
    use crate::k3s::host::tools;
    let listed: Vec<tools::Tool> = missing
        .iter()
        .filter_map(|t| {
            tools::table()
                .iter()
                .copied()
                .find(|tool| t["path"] == tool.path())
        })
        .collect();
    tools::refusal_detail(machine, target, &listed)
}

fn member_refusal(target: &str, machine: &str, host: &Value, privilege: &Value) -> Value {
    if !supported(host) {
        return refusal(
            "readiness",
            "host-profile",
            format!(
                "{machine} runs {} {} on {}, and K3s members need Ubuntu 24.04 on amd64 with systemd",
                host["os"].as_str().unwrap_or("unknown"),
                host["release"].as_str().unwrap_or("unknown"),
                host["architecture"].as_str().unwrap_or("unknown"),
            ),
        );
    }
    if let Some(missing) = host["missing_tools"].as_array().filter(|m| !m.is_empty()) {
        return refusal("readiness", "tools", tools_detail(machine, target, missing));
    }
    if privilege.is_object() {
        return refusal(
            "readiness",
            "privilege",
            format!(
                "sudo on {machine} asked for a password, so give privilege profile {} a password secret or allow account {} passwordless sudo",
                privilege["profile"].as_str().unwrap_or(""),
                privilege["account"].as_str().unwrap_or(""),
            ),
        );
    }
    let installed = matches!(host["installation"].as_str(), Some("owned" | "claimed"));
    let differing =
        host["executable"]["state"] == "differing" || host["profile"]["state"] == "differing";
    if installed && differing {
        return refusal(
            "ownership",
            "claimed",
            format!(
                "{machine} holds the claim of target {} under action profile sha256:{}, and this Broil pins sha256:{}, so run k3s plan {target} --action recreate --observe",
                host["claim"]["target"].as_str().unwrap_or(target),
                host["profile"]["sha256"].as_str().unwrap_or("unknown"),
                super::protocol::digest(super::PROFILE),
            ),
        );
    }
    if host["lock"] == "held" {
        return refusal(
            "busy",
            "writer",
            super::shared::busy_writer_for("provision", target, None, machine),
        );
    }
    cache_refusal(&json!({"machine":machine,"target":target,"cache":host["cache"]}))
}

pub fn admission(input: &Value) -> Value {
    let target = input["target"].as_str().unwrap_or("");
    for member in input["members"].as_array().map_or(&[][..], Vec::as_slice) {
        let refused = member_refusal(
            target,
            member["machine"].as_str().unwrap_or(""),
            &member["host"],
            &member["privilege"],
        );
        if !refused.is_null() {
            return refused;
        }
    }
    Value::Null
}

pub fn dispatch_timeout_ms(remaining_ms: u64, step_timeout_ms: u64) -> u64 {
    remaining_ms.min(step_timeout_ms.saturating_add(RESERVE_MS))
}

fn duration_ms(value: &str) -> Option<u64> {
    let unit = match value.as_bytes().last()? {
        b's' => 1_000u64,
        b'm' => 60_000,
        b'h' => 3_600_000,
        _ => return None,
    };
    let digits = &value[..value.len() - 1];
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse::<u64>().ok()?.checked_mul(unit)
}

pub fn limit(input: &Value) -> Value {
    if input["action"] != "provision-host" {
        return Value::Null;
    }
    let step = input["step_timeout"].as_str().unwrap_or(STEP_DEFAULT);
    let operation = input["operation_timeout"]
        .as_str()
        .unwrap_or(OPERATION_DEFAULT);
    let (Some(step_ms), Some(remaining)) = (duration_ms(step), input["remaining_ms"].as_u64())
    else {
        return Value::Null;
    };
    if duration_ms(operation).is_none() {
        return Value::Null;
    }
    if step_ms.saturating_add(RESERVE_MS) <= remaining {
        json!(format!("step_timeout ({step})"))
    } else {
        json!(format!("operation_timeout ({operation})"))
    }
}

fn count(value: &str) -> Option<u64> {
    if value.is_empty()
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}

fn lower_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn reason(text: &str, asset: &Value, target: &str, limit: &Value) -> bool {
    let size = asset["size"].as_u64().unwrap_or(0);
    let pin = asset["sha256"].as_str().unwrap_or("");
    if text
        == format!(
            "{CACHE_LOCK}: the lock file must be a regular file owned by root with one link and mode 0600, so delete it and run k3s provision {target} again"
        )
    {
        return true;
    }
    if let Some(directory) = text.strip_suffix(&format!(
        ": must be a directory owned by root that group and other cannot write, so make it a root-owned directory with mode 0755, then run k3s provision {target} again"
    )) {
        return directory == CACHE_ROOT
            || directory == K3S_CACHE
            || version_directory().is_some_and(|v| v == directory);
    }
    if let Some(rest) = asset["path"]
        .as_str()
        .and_then(|p| text.strip_prefix(p))
        .and_then(|r| r.strip_prefix(": "))
    {
        let again = format!(", so delete it and run k3s provision {target} again");
        let Some(rest) = rest.strip_suffix(&again) else {
            return false;
        };
        if rest
            == format!(
                "the entry must be a regular file owned by root with one link, mode 0644 or 0600 and {size} bytes"
            )
        {
            return true;
        }
        return rest
            .strip_prefix("the entry has SHA-256 ")
            .and_then(|r| r.strip_suffix(&format!(", and the pin is {pin}")))
            .is_some_and(|h| lower_hex(h) && h != pin);
    }
    let Some(rest) = asset["origin"]
        .as_str()
        .and_then(|o| text.strip_prefix(o))
        .and_then(|r| r.strip_prefix(": "))
    else {
        return false;
    };
    let fixed = [
        "the redirect from ",
        "redirect ",
        "it redirects more than 5 times",
        "the cache effect reached ",
        "the download passed the pinned ",
        "the download ended after ",
        "the download has SHA-256 ",
        "connecting to ",
        "the certificate of ",
    ];
    if rest == fixed[2] {
        return true;
    }
    if let Some(r) = rest.strip_prefix(fixed[0]) {
        return r
            .strip_suffix(" named no https location")
            .is_some_and(broil_config::k3s::valid_member_name);
    }
    if let Some(r) = rest.strip_prefix(fixed[1]) {
        return r
            .strip_suffix(" leads to a URL that is not https or carries a user name or password")
            .and_then(count)
            .is_some_and(|n| (1..=5).contains(&n));
    }
    if let Some(r) = rest.strip_prefix(fixed[3]) {
        let Some(named) = limit.as_str() else {
            return false;
        };
        let name = named.split(' ').next().unwrap_or("");
        let Some(r) = r
            .strip_prefix(named)
            .and_then(|r| r.strip_prefix(" after "))
        else {
            return false;
        };
        let tail = format!(" of {size} bytes, so raise {name} or fill the cache offline");
        return r
            .strip_suffix(&tail)
            .and_then(count)
            .is_some_and(|done| done <= size);
    }
    if let Some(r) = rest.strip_prefix(fixed[4]) {
        return r == format!("{size} bytes");
    }
    if let Some(r) = rest.strip_prefix(fixed[5]) {
        return r
            .strip_suffix(&format!(" of {size} bytes"))
            .and_then(count)
            .is_some_and(|done| done < size);
    }
    if let Some(r) = rest.strip_prefix(fixed[6]) {
        return r
            .strip_suffix(&format!(", and the pin is {pin}"))
            .is_some_and(|h| lower_hex(h) && h != pin);
    }
    if let Some(r) = rest.strip_prefix(fixed[7]) {
        return r
            .strip_suffix(" failed")
            .is_some_and(broil_config::k3s::valid_member_name);
    }
    if let Some(r) = rest.strip_prefix(fixed[8]) {
        return r
            .strip_suffix(" does not verify")
            .is_some_and(broil_config::k3s::valid_member_name);
    }
    let Some((host, r)) = rest.split_once(' ') else {
        return false;
    };
    if !broil_config::k3s::valid_member_name(host) {
        return false;
    }
    if r == "sent nothing for 30 seconds" {
        return true;
    }
    if let Some(status) = r.strip_prefix("answered HTTP ") {
        return status.len() == 3
            && count(status).is_some_and(|s| (100..=599).contains(&s) && s != 200);
    }
    r.strip_prefix("announced ")
        .and_then(|r| r.strip_suffix(&format!(" bytes, and the pin is {size}")))
        .and_then(count)
        .is_some_and(|announced| announced > size)
}

pub fn valid_rows(input: &Value) -> bool {
    let Some(rows) = input["rows"].as_array() else {
        return false;
    };
    let Ok(embedded) = super::hosts::index::embedded() else {
        return false;
    };
    let Some(directory) = version_directory() else {
        return false;
    };
    let target = input["target"].as_str().unwrap_or("");
    rows.len() == embedded.index.assets.len()
        && rows.iter().zip(&embedded.index.assets).all(|(row, asset)| {
            let keys = row.as_object().is_some_and(|o| {
                o.len() == 4
                    && ["id", "outcome", "source", "reason"]
                        .iter()
                        .all(|k| o.contains_key(*k))
            });
            let shape = match (row["outcome"].as_str(), row["source"].as_str()) {
                (Some("unchanged"), Some("cache")) | (Some("done"), Some("download")) => true,
                (Some("not-run"), None) => row["source"].is_null(),
                (Some("failed"), Some("cache" | "download")) => true,
                (Some("failed"), None) => row["source"].is_null(),
                _ => false,
            };
            let described = json!({"origin":asset.origin,"size":asset.size,"sha256":asset.sha256,
                "path":format!("{directory}/{}", asset.filename)});
            let reasoned = match row["reason"].as_str() {
                None => row["reason"].is_null(),
                Some(text) => {
                    row["outcome"] == "failed" && reason(text, &described, target, &input["limit"])
                }
            };
            keys && row["id"] == asset.id.as_str() && shape && reasoned
        })
}

pub fn failure(input: &Value) -> Value {
    let failed = |effects: &[&str]| {
        input["effects"].as_array().is_some_and(|rows| {
            rows.iter().any(|r| {
                r["outcome"] == "failed"
                    && r["effect"].as_str().is_some_and(|e| effects.contains(&e))
            })
        })
    };
    if failed(&ASSETS) && input["failure"] == "integrity" {
        return json!({"failure":"integrity","detail":"asset"});
    }
    if failed(&["cache"]) {
        match input["failure"].as_str() {
            Some("integrity") => return json!({"failure":"integrity","detail":"asset"}),
            Some(body @ ("transport" | "timeout")) => {
                return json!({"failure":body,"detail":"download"});
            }
            _ => {}
        }
    }
    json!({"failure":input["failure"],"detail":null})
}

const RECREATED: [&str; 3] = ["foreign", "residue", "claimed"];

pub fn outcome(input: &Value) -> Value {
    let members = input["members"].as_array().map_or(&[][..], Vec::as_slice);
    let any = |o: &str| members.iter().any(|m| m["outcome"] == o);
    let outcome = if input["cancelled"] == true {
        "cancelled"
    } else if any("interrupted") {
        "interrupted"
    } else if any("failed") {
        "failed"
    } else {
        "succeeded"
    };
    let (choice, subject) = if outcome != "succeeded" {
        ("rerun", Value::Null)
    } else {
        members
            .iter()
            .find(|m| {
                m["installation"]
                    .as_str()
                    .is_some_and(|i| RECREATED.contains(&i))
            })
            .map_or(("none", Value::Null), |m| ("recreate", m["member"].clone()))
    };
    json!({"outcome":outcome,"recovery":{"choice":choice,"operation":null,"subject":subject}})
}
