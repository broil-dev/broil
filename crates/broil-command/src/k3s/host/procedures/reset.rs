// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::assets::kit::{Conn, integrity};
use super::inspect::{self, K3S, OWNERS};
use crate::k3s::host::{
    Host, LockMode, LockName, Paths, Privilege,
    status::{FailureClass, HostFailure, LockStatus},
    step::{Command, Mark, QuoteError, Step, q, quote},
};
use serde_json::Value;
use std::time::Duration;
use tokio::time::Instant;

pub const KEPT_NAMESPACES: [&str; 4] = ["default", "kube-node-lease", "kube-public", "kube-system"];
const BOOTSTRAP: [(&str, &str); 3] = [
    ("ConfigMap", "kube-root-ca.crt"),
    ("Service", "kubernetes"),
    ("ServiceAccount", "default"),
];
const KINDS: [(&str, &str); 44] = [
    ("configmaps", "ConfigMap"),
    ("limitranges", "LimitRange"),
    ("persistentvolumeclaims", "PersistentVolumeClaim"),
    ("pods", "Pod"),
    ("podtemplates", "PodTemplate"),
    ("replicationcontrollers", "ReplicationController"),
    ("resourcequotas", "ResourceQuota"),
    ("secrets", "Secret"),
    ("serviceaccounts", "ServiceAccount"),
    ("services", "Service"),
    ("controllerrevisions.apps", "ControllerRevision"),
    ("daemonsets.apps", "DaemonSet"),
    ("deployments.apps", "Deployment"),
    ("replicasets.apps", "ReplicaSet"),
    ("statefulsets.apps", "StatefulSet"),
    (
        "horizontalpodautoscalers.autoscaling",
        "HorizontalPodAutoscaler",
    ),
    ("cronjobs.batch", "CronJob"),
    ("jobs.batch", "Job"),
    ("leases.coordination.k8s.io", "Lease"),
    ("ingresses.networking.k8s.io", "Ingress"),
    ("networkpolicies.networking.k8s.io", "NetworkPolicy"),
    ("poddisruptionbudgets.policy", "PodDisruptionBudget"),
    ("rolebindings.rbac.authorization.k8s.io", "RoleBinding"),
    ("roles.rbac.authorization.k8s.io", "Role"),
    ("csistoragecapacities.storage.k8s.io", "CSIStorageCapacity"),
    ("helmcharts.helm.cattle.io", "HelmChart"),
    ("helmchartconfigs.helm.cattle.io", "HelmChartConfig"),
    ("addons.k3s.cattle.io", "Addon"),
    ("ingressroutes.traefik.io", "IngressRoute"),
    ("ingressroutetcps.traefik.io", "IngressRouteTCP"),
    ("ingressrouteudps.traefik.io", "IngressRouteUDP"),
    ("middlewares.traefik.io", "Middleware"),
    ("middlewaretcps.traefik.io", "MiddlewareTCP"),
    ("serverstransports.traefik.io", "ServersTransport"),
    ("serverstransporttcps.traefik.io", "ServersTransportTCP"),
    ("tlsoptions.traefik.io", "TLSOption"),
    ("tlsstores.traefik.io", "TLSStore"),
    ("traefikservices.traefik.io", "TraefikService"),
    ("ingressroutes.traefik.containo.us", "IngressRoute"),
    ("ingressroutetcps.traefik.containo.us", "IngressRouteTCP"),
    ("middlewares.traefik.containo.us", "Middleware"),
    ("tlsoptions.traefik.containo.us", "TLSOption"),
    ("tlsstores.traefik.containo.us", "TLSStore"),
    ("traefikservices.traefik.containo.us", "TraefikService"),
];
const LIST_FORM: &str =
    r#"jsonpath='{range .items[*]}{.metadata.name}{"\t"}{.metadata.deletionTimestamp}{"\n"}{end}'"#;
const EXCLUDED: [&str; 3] = ["events", "endpoints", "endpointslices"];
const MAX_KINDS: usize = 1024;
const MAX_NAMESPACES: usize = 256;
const MAX_OBJECTS: usize = 64;
const POLL: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ResetObject {
    pub kind: String,
    pub name: String,
    pub namespace: Option<String>,
    pub resource: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Split<T> {
    pub delete: Vec<T>,
    pub keep: Vec<T>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResetFacts {
    pub namespaces: Split<String>,
    pub objects: Split<ResetObject>,
    pub terminating: Terminating,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Terminating {
    pub namespaces: Vec<String>,
    pub objects: Vec<ResetObject>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chunk {
    Namespaces(Vec<String>),
    Objects(Vec<ResetObject>),
}


fn kubectl(paths: &Paths, owner: &str, args: &str) -> Command {
    Command::checked(
        format!(
            "{} kubectl --kubeconfig=/dev/stdin --request-timeout=10s {args} < {}",
            paths.at(K3S),
            q(&paths.at(&format!("{OWNERS}/{owner}/admin.yaml")))
        ),
        10,
        Mark::None,
    )
}

fn removal(command: Command) -> Command {
    Command {
        mark: Mark::Removal,
        ..command
    }
}

fn quoted(values: &[String]) -> Result<String, QuoteError> {
    Ok(values
        .iter()
        .map(|v| quote(v))
        .collect::<Result<Vec<_>, _>>()?
        .join(" "))
}

pub fn api_resources(paths: &Paths, owner: &str) -> Step {
    Step {
        name: "api-resources",
        commands: vec![kubectl(
            paths,
            owner,
            "api-resources --namespaced=true --verbs=list,delete -o name",
        )],
        stdout_bound: 524288,
    }
}

pub fn namespaces(paths: &Paths, owner: &str) -> Step {
    Step {
        name: "namespaces",
        commands: vec![kubectl(
            paths,
            owner,
            &format!("get namespaces -o {LIST_FORM}"),
        )],
        stdout_bound: 262144,
    }
}

pub fn list_kind(paths: &Paths, owner: &str, kind: &str) -> Result<Step, QuoteError> {
    Ok(Step {
        name: "list-kind",
        commands: vec![kubectl(
            paths,
            owner,
            &format!("get -n default {} -o {LIST_FORM}", quote(kind)?),
        )],
        stdout_bound: 262144,
    })
}

pub fn delete_namespaces_step(
    paths: &Paths,
    owner: &str,
    names: &[String],
) -> Result<Step, QuoteError> {
    Ok(Step {
        name: "delete-namespaces",
        commands: vec![removal(kubectl(
            paths,
            owner,
            &format!(
                "delete namespace {} --cascade=foreground --wait=false --ignore-not-found -o name",
                quoted(names)?
            ),
        ))],
        stdout_bound: 32768,
    })
}

pub fn delete_object_step(
    paths: &Paths,
    owner: &str,
    object: &ResetObject,
) -> Result<Step, QuoteError> {
    Ok(Step {
        name: "delete-object",
        commands: vec![removal(kubectl(
            paths,
            owner,
            &format!(
                "delete -n default {} {} --cascade=foreground --wait=false --ignore-not-found -o name",
                quote(&object.resource)?,
                quote(&object.name)?
            ),
        ))],
        stdout_bound: 4096,
    })
}

pub fn wait_steps<'c>(
    paths: &Paths,
    owner: &str,
    chunk: &'c Chunk,
) -> Result<Vec<(Option<&'c str>, Step)>, QuoteError> {
    match chunk {
        Chunk::Namespaces(_) => Ok(vec![(None, namespaces(paths, owner))]),
        Chunk::Objects(objects) => {
            let mut resources: Vec<&str> = objects.iter().map(|o| o.resource.as_str()).collect();
            resources.sort_unstable();
            resources.dedup();
            resources
                .into_iter()
                .map(|r| Ok((Some(r), list_kind(paths, owner, r)?)))
                .collect()
        }
    }
}


fn kubectl_failure(_code: u8) -> Option<HostFailure> {
    Some(HostFailure::failed(FailureClass::Transport, None))
}

fn ownership() -> HostFailure {
    HostFailure::failed(FailureClass::Ownership, None)
}

fn check_owner(owner: &str) -> Result<(), HostFailure> {
    if inspect::hex32(&Value::from(owner)) {
        Ok(())
    } else {
        Err(integrity())
    }
}

fn word(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-'))
}

fn object_name(value: &str) -> bool {
    let edge = |b: Option<&u8>| b.is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    word(value) && edge(value.as_bytes().first()) && edge(value.as_bytes().last())
}

fn namespace_name(value: &str) -> bool {
    value.len() <= 63 && !value.contains('.') && object_name(value)
}

fn kind_word(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 253
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
}

fn kind_of(resource: &str) -> String {
    KINDS
        .iter()
        .find(|(r, _)| *r == resource)
        .map_or(resource, |(_, kind)| kind)
        .to_owned()
}

fn rfc3339(value: &str) -> bool {
    let b = value.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        b.get(range.clone())
            .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
            .then(|| value[range].parse::<u32>().ok())
            .flatten()
    };
    let at = |i: usize, c: u8| b.get(i) == Some(&c);
    let fields = (
        digits(0..4),
        digits(5..7),
        digits(8..10),
        digits(11..13),
        digits(14..16),
        digits(17..19),
    );
    let (Some(_), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = fields else {
        return false;
    };
    let separators = at(4, b'-')
        && at(7, b'-')
        && matches!(b.get(10), Some(b'T' | b't'))
        && at(13, b':')
        && at(16, b':');
    let ranges = (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 60;
    if !(separators && ranges) {
        return false;
    }
    let mut rest = &value[19..];
    if let Some(fraction) = rest.strip_prefix('.') {
        let end = fraction
            .bytes()
            .position(|c| !c.is_ascii_digit())
            .unwrap_or(fraction.len());
        if end == 0 {
            return false;
        }
        rest = &fraction[end..];
    }
    match rest.as_bytes() {
        [b'Z' | b'z'] => true,
        [b'+' | b'-', ..] => {
            let zone = &rest[1..];
            zone.len() == 5
                && zone.as_bytes()[2] == b':'
                && zone[..2].parse::<u32>().is_ok_and(|h| h <= 23)
                && zone[3..].parse::<u32>().is_ok_and(|m| m <= 59)
                && zone
                    .bytes()
                    .enumerate()
                    .all(|(i, c)| i == 2 || c.is_ascii_digit())
        }
        _ => false,
    }
}

fn listed(stdout: &[u8], grammar: fn(&str) -> bool) -> Result<Vec<(String, bool)>, HostFailure> {
    lines(stdout)?
        .into_iter()
        .map(|line| {
            let (name, stamp) = line.split_once('\t').ok_or_else(integrity)?;
            if !grammar(name) || stamp.contains('\t') || !(stamp.is_empty() || rfc3339(stamp)) {
                return Err(integrity());
            }
            Ok((name.to_owned(), !stamp.is_empty()))
        })
        .collect()
}

fn lines(stdout: &[u8]) -> Result<Vec<&str>, HostFailure> {
    let text = std::str::from_utf8(stdout).map_err(|_| integrity())?;
    Ok(text.lines().filter(|l| !l.is_empty()).collect())
}

fn refs(stdout: &[u8]) -> Result<Vec<(String, String)>, HostFailure> {
    lines(stdout)?
        .into_iter()
        .map(|l| {
            let (kind, name) = l.split_once('/').ok_or_else(integrity)?;
            if !word(kind) || !word(name) {
                return Err(integrity());
            }
            Ok((kind.to_owned(), name.to_owned()))
        })
        .collect()
}

async fn session<'h, H: Host>(host: &'h mut H, wide: bool) -> Result<Conn<'h, H>, HostFailure> {
    let mut conn = if wide {
        Conn::open_wide(host, Privilege::Privileged).await?
    } else {
        Conn::open(host, Privilege::Privileged).await?
    };
    match conn.lock(LockName::Host, LockMode::Shared).await {
        Ok(LockStatus::Taken) => Ok(conn),
        Ok(LockStatus::NoFile | LockStatus::Held) => conn.finish(Err(integrity())).await,
        Err(failure) => conn.finish(Err(failure)).await,
    }
}

macro_rules! within_session {
    ($host:expr, $wide:expr, |$conn:ident| $body:block) => {{
        let mut $conn = session($host, $wide).await?;
        let result = async { $body }.await;
        $conn.finish(result).await
    }};
}

pub async fn inspect_reset<H: Host>(host: &mut H, owner: &str) -> Result<ResetFacts, HostFailure> {
    check_owner(owner)?;
    within_session!(host, true, |conn| {
        let paths = conn.paths();
        let reply = conn
            .run(&api_resources(&paths, owner), &[], kubectl_failure)
            .await?;
        let kinds = lines(&reply.stdout)?;
        if kinds.len() > MAX_KINDS {
            return Err(HostFailure::bound());
        }
        if !kinds.iter().all(|k| word(k)) {
            return Err(integrity());
        }
        let kinds: Vec<String> = kinds.into_iter().map(str::to_owned).collect();
        let mut reported: Vec<String> = kinds
            .iter()
            .filter(|r| !excluded(r))
            .map(|r| kind_of(r))
            .collect();
        reported.sort_unstable();
        if reported.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(integrity());
        }
        let reply = conn
            .run(&namespaces(&paths, owner), &[], kubectl_failure)
            .await?;
        let mut present = Vec::new();
        let mut terminating = Terminating::default();
        for (name, deleting) in listed(&reply.stdout, namespace_name)? {
            if deleting {
                terminating.namespaces.push(name);
            } else {
                present.push(name);
            }
        }
        present.sort();
        present.dedup();
        terminating.namespaces.sort();
        terminating.namespaces.dedup();
        let mut objects = Vec::new();
        for resource in &kinds {
            if excluded(resource) {
                continue;
            }
            let step = list_kind(&paths, owner, resource).map_err(|_| integrity())?;
            let reply = conn.run(&step, &[], kubectl_failure).await?;
            let kind = kind_of(resource);
            for (name, deleting) in listed(&reply.stdout, object_name)? {
                let object = ResetObject {
                    kind: kind.clone(),
                    name,
                    namespace: Some("default".to_owned()),
                    resource: resource.clone(),
                };
                if deleting {
                    terminating.objects.push(object);
                } else {
                    objects.push(object);
                }
            }
        }
        objects.sort();
        objects.dedup();
        terminating.objects.sort();
        terminating.objects.dedup();
        terminating
            .namespaces
            .retain(|n| !KEPT_NAMESPACES.contains(&n.as_str()));
        terminating.objects.retain(|o| !bootstrap(o));
        let (keep_ns, delete_ns): (Vec<String>, Vec<String>) = present
            .into_iter()
            .partition(|n| KEPT_NAMESPACES.contains(&n.as_str()));
        let (keep, delete): (Vec<ResetObject>, Vec<ResetObject>) =
            objects.into_iter().partition(bootstrap);
        Ok(ResetFacts {
            namespaces: Split {
                delete: delete_ns,
                keep: keep_ns,
            },
            objects: Split { delete, keep },
            terminating,
        })
    })
}

fn excluded(resource: &str) -> bool {
    EXCLUDED.contains(&resource.split('.').next().unwrap_or(resource))
}

fn bootstrap(object: &ResetObject) -> bool {
    let spelled = object.kind.to_ascii_lowercase();
    BOOTSTRAP.iter().any(|(kind, name)| {
        let kind = kind.to_ascii_lowercase();
        object.name == *name && (spelled == kind || spelled == format!("{kind}s"))
    })
}

fn check_namespaces(names: &[String], bounded: bool) -> Result<(), HostFailure> {
    if bounded && names.len() > MAX_NAMESPACES {
        return Err(HostFailure::bound());
    }
    if names.iter().any(|n| KEPT_NAMESPACES.contains(&n.as_str())) {
        return Err(ownership());
    }
    if !names.iter().all(|n| namespace_name(n)) {
        return Err(integrity());
    }
    Ok(())
}

fn check_objects(objects: &[ResetObject], bounded: bool) -> Result<(), HostFailure> {
    if bounded && objects.len() > MAX_OBJECTS {
        return Err(HostFailure::bound());
    }
    if objects
        .iter()
        .any(|o| bootstrap(o) || o.namespace.as_deref() != Some("default"))
    {
        return Err(ownership());
    }
    if !objects
        .iter()
        .all(|o| kind_word(&o.kind) && word(&o.resource) && object_name(&o.name))
    {
        return Err(integrity());
    }
    Ok(())
}

pub async fn delete_namespaces<H: Host>(
    host: &mut H,
    owner: &str,
    names: &[String],
) -> Result<Vec<String>, HostFailure> {
    check_owner(owner)?;
    check_namespaces(names, true)?;
    if names.is_empty() {
        return Ok(Vec::new());
    }
    within_session!(host, false, |conn| {
        let paths = conn.paths();
        let step = delete_namespaces_step(&paths, owner, names).map_err(|_| integrity())?;
        let reply = conn.run(&step, &[], kubectl_failure).await?;
        let printed = refs(&reply.stdout)?;
        Ok(names
            .iter()
            .filter(|n| printed.iter().any(|(k, p)| k == "namespace" && p == *n))
            .cloned()
            .collect())
    })
}

pub async fn delete_objects<H: Host>(
    host: &mut H,
    owner: &str,
    objects: &[ResetObject],
) -> Result<Vec<ResetObject>, HostFailure> {
    check_owner(owner)?;
    check_objects(objects, true)?;
    if objects.is_empty() {
        return Ok(Vec::new());
    }
    within_session!(host, false, |conn| {
        let paths = conn.paths();
        let mut deleted = Vec::new();
        for object in objects {
            let step = delete_object_step(&paths, owner, object).map_err(|_| integrity())?;
            let reply = conn.run(&step, &[], kubectl_failure).await?;
            if !refs(&reply.stdout)?.is_empty() {
                deleted.push(object.clone());
            }
        }
        Ok(deleted)
    })
}

pub async fn wait_reset<H: Host>(
    host: &mut H,
    owner: &str,
    chunk: &Chunk,
    wait: Duration,
) -> Result<Vec<ResetObject>, HostFailure> {
    check_owner(owner)?;
    let entries: Vec<ResetObject> = match chunk {
        Chunk::Namespaces(names) => {
            check_namespaces(names, false)?;
            names
                .iter()
                .map(|n| ResetObject {
                    kind: "Namespace".to_owned(),
                    name: n.clone(),
                    namespace: None,
                    resource: "namespaces".to_owned(),
                })
                .collect()
        }
        Chunk::Objects(objects) => {
            check_objects(objects, false)?;
            objects.clone()
        }
    };
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let until = Instant::now() + wait;
    within_session!(host, true, |conn| {
        let paths = conn.paths();
        let steps = wait_steps(&paths, owner, chunk).map_err(|_| integrity())?;
        loop {
            let mut present: Vec<(Option<&str>, String)> = Vec::new();
            for (resource, step) in &steps {
                let reply = conn.run(step, &[], kubectl_failure).await?;
                let grammar = if resource.is_some() {
                    object_name
                } else {
                    namespace_name
                };
                for (name, _) in listed(&reply.stdout, grammar)? {
                    present.push((*resource, name));
                }
            }
            let mut pending: Vec<ResetObject> = entries
                .iter()
                .filter(|e| {
                    present.iter().any(|(resource, name)| {
                        *name == e.name && resource.is_none_or(|r| r == e.resource)
                    })
                })
                .cloned()
                .collect();
            pending.sort();
            if pending.is_empty() || Instant::now() + POLL > until {
                return Ok(pending);
            }
            tokio::time::sleep(POLL).await;
        }
    })
}
