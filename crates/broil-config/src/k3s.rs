// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

pub mod select;
mod syntax;
pub use syntax::{dns as valid_member_name, k3s_version as valid_k3s_version};

use crate::{images::secret_reference, raw::RawValue};
use broil_core::{error::ConfigError, images::reference::Authority, k3s::*, model::ConfigValue};
use std::collections::{BTreeMap, BTreeSet};
use syntax::*;

pub(crate) fn targets(v: &RawValue, path: &str) -> Result<BTreeMap<String, Target>, ConfigError> {
    named(v, path, target)
}

fn target(v: &RawValue, path: &str) -> Result<Target, ConfigError> {
    let (mut version, mut members, mut api, mut registration_endpoint, mut network) =
        (None, None, None, None, None);
    let (mut credentials, mut privilege) = (None, None);
    let (mut agent_wave_size, mut operation_timeout, mut step_timeout) = (None, None, None);
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "version" => version = Some(checked(v, &p, k3s_version, "an exact K3s version")?),
            "members" => {
                let s = sequence(v, &p)?;
                if !(1..=128).contains(&s.len()) {
                    return Err(invalid(&p, "1–128 members"));
                }
                members = Some(
                    s.iter()
                        .enumerate()
                        .map(|(i, v)| member(v, &format!("{p}.{i}")))
                        .collect::<Result<Vec<_>, _>>()?,
                );
            }
            "api" => api = Some(parse_api(v, &p)?),
            "registration_endpoint" => registration_endpoint = Some(endpoint(v, &p)?),
            "network" => network = Some(parse_network(v, &p)?),
            "credentials" => credentials = Some(parse_credentials(v, &p)?),
            "privilege" => privilege = Some(nonempty(v, &p)?),
            "agent_wave_size" => agent_wave_size = Some(integer(v, &p, 16)? as u8),
            "operation_timeout" => operation_timeout = Some(duration(v, &p, 24)?),
            "step_timeout" => step_timeout = Some(duration(v, &p, 2)?),
            _ => return Err(unknown(&p)),
        }
    }
    let result = Target {
        version: required(version, &format!("{path}.version"))?,
        members: required(members, &format!("{path}.members"))?,
        api: required(api, &format!("{path}.api"))?,
        registration_endpoint: required(
            registration_endpoint,
            &format!("{path}.registration_endpoint"),
        )?,
        network: required(network, &format!("{path}.network"))?,
        credentials: required(credentials, &format!("{path}.credentials"))?,
        privilege,
        agent_wave_size,
        operation_timeout,
        step_timeout,
    };
    consistent(&result, path)?;
    Ok(result)
}

fn member(v: &RawValue, path: &str) -> Result<Member, ConfigError> {
    let (mut machine, mut role, mut member_name, mut node_ip, mut interface) =
        (None, None, None, None, None);
    let mut labels = BTreeMap::new();
    let mut taints = Vec::new();
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "machine" => machine = Some(nonempty(v, &p)?),
            "role" => {
                role = Some(match text(v, &p)?.as_str() {
                    "server" => Role::Server,
                    "agent" => Role::Agent,
                    _ => return Err(invalid(&p, "server or agent")),
                })
            }
            "name" => member_name = Some(checked(v, &p, dns, "a lowercase DNS node name")?),
            "node_ip" => node_ip = Some(unicast(v, &p)?),
            "interface" => {
                interface = Some(checked(
                    v,
                    &p,
                    |s| {
                        !s.is_empty()
                            && s.len() <= 15
                            && s.bytes()
                                .all(|c| c.is_ascii_alphanumeric() || b"_.:-".contains(&c))
                    },
                    "a Linux interface name",
                )?)
            }
            "labels" => {
                for (k, v) in pairs(v, &p, true)? {
                    let label = checked(k, &p, label_key, "a label key")?;
                    labels.insert(
                        label.clone(),
                        checked(v, &format!("{p}.{label}"), label_value, "a label value")?,
                    );
                }
            }
            "taints" => {
                let mut seen = BTreeSet::new();
                for (i, v) in sequence(v, &p)?.iter().enumerate() {
                    let p = format!("{p}.{i}");
                    let t = taint(v, &p)?;
                    if !seen.insert((t.key.clone(), t.effect)) {
                        return Err(invalid(&p, "a unique taint key/effect pair"));
                    }
                    taints.push(t);
                }
            }
            _ => return Err(unknown(&p)),
        }
    }
    Ok(Member {
        machine: required(machine, &format!("{path}.machine"))?,
        role: required(role, &format!("{path}.role"))?,
        name: required(member_name, &format!("{path}.name"))?,
        node_ip: required(node_ip, &format!("{path}.node_ip"))?,
        interface: required(interface, &format!("{path}.interface"))?,
        labels,
        taints,
    })
}

fn taint(v: &RawValue, path: &str) -> Result<Taint, ConfigError> {
    let (mut name, mut value, mut effect) = (None, None, None);
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "key" => name = Some(checked(v, &p, label_key, "a taint key")?),
            "value" => value = Some(checked(v, &p, label_value, "a taint value")?),
            "effect" => {
                effect = Some(match text(v, &p)?.as_str() {
                    "NoSchedule" => TaintEffect::NoSchedule,
                    "PreferNoSchedule" => TaintEffect::PreferNoSchedule,
                    "NoExecute" => TaintEffect::NoExecute,
                    _ => return Err(invalid(&p, "a supported taint effect")),
                })
            }
            _ => return Err(unknown(&p)),
        }
    }
    Ok(Taint {
        key: required(name, &format!("{path}.key"))?,
        value: required(value, &format!("{path}.value"))?,
        effect: required(effect, &format!("{path}.effect"))?,
    })
}

fn parse_api(v: &RawValue, path: &str) -> Result<Api, ConfigError> {
    let (mut url, mut tls_sans) = (None, None);
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "endpoint" => url = Some(endpoint(v, &p)?),
            "tls_sans" => {
                tls_sans = Some(strings(v, &p, false, |s| {
                    Authority::parse(s).is_some_and(|a| a.port.is_none() && !a.host.contains(':'))
                })?)
            }
            _ => return Err(unknown(&p)),
        }
    }
    Ok(Api {
        endpoint: required(url, &format!("{path}.endpoint"))?,
        tls_sans: required(tls_sans, &format!("{path}.tls_sans"))?,
    })
}

fn parse_network(v: &RawValue, path: &str) -> Result<Network, ConfigError> {
    let (mut pod_cidr, mut service_cidr, mut cluster_dns, mut cluster_domain, mut flannel) =
        (None, None, None, None, None);
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "pod_cidr" => pod_cidr = Some(cidr(v, &p)?),
            "service_cidr" => service_cidr = Some(cidr(v, &p)?),
            "cluster_dns" => cluster_dns = Some(unicast(v, &p)?),
            "cluster_domain" => {
                cluster_domain = Some(checked(v, &p, dns, "a lowercase DNS subdomain")?)
            }
            "flannel" => {
                checked(v, &p, |s| s == "vxlan", "vxlan")?;
                flannel = Some(Flannel::Vxlan);
            }
            _ => return Err(unknown(&p)),
        }
    }
    let result = Network {
        pod_cidr: required(pod_cidr, &format!("{path}.pod_cidr"))?,
        service_cidr: required(service_cidr, &format!("{path}.service_cidr"))?,
        cluster_dns: required(cluster_dns, &format!("{path}.cluster_dns"))?,
        cluster_domain,
        flannel,
    };
    if result.pod_cidr.contains(result.service_cidr.network)
        || result.service_cidr.contains(result.pod_cidr.network)
    {
        return Err(invalid(path, "nonoverlapping pod/service CIDRs"));
    }
    if !result.service_cidr.contains(result.cluster_dns)
        || result.cluster_dns == result.service_cidr.network
        || result.cluster_dns == result.service_cidr.broadcast()
    {
        return Err(invalid(
            &format!("{path}.cluster_dns"),
            "inside the service CIDR, excluding network and broadcast",
        ));
    }
    Ok(result)
}

fn parse_credentials(v: &RawValue, path: &str) -> Result<Credentials, ConfigError> {
    let (mut server_token, mut agent_token) = (None, None);
    for (k, v) in pairs(v, path, false)? {
        let k = key(k, path)?;
        let p = format!("{path}.{k}");
        match k {
            "server_token" => server_token = Some(secret_reference(v, &p)?),
            "agent_token" => agent_token = Some(secret_reference(v, &p)?),
            _ => return Err(unknown(&p)),
        }
    }
    let result = Credentials {
        server_token: required(server_token, &format!("{path}.server_token"))?,
        agent_token: required(agent_token, &format!("{path}.agent_token"))?,
    };
    if result.server_token == result.agent_token {
        return Err(invalid(path, "distinct server and agent token references"));
    }
    Ok(result)
}

fn consistent(t: &Target, path: &str) -> Result<(), ConfigError> {
    let (mut machines, mut names, mut ips) = (BTreeSet::new(), BTreeSet::new(), BTreeSet::new());
    for (i, m) in t.members.iter().enumerate() {
        let p = format!("{path}.members.{i}");
        for (field, unique) in [
            ("machine", machines.insert(&m.machine)),
            ("name", names.insert(&m.name)),
            ("node_ip", ips.insert(m.node_ip)),
        ] {
            if !unique {
                return Err(invalid(&format!("{p}.{field}"), "unique in this target"));
            }
        }
        if t.network.pod_cidr.contains(m.node_ip) || t.network.service_cidr.contains(m.node_ip) {
            return Err(invalid(
                &format!("{p}.node_ip"),
                "outside the pod and service CIDRs",
            ));
        }
    }
    if !matches!(
        t.members.iter().filter(|m| m.role == Role::Server).count(),
        1 | 3
    ) {
        return Err(invalid(
            &format!("{path}.members"),
            "exactly one or three servers",
        ));
    }
    for host in [
        &t.api.endpoint.authority.host,
        &t.registration_endpoint.authority.host,
    ] {
        if !t.api.tls_sans.iter().any(|s| s.eq_ignore_ascii_case(host)) {
            return Err(invalid(
                &format!("{path}.api.tls_sans"),
                "covering both API and registration endpoint hosts",
            ));
        }
    }
    if t.step_timeout.as_ref().map_or(900, |d| d.seconds)
        > t.operation_timeout.as_ref().map_or(7200, |d| d.seconds)
    {
        return Err(invalid(
            &format!("{path}.step_timeout"),
            "no greater than the operation timeout",
        ));
    }
    Ok(())
}

pub(crate) fn normalize(environment: &mut BTreeMap<String, ConfigValue>) {
    fn map<'a>(
        m: &'a mut BTreeMap<String, ConfigValue>,
        name: &str,
    ) -> &'a mut BTreeMap<String, ConfigValue> {
        let v = m.entry(name.into()).or_default();
        if matches!(v, ConfigValue::Null) {
            *v = ConfigValue::default();
        }
        let ConfigValue::Mapping(m) = v else {
            unreachable!("validated mapping")
        };
        m
    }
    for target in map(environment, "k3s").values_mut() {
        let ConfigValue::Mapping(t) = target else {
            unreachable!("validated target")
        };
        if let Some(ConfigValue::Sequence(members)) = t.get_mut("members") {
            for member in members {
                let ConfigValue::Mapping(m) = member else {
                    unreachable!("validated member")
                };
                map(m, "labels");
            }
        }
    }
}
