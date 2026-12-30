// Copyright 2026 Broil contributors
// SPDX-License-Identifier: Apache-2.0

use super::{Failure, Result, Snapshot, hash, require};
use serde_json::{Value, json};

pub(super) const RECIPE_DOMAIN: &str = "broil-k3s-server-recipe-v2";
pub(super) const IDENTITY_DOMAIN: &str = "broil-k3s-server-recipe-identity-v2";

enum Family {
    Agent,
    Join,
    Server,
}

fn family(recipe: &Value) -> Family {
    if recipe.get("wave").is_some() {
        Family::Agent
    } else if recipe.get("source").is_some() {
        Family::Join
    } else {
        Family::Server
    }
}

fn domains(recipe: &Value) -> (&'static str, &'static str) {
    let schema = recipe["schema"].as_u64();
    match (family(recipe), schema) {
        (Family::Agent, Some(4)) => (
            "broil-k3s-agent-recipe-v2",
            "broil-k3s-agent-recipe-identity-v2",
        ),
        (Family::Agent, _) => (
            "broil-k3s-agent-recipe-v1",
            "broil-k3s-agent-recipe-identity-v1",
        ),
        (Family::Join, Some(3)) => (
            "broil-k3s-join-recipe-v3",
            "broil-k3s-join-recipe-identity-v3",
        ),
        (Family::Join, _) => (
            "broil-k3s-join-recipe-v2",
            "broil-k3s-join-recipe-identity-v2",
        ),
        (Family::Server, Some(3)) => (
            "broil-k3s-server-recipe-v3",
            "broil-k3s-server-recipe-identity-v3",
        ),
        (Family::Server, _) => (RECIPE_DOMAIN, IDENTITY_DOMAIN),
    }
}

pub(super) fn recipe_hash(recipe: &Value) -> Result<String> {
    hash(domains(recipe).0, recipe)
}

pub(super) fn recipe_identity_projection(recipe: &Value) -> Result<Value> {
    let mut projection = recipe.clone();
    let fields = projection.as_object_mut().ok_or(Failure::Integrity)?;
    for key in ["operation", "attempt", "members"] {
        fields.remove(key).ok_or(Failure::Integrity)?;
    }
    if fields.contains_key("source") {
        fields.remove("installed").ok_or(Failure::Integrity)?;
    }
    if matches!(family(recipe), Family::Agent) {
        fields.remove("wave").ok_or(Failure::Integrity)?;
    }
    let member = fields
        .get_mut("member")
        .and_then(Value::as_object_mut)
        .ok_or(Failure::Integrity)?;
    member.insert("node_uid".into(), Value::Null);
    Ok(projection)
}

pub(super) fn recipe_identity(recipe: &Value) -> Result<String> {
    hash(domains(recipe).1, &recipe_identity_projection(recipe)?)
}

pub(super) fn first_server_action(action: &str) -> bool {
    matches!(
        action,
        "lifecycle:activate-server"
            | "lifecycle:start-server"
            | "lifecycle:observe-server"
            | "lifecycle:publish-identity"
    )
}

pub(super) fn lifecycle_inspection(action: &str) -> bool {
    matches!(
        action,
        "lifecycle:inspect-installation"
            | "lifecycle:observe-server"
            | "lifecycle:inspect-owned-server"
            | "lifecycle:inspect-join"
            | "lifecycle:observe-membership"
            | "lifecycle:observe-join"
            | "lifecycle:inspect-agent"
            | "lifecycle:observe-agent-membership"
            | "lifecycle:observe-agent"
            | "lifecycle:network-inspect-host"
            | "lifecycle:network-inspect-objects"
            | "lifecycle:ingress-inspect-host"
            | "lifecycle:ingress-inspect-objects"
            | "lifecycle:cert-manager-inspect-host"
            | "lifecycle:cert-manager-inspect-objects"
            | "lifecycle:issuer-inspect-objects"
            | "lifecycle:certificate-inspect-objects"
            | "lifecycle:registry-storage-inspect-storage"
            | "lifecycle:registry-storage-inspect-objects"
            | "lifecycle:registry-service-inspect-host"
            | "lifecycle:registry-service-inspect-objects"
            | "lifecycle:registry-endpoint-inspect-objects"
            | "lifecycle:registry-auth-inspect-objects"
            | "lifecycle:registry-token-inspect-host"
            | "lifecycle:registry-token-inspect-objects"
            | "lifecycle:registry-replication-inspect-replication"
            | "lifecycle:registry-replication-inspect-objects"
            | "lifecycle:delivery-inspect-images"
            | "lifecycle:delivery-check-closure"
            | "lifecycle:delivery-read-origin-log"
            | "lifecycle:node-observe-node"
            | "lifecycle:node-observe-drain"
    )
}

pub(super) fn read_step(action: &str) -> bool {
    lifecycle_inspection(action)
        || matches!(
            action,
            "bootstrap:inspect-host"
                | "bootstrap:inspect-generation"
                | "lifecycle:release-discover-kinds"
                | "lifecycle:release-inspect-workloads"
                | "lifecycle:release-observe-release"
                | "lifecycle:release-inspect-reset"
                | "lifecycle:release-wait-reset"
        )
}

pub(super) fn receiptless(action: &str) -> bool {
    read_step(action) || matches!(action, "inspect" | "hook:before_apply" | "hook:health")
}

pub(super) const RECORDED: [&str; 8] = [
    "prepare-hosts",
    "prepare-state",
    "create-server",
    "prepare-server-inputs",
    "join-server",
    "join-agent",
    "reconcile-network",
    "reset",
];

pub(super) fn earlier_action(action: &Value) -> bool {
    !action.as_str().is_some_and(|a| RECORDED.contains(&a))
}

pub(super) fn undispatched_transport() -> Value {
    json!({"dispatch":"none","exit":null,"signal":null,"input_released":true,"staging_cleanup":"clean"})
}

impl Snapshot {
    fn cited_assets(&self, step: &Value) -> Result<(Vec<Value>, Vec<Value>)> {
        let mut refs = step["payload_observations"]
            .as_array()
            .ok_or(Failure::Integrity)?
            .clone();
        let Some(event) = self
            .observations
            .iter()
            .find(|o| o["event"]["type"] == "component-assets")
        else {
            return Ok((refs, Vec::new()));
        };
        require(
            refs.len() >= 2
                && refs[1] == event["sequence"]
                && event["operation"] == step["operation"],
            Failure::Ownership,
        )?;
        refs.remove(1);
        Ok((refs, super::component_assets(self)))
    }

    pub(super) fn network_payload(&self, step: &Value) -> Result<Value> {
        let action = step["action"].as_str().ok_or(Failure::Integrity)?;
        require(
            action.starts_with("lifecycle:network-"),
            Failure::Capability,
        )?;
        let (refs, assets) = self.cited_assets(step)?;
        let refs = &refs;
        require(
            (1..=5).contains(&refs.len()) && self.request["action"] == "reconcile-network",
            Failure::Integrity,
        )?;
        let recipe_event = self
            .observations
            .iter()
            .find(|o| o["sequence"] == refs[0])
            .ok_or(Failure::Integrity)?;
        require(
            recipe_event["event"]["type"] == "network-recipe"
                && recipe_event["attempt"] == step["attempt"]
                && recipe_event["operation"] == step["operation"],
            Failure::Ownership,
        )?;
        let (recipe, original) =
            super::derived_recipe(&recipe_event["event"]["recipe"], &self.request, &assets)?;
        let recipe = &recipe;
        require(
            recipe["scope"] == self.request["scope"]
                && recipe["owner"] == self.request["owner"]
                && recipe["cluster"] == self.request["cluster"]
                && recipe["members"] == self.request["members"]
                && recipe["profile_sha256"] == self.request["fingerprints"]["profile_sha256"],
            Failure::Ownership,
        )?;
        let (ordinal, resource, preflight) = if action == "lifecycle:network-create-object" {
            let kinds: &[&str] = if self.request["members"]
                .as_array()
                .ok_or(Failure::Integrity)?
                .iter()
                .any(|member| member["role"] == "agent")
            {
                &[
                    "network-observation",
                    "server-membership",
                    "agent-membership",
                    "network-observation",
                ]
            } else {
                &[
                    "network-observation",
                    "server-membership",
                    "network-observation",
                ]
            };
            require(refs.len() == kinds.len() + 1, Failure::Integrity)?;
            for (index, kind) in kinds
                .iter()
                .enumerate()
                .map(|(index, kind)| (index + 1, *kind))
            {
                let observed = self
                    .observations
                    .iter()
                    .find(|o| o["sequence"] == refs[index])
                    .ok_or(Failure::Integrity)?;
                require(
                    observed["event"]["type"] == kind
                        && observed["attempt"] == step["attempt"]
                        && observed["operation"] == step["operation"],
                    Failure::Integrity,
                )?;
            }
            require(
                !self
                    .observations
                    .iter()
                    .find(|o| o["sequence"] == refs[1])
                    .ok_or(Failure::Integrity)?["event"]["member"]
                    .is_null(),
                Failure::Integrity,
            )?;
            let resource = &step["resource"];
            let request_resources = self.request["resources"]
                .as_array()
                .ok_or(Failure::Integrity)?;
            let ordinal = request_resources
                .iter()
                .position(|r| r == resource)
                .ok_or(Failure::Ownership)?
                + 1;
            let observation = self
                .observations
                .iter()
                .find(|o| o["sequence"] == refs[refs.len() - 1])
                .ok_or(Failure::Integrity)?;
            require(
                observation["event"]["type"] == "network-observation"
                    && observation["event"]["member"].is_null()
                    && observation["attempt"] == step["attempt"]
                    && observation["operation"] == step["operation"],
                Failure::Integrity,
            )?;
            (
                json!(ordinal),
                resource.clone(),
                observation["event"]["objects"].clone(),
            )
        } else {
            require(
                refs.len() == 1 && step["resource"].is_null(),
                Failure::Integrity,
            )?;
            (Value::Null, Value::Null, Value::Null)
        };
        let payload = json!({"recipe":recipe,"original_recipe_sha256":original,
            "object_ordinal":ordinal,"resource":resource,"preflight":preflight});
        self.shaped("network", payload, step)
    }

    fn shaped(&self, family: &str, payload: Value, step: &Value) -> Result<Value> {
        for shape in crate::k3s::shapes::candidates(&self.request["schema"], true, family, &payload)
        {
            if hash("broil-infra-step-v1", &shape)? == step["payload_sha256"] {
                return Ok(shape);
            }
        }
        Err(Failure::Integrity)
    }

    fn join_round(&self, step: &Value, count: usize) -> Result<Vec<Value>> {
        let servers: Vec<_> = self.request["members"]
            .as_array()
            .ok_or(Failure::Integrity)?
            .iter()
            .filter(|m| m["role"] == "server")
            .take(count)
            .collect();
        require(servers.len() == count, Failure::Integrity)?;
        let mut round: Vec<_> = self
            .observations
            .iter()
            .rev()
            .filter(|o| {
                o["event"]["type"] == "server-membership"
                    && o["attempt"] == step["attempt"]
                    && o["step"].as_u64() < step["step"].as_u64()
                    && self.steps.iter().any(|source| {
                        source["step"] == o["step"]
                            && source["attempt"] == o["attempt"]
                            && source["action"] == "lifecycle:observe-membership"
                    })
            })
            .take(count)
            .collect();
        round.reverse();
        require(
            round.len() == count
                && round.iter().zip(servers).all(|(o, member)| {
                    o["event"]["member"] == *member && o["event"]["membership"]["healthy"] == true
                }),
            Failure::Integrity,
        )?;
        Ok(round.iter().map(|o| o["sequence"].clone()).collect())
    }

    pub(super) fn deselected(&self, step: &Value) -> bool {
        self.observations.iter().any(|o| {
            o["attempt"] == step["attempt"]
                && o["step"] == step["step"]
                && o["dispatch"] == step["dispatch"]
                && o["source"]["kind"] == "controller"
                && o["event"]["type"] == "dispatch"
                && o["event"]["transport"] == undispatched_transport()
                && o["event"]["outcome"] == "succeeded"
                && o["event"]["failure"].is_null()
        })
    }

    pub(super) fn lifecycle_recipe(&self) -> Result<&Value> {
        let events: Vec<&Value> = self
            .observations
            .iter()
            .filter(|o| o["event"]["type"] == "lifecycle-recipe")
            .collect();
        require(events.len() == 1, Failure::Integrity)?;
        Ok(events[0])
    }

    fn agent_payload(&self, step: &Value, references: &[Value], action: &str) -> Result<Value> {
        let event = self
            .observations
            .iter()
            .find(|o| o["sequence"] == references[0])
            .ok_or(Failure::Integrity)?;
        let recipe = &event["event"]["recipe"];
        let selected = &recipe["member"];
        let recipient = if action == "lifecycle:observe-agent-membership" {
            &recipe["source"]
        } else {
            selected
        };
        require(
            event["event"]["type"] == "agent-join-recipe"
                && event["attempt"] == step["attempt"]
                && event["operation"] == step["operation"]
                && self.request["members"].as_array().is_some_and(|members| {
                    members.first() == Some(&recipe["source"]) && members.contains(selected)
                })
                && step["recipient"] == *recipient,
            Failure::Ownership,
        )?;
        let observed = |index: usize, kind: &str| -> Result<&Value> {
            let result = self
                .observations
                .iter()
                .find(|o| o["sequence"] == references[index])
                .ok_or(Failure::Integrity)?;
            require(
                result["event"]["type"] == kind
                    && result["attempt"] == step["attempt"]
                    && result["operation"] == step["operation"],
                Failure::Integrity,
            )?;
            Ok(result)
        };
        let mut identity = Value::Null;
        let mut agent_view = Value::Null;
        match action {
            "lifecycle:inspect-agent" | "lifecycle:activate-agent" => {
                require(references.len() == 1, Failure::Integrity)?;
            }
            "lifecycle:observe-agent-membership" => {
                require((1..=2).contains(&references.len()), Failure::Integrity)?;
                if references.len() == 2 {
                    observed(1, "agent-membership")?;
                }
            }
            "lifecycle:start-agent" => {
                require(references.len() == 2, Failure::Integrity)?;
                observed(1, "agent-membership")?;
            }
            "lifecycle:observe-agent" => {
                require(references.len() == 2, Failure::Integrity)?;
                agent_view = observed(1, "agent-membership")?["event"]["view"].clone();
            }
            "lifecycle:publish-agent" => {
                require(references.len() == 4, Failure::Integrity)?;
                let sequences: Vec<u64> = references
                    .iter()
                    .map(|value| value.as_u64().ok_or(Failure::Integrity))
                    .collect::<Result<_>>()?;
                let post_start = observed(1, "agent-membership")?;
                let installation = observed(2, "lifecycle-installation")?;
                let final_view = observed(3, "agent-membership")?;
                let observed_step = self
                    .steps
                    .iter()
                    .find(|s| s["step"] == installation["step"])
                    .ok_or(Failure::Integrity)?;
                require(
                    sequences.windows(2).all(|pair| pair[0] < pair[1])
                        && observed_step["action"] == "lifecycle:observe-agent"
                        && observed_step["attempt"] == step["attempt"]
                        && observed_step["payload_observations"]
                            == json!([references[0], references[1]])
                        && installation["event"]["member"] == *selected
                        && (installation["event"]["class"] == "started"
                            || installation["event"]["class"] == "owned"
                                && self.request["consumer"].is_null()
                                && selected["node_uid"].is_null())
                        && !installation["event"]["identity"].is_null()
                        && post_start["event"]["view"] == final_view["event"]["view"],
                    Failure::Integrity,
                )?;
                identity = installation["event"]["identity"].clone();
                agent_view = final_view["event"]["view"].clone();
                let member = agent_view["members"]
                    .as_array()
                    .and_then(|entries| entries.iter().find(|entry| entry["member"] == *selected))
                    .ok_or(Failure::Integrity)?;
                require(
                    member["uid"] == identity["node_uid"]
                        && agent_view["cluster"] == identity["cluster"],
                    Failure::Ownership,
                )?;
            }
            _ => return Err(Failure::Capability),
        }
        let payload = json!({"recipe":recipe,"identity":identity,"agent_view":agent_view});
        require(
            hash("broil-infra-step-v1", &payload)? == step["payload_sha256"],
            Failure::Integrity,
        )?;
        Ok(payload)
    }

    pub(super) fn lifecycle_payload(&self, step: &Value) -> Result<Value> {
        let action = step["action"].as_str().ok_or(Failure::Integrity)?;
        require(action.starts_with("lifecycle:"), Failure::Capability)?;
        let references = step["payload_observations"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        require((1..=5).contains(&references.len()), Failure::Integrity)?;
        let event = self
            .observations
            .iter()
            .find(|o| o["sequence"] == references[0])
            .ok_or(Failure::Integrity)?;
        if self.request["action"] == "reconcile-network"
            && matches!(
                action,
                "lifecycle:observe-membership" | "lifecycle:observe-agent-membership"
            )
        {
            let agent = action == "lifecycle:observe-agent-membership";
            require(
                references.len() == 1
                    && event["attempt"] == step["attempt"]
                    && event["operation"] == step["operation"],
                Failure::Integrity,
            )?;
            require(
                event["event"]["type"]
                    == if agent {
                        "agent-join-recipe"
                    } else {
                        "server-recipe"
                    }
                    && step["recipient"]
                        == if agent {
                            self.request["members"][0].clone()
                        } else {
                            event["event"]["recipe"]["member"].clone()
                        },
                Failure::Ownership,
            )?;
            let recipe = &event["event"]["recipe"];
            require(
                recipe["members"] == self.request["members"]
                    && recipe["scope"] == self.request["scope"]
                    && recipe["owner"] == self.request["owner"],
                Failure::Ownership,
            )?;
            let payload = if agent {
                json!({"recipe":recipe,"identity":null,"agent_view":null})
            } else {
                json!({"recipe_kind":event["event"]["recipe_kind"],"recipe":recipe,
                    "identity":null,"membership":null,"removed":null})
            };
            return self.shaped("observe-membership", payload, step);
        }
        if self.request["action"] == "join-agent"
            && matches!(
                action,
                "lifecycle:inspect-agent"
                    | "lifecycle:observe-agent-membership"
                    | "lifecycle:activate-agent"
                    | "lifecycle:start-agent"
                    | "lifecycle:observe-agent"
                    | "lifecycle:publish-agent"
            )
        {
            return self.agent_payload(step, references, action);
        }
        if action == "lifecycle:prepare-join-source" {
            require(
                (references.len() == 1
                    && matches!(
                        self.request["action"].as_str(),
                        Some("prepare-server-inputs" | "join-agent")
                    )
                    || references.len() > 1 && self.request["action"] == "join-server")
                    && event["event"]["type"] == "server-recipe"
                    && event["event"]["recipe_kind"] == "initial"
                    && event["attempt"] == step["attempt"]
                    && event["operation"] == step["operation"],
                Failure::Integrity,
            )?;
            let resource = self.request["resources"]
                .as_array()
                .and_then(|resources| resources.first())
                .ok_or(Failure::Integrity)?;
            let recipe = &event["event"]["recipe"];
            require(
                step["resource"] == *resource
                    && step["recipient"] == recipe["member"]
                    && step["recipient"]["machine"] == resource["machine"],
                Failure::Ownership,
            )?;
            if self.request["action"] == "join-server" {
                let installed = self.request["members"]
                    .as_array()
                    .ok_or(Failure::Integrity)?
                    .iter()
                    .filter(|m| m["role"] == "server" && !m["node_uid"].is_null())
                    .count();
                require(
                    references.len() == installed + 1
                        && references[1..] == self.join_round(step, installed)?,
                    Failure::Integrity,
                )?;
            }
            let payload = json!({"resource":resource,
                "projection":self.request["consumer"]["projection"],"recipe":recipe});
            require(
                hash("broil-infra-step-v1", &payload)? == step["payload_sha256"],
                Failure::Integrity,
            )?;
            return Ok(payload);
        }
        if action == "lifecycle:inspect-installation"
            && matches!(
                self.request["action"].as_str(),
                Some("prepare-server-inputs" | "join-server" | "join-agent")
            )
        {
            require(
                references.len() == 1
                    && event["event"]["type"] == "server-recipe"
                    && event["event"]["recipe_kind"] == "initial"
                    && event["attempt"] == step["attempt"]
                    && event["operation"] == step["operation"],
                Failure::Integrity,
            )?;
            let recipe = &event["event"]["recipe"];
            require(
                recipe["members"]
                    .as_array()
                    .is_some_and(|members| members.contains(&step["recipient"])),
                Failure::Ownership,
            )?;
            let payload = json!({"recipe":recipe,"identity":null});
            require(
                hash("broil-infra-step-v1", &payload)? == step["payload_sha256"],
                Failure::Integrity,
            )?;
            return Ok(payload);
        }
        if action == "lifecycle:inspect-owned-server" && self.request["action"] == "create-server" {
            require(
                references.len() == 1
                    && event["event"]["type"] == "server-recipe"
                    && event["event"]["recipe_kind"] == "join"
                    && event["attempt"] == step["attempt"]
                    && event["operation"] == step["operation"]
                    && event["event"]["recipe"]["member"] == step["recipient"],
                Failure::Integrity,
            )?;
            let payload = json!({"recipe_kind":"join","recipe":event["event"]["recipe"],
                "identity":null,"membership":null,"removed":null});
            return self.shaped("observe-membership", payload, step);
        }
        if self.request["action"] == "join-server" || self.request["action"] == "join-agent" {
            let recipe_kind = if event["event"]["type"] == "server-join-recipe" {
                "join"
            } else {
                require(
                    event["event"]["type"] == "server-recipe",
                    Failure::Integrity,
                )?;
                event["event"]["recipe_kind"]
                    .as_str()
                    .ok_or(Failure::Integrity)?
            };
            let recipe = &event["event"]["recipe"];
            let member_slot = matches!(
                action,
                "lifecycle:inspect-installation" | "lifecycle:observe-membership"
            ) && recipe_kind == "initial"
                && recipe["members"]
                    .as_array()
                    .is_some_and(|members| members.contains(&step["recipient"]));
            require(
                event["attempt"] == step["attempt"]
                    && event["operation"] == step["operation"]
                    && (step["recipient"] == recipe["member"] || member_slot),
                Failure::Ownership,
            )?;
            let publication = action == "lifecycle:publish-member";
            if matches!(
                action,
                "lifecycle:activate-join" | "lifecycle:start-join" | "lifecycle:publish-member"
            ) {
                let voters = recipe["installed"]
                    .as_array()
                    .ok_or(Failure::Integrity)?
                    .len()
                    + usize::from(publication);
                let memberships: Vec<Value> = references
                    .iter()
                    .skip(1)
                    .filter(|sequence| {
                        self.observations.iter().any(|o| {
                            o["sequence"] == **sequence && o["event"]["type"] == "server-membership"
                        })
                    })
                    .cloned()
                    .collect();
                require(
                    references.len() == voters + 1 + usize::from(publication)
                        && memberships == self.join_round(step, voters)?,
                    Failure::Integrity,
                )?;
            } else {
                require(references.len() == 1, Failure::Integrity)?;
            }
            let mut identity = Value::Null;
            let mut membership = Value::Null;
            for sequence in references.iter().skip(1) {
                let observed = self
                    .observations
                    .iter()
                    .find(|o| o["sequence"] == *sequence)
                    .ok_or(Failure::Integrity)?;
                require(observed["attempt"] == step["attempt"], Failure::Integrity)?;
                if observed["event"]["type"] == "lifecycle-installation" {
                    require(
                        publication
                            && observed["event"]["member"] == recipe["member"]
                            && observed["event"]["class"] == "started"
                            && !observed["event"]["identity"].is_null()
                            && self.steps.iter().any(|source| {
                                source["action"] == "lifecycle:observe-join"
                                    && source["step"] == observed["step"]
                                    && source["attempt"] == observed["attempt"]
                            }),
                        Failure::Integrity,
                    )?;
                    identity = observed["event"]["identity"].clone();
                } else {
                    require(
                        observed["event"]["type"] == "server-membership",
                        Failure::Integrity,
                    )?;
                    if observed["event"]["member"] == recipe["member"] {
                        membership = observed["event"]["membership"].clone();
                    }
                }
            }
            require(
                !publication || (!identity.is_null() && !membership.is_null()),
                Failure::Integrity,
            )?;
            let payload = json!({"recipe_kind":recipe_kind,"recipe":recipe,"identity":identity,
                "membership":membership,"removed":null});
            return self.shaped("observe-membership", payload, step);
        }
        require(
            event["event"]["type"] == "lifecycle-recipe"
                && event["attempt"] == step["attempt"]
                && event["operation"] == step["operation"],
            Failure::Integrity,
        )?;
        let recipe = &event["event"]["recipe"];
        let members = recipe["members"].as_array().ok_or(Failure::Integrity)?;
        require(members.contains(&step["recipient"]), Failure::Integrity)?;
        if first_server_action(action) {
            require(step["recipient"] == recipe["member"], Failure::Integrity)?;
        }
        if action == "lifecycle:publish-cluster" {
            require(step["recipient"] != recipe["member"], Failure::Integrity)?;
        }
        let publishes = matches!(
            action,
            "lifecycle:publish-identity" | "lifecycle:publish-cluster"
        );
        let identity = if references.len() == 2 {
            require(publishes, Failure::Integrity)?;
            let observation = self
                .observations
                .iter()
                .find(|o| o["sequence"] == references[1])
                .ok_or(Failure::Integrity)?;
            let source = self
                .steps
                .iter()
                .find(|s| {
                    s["attempt"] == observation["attempt"]
                        && s["step"] == observation["step"]
                        && s["dispatch"] == observation["dispatch"]
                })
                .ok_or(Failure::Integrity)?;
            let installation = &observation["event"];
            require(
                installation["type"] == "lifecycle-installation"
                    && observation["attempt"] == step["attempt"]
                    && observation["operation"] == step["operation"]
                    && installation["member"] == recipe["member"]
                    && source["recipient"] == recipe["member"]
                    && !installation["identity"].is_null(),
                Failure::Integrity,
            )?;
            let admitted = match action {
                "lifecycle:publish-identity" => {
                    source["action"] == "lifecycle:observe-server"
                        && installation["class"] == "started"
                }
                _ => {
                    (source["action"] == "lifecycle:observe-server"
                        && installation["class"] == "started")
                        || (source["action"] == "lifecycle:inspect-installation"
                            && installation["class"] == "owned")
                }
            };
            require(admitted, Failure::Integrity)?;
            installation["identity"].clone()
        } else {
            let dispatched = self.observations.iter().any(|o| {
                o["attempt"] == step["attempt"]
                    && o["step"] == step["step"]
                    && o["dispatch"] == step["dispatch"]
                    && o["event"]["type"] == "dispatch"
            });
            require(
                !publishes || self.deselected(step) || !dispatched,
                Failure::Integrity,
            )?;
            Value::Null
        };
        let payload = json!({"recipe":recipe,"identity":identity});
        require(
            hash("broil-infra-step-v1", &payload)? == step["payload_sha256"],
            Failure::Integrity,
        )?;
        Ok(payload)
    }

    pub(super) fn binding(&self, step: &Value) -> Value {
        json!({"scope":self.request["scope"],"owner":self.request["owner"],
            "operation":self.request["operation"],"attempt":step["attempt"],
            "step":step["step"],"dispatch":step["dispatch"],"recipient":step["recipient"],
            "receiver_generation":step["expected_receiver_generation"],
            "request_sha256":step["request_sha256"],
            "participants_sha256":self.request["participants_sha256"],
            "fingerprints":self.request["fingerprints"]})
    }

    pub(super) fn validate_observation(&self, observation: &Value) -> Result<()> {
        let source = &observation["source"];
        let members = self.request["members"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        if source["kind"] == "controller" {
            require(source["machine"].is_null(), Failure::Integrity)?;
        } else {
            require(
                members.iter().any(|m| m["machine"] == source["machine"]),
                Failure::Ownership,
            )?;
        }
        let step = self.steps.iter().find(|s| s["step"] == observation["step"]);
        let event = &observation["event"];
        if event["type"] == "receiver" {
            let step = step.ok_or(Failure::Integrity)?;
            let receipt = &event["receipt"];
            require(
                source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && receipt["binding"] == self.binding(step)
                    && receipt["action"] == step["action"]
                    && receipt["payload_sha256"] == step["payload_sha256"],
                Failure::Ownership,
            )?;
            for prior in &self.observations {
                if prior["event"]["type"] == "receiver"
                    && prior["dispatch"] == observation["dispatch"]
                {
                    require(prior["event"]["receipt"] == *receipt, Failure::Integrity)?;
                }
            }
        }
        if event["type"] == "inspection" {
            let step = step.ok_or(Failure::Integrity)?;
            let payload = json!({"subject":event["subject"],
                "dispatch":event["observed_dispatch"],"resource":event["resource"]});
            require(
                step["action"] == "inspect"
                    && source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && step["resource"] == event["resource"]
                    && hash("broil-infra-step-v1", &payload)? == step["payload_sha256"],
                Failure::Ownership,
            )?;
        }
        if event["type"] == "lifecycle-installation" {
            require(
                members.contains(&event["member"])
                    && source["kind"] == "receiver"
                    && source["machine"] == event["member"]["machine"],
                Failure::Ownership,
            )?;
            let activation = &event["activation"];
            if !activation.is_null()
                && matches!(
                    event["class"].as_str(),
                    Some("activated" | "started" | "owned")
                )
            {
                let recipe = if self.request["action"] == "join-agent"
                    && event["member"]["role"] == "agent"
                {
                    &self
                        .observations
                        .iter()
                        .find(|o| {
                            o["event"]["type"] == "agent-join-recipe"
                                && o["event"]["recipe"]["member"] == event["member"]
                        })
                        .ok_or(Failure::Integrity)?["event"]["recipe"]
                } else if self.request["action"] == "join-server"
                    || self.request["action"] == "join-agent"
                    || self.request["action"] == "create-server"
                        && event["member"] != self.request["members"][0]
                {
                    &self
                        .observations
                        .iter()
                        .find(|o| {
                            o["event"]["type"] == "server-recipe"
                                && o["event"]["recipe"]["member"] == event["member"]
                        })
                        .or_else(|| {
                            self.observations.iter().find(|o| {
                                o["event"]["type"] == "server-join-recipe"
                                    && o["event"]["recipe"]["member"] == event["member"]
                            })
                        })
                        .ok_or(Failure::Integrity)?["event"]["recipe"]
                } else if self.request["action"] == "prepare-server-inputs" {
                    &self
                        .observations
                        .iter()
                        .find(|o| o["event"]["type"] == "server-recipe")
                        .ok_or(Failure::Integrity)?["event"]["recipe"]
                } else {
                    &self.lifecycle_recipe()?["event"]["recipe"]
                };
                require(
                    activation["recipe_identity_sha256"] == recipe_identity(recipe)?,
                    Failure::Ownership,
                )?;
                if let Some(step) = step {
                    if matches!(
                        step["action"].as_str(),
                        Some(
                            "lifecycle:activate-server"
                                | "lifecycle:activate-join"
                                | "lifecycle:activate-agent"
                        )
                    ) && step["recipient"] == event["member"]
                    {
                        require(
                            activation["recipe_sha256"] == recipe_hash(recipe)?,
                            Failure::Ownership,
                        )?;
                    }
                }
            }
        }
        if event["type"] == "server-membership" {
            let step = step.ok_or(Failure::Integrity)?;
            require(
                event["member"] == step["recipient"]
                    && source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && matches!(
                        step["action"].as_str(),
                        Some(
                            "lifecycle:observe-membership"
                                | "lifecycle:observe-join"
                                | "lifecycle:publish-member"
                        )
                    )
                    && (event["membership"].is_null()
                        || event["membership"]["observer"] == step["recipient"]["machine"]),
                Failure::Ownership,
            )?;
        }
        if event["type"] == "agent-membership" {
            let step = step.ok_or(Failure::Integrity)?;
            let earlier = earlier_action(&self.request["action"]);
            require(
                (matches!(
                    self.request["action"].as_str(),
                    Some("join-agent" | "reconcile-network")
                ) || earlier)
                    && matches!(
                        step["action"].as_str(),
                        Some("lifecycle:observe-agent-membership" | "lifecycle:publish-agent")
                    )
                    && source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && (event["view"]["observer"] == self.request["members"][0]
                        || earlier && event["view"]["observer"] == step["recipient"])
                    && event["view"]["cluster"] == self.request["cluster"],
                Failure::Ownership,
            )?;
        }
        if event["type"] == "network-observation" {
            let step = step.ok_or(Failure::Integrity)?;
            let host = !event["member"].is_null();
            require(
                self.request["action"] == "reconcile-network"
                    && source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && if host {
                        step["action"] == "lifecycle:network-inspect-host"
                            && event["member"] == step["recipient"]
                            && event["hosts"]["member"] == event["member"]
                            && event["objects"].is_null()
                    } else {
                        matches!(
                            step["action"].as_str(),
                            Some(
                                "lifecycle:network-inspect-objects"
                                    | "lifecycle:network-create-object"
                            )
                        ) && step["recipient"] == self.request["members"][0]
                            && event["hosts"].is_null()
                            && event["objects"]
                                .as_array()
                                .is_some_and(|objects| objects.len() == 12)
                    },
                Failure::Ownership,
            )?;
        }
        if event["type"] == "addon-observation" {
            let step = step.ok_or(Failure::Integrity)?;
            require(
                self.request["action"] == "reconcile-network"
                    && source["kind"] == "receiver"
                    && source["machine"] == step["recipient"]["machine"]
                    && step["action"] == "lifecycle:network-inspect-objects"
                    && step["recipient"] == self.request["members"][0]
                    && event["addons"]
                        .as_array()
                        .is_some_and(|addons| addons.len() == super::network::ADDONS.len()),
                Failure::Ownership,
            )?;
        }
        if event["type"] == "identity"
            && event["member"].is_null()
            && !earlier_action(&self.request["action"])
        {
            require(
                self.request["action"] == "reconcile-network"
                    && source["kind"] == "controller"
                    && event["cluster"] == self.request["cluster"]
                    && event["resources"].as_array().is_some_and(|resources| {
                        resources.len() == 1
                            && resources[0]["id"]
                                .as_str()
                                .is_some_and(|id| id.starts_with("network-object-"))
                            && resources[0]["uid"].is_string()
                    }),
                Failure::Ownership,
            )?;
        }
        if event["type"] == "reservation" {
            require(
                members.contains(&event["member"])
                    && source["kind"] == "receiver"
                    && source["machine"] == event["member"]["machine"],
                Failure::Ownership,
            )?;
            if matches!(event["state"].as_str(), Some("sealed" | "retired")) {
                let step = step.ok_or(Failure::Integrity)?;
                let acquired = step["expected_receiver_generation"]
                    .as_u64()
                    .ok_or(Failure::Integrity)?;
                let expected = if event["state"] == "retired" {
                    require(step["action"] == "retire-writer", Failure::Integrity)?;
                    acquired.checked_add(1).ok_or(Failure::Bound)?
                } else {
                    require(step["action"] == "seal-writer", Failure::Integrity)?;
                    acquired
                };
                require(
                    acquired > 0
                        && event["generation"] == expected
                        && !event["receipt_sha256"].is_null()
                        && step["recipient"] == event["member"],
                    Failure::Ownership,
                )?;
                for prior in &self.observations {
                    if prior["event"]["type"] == "reservation"
                        && prior["dispatch"] == observation["dispatch"]
                        && prior["event"]["state"] == event["state"]
                    {
                        require(prior["event"] == *event, Failure::Integrity)?;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn bootstrap_payload(&self, step: &Value) -> Result<Value> {
        let references = step["payload_observations"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        require(references.len() == 1, Failure::Integrity)?;
        let observation = self
            .observations
            .iter()
            .find(|o| o["sequence"] == references[0])
            .ok_or(Failure::Integrity)?;
        require(
            observation["event"]["type"] == "bootstrap-recipe"
                && observation["attempt"] == step["attempt"]
                && observation["operation"] == step["operation"],
            Failure::Integrity,
        )?;
        let recipe = &observation["event"]["recipe"];
        require(
            recipe["resources"]
                .as_array()
                .is_some_and(|r| r.contains(&step["resource"]))
                && step["resource"]["machine"] == step["recipient"]["machine"],
            Failure::Integrity,
        )?;
        let candidates: Vec<Value> = match step["action"].as_str() {
            Some("bootstrap:copy-asset") => crate::k3s::hosts::index::embedded()?
                .index
                .selected()
                .iter()
                .map(|a| json!(a.id))
                .collect(),
            Some("bootstrap:download-asset" | "bootstrap:receive-asset") => {
                recipe["manifest"]["assets"]
                    .as_array()
                    .ok_or(Failure::Integrity)?
                    .iter()
                    .map(|a| a["id"].clone())
                    .collect()
            }
            _ => vec![Value::Null],
        };
        for asset in candidates {
            let payload = json!({"recipe":recipe,"resource":step["resource"],"asset":asset});
            if hash("broil-infra-step-v1", &payload)? == step["payload_sha256"] {
                return Ok(payload);
            }
        }
        Err(Failure::Integrity)
    }

    pub(super) fn succeeded(&self, step: &Value) -> bool {
        if self.request["schema"] == 3 {
            return self.observations.iter().all(|o| {
                !(o["event"]["type"] == "failure"
                    && o["attempt"] == step["attempt"]
                    && o["step"] == step["step"])
            }) && self
                .observations
                .iter()
                .any(|o| o["event"]["type"] == "recovery");
        }
        self.observations.iter().any(|o| {
            o["attempt"] == step["attempt"]
                && o["step"] == step["step"]
                && o["dispatch"] == step["dispatch"]
                && o["event"]["type"] == "receiver"
                && o["event"]["receipt"]["binding"] == self.binding(step)
                && o["event"]["receipt"]["action"] == step["action"]
                && o["event"]["receipt"]["payload_sha256"] == step["payload_sha256"]
                && o["event"]["receipt"]["outcome"] == "succeeded"
                && o["event"]["receipt"]["effect"] == "complete"
                && o["event"]["receipt"]["writer_ended"] == true
        })
    }

    pub(super) fn retirement_evidence(
        &self,
        attempt: &Value,
        references: &[Value],
    ) -> Result<Value> {
        let (all, excluded) = super::session::selection(self)?;
        let members = &match super::session::replacement_host(self)? {
            Some(host) => vec![host],
            None => all.clone(),
        };
        require(
            references.len() == members.len().checked_mul(2).ok_or(Failure::Bound)?
                && references.windows(2).all(|p| p[0].as_u64() < p[1].as_u64()),
            Failure::Integrity,
        )?;
        let mut proof = Vec::with_capacity(references.len());
        for reference in references {
            let sequence = reference.as_u64().ok_or(Failure::Integrity)?;
            let event = self
                .observations
                .iter()
                .find(|o| o["sequence"] == sequence)
                .ok_or(Failure::Integrity)?;
            require(
                event["attempt"] == *attempt && event["source"]["kind"] == "receiver",
                Failure::Ownership,
            )?;
            for field in ["scope", "owner", "operation"] {
                require(event[field] == self.request[field], Failure::Ownership)?;
            }
            self.validate_observation(event)?;
            proof.push(event);
        }
        let mut seals = Vec::with_capacity(members.len());
        for member in members {
            let sealed: Vec<_> = proof
                .iter()
                .copied()
                .filter(|o| {
                    o["event"]["type"] == "reservation"
                        && o["event"]["state"] == "sealed"
                        && o["event"]["member"] == *member
                })
                .collect();
            let terminals: Vec<_> = proof
                .iter()
                .copied()
                .filter(|o| {
                    o["event"]["type"] == "receiver"
                        && o["event"]["receipt"]["binding"]["recipient"] == *member
                })
                .collect();
            require(
                sealed.len() == 1 && terminals.len() == 1,
                Failure::Integrity,
            )?;
            let sealed = sealed[0];
            let terminal = terminals[0];
            require(
                sealed["step"] == terminal["step"] && sealed["dispatch"] == terminal["dispatch"],
                Failure::Integrity,
            )?;
            let step = self
                .steps
                .iter()
                .find(|s| s["step"] == sealed["step"] && s["attempt"] == *attempt)
                .ok_or(Failure::Integrity)?;
            require(
                step["action"] == "seal-writer"
                    && terminal["event"]["receipt"]["outcome"] == "succeeded"
                    && terminal["event"]["receipt"]["effect"] == "complete"
                    && terminal["event"]["receipt"]["writer_ended"] == true,
                Failure::Integrity,
            )?;
            let generation = sealed["event"]["generation"]
                .as_u64()
                .ok_or(Failure::Integrity)?;
            let acquired = self
                .steps
                .iter()
                .find(|s| {
                    s["attempt"] == *attempt
                        && s["recipient"] == *member
                        && s["action"] == "acquire-writer"
                        && s["expected_receiver_generation"]
                            .as_u64()
                            .and_then(|g| g.checked_add(1))
                            == Some(generation)
                })
                .ok_or(Failure::Ownership)?;
            require(
                self.succeeded(acquired)
                    && self.observations.iter().any(|o| {
                        o["attempt"] == *attempt
                            && o["step"] == acquired["step"]
                            && o["dispatch"] == acquired["dispatch"]
                            && o["event"]["type"] == "reservation"
                            && o["event"]["member"] == *member
                            && matches!(o["event"]["state"].as_str(), Some("reserved" | "active"))
                            && o["event"]["generation"] == generation
                    }),
                Failure::Ownership,
            )?;
            seals.push(json!({"machine":member["machine"],"generation":generation,
                "seal_sha256":sealed["event"]["receipt_sha256"]}));
        }
        Ok(json!({"seals":seals,"members":all,"excluded":excluded}))
    }

    pub(super) fn retirement_payload(&self, step: &Value) -> Result<Value> {
        require(step["action"] == "retire-writer", Failure::Capability)?;
        let references = step["payload_observations"]
            .as_array()
            .ok_or(Failure::Integrity)?;
        let payload = self.retirement_evidence(&step["attempt"], references)?;
        require(
            step["payload_sha256"] == hash("broil-infra-step-v1", &payload)?,
            Failure::Integrity,
        )?;
        Ok(payload)
    }
}
