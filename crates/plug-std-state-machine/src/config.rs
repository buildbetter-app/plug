use std::collections::{BTreeMap, BTreeSet};

use plug_model::{ApiError, Node, NodeTypeDef};
use plug_plugin_api::ExprEvaluator;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{STATEFUL, invalid_config, invalid_request};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateDef {
    pub display_name: Option<String>,
    #[serde(default)]
    pub terminal: bool,
    #[serde(default)]
    pub archived: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardDef {
    pub id: String,
    pub when: String,
    pub hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransitionDef {
    pub action: String,
    #[serde(default)]
    pub from: Vec<String>,
    pub to: String,
    #[serde(default)]
    pub required_fields: Vec<String>,
    #[serde(default)]
    pub guards: Vec<GuardDef>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineDef {
    #[serde(default = "state_field")]
    pub field: String,
    pub initial: String,
    pub states: BTreeMap<String, StateDef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub order: Option<Vec<String>>,
    pub transitions: Vec<TransitionDef>,
}

fn state_field() -> String {
    "state".into()
}

impl MachineDef {
    pub(crate) fn outgoing<'a>(
        &'a self,
        node: &'a Node,
    ) -> impl Iterator<Item = &'a TransitionDef> {
        let current = node.fields.get(&self.field).and_then(Value::as_str);
        self.transitions.iter().filter(move |t| {
            current.is_some_and(|s| {
                self.states.get(s).is_some_and(|state| {
                    if t.from.is_empty() {
                        !state.archived && s != t.to
                    } else {
                        t.from.iter().any(|from| from == s)
                    }
                })
            })
        })
    }
}

pub(crate) type Machines = BTreeMap<String, MachineDef>;

pub(crate) fn machines(def: &NodeTypeDef) -> Result<Machines, ApiError> {
    let Some(usage) = def
        .compose
        .iter()
        .find(|u| u.trait_key.as_str() == STATEFUL)
    else {
        return Ok(Machines::new());
    };
    let cfg = &usage.config;
    if let Some(named) = cfg.get("machines") {
        if cfg.as_object().is_none_or(|o| o.len() != 1) {
            return Err(invalid_config("cannot mix named machines with shorthand"));
        }
        let machines: Machines = Machines::deserialize(named).map_err(invalid_config)?;
        if machines.is_empty() {
            return Err(invalid_config("machines must contain at least one FSM"));
        }
        Ok(machines)
    } else {
        let machine = MachineDef::deserialize(cfg).map_err(invalid_config)?;
        Ok(BTreeMap::from([("default".into(), machine)]))
    }
}

pub(crate) fn validate(
    machines: &Machines,
    evaluator: Option<&dyn ExprEvaluator>,
) -> Result<(), ApiError> {
    let mut fields = BTreeSet::new();
    for (name, m) in machines {
        if name.trim().is_empty() || m.field.trim().is_empty() || !fields.insert(&m.field) {
            return Err(invalid_config(format!(
                "empty machine name or empty/duplicate state field '{}'",
                m.field
            )));
        }
        if !m.states.contains_key(&m.initial) {
            return Err(invalid_config(format!(
                "unknown initial state '{}' in '{name}'",
                m.initial
            )));
        }
        let mut ordered = BTreeSet::new();
        for state in m.order.iter().flatten() {
            if !m.states.contains_key(state) || !ordered.insert(state) {
                return Err(invalid_config(format!(
                    "unknown or duplicate state '{state}' in order for '{name}'"
                )));
            }
        }
        for t in &m.transitions {
            for state in t.from.iter().chain([&t.to]) {
                if !m.states.contains_key(state) {
                    return Err(invalid_config(format!(
                        "unknown state '{state}' in action '{}'",
                        t.action
                    )));
                }
            }
            for g in &t.guards {
                evaluator
                    .ok_or_else(|| invalid_config("transition guards require an ExprEvaluator"))?
                    .validate_expr(&g.when)
                    .map_err(|e| invalid_config(format!("guard '{}': {e}", g.id)))?;
            }
        }
    }
    Ok(())
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Selection {
    pub action: String,
    pub machine: Option<String>,
    pub to_state: Option<String>,
    pub reason: Option<String>,
}

impl Selection {
    pub fn resolve<'a>(
        &self,
        machines: &'a Machines,
        before: &'a Node,
    ) -> Result<(&'a str, &'a MachineDef, &'a TransitionDef), ApiError> {
        let mut matches = machines
            .iter()
            .filter(|(name, _)| self.machine.as_ref().is_none_or(|m| m == *name))
            .flat_map(|(name, m)| m.outgoing(before).map(move |t| (name.as_str(), m, t)))
            .filter(|(_, _, t)| {
                t.action == self.action && self.to_state.as_ref().is_none_or(|s| s == &t.to)
            });
        let selected = matches.next().ok_or_else(|| {
            invalid_request(format!(
                "no outgoing transition for action '{}'",
                self.action
            ))
        })?;
        if matches.next().is_some() {
            return Err(invalid_request(format!(
                "ambiguous transition '{}'; specify machine and to_state",
                self.action
            )));
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn config(value: Value) -> Result<Machines, ApiError> {
        let def = serde_json::from_value(json!({
            "display_name":"Example","compose":[{"trait":"std.stateful","config":value}]
        }))
        .unwrap();
        machines(&def)
    }

    #[test]
    fn optional_evaluator_only_required_for_guarded_transitions() {
        let mut cfg = json!({"initial":"a","states":{"a":{},"b":{}},"transitions":[{"action":"go","to":"b"}]});
        let parsed = config(cfg.clone()).unwrap();
        assert_eq!(parsed["default"].field, "state");
        assert!(validate(&parsed, None).is_ok());
        cfg["transitions"][0]["guards"] = json!([{"id":"ok","when":"true","hint":"check"}]);
        assert!(validate(&config(cfg).unwrap(), None).is_err());
    }

    #[test]
    fn order_accepts_subsets_and_rejects_duplicates_and_unknown_states() {
        let mut cfg = json!({"initial":"a","states":{"a":{},"b":{}},"transitions":[]});
        for (order, valid) in [
            (json!(["b"]), true),
            (json!(["b", "a"]), true),
            (json!(["a", "a"]), false),
            (json!(["unknown"]), false),
        ] {
            cfg["order"] = order;
            assert_eq!(validate(&config(cfg.clone()).unwrap(), None).is_ok(), valid);
        }
    }

    #[test]
    fn named_configuration_is_distinct_from_shorthand() {
        assert!(config(json!({"machines":{}})).is_err());
        assert!(
            config(json!({"machines":{},"initial":"a","states":{"a":{}},"transitions":[]}))
                .is_err()
        );
    }
}
