use std::collections::BTreeMap;

use plug_model::{ApiError, EdgeKindKey, NodeRef, OntologyDocument, TypeKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{PLUGIN_ID, invalid, ontology_error};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TemplateDef {
    pub id: String,
    pub display_name: String,
    pub description: String,
    pub params_schema: Value,
    pub nodes: Vec<TemplateNodeSpec>,
    #[serde(default)]
    pub edges: Vec<TemplateEdgeSpec>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TemplateNodeSpec {
    pub temp_key: String,
    pub for_each: Option<String>,
    pub when: Option<String>,
    pub node_type: TypeKey,
    #[serde(default)]
    pub fields_exprs: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TemplateEdgeSpec {
    pub from: String,
    pub kind: EdgeKindKey,
    pub to: String,
    pub for_each: Option<String>,
    pub when: Option<String>,
    #[serde(default)]
    pub props_exprs: BTreeMap<String, String>,
}

pub(crate) fn templates(
    doc: &OntologyDocument,
) -> Result<Option<&serde_json::Map<String, Value>>, ApiError> {
    let Some(plugin) = doc.plugins.get(&PLUGIN_ID.into()) else {
        return Ok(None);
    };
    let cfg = plugin
        .as_object()
        .ok_or_else(|| ontology_error("std.templates configuration must be an object"))?;
    cfg.get("templates")
        .map(|v| {
            v.as_object()
                .ok_or_else(|| ontology_error("templates must be an object"))
        })
        .transpose()
}

#[derive(Clone, Copy)]
pub(crate) enum Spec<'a> {
    Node(&'a TemplateNodeSpec),
    Edge(&'a TemplateEdgeSpec),
}

impl TemplateDef {
    pub(crate) fn specs(&self) -> impl Iterator<Item = Spec<'_>> {
        self.nodes
            .iter()
            .map(Spec::Node)
            .chain(self.edges.iter().map(Spec::Edge))
    }
}

impl<'a> Spec<'a> {
    pub fn label(&self) -> String {
        match self {
            Self::Node(n) => n.temp_key.clone(),
            Self::Edge(e) => format!("{} -{}-> {}", e.from, e.kind, e.to),
        }
    }
    pub fn iteration(&self) -> (Option<&'a str>, Option<&'a str>) {
        match self {
            Self::Node(n) => (n.for_each.as_deref(), n.when.as_deref()),
            Self::Edge(e) => (e.for_each.as_deref(), e.when.as_deref()),
        }
    }
    pub fn properties(&self) -> &'a BTreeMap<String, String> {
        match self {
            Self::Node(n) => &n.fields_exprs,
            Self::Edge(e) => &e.props_exprs,
        }
    }
}

pub(crate) enum Part<'a> {
    Literal(&'a str),
    Expression(&'a str),
}

// Both forms in the architecture examples are supported. Delimiters do not nest.
pub(crate) fn key_parts(key: &str) -> Result<Vec<Part<'_>>, ApiError> {
    let bad = || invalid(format!("invalid temp_key '{key}'"));
    if !key.starts_with('$') || key[1..].trim().is_empty() {
        return Err(bad());
    }
    let mut rest = key;
    let mut parts = Vec::new();
    while let Some(pos) = rest.find(['{', '}']) {
        parts.push(Part::Literal(&rest[..pos]));
        rest = &rest[pos..];
        let (body, close) = if let Some(inner) = rest.strip_prefix("{{") {
            (inner, "}}")
        } else if let Some(inner) = rest.strip_prefix('{') {
            (inner, "}")
        } else {
            return Err(bad());
        };
        let (expr, tail) = body.split_once(close).ok_or_else(bad)?;
        let expr = expr.trim();
        if expr.is_empty() || expr.contains(['{', '}']) {
            return Err(bad());
        }
        parts.push(Part::Expression(expr));
        rest = tail;
    }
    parts.push(Part::Literal(rest));
    // The literal portion must fit even before any expressions are expanded.
    let literal: String = parts
        .iter()
        .filter_map(|part| match part {
            Part::Literal(s) => Some(*s),
            Part::Expression(_) => None,
        })
        .collect();
    if literal != "$" {
        NodeRef::temp_key(literal)?;
    }
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interpolation_accepts_both_delimiters_and_multiple_slots() {
        let chunks = key_parts("$gate_{{ item.name }}_{index}").unwrap();
        assert!(matches!(
            chunks[..],
            [
                Part::Literal("$gate_"),
                Part::Expression("item.name"),
                Part::Literal("_"),
                Part::Expression("index"),
                Part::Literal("")
            ]
        ));
    }

    #[test]
    fn rejects_malformed_keys_and_literal_lengths_outside_the_model_contract() {
        for key in [
            "",
            "$",
            "$  ",
            "gate",
            "$x_{",
            "$x_{}",
            "$x_{{x}",
            "$x_{x}}",
            "$x_{{{x}}}",
        ] {
            assert!(key_parts(key).is_err(), "{key}");
        }
        assert!(key_parts(&format!("${}", "x".repeat(63))).is_ok());
        assert!(key_parts(&format!("${}", "x".repeat(64))).is_err());
        assert!(key_parts(&format!("${}{{index}}", "x".repeat(64))).is_err());
    }
}
