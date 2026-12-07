use serde_json::Value;

use crate::error::{ApiError, ErrorCode};
use crate::graph::Node;
use crate::ontology::IndexDef;

/// Canonical order-preserving scalar tuple values for `node_indexes.key_tuple`.
#[derive(Clone, Debug, PartialEq)]
pub enum TupleValue<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
    Bytes(&'a [u8]),
}

const TAG_NULL: u8 = 0x00;
const TAG_BOOL_FALSE: u8 = 0x10;
const TAG_BOOL_TRUE: u8 = 0x11;
const TAG_INT: u8 = 0x20;
const TAG_FLOAT: u8 = 0x21;
const TAG_STR: u8 = 0x30;
const TAG_BYTES: u8 = 0x40;

/// Encodes a slice of `TupleValue`s into a canonical order-preserving byte sequence
/// (`memcmp` / SQL `BYTEA`/`BLOB` comparison matches logical scalar order across
/// PostgreSQL, SQLite, and `InMemory`).
///
/// Order: `Null < Bool(false) < Bool(true) < Int(i64) < Float(f64) < Str < Bytes`.
pub fn encode_tuple(values: &[TupleValue<'_>]) -> Result<Vec<u8>, ApiError> {
    let mut out = Vec::with_capacity(values.len() * 12);
    for v in values {
        match v {
            TupleValue::Null => out.push(TAG_NULL),
            TupleValue::Bool(false) => out.push(TAG_BOOL_FALSE),
            TupleValue::Bool(true) => out.push(TAG_BOOL_TRUE),
            TupleValue::Int(i) => {
                out.push(TAG_INT);
                let ordered = (*i as u64) ^ (1u64 << 63);
                out.extend_from_slice(&ordered.to_be_bytes());
            }
            TupleValue::Float(f) => {
                if f.is_nan() {
                    return Err(ApiError::new(
                        ErrorCode::OntologyViolation,
                        "NaN cannot be encoded in an index tuple",
                    ));
                }
                let normalized = if *f == 0.0 { 0.0f64 } else { *f };
                let bits = normalized.to_bits();
                let ordered = if (bits & (1u64 << 63)) != 0 {
                    !bits
                } else {
                    bits ^ (1u64 << 63)
                };
                out.push(TAG_FLOAT);
                out.extend_from_slice(&ordered.to_be_bytes());
            }
            TupleValue::Str(s) => {
                out.push(TAG_STR);
                encode_escaped_bytes(&mut out, s.as_bytes());
            }
            TupleValue::Bytes(b) => {
                out.push(TAG_BYTES);
                encode_escaped_bytes(&mut out, b);
            }
        }
    }
    Ok(out)
}

fn encode_escaped_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    for &b in bytes {
        if b == 0x00 {
            out.push(0x00);
            out.push(0xFF);
        } else {
            out.push(b);
        }
    }
    out.push(0x00);
    out.push(0x00);
}

/// Extracts and encodes the index tuple for `node` according to `index`.
/// Returns `Ok(None)` when `index.sparse` is true and any referenced key is absent or `null`.
/// Rejects object or array values in scalar index keys.
pub fn extract_index_tuple(node: &Node, index: &IndexDef) -> Result<Option<Vec<u8>>, ApiError> {
    if index.keys.is_empty() {
        return Err(ApiError::new(
            ErrorCode::OntologyViolation,
            format!("index '{}' must declare at least one key", index.name),
        ));
    }

    let mut owned_strings: Vec<String> = Vec::new();
    enum Resolved<'a> {
        Null,
        Bool(bool),
        Int(i64),
        Float(f64),
        StrRef(&'a str),
        StrOwned(usize),
    }

    let mut resolved = Vec::with_capacity(index.keys.len());

    for key_path in &index.keys {
        match key_path.as_str() {
            "$created_at_ms" => resolved.push(Resolved::Int(node.created_at_ms)),
            "$updated_at_ms" => resolved.push(Resolved::Int(node.updated_at_ms)),
            "$created_by" => resolved.push(Resolved::StrRef(node.created_by.as_str())),
            "$node_type" => resolved.push(Resolved::StrRef(node.node_type.as_str())),
            path => {
                let field_path = path.strip_prefix("fields.").ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::OntologyViolation,
                        format!(
                            "invalid index key '{}' on index '{}': expected 'fields.<path>' or system key",
                            path, index.name
                        ),
                    )
                })?;

                let val = lookup_field_path(&node.fields, field_path);
                match val {
                    None | Some(Value::Null) => {
                        if index.sparse {
                            return Ok(None);
                        }
                        resolved.push(Resolved::Null);
                    }
                    Some(Value::Bool(b)) => resolved.push(Resolved::Bool(*b)),
                    Some(Value::Number(n)) => {
                        if let Some(i) = n.as_i64() {
                            resolved.push(Resolved::Int(i));
                        } else if let Some(u) = n.as_u64() {
                            if u <= i64::MAX as u64 {
                                resolved.push(Resolved::Int(u as i64));
                            } else {
                                resolved.push(Resolved::Float(u as f64));
                            }
                        } else if let Some(f) = n.as_f64() {
                            resolved.push(Resolved::Float(f));
                        } else {
                            return Err(ApiError::new(
                                ErrorCode::OntologyViolation,
                                format!("unsupported number in index '{}'", index.name),
                            ));
                        }
                    }
                    Some(Value::String(s)) => {
                        let idx = owned_strings.len();
                        owned_strings.push(s.clone());
                        resolved.push(Resolved::StrOwned(idx));
                    }
                    Some(Value::Array(_)) | Some(Value::Object(_)) => {
                        return Err(ApiError::new(
                            ErrorCode::OntologyViolation,
                            format!(
                                "index '{}' key '{}' resolved to non-scalar JSON value (object/array)",
                                index.name, path
                            ),
                        )
                        .with_hint("Scalar indexes only accept string, number, boolean, or null values."));
                    }
                }
            }
        }
    }

    let tuple_values: Vec<TupleValue<'_>> = resolved
        .iter()
        .map(|r| match r {
            Resolved::Null => TupleValue::Null,
            Resolved::Bool(b) => TupleValue::Bool(*b),
            Resolved::Int(i) => TupleValue::Int(*i),
            Resolved::Float(f) => TupleValue::Float(*f),
            Resolved::StrRef(s) => TupleValue::Str(s),
            Resolved::StrOwned(i) => TupleValue::Str(&owned_strings[*i]),
        })
        .collect();

    encode_tuple(&tuple_values).map(Some)
}

fn lookup_field_path<'a>(
    fields: &'a serde_json::Map<String, Value>,
    dotted: &str,
) -> Option<&'a Value> {
    let mut parts = dotted.split('.');
    let first = parts.next()?;
    let mut cur = fields.get(first)?;
    for part in parts {
        cur = cur.as_object()?.get(part)?;
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{ActorId, NodeId, Revision, SpaceId, TypeKey};

    #[test]
    fn integer_ordering_handles_negatives_and_extremes() {
        let nums = [i64::MIN, -1000, -100, -2, -1, 0, 1, 2, 20, 100, i64::MAX];
        let encoded: Vec<Vec<u8>> = nums
            .iter()
            .map(|&n| encode_tuple(&[TupleValue::Int(n)]).unwrap())
            .collect();
        for w in encoded.windows(2) {
            assert!(w[0] < w[1], "expected {:?} < {:?}", w[0], w[1]);
        }
    }

    #[test]
    fn float_ordering_handles_negatives_and_signed_zero() {
        let z_neg = encode_tuple(&[TupleValue::Float(-0.0)]).unwrap();
        let z_pos = encode_tuple(&[TupleValue::Float(0.0)]).unwrap();
        assert_eq!(z_neg, z_pos);

        let nums = [f64::NEG_INFINITY, -100.5, -0.001, 0.0, 0.001, 42.0, f64::INFINITY];
        let encoded: Vec<Vec<u8>> = nums
            .iter()
            .map(|&f| encode_tuple(&[TupleValue::Float(f)]).unwrap())
            .collect();
        for w in encoded.windows(2) {
            assert!(w[0] < w[1]);
        }
        assert!(encode_tuple(&[TupleValue::Float(f64::NAN)]).is_err());
    }

    #[test]
    fn composite_string_and_int_tuple_preserves_prefix_order() {
        let a1 = encode_tuple(&[TupleValue::Str("t1"), TupleValue::Int(100)]).unwrap();
        let a2 = encode_tuple(&[TupleValue::Str("t1"), TupleValue::Int(200)]).unwrap();
        let b1 = encode_tuple(&[TupleValue::Str("t10"), TupleValue::Int(50)]).unwrap();
        assert!(a1 < a2);
        assert!(a2 < b1);
    }

    #[test]
    fn sparse_index_skips_missing_and_rejects_objects() {
        let mut fields = serde_json::Map::new();
        fields.insert("nested".into(), serde_json::json!({ "k": 1 }));
        let node = Node {
            id: NodeId::new(),
            space_id: SpaceId::parse("demo").unwrap(),
            node_type: TypeKey::from("comment"),
            fields,
            rev: Revision(1),
            created_at_ms: 1234,
            updated_at_ms: 1234,
            created_by: ActorId::anonymous(),
        };

        let sparse_idx = IndexDef {
            name: "by_slug".into(),
            keys: vec!["fields.slug".into()],
            unique: true,
            sparse: true,
        };
        assert_eq!(extract_index_tuple(&node, &sparse_idx).unwrap(), None);

        let bad_idx = IndexDef {
            name: "by_nested".into(),
            keys: vec!["fields.nested".into()],
            unique: false,
            sparse: true,
        };
        assert_eq!(
            extract_index_tuple(&node, &bad_idx).unwrap_err().code,
            ErrorCode::OntologyViolation
        );
    }
}
