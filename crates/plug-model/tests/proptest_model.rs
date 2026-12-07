use plug_model::{
    encode_tuple, ActorId, Digest, Edge, EdgeKindKey, Endpoint, Node, NodeId, Revision, SpaceId,
    TupleValue, TypeKey,
};
use proptest::prelude::*;

proptest! {
    #[test]
    fn int_tuple_encoding_strictly_preserves_order(a in any::<i64>(), b in any::<i64>()) {
        let ea = encode_tuple(&[TupleValue::Int(a)]).unwrap();
        let eb = encode_tuple(&[TupleValue::Int(b)]).unwrap();
        prop_assert_eq!(ea.cmp(&eb), a.cmp(&b));
    }

    #[test]
    fn finite_float_tuple_encoding_preserves_order(
        a in any::<f64>().prop_filter("non-NaN", |x| !x.is_nan()),
        b in any::<f64>().prop_filter("non-NaN", |x| !x.is_nan()),
    ) {
        let ea = encode_tuple(&[TupleValue::Float(a)]).unwrap();
        let eb = encode_tuple(&[TupleValue::Float(b)]).unwrap();
        // Normalize -0.0 and +0.0 as equal.
        let na = if a == 0.0 { 0.0 } else { a };
        let nb = if b == 0.0 { 0.0 } else { b };
        prop_assert_eq!(ea.cmp(&eb), na.total_cmp(&nb));
    }

    #[test]
    fn string_tuple_encoding_with_embedded_nuls_preserves_order(
        a in ".*",
        b in ".*",
    ) {
        let ea = encode_tuple(&[TupleValue::Str(&a)]).unwrap();
        let eb = encode_tuple(&[TupleValue::Str(&b)]).unwrap();
        prop_assert_eq!(ea.cmp(&eb), a.as_bytes().cmp(b.as_bytes()));
    }

    #[test]
    fn composite_tuple_with_nul_bytes_never_collides_or_inverts(
        s1 in prop::collection::vec(any::<u8>(), 0..16),
        s2 in prop::collection::vec(any::<u8>(), 0..16),
        n1 in any::<i64>(),
        n2 in any::<i64>(),
    ) {
        let ea = encode_tuple(&[TupleValue::Bytes(&s1), TupleValue::Int(n1)]).unwrap();
        let eb = encode_tuple(&[TupleValue::Bytes(&s2), TupleValue::Int(n2)]).unwrap();
        let expected = s1.cmp(&s2).then_with(|| n1.cmp(&n2));
        prop_assert_eq!(ea.cmp(&eb), expected);
    }

    #[test]
    fn space_id_parser_accepts_valid_and_rejects_bad_charset(raw in "[a-z0-9][a-z0-9_-]{1,62}") {
        let parsed = SpaceId::parse(&raw).unwrap();
        prop_assert_eq!(parsed.as_str(), raw.as_str());
    }

    #[test]
    fn space_id_rejects_uppercase_or_slashes(
        prefix in "[a-z0-9]{1,8}",
        bad in prop_oneof![Just("A"), Just("/"), Just(" "), Just("."), Just(":")],
        suffix in "[a-z0-9]{0,8}",
    ) {
        let candidate = format!("{prefix}{bad}{suffix}");
        prop_assert!(SpaceId::parse(&candidate).is_err());
    }

    #[test]
    fn endpoint_local_and_external_never_equal_even_with_same_ulid_text(
        ts in any::<u64>(),
        rand_bits in any::<u128>(),
    ) {
        let nid = NodeId::from_parts(ts & ((1u64 << 48) - 1), rand_bits);
        let local = Endpoint::Local(nid);
        let ext = Endpoint::External(nid.to_string().into());
        prop_assert_ne!(local.clone(), ext.clone());

        let local_json = serde_json::to_string(&local).unwrap();
        let ext_json = serde_json::to_string(&ext).unwrap();
        prop_assert_ne!(local_json.clone(), ext_json.clone());
        prop_assert_eq!(serde_json::from_str::<Endpoint>(&local_json).unwrap(), local);
        prop_assert_eq!(serde_json::from_str::<Endpoint>(&ext_json).unwrap(), ext);
    }

    #[test]
    fn node_and_edge_json_roundtrip(
        ts in 0i64..10_000_000_000_000i64,
        rev in 0u64..100_000u64,
        title in ".{0,64}",
        prio in any::<i64>(),
    ) {
        let space = SpaceId::parse("rt-space").unwrap();
        let id1 = NodeId::new();
        let id2 = NodeId::new();
        let mut fields = serde_json::Map::new();
        fields.insert("title".into(), serde_json::json!(title));
        fields.insert("prio".into(), serde_json::json!(prio));
        let node = Node {
            id: id1,
            space_id: space.clone(),
            node_type: TypeKey::from("item"),
            fields,
            rev: Revision(rev),
            created_at_ms: ts,
            updated_at_ms: ts,
            created_by: ActorId::anonymous(),
        };
        let node_back: Node = serde_json::from_str(&serde_json::to_string(&node).unwrap()).unwrap();
        prop_assert_eq!(node_back, node);

        let edge = Edge {
            space_id: space,
            from: id1,
            kind: EdgeKindKey::from("blocks"),
            to: Endpoint::Local(id2),
            props: serde_json::Map::new(),
            rev: Revision(rev),
            created_at_ms: ts,
        };
        let edge_back: Edge = serde_json::from_str(&serde_json::to_string(&edge).unwrap()).unwrap();
        prop_assert_eq!(edge_back, edge);
    }

    #[test]
    fn digest_hex_roundtrip(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let d = Digest::of_bytes(&bytes);
        let hex_str = d.to_hex();
        prop_assert_eq!(Digest::from_hex(&hex_str).unwrap(), d);
        let json = serde_json::to_string(&d).unwrap();
        prop_assert_eq!(serde_json::from_str::<Digest>(&json).unwrap(), d);
    }
}
