use bytes::Bytes;
use plug_kernel::InMemoryStorageDriver;
use plug_model::{
    ActorId, CommittedEntry, Digest, Edge, Endpoint, Epoch, Incarnation, Node, NodeId,
    OntologyDocument, Revision, SpaceId, SpaceMeta,
};
use plug_plugin_api::{CommitBatch, IndexEntry, PluginStateOp, StorageDriver, StorageError};
use plug_store_postgres::PostgresStorageDriver;
use serde_json::json;

#[tokio::test]
async fn postgres_differential_parity() {
    let Ok(url) = std::env::var("PLUG_TEST_POSTGRES_URL") else {
        return;
    };
    let postgres = PostgresStorageDriver::connect(&url).await.unwrap();
    let memory = InMemoryStorageDriver::new();
    let space = SpaceId::parse(format!(
        "parity-{}",
        NodeId::new().to_string().to_ascii_lowercase()
    ))
    .unwrap();
    let meta = SpaceMeta {
        space_id: space.clone(),
        incarnation: Incarnation::new(),
        head_rev: Revision::ZERO,
        history_floor: Revision::ZERO,
        ontology_rev: 1,
        last_commit_ts_ms: 0,
        writer_epoch: Epoch(0),
        writer_holder: None,
        lease_expires_at_ms: 0,
    };
    let ontology = OntologyDocument::empty();
    let a = NodeId::from_parts(1, 1);
    let b = NodeId::from_parts(1, 2);
    let blob = Bytes::from_static(b"\x00\xffdata");
    let digest = Digest::of_bytes(&blob);
    let nodes: Vec<_> = [a, b]
        .into_iter()
        .map(|id| Node {
            id,
            space_id: space.clone(),
            node_type: "note".into(),
            fields: json!({"id":id,"tags":["é",1]}).as_object().unwrap().clone(),
            rev: Revision(1),
            created_at_ms: 10,
            updated_at_ms: 10,
            created_by: ActorId::anonymous(),
        })
        .collect();
    let edge = Edge {
        space_id: space.clone(),
        from: a,
        kind: "next".into(),
        to: Endpoint::Local(b),
        props: json!({"n":1}).as_object().unwrap().clone(),
        rev: Revision(1),
        created_at_ms: 10,
    };
    let pid = plug_model::PluginId::from("parity.test");
    let key = b"\xff\x00key".to_vec();
    let batch = CommitBatch {
        expected_head_rev: Revision::ZERO,
        expected_ontology_rev: 1,
        commit_ts_ms: 10,
        new_ontology: None,
        put_nodes: nodes.clone(),
        delete_nodes: vec![],
        put_edges: vec![edge.clone()],
        delete_edges: vec![],
        delete_indexes_for_nodes: vec![],
        put_indexes: [(a, vec![255, 0, 127]), (b, vec![255, 0, 128])]
            .into_iter()
            .map(|(id, key_tuple)| IndexEntry {
                index_name: "binary".into(),
                key_tuple,
                node_id: id,
                unique: true,
            })
            .collect(),
        plugin_state_ops: vec![PluginStateOp::Set {
            plugin_id: pid.clone(),
            key: key.clone(),
            value: vec![0, 255],
            expires_at_ms: Some(20),
        }],
        pin_blobs: vec![digest],
        entry: CommittedEntry {
            rev: Revision(1),
            actor_id: ActorId::anonymous(),
            timestamp_ms: 10,
            ontology_rev: 1,
            node_diffs: vec![],
            edge_diffs: vec![],
            redacted: false,
        },
        idempotency: None,
    };
    for driver in [&memory as &dyn StorageDriver, &postgres] {
        // A not-yet-created Space has no blob namespace.
        assert!(matches!(
            driver.get_blob(&space, digest).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            driver.sweep_unpinned_blobs(&space, 10).await,
            Err(StorageError::NotFound(_))
        ));
        assert!(matches!(
            driver.put_blob(&space, digest, blob.clone(), 1).await,
            Err(StorageError::NotFound(_))
        ));
        driver
            .init_space(
                &meta,
                &ontology,
                Digest::of_bytes(&serde_json::to_vec(&ontology).unwrap()),
            )
            .await
            .unwrap();
        assert!(driver.get_blob(&space, digest).await.unwrap().is_none());
        let first = driver
            .acquire_writer_epoch(&space, "one", 1, 10)
            .await
            .unwrap();
        let second = driver
            .acquire_writer_epoch(&space, "two", 12, 10)
            .await
            .unwrap();
        assert!(matches!(
            driver.commit(&space, first, batch.clone()).await,
            Err(StorageError::Fenced {
                expected: 1,
                actual: 2
            })
        ));
        assert_eq!(
            driver
                .get_space_meta(&space)
                .await
                .unwrap()
                .unwrap()
                .head_rev,
            Revision::ZERO
        );
        let before = driver.snapshot(&space).await.unwrap();
        for _ in 0..2 {
            driver
                .put_blob(&space, digest, blob.clone(), 1)
                .await
                .unwrap();
        }
        driver
            .put_blob(
                &space,
                Digest::of_bytes(b"orphan"),
                Bytes::from_static(b"orphan"),
                1,
            )
            .await
            .unwrap();
        assert_eq!(
            driver.commit(&space, second, batch.clone()).await.unwrap(),
            Revision(1)
        );
        assert!(before.get_node(a).await.unwrap().is_none());
        assert!(!before.has_blob(digest).await.unwrap());
        assert_eq!(driver.sweep_unpinned_blobs(&space, 10).await.unwrap(), 1);
        assert_eq!(
            driver.get_blob(&space, digest).await.unwrap(),
            Some(blob.clone())
        );
    }
    let m = memory.snapshot(&space).await.unwrap();
    let p = postgres.snapshot(&space).await.unwrap();
    assert_eq!(m.scan_nodes(None, None, 10).await.unwrap(), nodes);
    assert_eq!(p.scan_nodes(None, None, 10).await.unwrap(), nodes);
    for reader in [&m, &p] {
        assert_eq!(reader.get_node(b).await.unwrap().as_ref(), Some(&nodes[1]));
        assert_eq!(
            reader.list_edges_out(a, None).await.unwrap(),
            vec![edge.clone()]
        );
        assert_eq!(
            reader
                .list_edges_in(&Endpoint::Local(b), None)
                .await
                .unwrap(),
            vec![edge.clone()]
        );
        let entries = reader.scan_index("binary", &[255], None, 10).await.unwrap();
        assert_eq!(
            entries,
            vec![(vec![255, 0, 127], a), (vec![255, 0, 128], b)]
        );
        assert_eq!(
            reader
                .scan_index("binary", &[255, 0], Some((&entries[0].0, a)), 1)
                .await
                .unwrap(),
            entries[1..]
        );
        assert_eq!(
            reader
                .get_unique_index("binary", &[255, 0, 128])
                .await
                .unwrap(),
            Some(b)
        );
        assert_eq!(
            reader.get_plugin_state(&pid, &key, 19).await.unwrap(),
            Some(vec![0, 255])
        );
        assert_eq!(
            reader
                .scan_plugin_state(&pid, &[255], 19, 10)
                .await
                .unwrap(),
            vec![(key.clone(), vec![0, 255])]
        );
        assert!(
            reader
                .get_plugin_state(&pid, &key, 20)
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            reader
                .scan_plugin_state(&pid, &[255], 20, 10)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(reader.has_blob(digest).await.unwrap());
    }
}
