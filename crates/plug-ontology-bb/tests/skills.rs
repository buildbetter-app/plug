use plug_kernel::InMemoryStorageDriver;
use plug_plugin_api::SystemClock;
use std::sync::Arc;

#[test]
fn domain_fragments_compose_with_the_registered_standard_bundle() {
    let ontology = plug_ontology_bb::buildbetter_v2_ontology();
    let bundle = plug_std::StdBundle::new(
        Arc::new(InMemoryStorageDriver::new()),
        Arc::new(SystemClock),
    );
    let manifests = bundle
        .graph_plugins()
        .iter()
        .map(|p| p.manifest())
        .collect::<Vec<_>>();
    let skill = plug_plugin_skills::compose(
        "fixture",
        ontology.version,
        &ontology,
        &manifests,
        vec![],
        None,
    )
    .unwrap();
    for expected in [
        "buildbetter/connection",
        "buildbetter/work-items",
        "buildbetter/manager-duties",
        "std.obligations/decisions",
        "std.work_lease/leases",
        "std.state_machine/transitions",
        "std.threads/discussion",
        "std.artifacts/attachments",
    ] {
        assert!(
            skill.fragments.iter().any(|f| f.id == expected),
            "missing {expected}"
        );
    }
    assert!(skill.markdown.contains("obligation.dismiss"));
    assert!(skill.markdown.contains("plug comment THREAD --to NODE_ID"));
    assert_eq!(
        include_bytes!("../../../ontologies/buildbetter-v2.json").as_slice(),
        include_bytes!("../../plug-migrate-v1/src/buildbetter-v2.json").as_slice()
    );
}
