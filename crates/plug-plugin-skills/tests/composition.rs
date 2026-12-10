use plug_model::OntologyDocument;
use plug_plugin_api::{GraphPluginManifest, SkillFragment};
use plug_plugin_skills::{RenderedSkill, compose};
use serde_json::{Value, json};

fn frag(id: &str) -> SkillFragment {
    SkillFragment::new(id, id, "Body.")
}
fn doc(settings: Value) -> OntologyDocument {
    let mut doc = OntologyDocument::empty();
    doc.plugins.insert("plug.skills".into(), settings);
    doc
}
fn render(
    settings: Value,
    fragments: Vec<SkillFragment>,
) -> Result<RenderedSkill, plug_model::ApiError> {
    compose(
        "test",
        7,
        &doc(settings),
        &[],
        vec![("core", fragments)],
        None,
    )
}
fn ids(r: &RenderedSkill) -> Vec<&str> {
    r.fragments.iter().map(|f| f.id.as_str()).collect()
}

#[test]
fn golden_is_independent_of_registration_order() {
    let mut second = frag("core/b");
    second.extends = Some("core/a".into());
    let r = render(json!({}), vec![second.clone(), frag("core/a")]).unwrap();
    let reversed = render(json!({}), vec![frag("core/a"), second]).unwrap();
    assert_eq!(r.markdown, reversed.markdown);
    assert_eq!(r.markdown, include_str!("golden.md"));
}

#[test]
fn honors_all_requirements_and_audience_and_prunes_orphans_recursively() {
    let mut d: OntologyDocument =
        serde_json::from_value(json!({"format":"plug.ontology/2","version":1,
        "node_types":{"item":{"display_name":"Item","compose":[{"trait":"core.state"}]}}}))
        .unwrap();
    let manifest: GraphPluginManifest=serde_json::from_value(json!({"plugin_id":"core","commands":[{"name":"move","description":"Move","params_schema":{}}]})).unwrap();
    let mut f = frag("core/a");
    f.requires=serde_json::from_value(json!({"plugins":["opt"],"commands":[["core","move"]],"node_types":["item"],"traits":["core.state"],"type_traits":[["item","core.state"]]})).unwrap();
    f.audience.push("manager".into());
    let mut ext = frag("opt/b");
    ext.extends = Some("core/a".into());
    let mut grandchild = frag("core/c");
    grandchild.extends = Some("opt/b".into());
    let run = |d: &OntologyDocument, m: &[GraphPluginManifest], enabled: bool, a| {
        let mut e = vec![("core", vec![f.clone(), grandchild.clone()])];
        if enabled {
            e.push(("opt", vec![ext.clone()]));
        }
        compose("test", 1, d, m, e, Some(a)).unwrap()
    };
    let ms = [manifest];
    assert_eq!(
        ids(&run(&d, &ms, true, "manager")),
        ["core/a", "opt/b", "core/c"]
    );
    assert!(run(&d, &ms, true, "worker").fragments.is_empty());
    assert!(run(&d, &ms, false, "manager").fragments.is_empty());
    assert!(run(&d, &[], true, "manager").fragments.is_empty());
    d.node_types.clear();
    assert!(run(&d, &ms, true, "manager").fragments.is_empty());
}

#[test]
fn duplicates_cycles_and_plugin_replacements_are_errors() {
    let a = frag("core/a");
    assert!(
        compose(
            "test",
            1,
            &doc(json!({})),
            &[],
            vec![("core", vec![a.clone()]), ("other", vec![a.clone()])],
            None
        )
        .err()
        .unwrap()
        .message
        .contains("duplicate")
    );
    let mut b = frag("core/b");
    b.replaces = Some(a.id.clone());
    assert!(
        render(json!({}), vec![a.clone(), b.clone()])
            .err()
            .unwrap()
            .message
            .contains("only ontology")
    );
    b.replaces = None;
    let mut a = a;
    a.after = vec![b.id.clone()];
    b.after = vec![a.id.clone()];
    assert!(
        render(json!({}), vec![a.clone(), b.clone()])
            .err()
            .unwrap()
            .message
            .contains("cycle")
    );
    a.after.clear();
    b.after.clear();
    a.extends = Some(b.id.clone());
    b.extends = Some(a.id.clone());
    assert!(
        render(json!({}), vec![a, b])
            .err()
            .unwrap()
            .message
            .contains("cycle")
    );
}

#[test]
fn ontology_replacement_preserves_sections_and_disable_drops_subtree() {
    let a = frag("core/a");
    let mut b = frag("core/b");
    b.extends = Some(a.id.clone());
    let mut replacement = frag("space/a");
    replacement.replaces = Some(a.id.clone());
    let r = render(
        json!({"fragments":[replacement]}),
        vec![a.clone(), b.clone()],
    )
    .unwrap();
    assert_eq!(ids(&r), ["space/a", "core/b"]);
    assert!(
        render(json!({"disable":["core/a"]}), vec![a, b])
            .unwrap()
            .fragments
            .is_empty()
    );
}

#[test]
fn cross_section_dependency_orders_whole_groups() {
    let mut child = frag("core/child");
    child.extends = Some("core/a".into());
    child.after = vec!["core/z".into()];
    let r = render(json!({}), vec![frag("core/a"), child, frag("core/z")]).unwrap();
    assert_eq!(ids(&r), ["core/z", "core/a", "core/child"]);
}
