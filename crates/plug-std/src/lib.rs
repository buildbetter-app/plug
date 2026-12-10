//! Umbrella facade for Plug v2 Layer 2 standard plugins (`std.*`).
//!
//! Re-exports all 11 standard plugin crates and provides [`StdBundle`] to wire
//! them onto a [`plug_kernel::Kernel`] in a safe, deterministic registration
//! order sharing a single [`cel::CelEvaluator`].

use std::sync::Arc;

use plug_model::{ApiError, OntologyDocument};
use plug_plugin_api::{
    AuthenticationPlugin, AuthorizationPlugin, Clock, ExprEvaluator, GraphPlugin, StorageDriver,
};

pub use plug_std_artifacts as artifacts;
pub use plug_std_auth as auth;
pub use plug_std_cel as cel;
pub use plug_std_crdt as crdt;
pub use plug_std_ids as ids;
pub use plug_std_obligations as obligations;
pub use plug_std_principals as principals;
pub use plug_std_scopes as scopes;
pub use plug_std_state_machine as state_machine;
pub use plug_std_surfaces as surfaces;
pub use plug_std_templates as templates;
pub use plug_std_threads as threads;
pub use plug_std_work_lease as work_lease;

/// Fully wired Layer 2 standard plugin suite sharing a single CEL evaluator,
/// storage driver, and clock.
///
/// Registration order inside [`StdBundle::graph_plugins`] ensures:
/// - `std.cel` runs before `std.artifacts` so computed digest fields are pinned.
/// - `std.surfaces` receives the manifests of all installed plugins so
///   declarative views can bind plugin-contributed fields and commands.
pub struct StdBundle {
    pub evaluator: Arc<dyn ExprEvaluator>,
    pub cel_graph: Arc<cel::CelGraphPlugin>,
    pub cel_authz: Arc<cel::CelAuthorizationPlugin>,
    pub ids: Arc<ids::IdsPlugin>,
    pub scopes: Arc<scopes::ScopesPlugin>,
    pub scopes_authz: Arc<scopes::ScopesOverlayAuthorizationPlugin>,
    pub principals: Arc<principals::PrincipalsPlugin>,
    pub api_key_auth: Arc<auth::ApiKeyAuthPlugin>,
    pub loopback_auth: Arc<auth::AnonymousLoopbackAuthPlugin>,
    pub state_machine: Arc<state_machine::StateMachinePlugin>,
    pub templates: Arc<templates::TemplatesPlugin>,
    pub artifacts: Arc<artifacts::ArtifactsPlugin>,
    pub threads: Arc<threads::ThreadsPlugin>,
    pub work_lease: Arc<work_lease::WorkLeasePlugin>,
    pub obligations: Arc<obligations::ObligationsPlugin>,
    pub crdt: Arc<crdt::CrdtPlugin>,
    pub surfaces: Arc<surfaces::SurfacesPlugin>,
    store: Arc<dyn StorageDriver>,
    clock: Arc<dyn Clock>,
}

impl StdBundle {
    /// Construct the standard plugin suite with no static fallback CEL policies
    /// (Spaces declare their own policies under `ontology.plugins["std.cel"]["policies"]`).
    pub fn new(store: Arc<dyn StorageDriver>, clock: Arc<dyn Clock>) -> Self {
        Self::with_fallback_policies(store, clock, Vec::new())
            .expect("empty fallback policy list always validates")
    }

    /// Construct the standard plugin suite with validated static fallback CEL
    /// authorization policies (used only when a Space omits `std.cel.policies`).
    pub fn with_fallback_policies(
        store: Arc<dyn StorageDriver>,
        clock: Arc<dyn Clock>,
        fallback_policies: Vec<cel::CelPolicyDef>,
    ) -> Result<Self, ApiError> {
        let evaluator: Arc<dyn ExprEvaluator> = Arc::new(cel::CelEvaluator);
        let cel_graph = Arc::new(cel::CelGraphPlugin);
        let ids = Arc::new(ids::IdsPlugin::new(Some(evaluator.clone())));
        let cel_authz = Arc::new(
            cel::CelAuthorizationPlugin::with_fallback(fallback_policies)?
                .with_clock(clock.clone()),
        );
        let scopes = Arc::new(scopes::ScopesPlugin::new(Some(evaluator.clone())));
        let scopes_authz = Arc::new(scopes.authorization(store.clone(), clock.clone()));
        let principals = Arc::new(principals::PrincipalsPlugin::new(
            store.clone(),
            Some(evaluator.clone()),
        ));
        let api_key_auth = Arc::new(auth::ApiKeyAuthPlugin::new(store.clone(), clock.clone()));
        let loopback_auth = Arc::new(auth::AnonymousLoopbackAuthPlugin);
        let state_machine = Arc::new(state_machine::StateMachinePlugin::new(Some(
            evaluator.clone(),
        )));
        let templates = Arc::new(templates::TemplatesPlugin::new(Some(evaluator.clone())));
        let artifacts = Arc::new(artifacts::ArtifactsPlugin);
        let threads = Arc::new(threads::ThreadsPlugin);
        let work_lease = Arc::new(work_lease::WorkLeasePlugin);
        let obligations = Arc::new(obligations::ObligationsPlugin::with_evaluator(Arc::new(
            cel::NodePredicateEvaluator,
        )));
        let crdt = Arc::new(crdt::CrdtPlugin::new(store.clone()));

        let base_plugins: Vec<Arc<dyn GraphPlugin>> = vec![
            ids.clone(),
            cel_graph.clone(),
            scopes.clone(),
            principals.clone(),
            api_key_auth.clone(),
            state_machine.clone(),
            templates.clone(),
            artifacts.clone(),
            threads.clone(),
            work_lease.clone(),
            obligations.clone(),
            crdt.clone(),
        ];
        let manifests = base_plugins.iter().map(|p| p.manifest()).collect();
        let surfaces = Arc::new(surfaces::SurfacesPlugin::with_manifests(manifests));

        Ok(Self {
            evaluator,
            cel_graph,
            cel_authz,
            ids,
            scopes,
            scopes_authz,
            principals,
            api_key_auth,
            loopback_auth,
            state_machine,
            templates,
            artifacts,
            threads,
            work_lease,
            obligations,
            crdt,
            surfaces,
            store,
            clock,
        })
    }

    /// All standard `GraphPlugin` instances in deterministic registration order.
    pub fn graph_plugins(&self) -> Vec<Arc<dyn GraphPlugin>> {
        vec![
            self.ids.clone(),
            self.cel_graph.clone(),
            self.scopes.clone(),
            self.principals.clone(),
            self.api_key_auth.clone(),
            self.state_machine.clone(),
            self.templates.clone(),
            self.artifacts.clone(),
            self.threads.clone(),
            self.work_lease.clone(),
            self.obligations.clone(),
            self.crdt.clone(),
            self.surfaces.clone(),
        ]
    }

    /// Standard `AuthorizationPlugin` chain: scope-overlay forbids followed by
    /// Space-configured CEL authorization policies.
    pub fn authorization_plugins(&self) -> Vec<Arc<dyn AuthorizationPlugin>> {
        vec![self.scopes_authz.clone(), self.cel_authz.clone()]
    }

    /// Build a principal-decorated authentication chain wrapping the supplied
    /// inner verifiers (for example `[bundle.api_key_auth.clone()]` plus any
    /// OIDC or WebAuthn presence verifiers).
    pub fn principal_auth_chain(
        &self,
        inner: Vec<Arc<dyn AuthenticationPlugin>>,
    ) -> Arc<principals::PrincipalAuthenticationDecorator> {
        Arc::new(principals::PrincipalAuthenticationDecorator::new(
            inner,
            self.store.clone(),
            self.clock.clone(),
            Some(self.evaluator.clone()),
        ))
    }
}

/// Merge a plugin's default node types, edge types, traits, and plugin config
/// fragment into a target Space [`OntologyDocument`].
pub fn merge_ontology_fragment(target: &mut OntologyDocument, fragment: OntologyDocument) {
    for (k, v) in fragment.traits {
        target.traits.entry(k).or_insert(v);
    }
    for (k, v) in fragment.node_types {
        target.node_types.entry(k).or_insert(v);
    }
    for (k, v) in fragment.edge_types {
        target.edge_types.entry(k).or_insert(v);
    }
    for (k, v) in fragment.plugins {
        target.plugins.entry(k).or_insert(v);
    }
}

/// Merge a [`GraphPlugin`]'s `default_node_types` and `default_edge_types` into
/// a target Space [`OntologyDocument`].
pub fn merge_plugin_defaults(target: &mut OntologyDocument, plugin: &dyn GraphPlugin) {
    let manifest = plugin.manifest();
    for (k, v) in manifest.default_node_types {
        target.node_types.entry(k).or_insert(v);
    }
    for (k, v) in manifest.default_edge_types {
        target.edge_types.entry(k).or_insert(v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use plug_kernel::{AllowAllAuthorization, InMemoryStorageDriver, Kernel};
    use plug_model::{ChangeSet, ErrorCode, NodeRef, Op, SpaceId};
    use plug_plugin_api::{ActorContext, SimClock};
    use serde_json::json;

    #[tokio::test]
    async fn standard_bundle_evaluates_prospective_obligation_predicates_on_each_node_image() {
        let store = Arc::new(InMemoryStorageDriver::new());
        let bundle = StdBundle::new(store.clone(), Arc::new(SimClock::new(0)));
        let kernel = Kernel::new(
            store,
            vec![],
            vec![Arc::new(AllowAllAuthorization)],
            bundle.graph_plugins(),
            vec![],
        );
        let actor = ActorContext::system("fixture");
        let space = SpaceId::parse("prospective").unwrap();
        let mut doc = obligations::default_ontology_fragment();
        doc.node_types.insert(
            "task".into(),
            serde_json::from_value(json!({"display_name":"Task"})).unwrap(),
        );
        doc.plugins.insert(obligations::PLUGIN_ID.into(),json!({
            "policies":{"review":{"min_approvals":1}},
            "requirements":[{"id":"decision_done","policy_key":"review","mode":"must_be_satisfied","node_types":["task"],
                "applies_when":"has(node.fields.kind) && node.fields.kind == 'decision'",
                "enforced_when":"node.fields.state == 'done'"}]
        }));
        kernel
            .create_space(&actor, space.clone(), doc, None)
            .await
            .unwrap();
        let apply = |op| {
            kernel.apply_tx(
                &actor,
                &space,
                ChangeSet {
                    ops: vec![op],
                    ..Default::default()
                },
                None,
                false,
            )
        };
        let create = Op::CreateNode {
            temp_key: None,
            node_type: "task".into(),
            fields: json!({"state":"done"}).as_object().unwrap().clone(),
        };
        let id = apply(create).await.unwrap().results[0].node_id.unwrap();
        let patch = |fields: serde_json::Value| Op::PatchNode {
            target: NodeRef::Id(id),
            fields: fields.as_object().unwrap().clone(),
        };
        apply(patch(json!({"title":"ordinary edit"})))
            .await
            .unwrap();
        assert_eq!(
            apply(patch(json!({"kind":"decision"})))
                .await
                .unwrap_err()
                .code,
            ErrorCode::PreconditionFailed
        );
        apply(patch(json!({"state":"open","kind":"decision"})))
            .await
            .unwrap();
        assert_eq!(
            apply(patch(json!({"state":"done"})))
                .await
                .unwrap_err()
                .code,
            ErrorCode::PreconditionFailed
        );
    }
}
