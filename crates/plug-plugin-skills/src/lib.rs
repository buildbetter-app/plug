mod compose;
pub use compose::{RenderedSkill, compose};

use async_trait::async_trait;
use axum::{
    Json,
    http::header::CONTENT_TYPE,
    response::{IntoResponse, Response},
};
use plug_model::{ApiError, ErrorCode};
use plug_net::{PluginExtension, PluginQueryContext, PluginRequestContext, PluginSkillContext};
use serde::Deserialize;
use serde_json::{Value, json};

pub struct SkillsExtension;

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Options {
    audience: Option<String>,
    format: Option<String>,
}

#[async_trait]
impl PluginExtension for SkillsExtension {
    fn plugin_id(&self) -> &str {
        "plug.skills"
    }

    async fn http_response(&self, ctx: PluginRequestContext<'_>) -> Result<Response, ApiError> {
        if ctx.method != axum::http::Method::GET {
            return Err(ApiError::new(ErrorCode::InvalidRequest, "expected GET"));
        }
        let params = json!(ctx.query);
        let result = self
            .query(PluginQueryContext {
                kernel: ctx.kernel,
                space_id: ctx.space_id,
                catalog: ctx.catalog,
                actor: ctx.actor,
                name: ctx.path,
                params: &params,
            })
            .await?;
        Ok(match result {
            Value::String(md) => {
                ([(CONTENT_TYPE, "text/markdown; charset=utf-8")], md).into_response()
            }
            data => Json(data).into_response(),
        })
    }

    async fn query(&self, ctx: PluginQueryContext<'_>) -> Result<Value, ApiError> {
        let opts: Options = serde_json::from_value(ctx.params.clone())
            .map_err(|e| ApiError::new(ErrorCode::InvalidRequest, e.to_string()))?;
        let snapshot = ctx.kernel.storage().snapshot(ctx.space_id).await?;
        let rev = snapshot.space_meta().await?.ontology_rev;
        let ontology = snapshot
            .get_ontology_arc(rev)
            .await?
            .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "unknown ontology revision"))?;
        drop(snapshot);
        let skill_ctx = PluginSkillContext {
            space_id: ctx.space_id,
            actor: ctx.actor,
            ontology: &ontology,
        };
        let extensions = ctx
            .catalog
            .extensions()
            .map(|(id, ext)| (id, ext.skills(&skill_ctx)))
            .collect();
        let rendered = compose(
            ctx.space_id.as_str(),
            rev,
            &ontology,
            ctx.catalog.manifests(),
            extensions,
            opts.audience.as_deref(),
        )?;
        match (ctx.name, opts.format.as_deref()) {
            ("fragments", None) => Ok(json!(rendered.fragments)),
            ("render", None | Some("md")) => Ok(json!(rendered.markdown)),
            ("render", Some("json")) => Ok(json!(rendered)),
            ("render" | "fragments", _) => Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "unsupported skill format",
            )),
            _ => Err(ApiError::new(ErrorCode::NotFound, "unknown skill query")),
        }
    }
}
