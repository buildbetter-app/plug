use crate::{Result, args::Skill};
use plug_cli::PlugClient;
use serde_json::{Value, json};
use std::{fs, io::Write, path::Path};

const ID: &str = "plug.skills";

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temp = tempfile::NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    temp.persist(path)?;
    fs::File::open(dir)?.sync_all()?;
    Ok(())
}

// The producer emits JSON-quoted YAML scalars. Only inspect frontmatter.
fn metadata(input: &str) -> Result<(String, Option<String>)> {
    let mut lines = input.lines();
    if lines.next() != Some("---") {
        return Err("missing skill frontmatter".into());
    }
    let mut digest = None;
    let mut audience = None;
    for line in lines {
        if line == "---" {
            let digest: String = digest.ok_or("missing plug_skill_digest")?;
            if digest.len() != 64 || !digest.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err("invalid plug_skill_digest".into());
            }
            return Ok((digest, audience));
        }
        if let Some((key, value)) = line.split_once(':') {
            let field = match key {
                "plug_skill_digest" => &mut digest,
                "audience" => &mut audience,
                _ => continue,
            };
            let value = value.trim();
            if field.is_some() {
                return Err(format!("duplicate skill {key}").into());
            }
            *field = Some(if value.starts_with('"') {
                serde_json::from_str(value)?
            } else {
                value.to_owned()
            });
        }
    }
    Err("unterminated skill frontmatter".into())
}

pub(super) async fn execute(client: &PlugClient, cmd: Skill, json_output: bool) -> Result<Value> {
    if !client.plugins().await?["plugins"]
        .as_array()
        .is_some_and(|ids| ids.iter().any(|id| id == ID))
    {
        return Err("plug.skills is not installed in this space".into());
    }
    match cmd {
        Skill::Render { out, audience } => {
            let mut params = json!({"format": if json_output { "json" } else { "md" }});
            if let Some(a) = audience {
                params["audience"] = json!(a);
            }
            let rendered = client.plugin_query(ID, "render", params).await?;
            if let Some(path) = out {
                let bytes = if json_output {
                    serde_json::to_vec_pretty(&rendered)?
                } else {
                    rendered
                        .as_str()
                        .ok_or("missing skill markdown")?
                        .as_bytes()
                        .to_vec()
                };
                write_atomic(&path, &bytes)?;
                Ok(json!({"path": path}))
            } else {
                Ok(rendered)
            }
        }
        Skill::Show { id } => {
            let fragments = client.plugin_query(ID, "fragments", json!({})).await?;
            if let Some(id) = id {
                let f = fragments
                    .as_array()
                    .and_then(|rows| rows.iter().find(|f| f["id"] == id))
                    .ok_or_else(|| format!("unknown skill fragment '{id}'"))?;
                if json_output {
                    Ok(f.clone())
                } else {
                    Ok(f["body_md"].clone())
                }
            } else {
                Ok(fragments)
            }
        }
        Skill::Check { file } => {
            let (digest, audience) = metadata(&fs::read_to_string(file)?)?;
            let mut params = json!({"format":"json"});
            if let Some(a) = audience {
                params["audience"] = json!(a);
            }
            let rendered = client.plugin_query(ID, "render", params).await?;
            if rendered["skill_digest"].as_str() != Some(&digest) {
                return Err("plug_skill_digest differs from the live skill".into());
            }
            Ok(json!({"plug_skill_digest": digest, "matches":true}))
        }
    }
}
