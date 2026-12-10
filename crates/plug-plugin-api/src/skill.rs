use compact_str::CompactString;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SkillRequires {
    pub plugins: Vec<CompactString>,
    pub commands: Vec<(CompactString, CompactString)>,
    pub node_types: Vec<CompactString>,
    pub traits: Vec<CompactString>,
    pub type_traits: Vec<(CompactString, CompactString)>,
}

fn default_one() -> u32 {
    1
}
fn default_order() -> i32 {
    100
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillFragment {
    pub id: CompactString,
    #[serde(default = "default_one")]
    pub version: u32,
    pub title: String,
    #[serde(default)]
    pub summary: String,
    pub body_md: String,
    #[serde(default = "default_order")]
    pub order: i32,
    #[serde(default)]
    pub after: Vec<CompactString>,
    #[serde(default)]
    pub requires: SkillRequires,
    #[serde(default)]
    pub extends: Option<CompactString>,
    #[serde(default)]
    pub replaces: Option<CompactString>,
    #[serde(default)]
    pub audience: Vec<CompactString>,
}

impl SkillFragment {
    pub fn new(id: &str, title: &str, body: &str) -> Self {
        Self {
            id: id.into(),
            version: default_one(),
            title: title.into(),
            summary: String::new(),
            body_md: body.into(),
            order: default_order(),
            after: vec![],
            requires: Default::default(),
            extends: None,
            replaces: None,
            audience: vec![],
        }
    }
}
