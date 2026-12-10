use super::*;

pub const WEEK: i64 = 7 * 24 * 60 * 60 * 1000;
pub const HOUR: i64 = 60 * 60 * 1000;
pub const WINDOW: i64 = 10 * 60 * 1000;

#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Watch {
    pub node_types: Vec<String>,
    pub edge_kinds: Vec<String>,
    pub events: Vec<String>,
}
fn quiet() -> i64 {
    30_000
}
fn hourly() -> u32 {
    20
}
fn max_wait() -> i64 {
    300_000
}
fn pull() -> String {
    "pull".into()
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub label: String,
    #[serde(default)]
    pub watch: Watch,
    #[serde(default)]
    pub include_own: bool,
    #[serde(default = "quiet")]
    pub coalesce_ms: i64,
    #[serde(default = "max_wait")]
    pub max_wait_ms: i64,
    #[serde(default = "hourly")]
    pub max_per_hour: u32,
    #[serde(default = "pull")]
    pub sink: String,
}
impl Rule {
    pub fn validate(&self) -> Result<(), ApiError> {
        if self.id.is_empty()
            || self.id.len() > 128
            || !self
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b".-_".contains(&c))
            || self.label.is_empty()
            || self.label.len() > 128
            || self.label.chars().any(char::is_control)
            || !(5000..=300000).contains(&self.coalesce_ms)
            || !(self.coalesce_ms..=WEEK).contains(&self.max_wait_ms)
            || self.max_per_hour == 0
            || self.sink.is_empty()
            || self.watch.events.iter().any(|e| {
                !matches!(
                    e.as_str(),
                    "create_node"
                        | "patch_node"
                        | "delete_node"
                        | "link_edge"
                        | "patch_edge"
                        | "unlink_edge"
                )
            })
        {
            return Err(invalid(
                "invalid subscription ID, label, watch, sink or delivery limits",
            ));
        }
        Ok(())
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Subscription {
    #[serde(flatten)]
    pub rule: Rule,
    pub subscriber_id: NodeId,
    #[serde(default)]
    pub anchor_id: Option<NodeId>,
    pub expr: String,
    #[serde(default)]
    pub paused: bool,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Explicit {
    #[serde(flatten)]
    pub def: Subscription,
    pub since: Revision,
    // Self subscriptions retain the privileges and credential used to register.
    pub ceiling: Option<TokenCaveats>,
    pub credential: Option<String>,
}
#[derive(Clone, PartialEq, Deserialize)]
pub struct Implied {
    #[serde(flatten)]
    pub rule: Rule,
    pub when: String,
    pub recipients_expr: String,
}
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub anchor_edges: Vec<String>,
    pub implied: Vec<Implied>,
    pub list_all_when: Option<String>,
    pub manage_when: Option<String>,
    pub agent_when: Option<String>,
}
impl Settings {
    pub fn read(doc: &OntologyDocument) -> Result<Self, ApiError> {
        doc.plugins
            .get(&ID.into())
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|_| invalid("invalid subscriptions ontology configuration"))
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub request: Notification,
    #[serde(default)]
    pub inbox_seq: u64,
    pub subscriber: NodeId,
    pub credential: String,
    pub sink: String,
    #[serde(default)]
    pub event_rev: Revision,
    #[serde(default)]
    pub items: Vec<(Revision, String)>,
    #[serde(default)]
    pub deleted: bool,
    pub first: i64,
    pub due: i64,
    pub expires: i64,
    pub finalized: bool,
    pub max_per_hour: u32,
    pub implied: bool,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Receipt {
    pub delivery_id: String,
    pub subscription_id: String,
    pub subscriber_id: NodeId,
    pub at: i64,
    pub status: String,
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    // One complete push token is HOUR units. Each millisecond restores
    // max_per_hour units, retaining fractional tokens without floating point.
    pub units: i64,
    pub at: i64,
}
impl Budget {
    pub fn take(&mut self, now: i64, rate: u32) -> bool {
        let rate = i64::from(rate);
        let elapsed = now.saturating_sub(self.at).clamp(0, HOUR);
        self.units = (self.units + elapsed * rate).min(HOUR * rate);
        self.at = self.at.max(now);
        if self.units < HOUR {
            return false;
        }
        self.units -= HOUR;
        true
    }
}
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct Alternation {
    pub previous: Option<NodeId>,
    pub last: NodeId,
    pub times: Vec<i64>,
    pub blocked_until: i64,
}
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub inbox_seq: u64,
    pub cursor: Option<(Incarnation, Revision)>,
    pub subscriptions: BTreeMap<String, Explicit>,
    pub batches: BTreeMap<String, Batch>,
    pub receipts: Vec<Receipt>,
    pub budgets: BTreeMap<String, Budget>,
    pub alternations: BTreeMap<String, Alternation>,
}
impl State {
    pub async fn load(r: &dyn StorageReader, now: i64) -> Result<Self, ApiError> {
        r.get_plugin_state(&ID.into(), b"state", now)
            .await?
            .map(|v| serde_json::from_slice(&v))
            .transpose()
            .map(Option::unwrap_or_default)
            .map_err(|_| ApiError::new(ErrorCode::InternalError, "invalid subscription state"))
    }
    pub fn receipt(&mut self, b: &Batch, now: i64, status: &str) {
        self.receipts.push(Receipt {
            delivery_id: b.request.delivery_id.clone(),
            subscription_id: b.request.subscription_id.clone(),
            subscriber_id: b.subscriber,
            at: now,
            status: status.into(),
        });
        if self.receipts.len() > 1024 {
            self.receipts.drain(..self.receipts.len() - 1024);
        }
    }
    pub fn expire(&mut self, now: i64) {
        self.batches.retain(|_, b| b.expires > now);
        self.budgets.retain(|_, bucket| bucket.at > now - HOUR);
        self.alternations.retain(|_, a| {
            a.blocked_until > now || a.times.last().is_some_and(|t| *t > now - WINDOW)
        });
    }
}
