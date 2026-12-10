use clap::{Args, Subcommand};
use serde_json::Value;
use std::path::PathBuf;

#[derive(Subcommand)]
pub enum Command {
    /// Check the server and its storage driver.
    Health,
    /// Show the authenticated actor and principal.
    Whoami,
    /// Create a space or inspect its metadata and ontology.
    #[command(subcommand)]
    Space(Space),
    /// Create, list, and look up projects.
    #[command(subcommand)]
    Project(Project),
    /// Create and list project milestones.
    #[command(subcommand)]
    Milestone(Milestone),
    /// Manage tasks, transitions, and relationships.
    #[command(subcommand)]
    Task(Task),
    /// List open tasks with no active lease or unfinished blocker.
    Ready {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        limit: Option<usize>,
    },
    /// Acquire a task lease.
    Claim {
        task_id: String,
        #[command(flatten)]
        options: LeaseOptions,
    },
    /// Atomically claim the next matching task and return its lease.
    ClaimNext {
        #[arg(long)]
        project: Option<String>,
        #[arg(long, default_value = "open")]
        state: String,
        #[command(flatten)]
        options: LeaseOptions,
    },
    Heartbeat {
        task_id: String,
        #[arg(long,value_parser=clap::value_parser!(i64).range(1..))]
        ttl_ms: Option<i64>,
    },
    ReleaseLease {
        task_id: String,
        #[arg(long)]
        force: bool,
    },
    Leases,
    /// Track releases and deployments.
    #[command(subcommand)]
    Release(Release),
    /// Open a discussion on a node, or reply when given a thread ID.
    Comment {
        node_id: String,
        #[arg(long)]
        body: String,
        #[arg(long)]
        attach: Vec<PathBuf>,
        /// Address this comment to one or more principals.
        #[arg(long, value_name = "NODE_ID", conflicts_with = "plug_only")]
        to: Vec<String>,
        /// Save the comment without a manager-chat notification.
        #[arg(long)]
        plug_only: bool,
    },
    /// Show threads discussing this node.
    Threads {
        node_id: String,
    },
    /// Upload a file and attach it to a node.
    Attach {
        node_id: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        kind: String,
        #[arg(long, default_value = "application/octet-stream")]
        media_type: String,
        #[arg(long)]
        summary: Option<String>,
    },
    /// Open obligations and record attestations.
    #[command(subcommand)]
    Obligation(Obligation),
    /// Render and verify the skill contributed by this space.
    #[command(subcommand)]
    Skill(Skill),
    /// Discover extensions and run read-only plugin queries.
    #[command(subcommand)]
    Plugin(Plugin),
    /// Manage agent subscriptions and read coalesced notifications.
    #[command(subcommand)]
    Subscription(Subscription),
    // Compatibility spelling for clients that already use "policy guide".
    #[command(subcommand, hide = true)]
    Policy(Policy),
    /// Plan and apply ontology changes.
    #[command(subcommand)]
    Rail(Rail),
    /// Manage declarative views and HTML bundles.
    #[command(subcommand)]
    Surface(Surface),
    /// Mint and revoke API keys.
    #[command(subcommand)]
    Auth(Auth),
    /// Read committed history, or stream live SSE commits with --follow.
    Events {
        #[arg(long, default_value_t = 0)]
        after_rev: u64,
        #[arg(long)]
        follow: bool,
    },
    /// Query authorized activity in descending revision order.
    Activity {
        #[arg(long)]
        before_rev: Option<u64>,
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=100))]
        limit: Option<u8>,
        #[arg(long, value_delimiter = ',')]
        kind: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        node: Vec<String>,
        #[arg(long, requires = "within_edges")]
        within_root: Option<String>,
        /// Edge kinds connecting descendants to their parent (up to 16 hops).
        #[arg(long, requires = "within_root", value_delimiter = ',')]
        within_edges: Vec<String>,
        #[arg(long, value_delimiter = ',')]
        actor: Vec<String>,
    },
    /// Submit a raw ChangeSet.
    Tx {
        #[arg(long)]
        file: PathBuf,
    },
    /// Invoke a plugin command directly.
    Cmd {
        plugin_id: String,
        name: String,
        #[arg(long,value_parser=parse_json)]
        params: Value,
    },
}

fn parse_json(s: &str) -> Result<Value, String> {
    serde_json::from_str(s).map_err(|e| e.to_string())
}
#[derive(Subcommand)]
pub enum Skill {
    Render {
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long)]
        audience: Option<String>,
    },
    Show {
        id: Option<String>,
    },
    Check {
        file: PathBuf,
    },
}
#[derive(Subcommand)]
pub enum Plugin {
    List,
    Query {
        plugin_id: String,
        name: String,
        #[arg(long, value_parser=parse_json, default_value="{}")]
        params: Value,
    },
}
#[derive(Subcommand)]
pub enum Subscription {
    List,
    /// Register a subscription definition as a JSON object.
    Subscribe {
        #[arg(long, value_parser=parse_json)]
        params: Value,
    },
    Unsubscribe {
        id: String,
        #[arg(long)]
        subscriber_id: Option<String>,
    },
    Pause {
        id: String,
        #[arg(long)]
        subscriber_id: Option<String>,
    },
    Resume {
        id: String,
        #[arg(long)]
        subscriber_id: Option<String>,
    },
    Ack {
        id: String,
        #[arg(long)]
        subscriber_id: Option<String>,
    },
    Inbox {
        #[arg(long)]
        after: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    Deliveries {
        #[arg(long)]
        subscription_id: Option<String>,
        #[arg(long)]
        subscriber_id: Option<String>,
        #[arg(long)]
        limit: Option<u32>,
    },
    Test {
        #[arg(long)]
        scope: String,
        #[arg(long)]
        target_expr: Option<String>,
        #[arg(long)]
        node_id: Option<String>,
        #[arg(long)]
        anchor_id: Option<String>,
        #[arg(long)]
        after_rev: Option<u64>,
        #[arg(long)]
        limit: Option<u32>,
    },
}
#[derive(Subcommand)]
pub enum Policy {
    /// Fetch active natural-language writing policies and rubrics enforced on this space.
    Guide,
}

#[derive(Subcommand)]
pub enum Space {
    Create {
        #[arg(long)]
        ontology: PathBuf,
        #[arg(long)]
        bootstrap: Option<PathBuf>,
    },
    Meta,
    Ontology {
        #[arg(long)]
        version: Option<u64>,
    },
}
#[derive(Subcommand)]
pub enum Project {
    Update {
        id_or_alias: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        status_note: Option<String>,
        #[arg(long, value_parser=["on_track","at_risk","off_track","paused","completed"])]
        status_health: Option<String>,
    },
    Create {
        #[arg(long)]
        name: String,
        #[arg(long)]
        parent: Option<String>,
        #[arg(long)]
        human_manager: Option<String>,
        #[arg(long)]
        agent_manager: Option<String>,
    },
    List,
    Get {
        id_or_alias: String,
    },
}
#[derive(Subcommand)]
pub enum Milestone {
    Update {
        id: String,
        #[arg(long)]
        name: Option<String>,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        summary: Option<String>,
    },
    Create {
        #[arg(long)]
        project: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        due: Option<i64>,
    },
    List {
        #[arg(long)]
        project: Option<String>,
    },
}

#[derive(Args)]
pub struct TaskFields {
    #[arg(long,value_parser=["task","bug","spike","decision"])]
    pub kind: Option<String>,
    #[arg(long,value_parser=clap::value_parser!(u8).range(0..=4))]
    pub priority: Option<u8>,
    #[arg(long)]
    pub description: Option<String>,
    #[arg(long)]
    pub label: Vec<String>,
}

#[derive(Args)]
pub struct Link {
    pub from: String,
    pub to: String,
    #[arg(long,value_parser=["blocks","shipped_in","owned_by","in_milestone","in_project"])]
    pub kind: String,
}
#[derive(Subcommand)]
pub enum Task {
    Create {
        #[arg(long)]
        title: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        milestone: Option<String>,
        #[arg(long)]
        owner: Option<String>,
        #[command(flatten)]
        fields: TaskFields,
    },
    List {
        #[arg(long)]
        project: Option<String>,
        #[arg(long)]
        milestone: Option<String>,
        #[arg(long)]
        state: Option<String>,
    },
    Get {
        id_or_alias: String,
    },
    /// Patch task fields. Repeating --label sets the complete label list.
    Update {
        id: String,
        #[arg(long)]
        title: Option<String>,
        #[command(flatten)]
        fields: TaskFields,
        #[arg(long, conflicts_with = "label")]
        clear_labels: bool,
    },
    Transition(Transition),
    Link(Link),
    Unlink(Link),
}

#[derive(Args)]
pub struct Transition {
    pub id: String,
    pub action: String,
    #[arg(long)]
    pub reason: Option<String>,
    #[arg(long,value_parser=parse_json)]
    pub patch: Option<Value>,
}

#[derive(Args)]
pub struct LeaseOptions {
    #[arg(long,value_parser=clap::value_parser!(i64).range(1..))]
    pub ttl_ms: Option<i64>,
    #[arg(long)]
    pub worktree: Option<String>,
    #[arg(long)]
    pub branch: Option<String>,
    #[arg(long)]
    pub label: Option<String>,
}

#[derive(Subcommand)]
pub enum Release {
    Create {
        #[arg(long)]
        version: String,
        #[arg(long,value_parser=["staging","production"])]
        env: String,
        #[arg(long)]
        sha: String,
        #[arg(long)]
        promoted_from: Option<String>,
        #[arg(long)]
        owner: Option<String>,
    },
    List,
    Transition(Transition),
}

#[derive(Subcommand)]
pub enum Obligation {
    Open {
        target_id: String,
        #[arg(long)]
        policy: String,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long, value_parser = parse_json)]
        response_schema: Option<Value>,
        /// Add a structured answer choice. Repeat for each choice.
        #[arg(
            long,
            value_name = "KEY:LABEL:DESCRIPTION",
            conflicts_with = "response_schema"
        )]
        option: Vec<String>,
        /// Mark one of the option keys as recommended.
        #[arg(long, value_name = "KEY", requires = "option")]
        recommended: Option<String>,
    },
    /// Close pending obligations without approval. Batch items share the epoch and reason.
    Dismiss {
        #[arg(
            value_name = "ID",
            required_unless_present = "ids",
            conflicts_with = "ids"
        )]
        id: Option<String>,
        #[arg(long, value_name = "ID", num_args = 1.., value_delimiter = ',')]
        ids: Vec<String>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..))]
        epoch: u64,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        note: Option<String>,
        #[arg(long, value_name = "ID")]
        superseded_by: Option<String>,
    },
    Attest {
        ob_id: String,
        #[arg(long)]
        epoch: u64,
        #[arg(long,value_parser=["approve","veto"])]
        outcome: String,
        #[arg(long)]
        evidence: Option<String>,
        #[arg(long, value_parser = parse_json)]
        response: Option<Value>,
        #[arg(long)]
        note: Option<String>,
    },
    NewEpoch {
        ob_id: String,
        #[arg(long)]
        digest: Option<String>,
        #[arg(long)]
        prompt: Option<String>,
        #[arg(long, value_parser = parse_json)]
        response_schema: Option<Value>,
    },
    List {
        #[arg(long)]
        pending: bool,
    },
}

#[derive(Subcommand)]
pub enum Rail {
    Plan {
        #[arg(long)]
        ontology: PathBuf,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    Apply {
        #[arg(long)]
        plan: PathBuf,
    },
}

#[derive(Subcommand)]
pub enum Surface {
    List,
    UpsertDeclarative {
        #[arg(long, visible_alias = "file")]
        spec: PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        target: Option<String>,
    },
    UpsertBundle {
        #[arg(long)]
        file: PathBuf,
        #[arg(long, required = true, value_delimiter = ',')]
        bridge_methods: Vec<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        id: Option<String>,
        #[arg(long, default_value = "index.html")]
        entry_path: String,
    },
    Delete {
        id: String,
    },
}
#[derive(Subcommand)]
pub enum Auth {
    Mint {
        #[arg(long)]
        actor: String,
        #[arg(long)]
        principal: Option<String>,
        #[arg(long,value_parser=clap::value_parser!(i64).range(1..))]
        ttl_ms: Option<i64>,
        #[arg(long, value_delimiter = ',')]
        actions: Vec<String>,
    },
    Revoke {
        prefix: String,
    },
}
