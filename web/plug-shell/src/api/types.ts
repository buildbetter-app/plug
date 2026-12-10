export type Fields = Record<string, unknown>;
export interface GraphNode {
  id: string;
  node_type: string;
  fields: Fields;
  rev: number;
  space_id?: string;
  created_by?: string;
  created_at_ms?: number;
  updated_at_ms?: number;
}
export interface Edge {
  from: string;
  kind: string;
  to: { kind: "local" | "external"; value: string };
  props: Fields;
}
export interface Actor {
  id: string;
  authentication_plugin: string;
  caveats?: Caveats;
  claims?: Fields;
}
export interface Session {
  authenticated?: boolean;
  actor?: Actor;
  principal_node?: GraphNode;
}
export interface Lease {
  node_id: string;
  holder: string;
  expires_at_ms: number;
  agent_label?: string;
}
export interface OptionMeta {
  value?: unknown;
  const?: unknown;
  label?: string;
  title?: string;
  description?: string;
  recommended?: boolean;
  deprecated?: boolean;
}
export interface FieldSchema {
  type?: string | string[];
  enum?: unknown[];
  oneOf?: OptionMeta[];
  anyOf?: OptionMeta[];
  title?: string;
  description?: string;
  default?: unknown;
  minimum?: number;
  maximum?: number;
  minLength?: number;
  maxLength?: number;
  minItems?: number;
  maxItems?: number;
  uniqueItems?: boolean;
  items?: FieldSchema;
  format?: string;
  placeholder?: string;
  "x-options"?: OptionMeta[];
  "x-multiline"?: boolean;
  "x-allow-other"?: boolean;
  "x-placeholder"?: string;
}
export interface ObjectSchema {
  type?: string;
  title?: string;
  description?: string;
  properties?: Record<string, FieldSchema>;
  required?: string[];
  allOf?: ObjectSchema[];
  additionalProperties?: boolean;
}
export interface Transition {
  action: string;
  to: string;
  from?: string[];
  required_fields?: string[];
}
export interface IndexDef {
  name: string;
  keys: string[];
  unique?: boolean;
  sparse?: boolean;
}
export interface TypeDef {
  display_name: string;
  fields_schema: ObjectSchema;
  compose?: { trait: string; config: Fields }[];
  indexes?: IndexDef[];
}
export interface Ontology {
  format: string;
  version: number;
  node_types: Record<string, TypeDef>;
  plugins?: Record<string, Fields>;
  traits?: Record<
    string,
    {
      fields_schema?: ObjectSchema;
      owned_fields?: string[];
      allow_direct_write?: boolean;
    }
  >;
  edge_types?: Record<string, unknown>;
}
export interface Plan {
  plan_digest: string;
  plan_rev: number;
  base_ontology_rev: number;
  candidate_ontology: Ontology;
  affected_nodes: number;
  affected_edges: number;
  warnings: { message: string }[];
  valid: boolean;
}
export interface Commit {
  revision: number;
  results: { node_id?: string; temp_key?: string }[];
}
export interface BlobInfo {
  digest: string;
  size_bytes: number;
}
export interface Attestation {
  obligation_id: string;
  expected_epoch: number;
  outcome: "approve" | "veto";
  evidence_uri?: string;
  response?: Fields;
  note?: string;
}
export type PresenceTarget =
  { target_digest: string } | { obligation_attest: Attestation };
export interface Challenge {
  space_id: string;
  credential_id: string;
  target_digest: string;
  nonce: string;
  expires_at_ms: number;
  incarnation: string;
}
export interface Assertion {
  challenge: Challenge;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
}
export const viewKinds = [
  "board",
  "table",
  "detail",
  "form",
  "timeline",
  "approval_inbox",
  "rail_plan_review",
] as const;
export type ViewKind = (typeof viewKinds)[number];
export interface Spec {
  kind: ViewKind;
  node_type: string;
  fields?: string[];
  actions?: string[];
}
export type Op =
  | { op: "create_node"; node_type: string; temp_key?: string; fields: Fields }
  | { op: "patch_node"; target: string; fields: Fields }
  | {
      op: "link_edge" | "unlink_edge";
      from: string;
      kind: string;
      to: Edge["to"];
    };
export interface ChangeSet {
  ops: Op[];
  expect?: { target: string; rev: number }[];
}
export interface Page {
  nodes: GraphNode[];
  next_cursor?: unknown;
  scan_limit_reached?: boolean;
}
export interface Caveats {
  allowed_spaces?: string[];
  allowed_actions?: string[];
  allowed_targets?: string[];
  expires_at_ms?: number;
}
export interface SpaceMeta {
  space_id: string;
  head_rev: number;
  ontology_rev: number;
}
export interface CommittedEntry {
  rev: number;
  actor_id: string;
  ontology_rev: number;
  timestamp_ms: number;
  redacted?: boolean;
  node_diffs: {
    node_id: string;
    before: GraphNode | null;
    after: GraphNode | null;
  }[];
  edge_diffs: { before: Edge | null; after: Edge | null }[];
}
export interface RpcMethods {
  "space.create": [
    {
      space_id?: string;
      ontology: Ontology;
      bootstrap?: { changeset: ChangeSet; plugin_state?: Fields[] };
    },
    SpaceMeta,
  ];
  "history.list": [
    { after_rev?: number; limit?: number },
    { entries: CommittedEntry[] },
  ];
  "lease.for_commit": [{ commit: Commit }, { lease: Lease | null }];
  "auth.api_key.mint": [
    { actor_id: string; caveats?: Caveats; principal_node_id?: string },
    { token: string; prefix: string },
  ];
  "auth.api_key.revoke": [{ prefix: string }, { revoked: boolean }];
  "space.meta": [{}, SpaceMeta];
  "space.ontology": [{ version?: number }, Ontology];
  "node.query": [
    {
      node_type?: string;
      cursor?: unknown;
      limit?: number;
      index_name?: string;
      index_prefix?: number[];
      count_only?: boolean;
    },
    Page,
  ];
  "node.get": [{ node_id: string }, GraphNode];
  "node.actions": [{ node_id: string }, { actions: Fields[] }];
  "edge.list": [
    { node_id: string; direction: "out" | "in"; kind?: string },
    { edges: Edge[] },
  ];
  "edge.list_batch": [
    { node_ids: string[]; direction: "out" | "in"; kind?: string },
    { edges: Edge[] },
  ];
  "lease.list": [{}, { leases: Lease[] }];
  "lease.get": [{ node_id: string }, { lease: Lease | null }];
  "auth.whoami": [{}, Session];
  "plugin.command": [
    {
      plugin_id: string;
      name: string;
      params: object;
      idempotency_key?: string;
      dry_run?: boolean;
    },
    Commit,
  ];
  "tx.apply": [
    { changeset: ChangeSet; idempotency_key?: string; dry_run?: boolean },
    Commit,
  ];
  "crdt.snapshot": [{ node_id: string; field: string }, { snapshot: number[] }];
  "rail.plan": [{ candidate_ontology: Ontology }, Plan];
  "rail.apply": [{ plan: Plan; idempotency_key?: string }, Commit];
  "plugin.query": [{ plugin_id: string; name: string; params: Fields }, unknown];
}
export interface PaseoAgentInfo {
  id: string;
  shortId: string;
  name: string;
  provider: string;
  status: string;
  cwd: string;
  workspaceId?: string | null;
  workspaceTitle?: string | null;
  background?: boolean;
  labels?: Record<string, string>;
}
export interface ResponderResolution {
  status: "live" | "unreachable" | "unbound" | string;
  source: "task_assignee" | "obligation_creator" | "project_coordinator" | "none" | string;
  agent_node_id?: string | null;
  paseo_agent_id?: string | null;
  agent_name?: string | null;
  provider?: string | null;
  paseo_status?: string | null;
  workspace_id?: string | null;
  workspace_title?: string | null;
  cwd?: string | null;
  fallback_used: boolean;
  reason: string;
}
export interface PaseoDeliveryReceipt {
  id: string;
  space_id: string;
  obligation_id?: string | null;
  target_node_id: string;
  paseo_agent_id: string;
  agent_name: string;
  event_kind: string;
  status: "sent" | "failed" | string;
  delivered_at_ms: number;
  message_preview: string;
  error?: string | null;
}
export interface PaseoRouteInfo {
  available: boolean;
  error?: string | null;
  resolution: ResponderResolution;
  deliveries: PaseoDeliveryReceipt[];
  live_agents: PaseoAgentInfo[];
  project_agents?: ResponderResolution[];
  inherited_from_project_name?: string | null;
}
export interface PaseoDeliverPayload {
  paseo_agent_id: string;
  event_kind: "decision_attested" | "ask_agent" | "project_message" | "agent_message";
  message?: string;
  thread_id?: string;
  obligation_id?: string;
  target_node_id: string;
  decision_label?: string;
  response?: Fields;
  note?: string;
  question?: string;
}
export interface DecisionExplanation {
  summary: string;
  why_now: string;
  options: { label: string; tradeoff: string }[];
  recommendation: string;
  references_decoded: { ref_id: string; meaning: string }[];
  model: string;
  cached: boolean;
}
export interface WritingRubric {
  id: string;
  title: string;
  policy_keys: string[];
  node_types: string[];
  criteria: string[];
  proactive_guidance: string;
}
export interface PolicyGuide {
  space_id: string;
  mode: "enforce" | "warn" | "disabled";
  fail_open: boolean;
  configured: boolean;
  decision_model?: string | null;
  feedback_model?: string | null;
  rubrics: WritingRubric[];
  markdown: string;
}
export type LiveStatus = "Connecting" | "Live" | "Reconnecting" | "Demo";
export interface DemoTransport {
  rpc(method: string, params: Fields): Promise<unknown>;
  session(): Session;
  logout(): void;
  previewLogin(): Session;
  upload(blob: Blob): Promise<BlobInfo>;
  download(digest: string): Promise<Blob>;
  subscribe(onCommit: (rev: number) => void): () => void;
}
