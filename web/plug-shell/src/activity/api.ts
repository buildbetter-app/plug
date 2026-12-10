import type { PlugClient } from "../api/plugClient";
import type { Edge, Ontology } from "../api/types";

export type ActivityClient = Pick<PlugClient, "space" | "rpc">;
export type ActivityChange =
  | { kind: string; op: "created" | "deleted" | "updated"; node_id: string; node_type: string; changed_fields: string[] }
  | { kind: string; op: "linked" | "unlinked" | "updated"; from: string; edge_kind: string; to: Edge["to"]; changed_props: string[] };

export interface ActivityEntry {
  rev: number;
  ontology_rev: number;
  actor_id: string;
  timestamp_ms: number;
  changes: ActivityChange[];
  changes_truncated: number;
}
export interface ActivityQuery {
  include_empty?: boolean;
  before_rev?: number;
  limit?: number;
  kinds?: string[];
  node_ids?: string[];
  within?: { root: string; edges: string[]; max_depth: number };
  actor_ids?: string[];
}
interface ActivityPage {
  incarnation: string;
  head_rev: number;
  entries: ActivityEntry[];
  next_before_rev: number | null;
  scan_limit_reached: boolean;
}

export class ActivityUnavailable extends Error {}
export async function queryActivity(client: ActivityClient, query: ActivityQuery): Promise<ActivityPage> {
  try {
    return await client.rpc("history.query", { ...query }) as ActivityPage;
  } catch (error) {
    if ((error as { code?: number })?.code === -32601 ||
        (error instanceof Error && /unknown rpc method|method not found|unsupported preview method: history\.query/i.test(error.message))) {
      throw new ActivityUnavailable("Activity search is unavailable on this server. Update the server to browse revision history.");
    }
    throw error;
  }
}

// A client belongs to one authenticated workspace. An incarnation change invalidates its versions.
const versions = new WeakMap<ActivityClient, Map<string, Promise<Ontology>>>();
export function activityOntology(client: ActivityClient, incarnation: string, version: number) {
  let cache = versions.get(client);
  if (!cache) versions.set(client, cache = new Map());
  const key = JSON.stringify([client.space, incarnation, version]);
  let request = cache.get(key);
  if (!request) {
    request = client.rpc("space.ontology", { version }).then(doc => {
      if (doc.version !== version) throw new Error("Historical ontology version unavailable");
      return doc;
    }).catch(error => { cache.delete(key); throw error; });
    cache.set(key, request);
  }
  return request;
}

export async function activityDetail(client: ActivityClient, rev: number) {
  const { entries } = await client.rpc("history.list", { after_rev: rev - 1, limit: 1 });
  const entry = entries.find(item => item.rev === rev && !item.redacted);
  if (!entry || (!entry.node_diffs.length && !entry.edge_diffs.length))
    throw new Error("The details of this revision are unavailable.");
  return entry;
}
