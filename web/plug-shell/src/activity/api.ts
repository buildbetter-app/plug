import type { PlugClient } from "../api/plugClient";
export type { ActivityChange, ActivityEntry, ActivityQuery } from "../api/types";
import type { ActivityPage, ActivityQuery, Ontology } from "../api/types";

export type ActivityClient = Pick<PlugClient, "space" | "rpc">;
export class ActivityUnavailable extends Error {}
export async function queryActivity(client: ActivityClient, query: ActivityQuery): Promise<ActivityPage> {
  try {
    return await client.rpc("history.query", query);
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
