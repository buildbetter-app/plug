import { activityOntology, queryActivity, type ActivityClient, type ActivityEntry, type ActivityQuery } from "./api";
import { describeActivityChange } from "./labels";
import type { Ontology } from "../api/types";

export interface LabeledEntry extends ActivityEntry { ontology?: Ontology }
export interface FeedWindow {
  entries: LabeledEntry[];
  cursor: number | null;
  head: number;
  incarnation: string;
}

export function visibleChanges(entry: LabeledEntry, quiet: boolean) {
  return entry.changes.filter(c => quiet || !describeActivityChange(c, entry.ontology).quiet);
}

/** One user gesture can traverse at most three empty scan windows. The server owns the cursor. */
export async function readWindow(
  client: ActivityClient, filters: ActivityQuery, before: number | undefined,
  active: () => boolean, stopAt = 0, expectedIncarnation?: string,
): Promise<FeedWindow> {
  let cursor = before, incarnation = expectedIncarnation, head = 0;
  for (let attempt = 0; attempt < 3; attempt++) {
    const page = await queryActivity(client, { ...filters, limit: 50, ...(cursor === undefined ? {} : { before_rev: cursor }) });
    if (!active()) throw new Error("Activity request superseded");
    if (incarnation !== undefined && page.incarnation !== incarnation) throw new Error("The workspace changed. Refresh activity.");
    incarnation = page.incarnation;
    if (attempt === 0) head = page.head_rev;
    const next = page.next_before_rev;
    if (next !== null && (!Number.isSafeInteger(next) || (cursor !== undefined && next >= cursor))) {
      throw new Error("The server returned an invalid activity cursor.");
    }
    const entries = page.entries.filter(e => e.rev > stopAt);
    if (entries.length || next === null || !page.scan_limit_reached || next <= stopAt + 1 || attempt === 2) {
      const docs = new Map(await Promise.all([...new Set(entries.map(e => e.ontology_rev))].map(async version => {
        const doc = await activityOntology(client, incarnation!, version).catch(() => undefined);
        return [version, doc] as const;
      })));
      return { entries: entries.map(e => ({ ...e, ontology: docs.get(e.ontology_rev) })), cursor: next, head, incarnation };
    }
    cursor = next;
  }
  throw new Error("Activity scan budget exhausted");
}

export function joinEntries(newer: LabeledEntry[], older: LabeledEntry[]) {
  const seen = new Set<number>();
  return [...newer, ...older].filter(e => {
    if (seen.has(e.rev)) return false;
    seen.add(e.rev);
    return true;
  });
}
