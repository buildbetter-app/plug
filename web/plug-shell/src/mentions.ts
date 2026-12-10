import type { GraphNode } from "./api/types";
import { field } from "./model";
import { mentionLabel, type mentionSettings } from "./shellManifest";

export type MentionSettings = ReturnType<typeof mentionSettings>;
export interface Mention {
  start: number;
  end: number;
  id: string;
  type: string;
}
export interface Draft {
  text: string;
  mentions: Mention[];
}
export const emptyDraft: Draft = { text: "", mentions: [] };

// Track only explicitly picked occurrences. Editing through a mention turns it back into plain text.
export function editDraft(draft: Draft, text: string, caret: number): Draft {
  const delta = text.length - draft.text.length;
  let start = 0;
  while (start < caret && start < draft.text.length && draft.text[start] === text[start]) start++;
  let end = draft.text.length;
  while (end > start && end + delta > caret && draft.text[end - 1] === text[end + delta - 1]) end--;
  const mentions = draft.mentions.flatMap((m) => {
    if (m.end <= start) return [m];
    if (m.start >= end) return [{ ...m, start: m.start + delta, end: m.end + delta }];
    return [];
  });
  return {
    text,
    mentions: mentions.filter(
      (m) => !/[\p{L}\p{N}_]/u.test(text[m.end] ?? "") && !/[\p{L}\p{N}_@]/u.test(text[m.start - 1] ?? ""),
    ),
  };
}

export function mentionAt(draft: Draft, caret: number) {
  const match = /(?:^|[\s([{])@([^@\n]{0,100})$/u.exec(draft.text.slice(0, caret));
  if (!match || /^\s/.test(match[1])) return;
  const start = caret - match[1].length - 1;
  if (draft.mentions.some((m) => start >= m.start && start < m.end)) return;
  return { start, query: match[1] };
}

export function insertMention(draft: Draft, start: number, end: number, node: GraphNode, label: string) {
  const replacement = "@" + label;
  const insert = replacement + " ";
  const caret = start + insert.length;
  const delta = insert.length - (end - start);
  const mentions = [
    ...draft.mentions.filter((m) => m.end <= start),
    { start, end: start + replacement.length, id: node.id, type: node.node_type },
    ...draft.mentions
      .filter((m) => m.start >= end)
      .map((m) => ({ ...m, start: m.start + delta, end: m.end + delta })),
  ];
  return { draft: { text: draft.text.slice(0, start) + insert + draft.text.slice(end), mentions }, caret };
}

export function messageBody(draft: Draft) {
  let text = draft.text;
  for (const m of [...draft.mentions].reverse()) {
    const label = text.slice(m.start, m.end).replace(/[\\[\]*_`~<>!&]/g, "\\$&");
    text =
      text.slice(0, m.start) +
      "[" +
      label +
      "](plug:node/" +
      encodeURIComponent(m.id) +
      ")" +
      text.slice(m.end);
  }
  return text.trim();
}

export function matchMentions(
  nodes: GraphNode[],
  query: string,
  settings: MentionSettings,
  isPrincipal: (type: string) => boolean,
) {
  const term = query.trim().toLocaleLowerCase();
  return nodes
    .flatMap((node) => {
      if (settings.types && !settings.types.has(node.node_type)) return [];
      const label = mentionLabel(node, settings.labels);
      const fields = [node.id, label, field(node, "handle"), field(node, "key")].map((s) =>
        s.toLocaleLowerCase(),
      );
      const score =
        fields.includes(term) && term
          ? 0
          : fields.some((s) => s.startsWith(term))
            ? 1
            : fields.some((s) => s.includes(term))
              ? 2
              : 3;
      return score < 3 ? [{ node, label, score, principal: isPrincipal(node.node_type) }] : [];
    })
    .sort(
      (a, b) =>
        a.score - b.score ||
        Number(b.principal) - Number(a.principal) ||
        a.label.localeCompare(b.label) ||
        a.node.id.localeCompare(b.node.id),
    );
}
