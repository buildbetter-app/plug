import { useState } from "react";
import { viewKinds, type ViewKind } from "../api/types";
import { humanize } from "../model";
import { useWork } from "../workspace";
export default function NewSurface({ done }: { done: (id?: string) => void }) {
  const { client, graph, run } = useWork(),
    [kind, setKind] = useState("declarative"),
    [view, setView] = useState<ViewKind>("board"),
    [type, setType] = useState("task"),
    [file, setFile] = useState<File | null>(null),
    [methods, setMethods] = useState([
      "node.query",
      "edge.list",
      "edge.list_batch",
    ]),
    [busy, setBusy] = useState(false),
    [scope, setScope] = useState("");
  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        if (busy) return;
        setBusy(true);
        let id: string | undefined;
        const success = await run(async () => {
          const params =
            kind === "bundle"
              ? {
                  surface_kind: kind,
                  entry_path: "index.html",
                  blob_digest: (await client.upload(file!)).digest,
                  bridge_methods: methods,
                }
              : {
                  surface_kind: kind,
                  spec: {
                    kind: view,
                    node_type: type,
                    fields: [],
                    actions: [],
                  },
                };
          const commit = await client.command(
            "std.surfaces",
            "surface.upsert",
            { ...params, ...(scope ? { scope_id: scope } : {}) },
          );
          id =
            commit.results.find((r) => r.temp_key === "$surface")?.node_id ??
            commit.results[0]?.node_id;
        });
        setBusy(false);
        if (success) done(id);
      }}
    >
      <label>
        Surface type
        <select value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="declarative">Declarative view</option>
          <option value="bundle">HTML bundle</option>
        </select>
      </label>
      {kind === "declarative" ? (
        <>
          <label>
            View
            <select
              value={view}
              onChange={(e) => {
                const k = e.target.value as ViewKind;
                setView(k);
                setType(
                  k === "approval_inbox"
                    ? "_obligation"
                    : k === "timeline"
                      ? "release"
                      : "task",
                );
              }}
            >
              {viewKinds.map((k) => (
                <option key={k} value={k}>
                  {humanize(k)}
                </option>
              ))}
            </select>
          </label>
          <label>
            Node type
            <select value={type} onChange={(e) => setType(e.target.value)}>
              {Object.keys(graph.ontology.node_types).map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </label>
        </>
      ) : (
        <>
          <label>
            HTML bundle
            <input
              type="file"
              accept=".html,text/html"
              required
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </label>
          <fieldset>
            <legend>Allow bridge methods</legend>
            {["node.query", "edge.list", "edge.list_batch", "plugin.command"].map(
              (m) => (
              <label className="check" key={m}>
                <input
                  type="checkbox"
                  checked={methods.includes(m)}
                  onChange={(e) =>
                    setMethods(
                      e.target.checked
                        ? [...methods, m]
                        : methods.filter((x) => x !== m),
                    )
                  }
                />
                {m}
              </label>
            ))}
          </fieldset>
        </>
      )}
      <label>
        Target
        <select value={scope} onChange={(e) => setScope(e.target.value)}>
          <option value="">Entire space</option>
          {graph.nodes
            .filter((n) => !n.node_type.startsWith("_"))
            .map((n) => (
              <option key={n.id} value={n.id}>
                {n.node_type} ·{" "}
                {String(
                  n.fields.name ?? n.fields.title ?? n.fields.version ?? n.id,
                )}
              </option>
            ))}
        </select>
      </label>
      <button className="primary" disabled={busy}>
        {busy ? "Creating…" : "Create surface"}
      </button>
    </form>
  );
}
