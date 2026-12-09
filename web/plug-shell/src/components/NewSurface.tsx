import { useState } from "react";
import { viewKinds, type ViewKind } from "../api/types";
import { humanize } from "../model";
import { useWork } from "../workspace";
import { Button } from "./ui/button";
import { Input, Label, NativeSelect } from "./ui/input";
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
      className="grid gap-3.5"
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
      <Label>
        Surface type
        <NativeSelect value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="declarative">Declarative view</option>
          <option value="bundle">HTML bundle</option>
        </NativeSelect>
      </Label>
      {kind === "declarative" ? (
        <>
          <Label>
            View
            <NativeSelect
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
            </NativeSelect>
          </Label>
          <Label>
            Node type
            <NativeSelect value={type} onChange={(e) => setType(e.target.value)}>
              {Object.keys(graph.ontology.node_types).map((t) => (
                <option key={t}>{t}</option>
              ))}
            </NativeSelect>
          </Label>
        </>
      ) : (
        <>
          <Label>
            HTML bundle
            <Input
              type="file"
              accept=".html,text/html"
              required
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </Label>
          <fieldset className="grid gap-2">
            <legend className="mb-1.5 text-[13px] font-medium text-subtle-foreground">
              Allow bridge methods
            </legend>
            {["node.query", "edge.list", "edge.list_batch", "plugin.command"].map(
              (m) => (
              <label
                className="flex min-h-9 items-center gap-2 font-mono text-[13px] text-subtle-foreground"
                key={m}
              >
                <input
                  className="size-4 accent-primary"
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
      <Label>
        Target
        <NativeSelect value={scope} onChange={(e) => setScope(e.target.value)}>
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
        </NativeSelect>
      </Label>
      <Button type="submit" size="touch" className="justify-self-end" disabled={busy}>
        {busy ? "Creating…" : "Create surface"}
      </Button>
    </form>
  );
}
