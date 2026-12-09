import {
  useCallback,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
} from "react";
import type { PlugClient } from "../api/plugClient";
import type { Actor, Fields, GraphNode } from "../api/types";

type Props = {
  client: PlugClient;
  surface: GraphNode;
  target?: string;
  refreshKey?: number;
  actor: Actor;
  theme: "dark" | "light";
};
const record = (x: unknown): x is Fields =>
  x !== null && typeof x === "object" && !Array.isArray(x);
async function previewDocument(blob: Blob) {
  const html = await blob.text();
  const hashes = async (tag: string) =>
    Promise.all(
      Array.from(
        html.matchAll(
          new RegExp(
            "<" + tag + "(?:\\s[^>]*)?>([\\s\\S]*?)</" + tag + "\\s*>",
            "gi",
          ),
        ),
        async (match) => {
          const hash = await crypto.subtle.digest(
            "SHA-256",
            new TextEncoder().encode(match[1].replace(/\r\n?/g, "\n")),
          );
          return (
            "'sha256-" +
            btoa(String.fromCharCode(...new Uint8Array(hash))) +
            "'"
          );
        },
      ),
    );
  const [scripts, styles] = await Promise.all([
    hashes("script"),
    hashes("style"),
  ]);
  return (
    '<!doctype html><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; script-src ' +
    (scripts.join(" ") || "'none'") +
    "; style-src " +
    (styles.join(" ") || "'none'") +
    "; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'\">" +
    html
  );
}
export default function BundleHost({
  client,
  surface,
  target,
  actor,
  theme,
  refreshKey,
}: Props) {
  const ref = useRef<HTMLIFrameElement>(null),
    loaded = useRef(false),
    documentGeneration = useRef(0);
  const [preview, setPreview] = useState<string>(),
    [error, setError] = useState("");
  const init = useCallback(() => {
    ref.current?.contentWindow?.postMessage(
      {
        plugBridge: 1,
        event: "init",
        space_id: client.space,
        surface_id: surface.id,
        target_id: target ?? null,
        actor,
        theme,
      },
      "*",
    );
  }, [client, surface.id, target, actor, theme]);
  useEffect(() => {
    if (loaded.current) init();
  }, [init, refreshKey]);
  useEffect(() => {
    if (!client.demo) return;
    let active = true;
    client
      .download(String(surface.fields.blob_digest))
      .then(previewDocument)
      .then((doc) => {
        if (active) setPreview(doc);
      })
      .catch((e) => {
        if (active) setError(String(e));
      });
    return () => {
      active = false;
    };
  }, [client, surface.fields.blob_digest]);
  const methodsKey = JSON.stringify(surface.fields.bridge_methods ?? []);
  useLayoutEffect(() => {
    let active = true;
    const methods: unknown = JSON.parse(methodsKey);
    const allowed = new Set(
      Array.isArray(methods)
        ? methods.filter((x): x is string => typeof x === "string")
        : [],
    );
    async function receive(event: MessageEvent) {
      const frame = ref.current?.contentWindow;
      if (
        !frame ||
        event.source !== frame ||
        event.origin !== "null" ||
        !record(event.data)
      )
        return;
      const { plugBridge, id, method, params } = event.data;
      if (
        plugBridge !== 1 ||
        (typeof id !== "string" && typeof id !== "number")
      )
        return;
      const generation = documentGeneration.current;
      const reply = (payload: Fields) => {
        if (
          active &&
          generation === documentGeneration.current &&
          frame === ref.current?.contentWindow
        )
          frame.postMessage({ plugBridge: 1, id, ...payload }, "*");
      };
      if (typeof method !== "string" || !allowed.has(method)) {
        reply({
          error: {
            code: "forbidden",
            message: "Method is not enabled for this surface",
          },
        });
        return;
      }
      if (!record(params)) {
        reply({
          error: {
            code: "invalid_request",
            message: "Expected a parameter object",
          },
        });
        return;
      }
      try {
        reply({ result: await client.rpc(method, params) });
      } catch (e) {
        reply({
          error: {
            code: record(e) ? (e.code ?? "rpc_error") : "rpc_error",
            message: e instanceof Error ? e.message : "RPC request failed",
          },
        });
      }
    }
    window.addEventListener("message", receive);
    return () => {
      active = false;
      window.removeEventListener("message", receive);
    };
  }, [client, surface.id, methodsKey]);
  if (error) return <p role="alert">{error}</p>;
  if (client.demo && !preview) return <p className="empty">Loading bundle…</p>;
  return (
    <iframe
      key={surface.id}
      ref={ref}
      className="bundle"
      title="Custom bundle surface"
      sandbox="allow-scripts"
      referrerPolicy="no-referrer"
      srcDoc={client.demo ? preview : undefined}
      src={
        client.demo
          ? undefined
          : client.base +
            "/surfaces/" +
            encodeURIComponent(surface.id) +
            "/bundle"
      }
      onLoad={() => {
        loaded.current = true;
        documentGeneration.current++;
        init();
      }}
    />
  );
}
