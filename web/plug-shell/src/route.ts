import { useCallback, useEffect, useRef, useState } from "react";

/**
 * Hash routes, so reloads, Safari tab eviction and the Back button land the
 * person exactly where they were:
 *
 *   #/decisions/<obligation-id>
 *   #/work/board   #/work/list
 *   #/releases
 *   #/admin/ontology
 *   #/surface/<surface-id>
 *
 * Workspace scope and the open detail drawer ride along as query parameters:
 *   #/work/list?project=bb-proj-3&milestone=bb-mile-2&node=bb-task-94
 */
export type ProjectTab = "overview" | "work" | "decisions" | "chat" | "activity" | "rules";
export type WorkLayout = "board" | "list" | "graph";
export type View =
  | { name: "project"; id: string; tab: ProjectTab; mode?: WorkLayout }
  | { name: "decisions"; id?: string }
  | { name: "work"; mode: WorkLayout }
  | { name: "activity" | "automations" }
  | { name: "releases" }
  | { name: "admin"; tool: "ontology"; overview?: boolean; type?: string; direction?: "from" | "to" }
  | { name: "surface"; id: string };

export interface Route {
  view?: View;
  project: string;
  milestone: string;
  node: string;
  detail?: string;
}

const enc = encodeURIComponent;
function dec(s: string | undefined) {
  if (!s) return "";
  try {
    return decodeURIComponent(s);
  } catch {
    return s;
  }
}

export function parseHash(hash: string): Route {
  const raw = hash.replace(/^#/, "");
  const [path, query = ""] = raw.split("?");
  const parts = path.split("/").filter(Boolean).map(dec);
  const params = new URLSearchParams(query);
  const route: Route = {
    project: params.get("project") ?? "",
    milestone: params.get("milestone") ?? "",
    ...(params.get("detail") ? { detail: params.get("detail")! } : {}),
    node: params.get("node") ?? "",
  };
  switch (parts[0]) {
    case "project":
      if (parts[1]) {
        const tab = parts[2];
        route.project = parts[1];
        route.view = { name: "project", id: parts[1], tab: tab === "work" || tab === "decisions" || tab === "chat" || tab === "activity" || tab === "rules" ? tab : "overview",
          ...(tab === "work" && ["list", "graph"].includes(params.get("mode") ?? "") ? {mode: params.get("mode") as WorkLayout} : {}) };
      }
      break;
    case "decisions":
      route.view = { name: "decisions", id: parts[1] || undefined };
      break;
    case "work":
      route.view = { name: "work", mode: parts[1] === "list" || parts[1] === "graph" ? parts[1] : "board" };
      break;
    case "activity": case "automations":
      route.view = { name: parts[0] };
      break;
    case "releases":
      route.view = { name: "releases" };
      break;
    case "admin": {
      const direction = params.get("direction");
      route.view = { name: "admin", tool: "ontology", ...(params.get("overview") === "1" ? { overview: true } : {}), ...(direction === "from" || direction === "to" ? { direction } : {}), ...(params.get("type") ? { type: params.get("type")! } : {}) };
      break;
    }
    case "surface":
      if (parts[1]) route.view = { name: "surface", id: parts[1] };
      break;
  }
  return route;
}

export function formatHash(route: Route): string {
  const v = route.view;
  let path = "";
  if (v)
    switch (v.name) {
      case "project":
        path = "/project/" + enc(v.id) + (v.tab === "overview" ? "" : "/" + v.tab);
        break;
      case "decisions":
        path = "/decisions" + (v.id ? "/" + enc(v.id) : "");
        break;
      case "work":
        path = "/work/" + v.mode;
        break;
      case "activity": case "automations": case "releases":
        path = "/" + v.name;
        break;
      case "admin":
        path = "/admin/" + v.tool;
        break;
      case "surface":
        path = "/surface/" + enc(v.id);
        break;
    }
  const params = new URLSearchParams();
  if (route.project && v?.name !== "project") params.set("project", route.project);
  if (route.milestone) params.set("milestone", route.milestone);
  if (v?.name === "project" && v.tab === "work" && v.mode && v.mode !== "board") params.set("mode", v.mode);
  if (v?.name === "admin" && v.overview) params.set("overview", "1");
  if (v?.name === "admin" && v.type) params.set("type", v.type);
  if (v?.name === "admin" && v.direction) params.set("direction", v.direction);
  if (route.detail) params.set("detail", route.detail);
  if (route.node) params.set("node", route.node);
  const q = params.toString();
  return "#" + path + (q ? "?" + q : "");
}

/** Whether moving between two routes should add a browser history entry. */
function isNewPage(a: Route, b: Route) {
  return (
    a.view?.name !== b.view?.name ||
    (a.view?.name === "surface" &&
      b.view?.name === "surface" &&
      a.view.id !== b.view.id) ||
    (a.view?.name === "project" && b.view?.name === "project" &&
      (a.view.id !== b.view.id || a.view.tab !== b.view.tab || a.milestone !== b.milestone)) ||
    (!a.detail && !!b.detail) || (!a.node && !!b.node)
  );
}

/** Route state synced with window.location.hash (Back/Forward aware). */
export function useHashRoute() {
  const [route, setRoute] = useState<Route>(() => parseHash(location.hash));
  const current = useRef(route);
  current.current = route;
  useEffect(() => {
    const sync = () => setRoute(parseHash(location.hash));
    window.addEventListener("hashchange", sync);
    window.addEventListener("popstate", sync);
    return () => {
      window.removeEventListener("hashchange", sync);
      window.removeEventListener("popstate", sync);
    };
  }, []);
  const navigate = useCallback(
    (
      next: Partial<Route> | ((r: Route) => Partial<Route>),
      opts?: { replace?: boolean; state?: unknown },
    ) => {
      const before = current.current;
      const merged: Route = {
        ...before,
        ...(typeof next === "function" ? next(before) : next),
      };
      current.current = merged;
      const hash = formatHash(merged);
      if (hash !== (location.hash || "#")) {
        const url = location.pathname + location.search + hash;
        if (opts?.replace ?? !isNewPage(before, merged))
          history.replaceState(history.state, "", url);
        else history.pushState(opts?.state ?? null, "", url);
      }
      setRoute(merged);
    },
    [],
  );
  return [route, navigate] as const;
}
