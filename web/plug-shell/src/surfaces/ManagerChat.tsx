import { useId, useLayoutEffect, useRef, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import type { GraphNode } from "../api/types";
import { Avatar } from "../components/Avatar";
import { DiscussionTimeline } from "../components/Discussion";
import { Button } from "../components/ui/button";
import { useDiscussion } from "../hooks/useDiscussion";
import { nameOf, projectManager } from "../model";
import { useWork } from "../workspace";

export default function ManagerChat({ node, side }: { node: GraphNode; side?: "left" | "right" }) {
  const resizable = !!side;
  const { client, graph } = useWork();
  const manager = projectManager(graph, node);
  const discussion = useDiscussion(client, node.id, node.rev);
  const rail = useRef<HTMLElement>(null);
  const id = useId();
  const [available, setAvailable] = useState(0);
  const [preferred, setPreferred] = useState(() => Number(localStorage.getItem("plug.managerChat.width")) || 0);
  const [expanded, setExpanded] = useState(false);

  useLayoutEffect(() => {
    const workspace = rail.current?.parentElement;
    if (!resizable || !workspace) return;
    const measure = () => setAvailable(workspace.clientWidth);
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(workspace);
    return () => observer.disconnect();
  }, [resizable]);

  // Both panes keep a share of the workspace when the navigation sidebar grows.
  const min = Math.min(280, Math.floor(available * 0.54));
  const max = Math.min(580, Math.floor(available * 0.62));
  const compact = Math.min(316, Math.floor(available * 0.50));
  const clamp = (value: number) => Math.min(max, Math.max(min, Math.round(value)));
  // Keep the saved width for wider workspaces. On smaller ones, Expand is still available.
  const regular = clamp(preferred > max ? compact : preferred || compact);
  const width = expanded ? max : regular;
  const atMax = width === max;
  const resize = (value: number) => {
    setExpanded(false);
    setPreferred(clamp(value));
  };
  const remember = (value: number) => localStorage.setItem("plug.managerChat.width", String(value));
  const toggle = () => {
    if (atMax && regular === max) {
      setPreferred(0);
      remember(0);
    }
    setExpanded(!atMax);
  };

  return (
    <aside ref={rail} id={id} className="agent-rail" data-side={side} aria-label="Manager chat"
      style={resizable && available ? { width } : undefined}>
      {resizable && <div role="separator" tabIndex={0} aria-label="Resize manager chat" aria-controls={id}
        aria-orientation="vertical" aria-valuemin={min} aria-valuemax={max} aria-valuenow={width}
        aria-valuetext={width + " pixels"}
        className={`absolute inset-y-0 ${side === "left" ? "-right-1" : "-left-1"} z-10 w-2 cursor-col-resize touch-none select-none hover:bg-primary/15 focus-visible:bg-primary/20 active:bg-primary/20`}
        onPointerDown={e => {
          if (e.button !== 0) return;
          e.preventDefault();
          e.currentTarget.setPointerCapture(e.pointerId);
        }}
        onPointerMove={e => {
          if (e.currentTarget.hasPointerCapture(e.pointerId) && rail.current) {
            const rect = rail.current.getBoundingClientRect();
            resize(side === "left" ? e.clientX - rect.left : rect.right - e.clientX);
          }
        }}
        onLostPointerCapture={() => remember(preferred)}
        onKeyDown={e => {
          const step = side === "left" ? -16 : 16;
          const next = { ArrowLeft: width + step, ArrowRight: width - step, Home: min, End: max }[e.key];
          if (next === undefined) return;
          e.preventDefault();
          resize(next);
          remember(clamp(next));
        }}
      />}
      <header className="rail-header">
        <div className="min-w-0">
          <h2 className="agent-name">{manager ? <Avatar node={manager.agent} full /> : "Project discussion"}</h2>
          {manager && (
            <p className="agent-role">
              Managing agent{manager.owner.id !== node.id && " · Inherited from " + nameOf(manager.owner)}
            </p>
          )}
        </div>
        {resizable && <Button variant="outline" size="xs" onClick={toggle}
          className="h-[26px] gap-1 px-[7px] text-[11.5px]"
          aria-label={atMax ? "Restore manager chat width" : "Expand manager chat"} aria-controls={id}>
          {atMax === (side === "right") ? <ChevronRight className="size-3.5" /> : <ChevronLeft className="size-3.5" />}
          {atMax ? "Restore" : "Expand"}
        </Button>}
      </header>
      <DiscussionTimeline node={node} managerChat discussion={discussion} canAttach={false} />
    </aside>
  );
}
