import type { Spec } from "../api/types";
import { useWork } from "../workspace";
import Decisions from "./Decisions";
import { DetailView } from "./Detail";
import IssueViews, { type IssueMode } from "./IssueViews";
import { RailPlanReview, Timeline } from "./Reviews";
import SchemaForm from "./SchemaForm";
export default function DeclarativeRenderer({
  spec,
  target,
  mode,
  onModeChange,
  decisionId,
  onDecisionSelect,
}: {
  spec: Spec;
  target?: string;
  /** Board/List mode, when the caller owns it (e.g. via the URL). */
  mode?: IssueMode;
  onModeChange?: (m: IssueMode) => void;
  /** Selected decision, when the caller owns it (e.g. via the URL). */
  decisionId?: string;
  onDecisionSelect?: (id: string | undefined, opts?: { replace?: boolean }) => void;
}) {
  const { graph } = useWork();
  const bound = target ? graph.byId.get(target) : undefined;
  const node = bound?.node_type === spec.node_type ? bound : undefined;
  switch (spec.kind) {
    case "board":
    case "table":
      return (
        <IssueViews
          key={spec.kind + spec.node_type}
          spec={spec}
          mode={mode}
          onModeChange={onModeChange}
        />
      );
    case "detail":
      return <DetailView type={spec.node_type} target={node?.id} />;
    case "form":
      return (
        <div className="mx-auto w-full max-w-[640px] px-4 py-5 desk:px-8">
          <SchemaForm type={spec.node_type} node={node} only={spec.fields} />
        </div>
      );
    case "timeline":
      return <Timeline />;
    case "approval_inbox":
      return <Decisions selectedId={decisionId} onSelect={onDecisionSelect} />;
    case "rail_plan_review":
      return <RailPlanReview />;
    default:
      return (
        <p role="alert" className="p-6 text-[13px] text-destructive">
          Unsupported declarative view.
        </p>
      );
  }
}
