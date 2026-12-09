import type { Spec } from "../api/types";
import { useWork } from "../workspace";
import { DetailView } from "./Detail";
import IssueViews from "./IssueViews";
import { ApprovalInbox, RailPlanReview, Timeline } from "./Reviews";
import SchemaForm from "./SchemaForm";
export default function DeclarativeRenderer({
  spec,
  target,
}: {
  spec: Spec;
  target?: string;
}) {
  const { graph } = useWork();
  const bound = target ? graph.byId.get(target) : undefined;
  const node = bound?.node_type === spec.node_type ? bound : undefined;
  switch (spec.kind) {
    case "board":
    case "table":
      return <IssueViews key={spec.kind + spec.node_type} spec={spec} />;
    case "detail":
      return <DetailView type={spec.node_type} target={node?.id} />;
    case "form":
      return (
        <div className="formPane">
          <SchemaForm type={spec.node_type} node={node} only={spec.fields} />
        </div>
      );
    case "timeline":
      return <Timeline />;
    case "approval_inbox":
      return <ApprovalInbox />;
    case "rail_plan_review":
      return <RailPlanReview />;
    default:
      return <p role="alert">Unsupported declarative view.</p>;
  }
}
