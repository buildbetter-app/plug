import { describe, expect, it } from "vitest";
import { looksMultiOption, stripGate } from "../decisions";
import { relTime, ticket } from "../model";
import { formatHash, parseHash } from "../route";
import { passkeyBlockedReason } from "../components/AuthGate";

const node = (id: string) => ({ id, node_type: "task", fields: {}, rev: 1 });

describe("ticket()", () => {
  it("renders readable IDs in full", () => {
    for (const id of ["bb-task-94", "bb-proj-3", "bb-mile-2", "bb-task-a4f9c2e1", "issue-142"])
      expect(ticket(node(id))).toBe(id);
    expect(ticket("bb-task-12345678901234567")).toBe("bb-task-12345678901234567");
  });
  it("shortens only opaque machine IDs", () => {
    expect(ticket(node("01JD8X3Z9K4N5P6Q7R8S9T0VWX"))).toBe("01JD8X3Z");
    expect(ticket("3f2b9c1e-8a7d-4e6f-9b0a-1c2d3e4f5a6b")).toBe("3f2b9c1e");
  });
});

describe("subjects", () => {
  it("moves a GATE: prefix into a flag", () => {
    expect(stripGate("GATE: Choose Redis mitigation")).toEqual({
      subject: "Choose Redis mitigation",
      gate: true,
    });
    expect(stripGate("[GATE] - Ship it?")).toEqual({ subject: "Ship it?", gate: true });
    expect(stripGate("Gatekeeper rollout")).toEqual({ subject: "Gatekeeper rollout", gate: false });
  });
  it("spots yes/no gates that are really multiple choice", () => {
    expect(looksMultiOption("Ship now or wait for beta?")).toBe(true);
    expect(looksMultiOption("Which region should we fail over to?")).toBe(true);
    expect(looksMultiOption("Approve the prod release")).toBe(false);
  });
});

describe("relTime()", () => {
  it("is compact", () => {
    const now = Date.UTC(2026, 11, 9, 12);
    expect(relTime(now - 10_000, now)).toBe("just now");
    expect(relTime(now - 5 * 60_000, now)).toBe("5m ago");
    expect(relTime(now - 3 * 3_600_000, now)).toBe("3h ago");
    expect(relTime(now - 2 * 86_400_000, now)).toBe("2d ago");
    expect(relTime(undefined, now)).toBe("");
  });
});

describe("hash routes", () => {
  it("round-trips views, scope and the open node", () => {
    for (const hash of [
      "#/decisions/redis",
      "#/decisions",
      "#/work/board",
      "#/work/list?project=bb-proj-3&milestone=bb-mile-2",
      "#/releases",
      "#/project/abc%2Fdef",
      "#/project/abc/work?milestone=two&node=three",
      "#/admin/ontology",
      "#/surface/s%2F1?node=bb-task-94",
    ])
      expect(formatHash(parseHash(hash))).toBe(hash);
    expect(parseHash("#/decisions/01JD8X3Z9K4N5P6Q7R8S9T0VWX").view).toEqual({
      name: "decisions",
      id: "01JD8X3Z9K4N5P6Q7R8S9T0VWX",
    });
    expect(parseHash("").view).toBeUndefined();
  });
});

describe("passkeyBlockedReason()", () => {
  it("explains up front that passkeys need HTTPS off localhost", () => {
    expect(
      passkeyBlockedReason({ secure: false, hostname: "10.0.0.5", host: "10.0.0.5:7788" }),
    ).toMatch(/Passkeys need HTTPS.*10\.0\.0\.5:7788/);
    expect(passkeyBlockedReason({ secure: false, hostname: "localhost", host: "localhost:7788" })).toBeNull();
    expect(passkeyBlockedReason({ secure: true, hostname: "plug.example", host: "plug.example" })).toBeNull();
  });
});
