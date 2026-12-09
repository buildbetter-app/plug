import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, readdir, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test, type TestContext } from "node:test";
import type { PluginServerContext } from "@getpaseo/plugin/server";
import contribute from "../../index.server";
import { plugAuth } from "../../shared/rpc";
import { settingsSchema } from "../../shared/settings";
import { PlugBroker } from "../plugBroker";
import { mockPlug, project, sponsor } from "./mockPlug";

const worker = { paseoAgentId: "child", name: "Worker", provider: "codex", model: "astra", projectId: project };

async function fixture(t: TestContext) {
  const root = await mkdtemp(join(tmpdir(), "paseo-plug-test-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const plug = await mockPlug();
  t.after(plug.close);
  const provisionerTokenFile = join(root, "issuer");
  await writeFile(provisionerTokenFile, plug.provisioner, { mode: 0o600 });
  const config = settingsSchema.parse({ enabled: true, plugServerUrl: plug.url, provisionerTokenFile, defaultHumanSponsorNodeId: sponsor });
  const directory = join(root, "plug-auth");
  const reload = () => new PlugBroker(directory, async () => config);
  return { root, directory, plug, config, reload, broker: reload() };
}

test("root provisioning binds actor, caveats, human sponsor and project; only the token file contains the reusable secret", async t => {
  const { broker, plug, directory } = await fixture(t);
  const status = await broker.provisionAgentPrincipal(worker);
  assert.ok(status);
  const n = plug.nodes.get(status.agentNodeId)!;
  assert.deepEqual(n.fields, { name: worker.name, role: "worker", paseo_agent_id: "child", active: true, provider: "codex", model: "astra" });
  assert.deepEqual(plug.edges.map(e => [e.from, e.kind, e.to.value, e.props]), [
    [n.id, "delegated_by", sponsor, {}], [n.id, "assigned_to", project, { role: "worker" }],
  ]);
  const tokenPath = broker.store.tokenPath("child");
  const raw = (await readFile(tokenPath, "utf8")).trim();
  const prefix = raw.split(".")[0];
  const key = plug.keys.get(prefix)!;
  assert.equal(key.actor_id, "paseo:child");
  assert.equal(key.principal_node_id, n.id);
  assert.deepEqual(key.caveats.allowed_spaces, ["buildbetter-eng"]);
  assert.equal(key.caveats.expires_at_ms, status.expiresAtMs);
  assert.equal(status.expiresAtMs - status.mintedAtMs, 12 * 3_600_000);
  assert.equal((await stat(tokenPath)).mode & 0o777, 0o600);
  assert.equal((await stat(directory)).mode & 0o777, 0o700);
  const record = await broker.store.load("child");
  assert.equal(record?.tokenPrefix, prefix);
  assert.ok(!JSON.stringify(record).includes(raw));
  assert.ok(!JSON.stringify(status).includes(prefix));
  assert.ok(!JSON.stringify(status).includes(plug.provisioner));
});

test("active parent wins over human fallback; late parent provisioning repairs delegation without minting again", async t => {
  const { broker, plug } = await fixture(t);
  const child = { ...worker, parentPaseoAgentId: "root" };
  const first = await broker.provisionAgentPrincipal(child);
  assert.equal(first?.delegatedBy.kind, "human");
  const parent = await broker.provisionAgentPrincipal({ paseoAgentId: "root", name: "Root", role: "coordinator", projectId: project });
  assert.ok(parent);
  assert.equal(plug.edges.find(e => e.from === parent.agentNodeId && e.kind === "assigned_to")?.props.role, "lead");
  const second = await broker.provisionAgentPrincipal(child);
  assert.deepEqual(second?.delegatedBy, { kind: "agent", nodeId: parent.agentNodeId });
  assert.equal(second?.mintedAtMs, first?.mintedAtMs);
  assert.equal(plug.edges.filter(e => e.from === second?.agentNodeId && e.kind === "delegated_by").length, 1);
  assert.equal(plug.keys.size, 2);
  assert.deepEqual((await broker.getStatus("child"))?.chain, { state: "complete", nodes: [
    { kind: "agent", nodeId: second!.agentNodeId }, { kind: "agent", nodeId: parent.agentNodeId }, { kind: "human", nodeId: sponsor },
  ] });
  await broker.revokeAgentPrincipal("root");
  assert.equal((await broker.getStatus("child"))?.chain.state, "inactive");
});

test("simultaneous opens and a plugin reload reuse the same node and API key", async t => {
  const { broker, reload, plug } = await fixture(t);
  const [a, b] = await Promise.all([broker.provisionAgentPrincipal(worker), broker.provisionAgentPrincipal(worker)]);
  assert.deepEqual(a, b);
  assert.deepEqual(await reload().provisionAgentPrincipal(worker), a);
  assert.equal(plug.calls.filter(m => m === "auth.api_key.mint").length, 1);
  assert.equal(plug.ledger.size, 1);
});

test("worker → reviewer → observer rotates keys, updates the assignment and hard-limits observer actions", async t => {
  const { broker, plug } = await fixture(t);
  const first = await broker.provisionAgentPrincipal(worker);
  const old = await broker.store.load("child");
  const reviewer = await broker.provisionAgentPrincipal({ ...worker, role: "reviewer" });
  assert.ok(reviewer);
  assert.equal(reviewer.agentNodeId, first?.agentNodeId);
  assert.equal(plug.nodes.get(reviewer.agentNodeId)?.fields.role, "reviewer");
  assert.equal(plug.edges.find(e => e.kind === "assigned_to")?.props.role, "reviewer");
  assert.equal(plug.keys.has(old!.tokenPrefix!), false);
  const file = broker.store.tokenPath("child");
  const reviewerKey = await readFile(file, "utf8");
  const observer = await broker.provisionAgentPrincipal({ ...worker, role: "observer" });
  assert.equal(observer?.role, "observer");
  assert.deepEqual(plug.edges.find(e => e.kind === "assigned_to")?.props, {});
  assert.notEqual(await readFile(file, "utf8"), reviewerKey);
  assert.equal(plug.keys.size, 1);
  assert.deepEqual([...plug.keys.values()][0].caveats.allowed_actions, ["read_node", "read_edge", "read_blob"]);
});

test("reload can revoke while disabled, delete token and state, and repeat close/archive safely", async t => {
  const { broker, reload, plug, config, directory } = await fixture(t);
  const first = await broker.provisionAgentPrincipal(worker);
  config.enabled = false;
  await reload().revokeAgentPrincipal("child");
  assert.equal(plug.nodes.get(first!.agentNodeId)?.fields.active, false);
  assert.equal(plug.keys.size, 0);
  assert.deepEqual(await readdir(directory), []);
  await reload().revokeAgentPrincipal("child");
  assert.equal(plug.calls.filter(m => m === "auth.api_key.revoke").length, 1);
});

test("role and principal survive a close/reopen; explicit re-mint and missing files rotate keys", async t => {
  const { broker, reload, plug } = await fixture(t);
  const first = await broker.provisionAgentPrincipal({ ...worker, role: "observer" });
  await broker.revokeAgentPrincipal("child");
  const resumed = await reload().provisionAgentPrincipal(worker);
  assert.equal(resumed?.agentNodeId, first?.agentNodeId);
  assert.equal(resumed?.role, "observer");
  await broker.provisionAgentPrincipal(worker, { force: true });
  await rm(broker.store.tokenPath("child"));
  await broker.provisionAgentPrincipal(worker);
  assert.equal(plug.calls.filter(m => m === "auth.api_key.mint").length, 4);
  assert.equal(plug.keys.size, 1);
});

test("retry after failed deactivation replays cleanup without losing the revocation prefix", async t => {
  const { broker, plug, reload } = await fixture(t);
  const status = await broker.provisionAgentPrincipal(worker);
  plug.faults.rejectDeactivate = true;
  await assert.rejects(broker.revokeAgentPrincipal("child"), /tx.apply returned a Plug RPC error/);
  assert.equal(plug.keys.size, 0);
  assert.equal((await broker.getStatus("child"))?.phase, "revoking");
  plug.faults.rejectDeactivate = false;
  await reload().revokeAgentPrincipal("child");
  assert.equal(plug.nodes.get(status!.agentNodeId)?.fields.active, false);
  assert.equal(await broker.getStatus("child"), null);
});

test("a lost mint response disables the principal and blocks a replacement through reload until expiry", async t => {
  const { broker, plug, reload } = await fixture(t);
  plug.faults.dropMintReply = true;
  await assert.rejects(broker.provisionAgentPrincipal(worker), /Mint outcome unknown/);
  const pending = await broker.getStatus("child");
  assert.ok(pending);
  assert.equal(plug.nodes.get(pending.agentNodeId)?.fields.active, false);
  plug.faults.dropMintReply = false;
  await assert.rejects(reload().provisionAgentPrincipal(worker), /Mint outcome unknown/);
  assert.equal(plug.calls.filter(m => m === "auth.api_key.mint").length, 1);
  assert.equal((await broker.store.load("child"))?.tokenPrefix, null);
});

test("credential files must be private regular files and a non-human root cannot sponsor an agent", async t => {
  const { broker, config, plug, root } = await fixture(t);
  const path = config.provisionerTokenFile;
  await chmod(path, 0o644);
  await assert.rejects(broker.provisionAgentPrincipal(worker), /0600/);
  await chmod(path, 0o600);
  config.provisionerTokenFile = join(root, "link");
  await symlink(path, config.provisionerTokenFile);
  await assert.rejects(broker.provisionAgentPrincipal(worker));
  assert.deepEqual(plug.calls, []);
  config.provisionerTokenFile = path;
  config.defaultHumanSponsorNodeId = project;
  await assert.rejects(broker.provisionAgentPrincipal(worker), /active human/);
  assert.equal(plug.ledger.size, 0);
});

test("changing target blocks provisioning and revoke uses the recorded issuer", async t => {
  const { broker, plug, config } = await fixture(t);
  await broker.provisionAgentPrincipal(worker);
  config.spaceId = "other-test";
  await assert.rejects(broker.provisionAgentPrincipal(worker), /Revoke the existing credential/);
  await broker.revokeAgentPrincipal("child");
  assert.equal(plug.keys.size, 0);
});

test("Paseo registrations deliver and rotate launch credentials, expose status only, and revoke on close/archive", async t => {
  const { root, config, broker, plug } = await fixture(t);
  const previous = process.env.PASEO_HOME;
  process.env.PASEO_HOME = root;
  t.after(() => {
    if (previous === undefined) delete process.env.PASEO_HOME;
    else process.env.PASEO_HOME = previous;
  });
  // These dispatch maps model the SDK boundary. contribute itself is typechecked against 0.18.2.
  type Handler = (payload: any, context: any) => Promise<any>;
  const hooks = new Map<string, Handler>();
  const handlers = new Map<string, Handler>();
  const cleanup = contribute({
    registerSettings: () => ({ read: async () => ({ status: "ready", values: config }) }),
    addHook: (name: string, fn: Handler) => { hooks.set(name, fn); },
    handle: (contract: { name: string }, fn: Handler) => { handlers.set(contract.name, fn); },
  } as unknown as PluginServerContext);
  t.after(cleanup);
  assert.deepEqual([...hooks.keys()].sort(), ["agent.archive.after", "agent.close.after", "agent.create.after", "agent.open.before"]);
  assert.deepEqual([...handlers.keys()].sort(), Object.values(plugAuth).map(rpc => rpc.name).sort());
  const agent = { id: "child", title: "Worker", model: "astra", provider: "codex", labels: {}, workspaceId: "ws", parentAgentId: null };
  const context = { paseo: {
    agents: { ref: () => ({ refresh: async () => ({ agent }) }) },
    workspaces: { ref: () => ({ refresh: async () => ({ projectId: "paseo-project", metadata: { "plug.projectId": project } }) }) },
  } };
  const request = { agentId: agent.id, title: agent.title, workspaceId: "ws", provider: agent.provider,
    reason: "create", purpose: "interactive", labels: {}, tools: [], env: { KEEP: "1", PLUG_TOKEN: "inherited" } };
  const open = hooks.get("agent.open.before")!;
  config.enabled = false;
  assert.equal(await open({ request }, context), undefined);
  config.enabled = true;
  assert.equal(await open({ request: { ...request, purpose: "history" } }, context), undefined);
  const launch = await open({ request }, context);
  assert.deepEqual(launch.env, {
    KEEP: "1", PLUG_TOKEN: "", PLUG_SERVER: plug.url, PLUG_SPACE: config.spaceId, PLUG_TOKEN_FILE: broker.store.tokenPath(agent.id),
  });
  await hooks.get("agent.create.after")!({ agent }, context);
  const arg = { paseoAgentId: agent.id };
  const status = await handlers.get(plugAuth.getStatus.name)!(arg, context);
  assert.equal(plug.nodes.get(status.agentNodeId)?.fields.model, "astra");
  assert.equal(status.projectId, project);
  assert.deepEqual(JSON.parse((await launch.tools[0].execute({}, { agent })).text), status);
  await handlers.get(plugAuth.setAgentRole.name)!({ ...arg, role: "reviewer" }, context);
  const before = await readFile(launch.env.PLUG_TOKEN_FILE, "utf8");
  await handlers.get(plugAuth.provisionAgent.name)!(arg, context);
  assert.equal(await readFile(launch.env.PLUG_TOKEN_FILE, "utf8"), before);
  await handlers.get(plugAuth.provisionAgent.name)!({ ...arg, force: true }, context);
  assert.notEqual(await readFile(launch.env.PLUG_TOKEN_FILE, "utf8"), before);
  await handlers.get(plugAuth.revokeAgent.name)!(arg, context);
  await hooks.get("agent.create.after")!({ agent }, context);
  assert.equal(plug.keys.size, 0);
  await open({ request: { ...request, reason: "resume" } }, context);
  await hooks.get("agent.close.after")!({ agent }, context);
  await hooks.get("agent.archive.after")!({ agent, archivedAt: "now" }, context);
  assert.equal(plug.keys.size, 0);
  assert.equal(await handlers.get(plugAuth.getStatus.name)!(arg, context), null);
});

test("recovering an unacknowledged create reuses the existing graph node on a later query page", async t => {
  const { plug, broker, reload } = await fixture(t);
  await broker.provisionAgentPrincipal({ paseoAgentId: "earlier", name: "Earlier" });
  plug.faults.dropTxReply = true;
  await assert.rejects(broker.provisionAgentPrincipal(worker));
  assert.equal(await broker.store.load("child"), null);
  plug.faults.dropTxReply = false;
  const queries = plug.calls.filter(m => m === "node.query").length;
  const result = await reload().provisionAgentPrincipal(worker);
  assert.ok(result);
  assert.equal(plug.calls.filter(m => m === "node.query").length - queries, 2);
  assert.equal(plug.ledger.size, 2);
  assert.equal(plug.keys.size, 2);
});

test("invalid settings give validation errors, and a failed revoke preserves the original prefix for retry", async t => {
  for (const url of ["invalid", "http://a b/", "http://issuer.example", "https://secret@issuer.example"]) {
    assert.equal(settingsSchema.safeParse({ plugServerUrl: url }).success, false);
  }
  assert.equal(settingsSchema.safeParse({ provisionerTokenFile: "raw-credential" }).success, false);
  const { broker, plug, reload } = await fixture(t);
  await broker.provisionAgentPrincipal(worker);
  const before = await broker.store.load("child");
  plug.faults.rejectRevoke = true;
  await assert.rejects(broker.revokeAgentPrincipal("child"), /auth.api_key.revoke returned a Plug RPC error/);
  assert.equal((await broker.store.load("child"))?.tokenPrefix, before?.tokenPrefix);
  plug.faults.rejectRevoke = false;
  await reload().revokeAgentPrincipal("child");
  assert.equal(plug.keys.size, 0);
});

test("an open cancelled during mint revokes the returned prefix and removes state", async t => {
  const { broker, plug, directory } = await fixture(t);
  const controller = new AbortController();
  plug.events.onMint = () => controller.abort();
  await assert.rejects(broker.provisionAgentPrincipal(worker, { signal: controller.signal }), /cancelled/);
  assert.equal(plug.keys.size, 0);
  assert.equal([...plug.nodes.values()].find(n => n.fields.paseo_agent_id === "child")?.fields.active, false);
  assert.deepEqual(await readdir(directory), []);
});
