import { homedir } from "node:os";
import { join } from "node:path";
import { defineAgentTool, type PluginHandlerContext, type PluginServerContext } from "@getpaseo/plugin/server";
import { z } from "zod";
import { brokerSettings, nodeId, type Role } from "./shared/settings";
import { plugAuth } from "./shared/rpc";
import { PlugBroker } from "./server/plugBroker";

type Paseo = PluginHandlerContext["paseo"];
// The 0.18.2 open payload carries the reserved parent label. After hooks expose parentAgentId directly.
const parentLabel = "paseo.parent-agent-id";

async function projectFor(paseo: Paseo, workspaceId?: string | null) {
  if (!workspaceId) return null;
  const ref = paseo.workspaces.ref(workspaceId);
  const workspace = await ref.refresh();
  const mapped = workspace?.metadata?.["plug.projectId"];
  if (mapped != null) return nodeId.parse(mapped);
  return nodeId.safeParse(workspace?.projectId).data ?? null;
}

export default function contribute(server: PluginServerContext) {
  const settings = server.registerSettings(brokerSettings);
  const broker = new PlugBroker(join(process.env.PASEO_HOME || join(homedir(), ".paseo"), "plug-auth"), async () => {
    const state = await settings.read();
    if (state.status !== "ready") throw new Error("Plug broker settings are invalid.");
    return state.values;
  });

  const statusTool = defineAgentTool({
    name: "plug_identity", title: "Plug identity",
    description: "Show this agent's Plug principal, delegation and key expiry.",
    input: z.object({}),
    async execute(_, { agent }) {
      return { text: JSON.stringify(await broker.getStatus(agent.id)) };
    },
  });

  server.addHook("agent.open.before", async ({ request }, { paseo, signal }) => {
    if (request.purpose === "history") return;
    const id = request.agentId;
    const principal = await broker.provisionAgentPrincipal({
      paseoAgentId: id, name: request.title || id, provider: request.provider,
      parentPaseoAgentId: request.labels[parentLabel],
    }, {
      automatic: true, signal,
      resolve: async () => ({
        projectId: await projectFor(paseo, request.workspaceId),
        model: request.reason === "create" ? undefined : (await paseo.agents.ref(id).refresh())?.agent.model ?? undefined,
      }),
    });
    if (!principal) return;
    const record = await broker.store.load(id);
    if (record?.phase !== "active") throw new Error("Plug credential is no longer active.");
    return {
      ...request, tools: [...request.tools, statusTool],
      env: {
        ...request.env,
        ...(request.env.PLUG_TOKEN || process.env.PLUG_TOKEN ? { PLUG_TOKEN: "" } : {}),
        PLUG_SERVER: record.plugServerUrl, PLUG_SPACE: record.spaceId,
        PLUG_TOKEN_FILE: broker.store.tokenPath(id),
      },
    };
  });

  server.addHook("agent.create.after", async ({ agent }, { paseo }) => {
    // The saved snapshot supplies the model after the initial launch. A late
    // creation notification may enrich an existing key, never resurrect a revoked one.
    await broker.provisionAgentPrincipal({
      paseoAgentId: agent.id, name: agent.title || agent.id, provider: agent.provider,
      parentPaseoAgentId: agent.parentAgentId,
    }, {
      automatic: true, existingOnly: true,
      resolve: async () => ({ model: (await paseo.agents.ref(agent.id).refresh())?.agent.model ?? undefined }),
    });
  });
  server.addHook("agent.close.after", async ({ agent }) => { await broker.revokeAgentPrincipal(agent.id); });
  server.addHook("agent.archive.after", async ({ agent }) => { await broker.revokeAgentPrincipal(agent.id); });

  async function manual(id: string, paseo: Paseo, role?: Role, force = false) {
    const result = await broker.provisionAgentPrincipal({ paseoAgentId: id, name: id, role }, {
      force,
      resolve: async () => {
        const snapshot = (await paseo.agents.ref(id).refresh())?.agent;
        if (!snapshot || snapshot.archivedAt) throw new Error("Select an existing, unarchived Paseo agent.");
        return {
          name: snapshot.title || id, provider: snapshot.provider, model: snapshot.model ?? undefined,
          parentPaseoAgentId: snapshot.labels[parentLabel], projectId: await projectFor(paseo, snapshot.workspaceId),
        };
      },
    });
    if (!result) throw new Error("The Plug broker is disabled.");
    return result;
  }

  server.handle(plugAuth.getStatus, ({ paseoAgentId }) => broker.getStatus(paseoAgentId));
  server.handle(plugAuth.provisionAgent, ({ paseoAgentId, force }, { paseo }) => manual(paseoAgentId, paseo, undefined, force));
  server.handle(plugAuth.setAgentRole, ({ paseoAgentId, role }, { paseo }) => manual(paseoAgentId, paseo, role));
  server.handle(plugAuth.revokeAgent, ({ paseoAgentId }) => broker.revokeAgentPrincipal(paseoAgentId));
  return () => broker.drain();
}
