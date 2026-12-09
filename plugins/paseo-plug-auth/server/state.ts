import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, mkdir, open, rename, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join } from "node:path";
import { z } from "zod";
import { principal } from "../shared/rpc";
import { serverUrl, spaceId } from "../shared/settings";

const recordSchema = principal.extend({
  tokenPrefix: z.string().min(1).nullable(),
  plugServerUrl: serverUrl, spaceId, provisionerTokenFile: z.string().min(1),
});
export type AgentRecord = z.infer<typeof recordSchema>;
export function hash(value: string) {
  return createHash("sha256").update(value).digest("hex");
}

export async function privateFile(path: string) {
  if (!isAbsolute(path)) throw new Error("Configure an absolute credential path.");
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || (stat.mode & 0o777) !== 0o600 || stat.uid !== process.getuid?.()) {
      throw new Error("Credentials and state must be daemon-owned regular mode 0600 files.");
    }
    return await file.readFile("utf8");
  } finally {
    await file.close();
  }
}

function missing(error: unknown) {
  return (error as NodeJS.ErrnoException)?.code === "ENOENT";
}

async function writePrivate(path: string, value: string) {
  const temp = path + "." + randomUUID();
  try {
    await writeFile(temp, value, { flag: "wx", mode: 0o600, flush: true });
    await rename(temp, path);
  } finally {
    await rm(temp, { force: true });
  }
}

export class AgentStore {
  constructor(private readonly directory: string) {}

  tokenPath(id: string) { return join(this.directory, hash(id) + ".token"); }
  private statePath(id: string) { return join(this.directory, hash(id) + ".json"); }

  private async checkDirectory() {
    const stat = await lstat(this.directory);
    if (!stat.isDirectory() || (stat.mode & 0o777) !== 0o700 || stat.uid !== process.getuid?.()) {
      throw new Error("Plug broker state requires a daemon-owned mode 0700 directory.");
    }
  }

  async load(id: string): Promise<AgentRecord | null> {
    try {
      await this.checkDirectory();
      const record = recordSchema.parse(JSON.parse(await privateFile(this.statePath(id))));
      if (record.paseoAgentId !== id) throw new Error("Plug broker state identity mismatch.");
      return record;
    } catch (error) {
      if (missing(error)) return null;
      throw error;
    }
  }

  async save(record: AgentRecord) {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await this.checkDirectory();
    await writePrivate(this.statePath(record.paseoAgentId), JSON.stringify(record));
  }

  async hasToken(record: AgentRecord) {
    try {
      const token = (await privateFile(this.tokenPath(record.paseoAgentId))).trim();
      return record.tokenPrefix !== null && token.startsWith(record.tokenPrefix + ".");
    } catch (error) {
      if (missing(error)) return false;
      throw error;
    }
  }

  saveToken(id: string, token: string) { return writePrivate(this.tokenPath(id), token + "\n"); }
  removeToken(id: string) { return rm(this.tokenPath(id), { force: true }); }
  removeRecord(id: string) { return rm(this.statePath(id), { force: true }); }
}
