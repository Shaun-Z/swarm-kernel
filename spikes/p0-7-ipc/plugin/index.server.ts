import type { PluginServerContext } from "@getpaseo/plugin/server";
import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { createConnection } from "node:net";
import { homedir } from "node:os";
import { join } from "node:path";
import { encodeFrame, ping, probeTitle, projectPath, readFrame, runtimeDirectory } from "./server/wire.mjs";

const expectedMac = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7";

function errorCode(error: unknown) {
  return (error as NodeJS.ErrnoException)?.code ?? "unexpected-error";
}

async function readDiscovery(directory: string, name: string, socketName: string) {
  const file = await open(join(directory, name), constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stat = await file.stat();
    if (!stat.isFile() || stat.uid !== process.getuid?.() || (stat.mode & 0o777) !== 0o600 || stat.size > 256) {
      throw new Error("Unexpected discovery file metadata");
    }
    const entry = JSON.parse(await file.readFile("utf8"));
    if (entry?.socket !== socketName || !Number.isSafeInteger(entry.pid) || entry.pid <= 0) {
      throw new Error("Unexpected discovery file contents");
    }
    return { path: join(directory, socketName), pid: entry.pid as number, mode: "0600" };
  } finally {
    await file.close();
  }
}

async function exchange(path: string) {
  const socket = createConnection({ path });
  socket.setTimeout(2000, () => socket.destroy(new Error("Fixture socket timed out")));
  try {
    socket.write(encodeFrame(ping));
    return await readFrame(socket);
  } finally {
    socket.destroy();
  }
}

async function missingResult(operation: () => Promise<unknown>) {
  try {
    await operation();
    return "unexpected-success";
  } catch (error) {
    return errorCode(error);
  }
}

function checkSpawn() {
  return new Promise(resolve => {
    const child = spawn(process.execPath, ["-e", 'process.stdout.write("p0-7 spawned")'], {
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 2000,
    });
    let stdout = "";
    child.stdout.setEncoding("utf8").on("data", chunk => { stdout += chunk; });
    child.once("error", error => resolve({ error: errorCode(error) }));
    child.once("close", code => resolve({ code, stdout }));
  });
}

export default function contribute(server: PluginServerContext) {
  return server.addHook("workspace.create.before", async ({ request }) => {
    if (process.env.PASEO_HOME !== join(homedir(), ".paseo-dev") ||
        request.title !== probeTitle || request.source.kind !== "directory" ||
        !projectPath.test(request.source.path)) return;

    const directory = runtimeDirectory(request.source.path);
    const spawnCheck = await checkSpawn().catch(error => ({ error: errorCode(error) }));
    try {
      const discovery = await readDiscovery(directory, "ready.json", "peer.sock");
      const reply = await exchange(discovery.path);
      const stale = await readDiscovery(directory, "stale.json", "absent.sock");
      const mac = createHmac("sha256", Buffer.alloc(20, 0x0b)).update("Hi There").digest("hex");
      console.log("P0-7 IPC", JSON.stringify({
        platform: process.platform,
        arch: process.arch,
        node: process.version,
        pluginPid: process.pid,
        endpointPid: discovery.pid,
        runtimeDirectory: directory,
        discoveryMode: discovery.mode,
        reply,
        frameMatches: reply === `p0-7 pong ${discovery.pid}`,
        hmacMatchesRfc4231: mac === expectedMac,
        randomByteCount: randomBytes(16).length,
        missingDiscovery: await missingResult(() => readDiscovery(directory, "missing.json", "peer.sock")),
        missingSocket: await missingResult(() => exchange(stale.path)),
        spawn: spawnCheck,
      }));
    } catch (error) {
      console.error("P0-7 IPC", JSON.stringify({ runtimeDirectory: directory, error: errorCode(error), message: error instanceof Error ? error.message : "Unexpected fixture failure", spawn: spawnCheck }));
    }
  });
}
