import { chmod, mkdir, rmdir, unlink, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import { encodeFrame, ping, readFrame, runtimeDirectory } from "./plugin/server/wire.mts";

const directory = runtimeDirectory(process.argv[2]);
const socketPath = join(directory, "peer.sock");
const discoveryPath = join(directory, "ready.json");
const stalePath = join(directory, "stale.json");

await mkdir(directory, { mode: 0o700 });
const server = createServer(async socket => {
  socket.setTimeout(2000, () => socket.destroy(new Error("Fixture socket timed out")));
  try {
    if (await readFrame(socket) !== ping) throw new Error("Unexpected fixture request");
    socket.end(encodeFrame(`p0-7 pong ${process.pid}`));
  } catch (error) {
    console.error(error.message);
    socket.destroy();
  }
});

try {
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(socketPath, resolve);
  });
  await chmod(socketPath, 0o600);
  const writeDiscovery = (file, socket) =>
    writeFile(file, JSON.stringify({ socket, pid: process.pid }), { mode: 0o600, flag: "wx" });
  await writeDiscovery(discoveryPath, "peer.sock");
  await writeDiscovery(stalePath, "absent.sock");
  console.log(JSON.stringify({ endpointPid: process.pid, directory, socketPath, ready: true }));
  await new Promise(resolve => {
    process.once("SIGTERM", resolve);
    process.once("SIGINT", resolve);
  });
} finally {
  if (server.listening) await new Promise(resolve => server.close(resolve));
  for (const file of [discoveryPath, stalePath]) {
    await unlink(file).catch(error => {
      if (error.code !== "ENOENT") throw error;
    });
  }
  await rmdir(directory);
}
