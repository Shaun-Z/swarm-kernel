import type { Socket } from "node:net";
import { tmpdir } from "node:os";
import { basename, isAbsolute, join } from "node:path";

export const probeTitle = "P0-7 disposable IPC";
export const projectPath = /^\/tmp\/p0-7-ipc-project\.[a-zA-Z0-9]{8}$/;
export const ping = "p0-7 ping";
const maxPayloadBytes = 256;

export function runtimeDirectory(project: string) {
  if (!projectPath.test(project)) throw new Error("Expected a disposable P0-7 Project path");
  const xdg = process.env.XDG_RUNTIME_DIR;
  return join(xdg && isAbsolute(xdg) ? xdg : tmpdir(), basename(project));
}

export function encodeFrame(text: string) {
  const body = Buffer.from(text);
  if (body.length > maxPayloadBytes) throw new Error("Fixture frame too large");
  const header = Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header, body]);
}

export async function readFrame(socket: Socket) {
  const buffer = Buffer.alloc(maxPayloadBytes + 4);
  let size = 0;
  for await (const chunk of socket.iterator({ destroyOnReturn: false })) {
    if (size + chunk.length > buffer.length) throw new Error("Fixture frame too large");
    chunk.copy(buffer, size);
    size += chunk.length;
    if (size < 4) continue;
    const length = buffer.readUInt32BE();
    if (length > maxPayloadBytes || size > length + 4) throw new Error("Invalid fixture frame length");
    if (size === length + 4) return buffer.subarray(4, size).toString("utf8");
  }
  throw new Error("Socket closed before the fixture frame completed");
}
