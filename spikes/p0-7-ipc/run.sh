#!/usr/bin/env bash
set -euo pipefail

spike=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
dev_home="$HOME/.paseo-dev"
plugin_id=p0-7-ipc-spike
title="P0-7 disposable IPC"
paseo_dev() { env -u PASEO_HOST paseo --home "$dev_home" "$@"; }

status=$(paseo_dev daemon status --json)
printf '%s\n' "$status" | node -e '
const { readFileSync } = require("node:fs");
const d = JSON.parse(readFileSync(0, "utf8"));
const c = JSON.parse(readFileSync(process.argv[1] + "/config.json", "utf8"));
if (d.home !== process.argv[1] || d.listen !== "127.0.0.1:6768" ||
    d.localDaemon !== "running" || c.pluginsEnabled !== true) {
  throw new Error("Expected the running development daemon with plugins enabled on 127.0.0.1:6768");
}
console.log(JSON.stringify({ home: d.home, listen: d.listen, version: d.daemonVersion }));
' "$dev_home"

plugins=$(paseo_dev plugin ls --json)
printf '%s\n' "$plugins" | node -e '
const plugins = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
if (!Array.isArray(plugins) || plugins.some(p => p.id === process.argv[1])) {
  throw new Error("Expected an unused disposable plugin ID on the development daemon");
}
' "$plugin_id"

(cd "$spike/../../.." && npm run typecheck)
project_dir=$(mktemp -d /tmp/p0-7-ipc-project.XXXXXXXX)
endpoint_log="$project_dir/endpoint.log"
installed=
project_id=
peer_pid=

cleanup() {
  local result=$?
  if [[ -n "$installed" ]]; then
    local configured_ids
    configured_ids=$(paseo_dev plugin ls --quiet) || result=1
    if grep -Fxq "$plugin_id" <<< "$configured_ids"; then
      paseo_dev plugin remove "$plugin_id" || result=1
    fi
  fi
  if [[ -n "$project_id" ]]; then
    paseo_dev project delete "$project_id" || result=1
  fi
  if [[ -n "$peer_pid" ]] && kill -0 "$peer_pid" 2>/dev/null; then
    kill "$peer_pid"
    wait "$peer_pid" || result=1
  fi
  if [[ -e "$endpoint_log" ]]; then unlink "$endpoint_log" || result=1; fi
  rmdir -- "$project_dir" || result=1
  exit "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

node "$spike/endpoint.mjs" "$project_dir" > "$endpoint_log" 2>&1 &
peer_pid=$!
for _ in {1..100}; do
  if grep -q '"ready":true' "$endpoint_log"; then break; fi
  if ! kill -0 "$peer_pid" 2>/dev/null; then break; fi
  sleep 0.1
done
cat "$endpoint_log"
grep -q '"ready":true' "$endpoint_log"

project=$(paseo_dev project create "$project_dir" --json)
project_id=$(printf '%s\n' "$project" | node -e '
const { projectId, path } = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
if (path !== process.argv[1] || typeof projectId !== "string" || !projectId) {
  throw new Error("Expected the registered disposable Project");
}
console.log(projectId);
' "$project_dir")
printf '%s\n' "$project"

installed=yes
paseo_dev plugin install "$spike/plugin"
plugin=$(paseo_dev plugin ls "$plugin_id" --json)
printf '%s\n' "$plugin" | node -e '
const p = JSON.parse(require("node:fs").readFileSync(0, "utf8"));
const entry = Array.isArray(p) ? p[0] : p;
if (entry.id !== process.argv[1] || entry.status !== "running") {
  throw new Error("Expected the development spike plugin to be running");
}
console.log(JSON.stringify({ id: entry.id, status: entry.status }));
' "$plugin_id"

paseo_dev workspace create --isolation local --path "$project_dir" --project "$project_id" --title "$title"
logs=$(paseo_dev plugin logs "$plugin_id")
printf '%s\n' "$logs" | node -e '
const lines = require("node:fs").readFileSync(0, "utf8").split("\n");
const prefix = "P0-7 IPC ";
const log = lines.find(line => line.includes(prefix));
if (!log) throw new Error("No IPC evidence in plugin logs");
const outcome = JSON.parse(log.slice(log.indexOf(prefix) + prefix.length));
console.log(JSON.stringify(outcome));
if (outcome.endpointPid !== Number(process.argv[1]) ||
    outcome.pluginPid === outcome.endpointPid || outcome.frameMatches !== true ||
    outcome.discoveryMode !== "0600" || outcome.hmacMatchesRfc4231 !== true ||
    outcome.randomByteCount !== 16 || outcome.missingDiscovery !== "ENOENT" ||
    outcome.missingSocket !== "ENOENT") {
  throw new Error("IPC evidence did not match the fixture");
}
' "$peer_pid"
