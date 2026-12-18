# DISPOSABLE — P0-7 local IPC spike

A separate Paseo server plugin exchanges one synthetic frame with a standalone Node process. The spike uses a fresh temporary Project and Workspace on the development daemon. It requires no agent session or model turn.

## Reproduce

Run from the repository root with Node supporting native TypeScript loading (Node 26 was used) and an already running development daemon with plugins enabled.

```bash
bash spikes/p0-7-ipc/run.sh
```

When this spike lived in the plugin repository, the runner first ran the plugin's type check, which also covered this spike's TypeScript. In this repository nothing type-checks it before the daemon's own bundler compiles it at install.

The runner checks the daemon home and address before installing the disposable plugin. It starts the endpoint directly from the shell, registers a temporary Project under `/tmp`, and creates a local Workspace to execute the plugin's `workspace.create.before` hook. The hook only runs for the matching title and temporary Project path under the development home. The runner reads the plugin logs, removes its installation and Project, and stops the endpoint.

The endpoint publishes its socket basename and PID in a `0600` file inside a `0700` fixture directory. Both processes use the daemon user's absolute `XDG_RUNTIME_DIR` when set and the Node `os.tmpdir()` path otherwise. Each peer sends a four-byte big-endian payload length followed by UTF-8 fixture text. The endpoint closes after sending its response. The HMAC check uses the public RFC 4231 test vector. The optional child-process probe runs a fixed Node command and does not start the endpoint.

## Paseo runtime and bundler evidence

- The SDK's `node_modules/@getpaseo/plugin/dist/server/lifecycle.d.ts:209` exposes the workspace creation hook. The docs describe backend contribution execution in a trusted subprocess with access to the daemon machine, and describe the workspace hook's request and wait behavior. [Plugin reference](https://paseo.sh/docs/plugins/reference), [Lifecycle hooks](https://paseo.sh/docs/plugins/hooks#workspacecreatebefore).
- In the installed Paseo 0.19.3 server package under `@getpaseo/server/dist/server/server/plugins/`, `compiler-build.js:246–263` rejects Node specifiers for clients and shared code. Its server build targets Node and emits CommonJS at lines 301–340. `bundle-evaluator.js:9–35` uses Node's `createRequire` for imports outside the explicitly mapped SDK/host modules. `runtime.js:99–123` starts the server worker with Node's `fork`.
- **Verified — layout restriction.** A first install attempt with the frame helper at the plugin root failed with `Plugin modules belong in client/, server/, or shared/`. The runner's final layout puts the helper under the disposable plugin's own `server/` directory. The boundary is enforced in `compiler-build.js:71–94,151–175`.

## Results

**Verified — development daemon, Linux arm64, Paseo 0.19.3, Node v26.14.0.** `bash kernel/spikes/p0-7-ipc/run.sh` exited 0 after typechecking, installing the disposable plugin and creating its Workspace. Selected command output and the probe record from `paseo plugin logs` follow.

```json
{"home":"/home/xiangyu/.paseo-dev","listen":"127.0.0.1:6768","version":"0.19.3"}
{"id":"p0-7-ipc-spike","status":"running"}
{"platform":"linux","arch":"arm64","node":"v26.14.0","pluginPid":173913,"endpointPid":173841,"runtimeDirectory":"/run/user/1000/p0-7-ipc-project.VlG4tXC0","discoveryMode":"0600","reply":"p0-7 pong 173841","frameMatches":true,"hmacMatchesRfc4231":true,"randomByteCount":16,"missingDiscovery":"ENOENT","missingSocket":"ENOENT","spawn":{"code":0,"stdout":"p0-7 spawned"}}
```

The two PIDs show that the plugin exchanged the length-prefixed request/reply with a separately started process. The probe verified the discovery file mode and owner before reading it. The daemon and the standalone process both used the XDG location under `/run/user/1000`. The stale discovery file pointed at an absent socket, and both missing cases surfaced `ENOENT`. The HMAC matched the reference digest, and `randomBytes` returned 16 bytes. The fixed subprocess exited 0 with its expected stdout.

**Verified — cleanup.** Subsequent development-daemon listings omitted the disposable plugin and Project. Both temporary directories were absent and the endpoint PID had exited. The Project deletion reported one removed Workspace.

```json
{"pluginRemoved":true,"projectRemoved":true,"projectDirectoryRemoved":true,"runtimeDirectoryRemoved":true,"endpointStopped":true}
```

**Unknown.** Behavior on macOS, Windows named pipes, other Paseo/Node versions, and a worker started without `XDG_RUNTIME_DIR`. The test covers primitive availability and a one-frame local exchange. Kernel authentication, production discovery, supervision and restart recovery are outside this spike.
