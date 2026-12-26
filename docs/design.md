# Elytra design

Elytra is an MCP server that gives an LLM a shell inside a gVisor sandbox whose tools come from Nix. A background daemon creates and manages the sandboxes, and serves MCP over HTTP to clients that present a valid token.

Status: every step of the [implementation plan](#implementation-plan) is done, apart from OAuth, which no client needs yet. Behaviour marked *verified* was checked with a throwaway prototype; [Verification status](#verification-status) lists what was and wasn't.

## Goals

- Run LLM-issued commands without giving them access to the host's files, processes or network.
- Provide tools from a pinned nixpkgs, with no Docker, containerd or image registry.
- Behave the way an LLM expects a shell to behave: files, working directory and exported variables persist between calls.
- Serve MCP over HTTP, with every request authenticated.
- Keep shells available after a client disconnects, for four hours by default.
- Run without root.
- Refuse to start when a configured protection can't be enforced.

## Non-goals for v1

- Running Nix inside a sandbox. Commands can [ask the daemon](#adding-packages-to-a-running-shell) for more packages instead.
- Interactive terminals (PTYs), GUIs or GPU access.
- Sandboxes that survive a daemon restart.
- Terminating TLS or listening on a non-loopback address. Remote access goes through a reverse proxy or tunnel.
- OAuth. [Authentication](#authentication) explains how it could be added.
- Isolating mutually hostile clients from each other beyond tokens, limits and separate sandboxes.
- Platforms other than Linux.

## Threat model

Code in the sandbox is untrusted. It may be malicious, whether because the LLM was prompt-injected or because it ran a hostile dependency. Tool arguments are untrusted for the same reason.

The HTTP port is reachable by every local user and process, and by web pages open in a local browser. All of them are untrusted until they present a valid token.

The host kernel, Nix daemon, `runsc`, the pinned nixpkgs, the operator's configuration and processes running as the daemon's user are trusted.

| Threat | Mitigation |
|---|---|
| Reading or changing host files | Only the environment's store paths are visible, read-only. No host directory is mounted unless the operator configures it |
| Kernel exploitation | Syscalls are handled by gVisor, which itself runs in an unprivileged user namespace |
| Reaching local services or the internet | No network by default; optional allowlist proxy |
| Exhausting memory, CPU, processes or disk | Cgroup limits, a size-capped overlay, and caps on output, time and sandbox count |
| Running code on the host through Nix | Package names only, resolved against a pinned nixpkgs; Nix expressions are never accepted |
| Asking for packages from inside a sandbox | The same names, checks and operator policy as `create_shell`, through a socket that is open only while a call runs |
| Another local user or process calling the server | A bearer token on every request, checked before the body is read |
| A web page calling the server, including by DNS rebinding | The token, plus `Host` and `Origin` validation and no CORS headers |
| Another client using someone's shell | Shells belong to the client that created them, and shell IDs can't be guessed |
| A stolen token | Per-client tokens that can be revoked; only hashes are stored; tokens are never logged |
| Flooding the server | Limits on connections, header time, body size, and sandboxes per client |
| Sandboxed code attacking its own shell state | Accepted: it can only affect that sandbox. The host never interprets this state |

Residual risks:

- A gVisor escape gives the attacker the daemon user's privileges. Operators should run the daemon as a dedicated user.
- With the proxy enabled, data can be sent to any allowlisted host, and with `*` to any host on the internet. The proxy checks the name in `CONNECT`, not the one inside the TLS connection, so a service that hosts other names at the same addresses, as content delivery networks do, can be reached through an allowlisted name.
- Package downloads use host disk space and bandwidth.
- A token gives full use of the tools. MCP clients often keep tokens in plain-text configuration, and anything that can read that file can use the server as that client.
- Loopback traffic isn't encrypted. If the daemon isn't running, another local user could listen on its port and collect tokens from clients that connect. On shared machines, use systemd socket activation so the port is always held.
- Conversations that use the same token aren't isolated from each other, apart from their shell IDs being secret.
- Code in a sandbox can change that sandbox's saved state. This only affects that sandbox, and the host never interprets the state.
- Memory and task limits include gVisor's own use, so the task limit only approximates the number of processes in a sandbox.

## Architecture

```
MCP client
   │ HTTP on loopback, bearer token
elytra daemon
   ├── HTTP front end       Host and Origin checks, authentication, limits
   ├── MCP handler          stateless, one per request
   ├── sandbox manager      registry, ownership, limits, expiry
   ├── environment builder  package names → store closure (runs Nix)
   ├── runtime              OCI bundle, launch, exec, kill, delete
   └── egress proxy         optional, one listener per sandbox
         │
         ▼
   elytra __launch          joins cgroup, builds store view, starts runsc,
         │                  then mounts more store paths on request
         │
   gVisor sandbox           one per shell
```

Elytra ships as one binary:

| Command | Purpose |
|---|---|
| `elytra daemon` | Run the server |
| `elytra token create\|list\|revoke` | Manage client tokens |
| `elytra doctor` | Check prerequisites and report what would stop the daemon from starting |
| `elytra __launch` | Internal helper, not for direct use |

`__launch` is a separate process because `unshare(CLONE_NEWUSER)` only works in a single-threaded process, and the daemon uses a multi-threaded async runtime. It stays for as long as its sandbox, in the sandbox's cgroup, so that store paths can be added.

### HTTP transport

The daemon serves MCP's Streamable HTTP transport at one endpoint, `http://127.0.0.1:<port>/mcp`, using `rmcp` behind an `axum` router. Elytra accepts connections itself, with `hyper`, so that it can limit them.

MCP revision `2026-07-28` removed protocol sessions and the `initialize` handshake. Servers that keep state are expected to return a handle that clients pass back as a tool argument. `shell_id` is that handle, so the design fits the current revision directly. Older revisions are served too, without sessions (`legacy_session_mode = false`), so both follow the same path.

Each request passes these checks in order. A failure stops processing:

| Check | Failure |
|---|---|
| Connection count and header read timeout | Connection waits, or is closed |
| Bearer token is valid | 401 with `WWW-Authenticate: Bearer`, and the connection is closed |
| `Host` is on the allowlist, which is loopback names by default | 403 |
| `Origin`, if present, is on the allowlist, which is empty by default | 403 |
| Body is within the size limit | 413 |

Authentication is an `axum` layer in front of the MCP service, so unauthenticated requests never reach the SDK and their bodies aren't read. This applies to every path, not just `/mcp`. `rmcp` implements the other header and body checks, but **it doesn't validate `Origin` unless told to**. The MCP specification requires that check, so Elytra calls `enforce_origin_validation()`. `rmcp` also lets an allowed origin without a port match any port, so Elytra adds the port that the scheme implies. The configuration refuses hosts and origins that aren't plain names, addresses and ports, rather than ignoring them.

The limits are 256 connections, 10 seconds to send a request's headers, which also ends idle connections, and 20 seconds to send its body.

No CORS headers are sent, so browser-based clients on other origins don't work.

Long commands use a server-sent event stream with keep-alives, so idle HTTP connections aren't dropped. For revision `2026-07-28`, `rmcp` starts the stream only with the first message, which for a command is its result. So if a request is still running 35 seconds after it arrived, Elytra starts the stream itself and sends a comment every 15 seconds. The delay leaves time for the body and for errors that need an HTTP status of their own. Streams can't be resumed: if one breaks, the command is cancelled, and a client that retries runs it again.

The daemon refuses to bind to a non-loopback address. For remote access, put a TLS reverse proxy in front and add its public name to `allowed_hosts`, or use an SSH tunnel.

### Authentication

Every request needs `Authorization: Bearer <token>`. There is no unauthenticated mode.

- **One token per client.** `elytra token create <client>` generates 256 random bits and prints the token once. The `elytra_` prefix helps secret scanners recognise it.
- **Only hashes are stored.** The token file holds each client's name, creation time and SHA-256 hash, with mode `0600`. A fast hash is fine because the tokens are random, not passwords. Hashes are compared in constant time. The daemon refuses a file that other users can change, since that would let them add a token.
- **Revocation takes effect without a restart.** The daemon checks whether the file has changed on every request and every second. Revoking a client also cancels its commands and destroys its shells. A client is its name together with its token, so a new token for the same name doesn't get the old shells, and a request that was authenticated just before the revocation can't create a shell after it.
- **Errors lock everyone out.** If the file can't be read or parsed, every request is rejected until it can. Shells are kept, because nothing says that their clients were revoked.
- **Changes are atomic.** The `token` commands lock the file's directory, write a new file and rename it into place.
- **Tokens stay out of sight.** They are accepted only in the `Authorization` header, removed from the request before it reaches the MCP handler, and never logged. Sandboxes can't see them.

If no tokens exist, the daemon starts, logs how to create one, and rejects every request.

The MCP specification makes authorization optional and says HTTP servers *should* follow its OAuth 2.1 profile. Pre-shared tokens are a deliberate departure: OAuth needs an authorization server, which is a lot to ask of a single-user local service. The cost is that clients which only support OAuth can't connect, and some clients may try OAuth discovery after a 401 before reporting an error.

Authentication sits behind a trait that turns a request into a client identity. OAuth could be added there by validating tokens from an external authorization server, including the audience check the specification requires, without changing the rest of the daemon.

### Ownership

A shell belongs to the **client** whose token created it. Using a shell requires both that client's token and the `shell_id`. Another client's shell gives the same "not found" error as an ID that doesn't exist.

**Shells outlive connections.** A client can disconnect, reconnect with the same token and carry on with the same `shell_id`. Files, saved state and background processes are kept.

HTTP gives no reliable sign that a client has gone away, so the retention period is an idle timeout: a shell is kept for **four hours after its last call ends**, whether or not the client is still connected. Any call to the shell restarts the period.

The cost is that abandoned shells hold memory and disk for up to four hours. They also count toward the client's limit. Elytra never evicts a shell early to make room, because the client may still return to it.

The server also can't tell apart two conversations that use the same token. This is why there is no tool to list shells: it would let one conversation find and use another's.

## MCP tools

Successful results include structured content and an equivalent text block.

The server's instructions tell the LLM to request the packages it needs in `create_shell`, that `elytra-install` adds more to a running shell, and whether package managers such as `pip` can reach the network. They follow `packages.policy` and `network.mode`.

### `create_shell`

| Input | Type | Notes |
|---|---|---|
| `packages` | string array, optional | nixpkgs attribute names, such as `jq` or `python3Packages.requests`, added to the base set |
| `mounts` | string array, optional | Names of mounts defined by the operator. Host paths are never accepted |

Returns `shell_id`, `workdir`, `packages`, `network`, `limits`, `idle_timeout`, `max_lifetime` and `mounts`, with each mount's name, path in the sandbox and access. Reporting these lets the LLM plan around them. The `mounts` input appears only if the operator defined mounts, and lists them, so that the LLM knows what it can ask for.

The first use of a package set may take a while because packages are downloaded. The server sends progress notifications when the client asks for them, every 5 seconds. `shell` does the same for long commands, which lets clients that reset their timeout on progress wait for them.

### `shell`

| Input | Type | Notes |
|---|---|---|
| `shell_id` | string | From `create_shell` |
| `command` | string | Run by bash; at most 64 KiB |
| `timeout_seconds` | integer, optional | Default 120; capped by configuration |
| `stdin` | string, optional | Empty by default |

Returns:

| Output | Notes |
|---|---|
| `exit_code` | Null if the command timed out or was cancelled |
| `stdout`, `stderr` | Decoded as UTF-8, with invalid bytes replaced |
| `stdout_truncated`, `stderr_truncated` | Number of bytes omitted |
| `timed_out` | Boolean |
| `duration_ms` | Wall-clock time |
| `cwd` | Working directory after the call |

A nonzero exit code is a normal result, not a tool error. Tool errors mean Elytra couldn't run the command.

### `destroy_shell`

Takes a `shell_id` and deletes the sandbox and its files. Destroying a shell twice succeeds, and so does destroying an unknown ID or another client's shell, which has no effect. The description asks the LLM to call it when it's finished, because nothing else frees the shell promptly.

### Errors

Each tool error has a stable code and a message the LLM can act on: `shell_not_found`, `unknown_package`, `package_unavailable` (refused by the operator or by nixpkgs), `package_not_cached`, `environment_failed`, `limit_reached`, `unknown_mount`, `invalid_argument`, `sandbox_died`, `internal`. The result's text is the code, a colon and the message. It has no structured content, because that would have to match the tool's output schema. Calling a tool that doesn't exist is a protocol error. An unknown argument is an `invalid_argument` error, so that a guessed argument such as `cwd` isn't silently ignored. The exception is `conversation_id`, which llama.cpp's `llama-server` adds to every call: it is dropped. `limit_reached` says when the client's next shell is due to expire. Host paths and raw `runsc` logs go to the daemon's log, not into tool results. Authentication failures are HTTP errors, not tool errors.

## Shell behaviour

### State between calls

Every call runs as a separate `runsc exec` of a bash process that does this:

1. Restore the working directory and the exported variables from `/run/elytra`. Variables that an earlier call unset stay unset.
2. Evaluate the command.
3. On exit, write the state to temporary files named after the call.

A second, very short `runsc exec` then moves those files into place and reports the working directory. The daemon skips that for a killed command and deletes the files instead. This matters because bash also runs its exit trap on `SIGTERM`, so a killed command does save its state.

The scripts are in `src/runtime/scripts/`. They handle these cases:

- **Unusual commands.** Saving works after `set -e`, `set -x`, a changed `PATH`, functions named `cd` or `export`, and a trap of the command's own. It uses only builtins, since a program can't start if the exported variables are too large. State isn't saved if the command replaces the shell with `exec`, or if it both sets its own exit trap and calls `exit`.
- **A deleted working directory.** The next command starts in `/workspace` and gets a note on standard error. Without the note, something like `rm -r *` could hit the wrong directory.
- **State that can't be saved**, such as on a full disk. The call gets a note on standard error, and the previous state stays.

`ELYTRA_CALL` identifies the processes of a call (see [Timeouts](#timeouts-and-cancellation)) and isn't saved, or the next call would inherit an old marker.

The command is passed to `runsc` in a file that only the daemon's user can read. As an argument, any local user could see it in the process list, along with any secrets in it.

| Persists | Doesn't persist |
|---|---|
| Files | Unexported variables |
| Working directory | Functions and aliases |
| Exported variables | Shell options such as `set -e` |
| Background processes | Changes made by a command that was killed |

The tool description tells the LLM about both columns.

The alternative is one long-lived bash process fed through a pipe. It would keep functions and aliases, but needs sentinels in the output to detect completion, breaks when a command reads stdin or calls `exit`, and makes it hard to kill one command without losing the shell. Separate calls give reliable exit codes and clean stdout and stderr.

### Concurrency

Calls to one shell run one at a time, in order, because they share state. The timeout starts when the command starts. Different shells run independently.

### Output

- **Use pipes, never regular files, for stdout and stderr.** When the prototype pointed `runsc exec` at a regular file that the host was also writing to, output was overwritten.
- Read both streams at the same time and keep reading after the cap is reached, so the command doesn't block.
- Keep the first and last 32 KiB of each stream, with a note in between that says how much was dropped.
- `runsc exec` exits with 128 when it can't run the command, such as when the sandbox is dead. A command can exit with 128 too, so the code alone doesn't tell them apart. `--internal-pid-file` does: `runsc` writes it only if the command started.
- **Don't wait for end-of-file.** A background child keeps the pipe open after the command finishes. When the `runsc exec` client exits, drain for 200 ms and then close.

Background processes should redirect their output to a file, such as `server > log 2>&1 &`. The tool description says so.

### Timeouts and cancellation

Killing the `runsc exec` client does **not** stop the command inside the sandbox. A timeout, a closed response stream and a revoked token all use this sequence:

1. Send `SIGTERM` to the command's process group inside the sandbox. `--internal-pid-file` gives its ID.
2. After two seconds, or once the group is gone, send `SIGKILL` to the group.
3. Kill any process whose environment contains this call's `ELYTRA_CALL` marker. This catches children that moved to a new session, which survive step 2. Repeat until there are none, because they may be starting new ones.
4. If the client still hasn't exited, or the sandbox doesn't respond, destroy the sandbox.

Over HTTP, closing the response stream is how a client cancels, and the specification requires servers to treat it that way. Elytra does the same for older revisions, where a `notifications/cancelled` message can't be matched to its request without a session. A client that loses its connection therefore loses the running command, but keeps the shell.

Steps 1 to 3 are a script that runs in the sandbox, where hostile code could interfere with it. The daemon therefore limits its time and output, like those of every script it runs there, and destroys the sandbox if one fails.

Hostile code can clear its environment to avoid step 3. It then keeps running, but still within the sandbox's limits, until the shell is destroyed.

## Sandbox runtime

### Files on disk

Sandboxes live in the state directory, by default `elytra-<uid>` in `$TMPDIR`. It is created with mode `0700`. The daemon refuses to start if the directory belongs to someone else or if other users can access it:

```
<state-dir>/
├── daemon.lock
├── runsc/                  runsc --root
├── envs/<env-hash>/
│   ├── root                GC root: symlink to the environment
│   └── paths               closure, one store path per line; its modification time is the last use
└── sandboxes/<shell-id>/
    ├── bundle/             config.json and rootfs/
    ├── runsc.log           errors from starting the sandbox
    ├── overlay/            backing storage for sandbox writes
    ├── store/              the store view, empty outside the launcher's namespace
    ├── stage/              where the launcher prepares mounts
    ├── call-<id>/          the running command and its process ID
    └── sock/               egress proxy socket, if enabled
```

Shell IDs are 14 random lowercase letters and digits, about 72 bits of entropy. Internal container names are derived from them, never from client input.

### Store view

The sandbox sees only its environment's closure. Adding one OCI mount per store path is the obvious approach, but **`runsc` fails to start at about 256 mounts** (`unable to remap stdios, FD 256 is already in use`). Raising the file descriptor limit doesn't help. Toolsets with compilers or language runtimes can exceed that.

Instead, `__launch` puts the whole closure behind one mount:

1. Join the sandbox's cgroup.
2. Create a private user and mount namespace, in which the daemon's user is root. `runsc` fails to start if the user keeps its own ID there.
3. Mount a `tmpfs` on `store/` and make it a shared mount, and another on `stage/`.
4. Read the closure from the daemon. For each path, bind-mount it on `stage/`, remount it read-only, `nosuid` and `nodev`, create an empty directory or file for it in `store/`, and move the mount there. A store path that is a symlink is copied instead.
5. Run `runsc run --detach` with standard input, output and error pointing at `/dev/null`, and a bundle that mounts `store/` at `/nix/store`, read-only and recursive. The sandbox's first process inherits those descriptors, so if one led to a log file, code in the sandbox could fill the host's disk through it. Errors from `runsc` go to `runsc.log` instead.
6. Tell the daemon whether that worked, then wait for more store paths to mount, until the daemon closes its standard input.

`runsc run` returns before the sandbox's first process has set up its signal handling. The daemon therefore waits for that process to create `/run/elytra/ready` before it uses the sandbox.

The prototype started a sandbox with 1,011 store paths this way in about 110 ms. The bind mounts exist only in the private namespace, so they disappear with the sandbox. `runsc exec` and `runsc delete` work from outside that namespace.

runsc's gofer and sandbox processes run in namespaces of their own, with copies of the launcher's mounts. Because `store/` is shared, a path mounted there later reaches those copies too, and gVisor sees it at once. Remounting a bind mount read-only doesn't reach the copies, though, which is why each mount is made read-only on `stage/`, which isn't shared, and only then moved into place. A move carries the flags with it. Without that, the copies would be writable wherever the host's `/nix/store` is.

### OCI bundle

Elytra generates `config.json` from Rust types instead of editing the output of `runsc spec`. Values that matter:

| Setting | Value | Reason |
|---|---|---|
| `root.readonly` | `false` | `runsc spec` defaults to `true`, which blocks writes even with an overlay |
| `process.terminal` | `false` | No PTY support |
| `process.capabilities` | Empty | Nothing needs them |
| `process.noNewPrivileges` | `true` | Defence in depth |
| `process.args` | A small init loop that ignores signals | PID 1 must reap orphans. `sleep infinity` leaves zombies. gVisor doesn't shield PID 1 from signals sent inside the sandbox, so `pkill bash` would otherwise end it. `SIGKILL` still does |
| `process.env` | Fixed list | The daemon's environment must never leak in |
| `linux.namespaces` | Includes a new network namespace | Prevents accidental use of the host's network |

The root filesystem holds only `/bin/sh` and `/usr/bin/env` symlinks, minimal `/etc` files, and empty directories. The exception is a placeholder file in `/tmp`: **gVisor mounts an in-memory filesystem on an empty `/tmp`**, and writes there would escape the disk limit.

Every `runsc` invocation uses:

```
--root=<state-dir>/runsc --rootless --ignore-cgroups --network=none --platform=systrap
```

`--ignore-cgroups` is there because Elytra [manages cgroups itself](#resource-limits). `runsc run` also gets:

```
--overlay2=root:dir=<sandbox>/overlay,size=<disk limit> --log=<sandbox>/runsc.log
```

`--overlay2` has no way to escape `,` or `:`, so the state directory's path can't contain them.

Systrap needs no special hardware access. KVM is a configuration option, `sandbox.platform = "kvm"`, which needs read and write access to `/dev/kvm`. The daemon refuses to start without it, and the NixOS module adds the service to the `kvm` group.

#### Systrap and KVM compared

`tests/platforms.rs` has a benchmark, run with `cargo test --release --test platforms -- --ignored --nocapture`. It times the median of five runs of each workload, in one sandbox per platform, from the daemon's side. On a development machine where Elytra itself ran in a virtual machine, so that KVM was nested:

| Workload | systrap | KVM | KVM / systrap |
|---|---|---|---|
| Starting a sandbox | 47 ms | 193–218 ms | about 4 |
| A command that does nothing | 16–18 ms | 29–44 ms | about 2 |
| CPU: a loop in bash | 650–750 ms | 719–758 ms | about 1 |
| System calls: 200,000 one-byte reads and writes | 765–800 ms | 395–442 ms | about 0.5 |
| Processes: 300 programs started | 3.0 s | 8.5–11.9 s | about 3–4 |
| Files: write and read 16 MiB, four times | 146–149 ms | 1.7 s | about 11 |

KVM handles system calls in about half the time, but everything that changes address spaces or touches new memory, such as starting programs and filling the page cache, is several times slower. Nested virtualisation makes those costs much higher than on bare metal, so these numbers overstate KVM's disadvantage there. Systrap stays the default: it needs no device access, and shells mostly start programs. Operators with system-call-heavy workloads on bare metal should run the benchmark on their own hardware.

### Files in and out

`/workspace` is the initial working directory and is part of the overlay. Its contents count toward the disk limit and are deleted with the shell. By default, no host directory is visible.

Operators can define named mounts in the configuration, each read-only unless marked writable. A client can request a mount by name but can't choose a path, and never sees the host's path. Each one is a bind mount in the OCI bundle, with `nosuid` and `nodev`. Writable mounts bypass the overlay's disk limit, and files written there belong to the daemon's user on the host.

Targets can't be `/` or in `/bin`, `/dev`, `/etc`, `/nix`, `/proc`, `/run`, `/sys` or `/usr`, which the sandbox and the shell need, and can't be inside each other. The daemon refuses to start if a source isn't a directory it can use. gVisor resolves symbolic links in a mount inside the sandbox, so a link can't lead to a host file outside it, and with no `--host-uds` the sandbox can't connect to a Unix socket in it. An integration test checks both.

`--overlay2=all:…` must not be used: it applies to these mounts too, and silently discards writes meant for the host.

### Resource limits

| Resource | Default | Enforced by |
|---|---|---|
| Memory | 2 GiB, no swap | `memory.max`, `memory.swap.max` |
| CPU | 2 cores | `cpu.max` |
| Tasks | 1,024 | `pids.max` |
| Disk | 4 GiB | Overlay `size=` |
| Command time | 2 minutes, 10 maximum | Daemon |
| Output | 64 KiB per stream | Daemon |
| Sandboxes | 16 in total, 8 per client | Daemon |
| Idle time | 4 hours | Daemon |
| Shell lifetime | 24 hours | Daemon |

The disk limit covers everything except `/dev`, which is always in memory. gVisor ignores a size set for it, so only the memory limit stops a sandbox from filling `/dev/shm`.

The memory and disk limits are ceilings, not reservations. With every sandbox at its limit, the defaults allow 32 GiB of memory and 64 GiB of disk, so operators should size `max_sandboxes` for the host.

**Limits in `config.json` are ignored in rootless mode, without an error.** Elytra therefore manages cgroups v2 itself:

1. The daemon runs in a delegated cgroup subtree, normally a systemd service with `Delegate=yes`.
2. At startup it moves itself into a child cgroup, because a cgroup with processes of its own can't pass controllers to its children.
3. Each sandbox gets its own child cgroup. `__launch` joins it before starting `runsc`, so every gVisor process inherits it.
4. Teardown writes to `cgroup.kill`, which stops everything in the sandbox even if `runsc` is unresponsive.

Two consequences affect how these limits behave:

- **Exceeding the memory or task limit kills the whole sandbox**, not just the offending command. The host and other sandboxes are protected, but the shell and its files are lost. The daemon returns `sandbox_died` and reads `memory.events` and `pids.events` to say which limit was hit.
- **Both limits include gVisor's own usage.** An idle sandbox used about 50 host tasks in the prototype, so `pids.max` only approximates the number of processes inside. Very low values would stop sandboxes from starting.

The service needs `OOMPolicy=continue`. With systemd's `stop` policy, one sandbox running out of memory would stop the whole daemon.

The daemon refuses to start if it can't use cgroups, before it changes anything, and names what is missing; `elytra doctor` runs the same checks. Setting `limits.enforcement = "none"` overrides this for development, and is logged as a warning and reported by `create_shell`.

The NixOS module runs the daemon as its own user, with `Delegate=yes`, `OOMPolicy=continue` and a socket unit that holds the port. Elytra checks that a socket it is passed listens on a loopback address, and marks it close-on-exec so that nothing it starts can accept connections. The unit leaves `/proc` and the cgroup file system as they are, because a user namespace can't mount `/proc` where parts of it are hidden, and Elytra writes to its cgroup.

### Lifecycle

```
creating ──► ready ◄──► running
    │          │           │
    └──────────┴───────────┴──► destroying ──► gone
```

A shell is destroyed on request, when it has been idle too long, when it reaches its maximum lifetime, when its client's token is revoked, when its sandbox dies, or when the daemon shuts down. Idle time counts from the end of the last call, so background processes don't keep a shell alive. A waiting or running call does, but not beyond the maximum lifetime.

When a shell is being destroyed, its waiting and running calls fail at once, and it can't be found any more. It counts toward the limits until its sandbox is really gone. If teardown fails, the daemon keeps trying. Teardown is idempotent: stop the proxy listener and the launcher, kill the cgroup, run `runsc delete --force`, then remove the sandbox directory and cgroup.

Sandboxes outlive a crashed daemon, so startup cleans up before accepting connections:

1. Take `daemon.lock`, which the kernel releases when a daemon dies.
2. Kill every process with the argument `--root=<state-dir>/runsc`, which all of Elytra's `runsc` processes have. This comes first because a sandbox that was just starting may not be in `runsc`'s records yet, and could still appear there later.
3. Tear down every sandbox found in the state directory or in `runsc`'s records. Names that aren't shell IDs are left alone, in case the operator chose a directory with other things in it.

Elytra doesn't try to adopt leftover sandboxes.

Deleting sandbox directories must not follow symlinks.

## Nix environments

### Package selection

Package names are checked against a strict pattern and length limit, then passed as JSON data to a fixed expression that ships with Elytra:

```nix
{ nixpkgs, system, names }:
let
  pkgs = import nixpkgs { inherit system; config = { }; overlays = [ ]; };
  inherit (pkgs) lib;
  find = name: lib.attrByPath (lib.splitString "." name) null pkgs;
  selected = map find (builtins.fromJSON names);
in
pkgs.buildEnv { name = "elytra-env"; paths = selected; }
```

This is a simplified version of `nix/environment.nix`, which also:

- Reports, for each name, whether it is unknown, isn't a package, or is refused by nixpkgs, for example for an unfree license.
- Returns each package's output paths, which the build steps need.
- Adds the interpreter and the modules that a Python package imports, and copies the interpreter instead of linking it, because Python looks for modules next to its real executable. Without this, `python3Packages.requests` would install but not import.

Setting `config` and `overlays` explicitly stops the user's own nixpkgs configuration from changing the result. The expression is evaluated with `restrict-eval`, so it can't read environment variables or files outside nixpkgs, and with import-from-derivation disabled, so evaluation can't start a build.

`nixpkgs` is the source pinned in Elytra's `flake.lock`, and its store path is compiled into the binary. So is the path of the Nix commands, whose output Elytra has to interpret. The same names and Elytra version always give the same environment.

The base set is `bash`, `coreutils`, `findutils`, `gnugrep`, `gnused`, `gawk`, `procps`, `gnutar`, `gzip` and `cacert`. The wrapper and kill sequence rely on `bash` and `coreutils`, so operators can add to the set but not remove from it.

### Build steps

1. Sort and deduplicate the names. Hash them with the nixpkgs path and base set. If that environment exists, reuse it.
2. Realise the packages by **output path**, so they may be downloaded but not built: Nix can substitute an output path but doesn't know how to build one. This stops a request from starting a long compile. A package missing from the cache returns `package_not_cached`, which names the package so the LLM can choose another. Allowing builds could be added later as an operator setting.
3. Build the environment, which only creates symlinks and must run locally. Its other inputs are fixed tools from the pinned nixpkgs, so a request can't add anything to build. Packages that contain the same file, such as `gcc` and `clang`, can't be combined, and the error names the file.
4. Register `envs/<hash>/root` as a GC root. Without it, a garbage collection could delete tools from a running sandbox.
5. Save the closure from `nix-store --query --requisites` and create the mount points.

Simultaneous requests for the same environment share one build. Builds have a timeout and a concurrency limit. Environments that no shell has used for `keep_unused` are dropped, which lets the next garbage collection delete their packages. What an interrupted build left is dropped too.

Operators can restrict requests to an allowlist of packages, or disable them.

### Adding packages to a running shell

Commands in a shell can run `elytra-install NAME...`, a script in the sandbox's root file system, to ask the daemon for more packages:

1. Every call's `runsc exec` gets one end of a Unix socket pair as descriptor 99, with `--pass-fd`. The command and what it starts inherit it. The daemon closes its end when the call ends, so a background process that tries later gets an error.
2. The script sends `install` and the names, on one line. Concurrent runs in a call take turns, with a lock directory named after the call, because the answers come back on the same socket.
3. The daemon checks the names like those of `create_shell`, and prepares an environment with the shell's packages and the new ones. The operator's policy, the limit on the number of packages and the binary cache apply as usual.
4. The launcher mounts the new environment's closure, apart from the paths the sandbox has. They appear at once, read-only, as [described above](#store-view).
5. The daemon makes the new environment the shell's. Later calls start from it, and the earlier ones stay in use until the shell ends, because their paths are still mounted and may be in use.
6. The script points `/nix/var/nix/profiles/default`, whose `bin` comes first in `PATH`, to the new environment. Every process in the sandbox then finds the new programs, including those that were already running. The environment's own `bin` stays in `PATH` after the profile, so that Elytra's scripts work if the profile is deleted.

The answer is two lines: `ok` and the environment's store path, or `error`, and then a message. A request may take minutes, because of downloads, within the call's timeout. If the call ends first, the download carries on, so trying again later is quick.

Code in a sandbox can send any request through the socket, and can do so instead of `elytra-install`, but it can't ask for anything that `create_shell` doesn't offer. Requests are limited to 16 KiB, are answered one at a time and only during a call, and each line gets exactly one answer.

Installing packages with Nix inside the sandbox was considered too. The prototype did run Nix inside gVisor, with a writable overlay and a preloaded Nix database. It needs network access and `--overlay2=all:…`, which discards writes to mounts, and it would download into each sandbox's disk instead of sharing the host's store. Bind-mounting the host's Nix daemon socket is rejected outright: it would let untrusted code drive a daemon outside the sandbox.

## Network

| Mode | Behaviour |
|---|---|
| `none` (default) | Loopback only |
| `proxy` | HTTPS to allowlisted hosts through a proxy run by the daemon |

In `proxy` mode the sandbox still has no network interface besides loopback:

1. The daemon listens on a Unix socket in the sandbox's `proxy/` directory, which is mounted read-only at `/run/elytra/proxy`. `runsc run` gets `--host-uds=open` so the sandbox can connect. The socket is bound through a descriptor of its directory, because socket paths are limited to about 100 bytes and the state directory's path may be long.
2. A forwarder in the sandbox, `socat`, listens on `127.0.0.1:3128` and relays to that socket. Process 1 starts it, restarts it if it stops, and lets commands in once it listens. `socat` is added to the packages of every shell in this mode, and listed in them. The proxy environment variables, in upper and lower case, point to the forwarder, and `NO_PROXY` covers the loopback names.
3. The proxy accepts only `CONNECT` requests to port 443 of allowlisted host names. Addresses aren't accepted, in the request or in the allowlist. `*.example.com` allows the names under `example.com`, but not `example.com` itself. `*` on its own allows every name, for operators who want sandboxes to reach the internet; the address checks below still apply, so it doesn't open local services, the LAN or a VPN. Plain HTTP requests get `405`, so the proxy never fetches anything itself.
4. The proxy resolves each name once, refuses it if any of its addresses is private, loopback, link-local, shared, documentation, multicast or otherwise special-use, and connects only to addresses it checked. This prevents DNS rebinding. IPv4-mapped IPv6 addresses are checked as IPv4, and only global unicast IPv6 addresses are allowed, which rules out NAT64 and 6to4 prefixes that embed an IPv4 address.
5. It never looks inside a tunnel, so a redirect to another host takes a new `CONNECT`, which is checked like any other.
6. Each sandbox may have 32 tunnels at once. Destroying the sandbox closes its socket and its tunnels. Every request is logged, without its contents.

Programs that ignore proxy settings have no network, which is the safe way to fail. Refusals are HTTP responses whose body says why, which `curl -v` and most libraries show.

`--host-uds=open` applies to every mount, so a mounted directory containing a Unix socket would expose it. Proxy mode therefore can't be combined with named mounts in v1.

Alternatives considered:

- **`--network=sandbox`** isn't supported in rootless mode.
- **`--network=host`** exposes every network the host can reach, including localhost services.
- **`pasta`** works, but its defaults forward the sandbox's loopback to the host's. Even with forwarding off, private networks stay reachable without extra firewall rules.

## Configuration

A TOML file, with unknown keys rejected. The daemon also refuses settings for features that aren't implemented yet, instead of ignoring them:

```toml
[daemon]
# state_dir = "..."         default: elytra-<uid> in $TMPDIR

[http]
listen = "127.0.0.1:7357"   # loopback addresses only
allowed_hosts = []          # added to the loopback names, for a reverse proxy
allowed_origins = []        # browser origins; none by default
max_body = "1MiB"

[auth]
# tokens_file = "..."       default: $XDG_CONFIG_HOME/elytra/tokens.toml

[sandbox]
platform = "systrap"        # or "kvm"
max_sandboxes = 16
max_sandboxes_per_client = 8
idle_timeout = "4h"         # how long an unused shell is kept
max_lifetime = "24h"

[limits]
enforcement = "required"    # or "none", for development only
memory = "2GiB"
cpus = 2
tasks = 1024
disk = "4GiB"
default_timeout = "2m"
max_timeout = "10m"

[packages]
policy = "any"              # or "allowlist" or "none"
extra = ["git", "python3"]
allow = []
keep_unused = "7d"          # how long to keep an environment that no shell uses

[network]
mode = "none"               # or "proxy"
allow_hosts = []            # "*" for every host

[mounts.example]
source = "/path/to/project"
target = "/mnt/example"
writable = false
```

## Code layout

```
elytra/
├── flake.nix               package, dev shell, NixOS module, checks
├── Cargo.toml
├── nix/
│   ├── environment.nix     the fixed package expression
│   ├── package.nix         the Elytra package
│   ├── module.nix          NixOS module
│   └── tests/              NixOS VM tests
├── src/
│   ├── main.rs             command-line parsing
│   ├── lib.rs              everything else, so integration tests can use it
│   ├── config.rs
│   ├── daemon.rs           startup and shutdown
│   ├── http.rs             listener, request checks, limits
│   ├── auth.rs             tokens, client identity
│   ├── mcp.rs              tool definitions and error mapping
│   ├── manager.rs          registry, ownership, expiry
│   ├── environment.rs      Nix builds and GC roots
│   ├── runtime/            bundle, launch and its keeper, shell, output, cgroup, runsc commands
│   ├── proxy.rs
│   └── doctor.rs
└── tests/                  integration tests
```

Main dependencies: `rmcp` (the official Rust MCP SDK), `axum`, `tokio`, `serde`, `rustix` for system calls, `clap` and `tracing`. `runsc` and Nix are run as subprocesses with argument arrays, never through a host shell. The `runsc` path is fixed at build time so its version is pinned too.

`manager.rs` uses the runtime through a trait, so ownership, expiry and limits can be tested without gVisor.

## Testing

| Level | Covers | Needs |
|---|---|---|
| Unit | Config, name validation, bundle output, truncation, ownership, expiry | Nothing |
| HTTP | Authentication and request checks, with a fake runtime | A loopback port |
| Integration | Real sandboxes through MCP over HTTP | Nix, `runsc`, unprivileged user namespaces |
| VM | Cgroup limits, the NixOS module, multiple users | KVM, for NixOS tests |

NixOS VM tests provide a root-owned, delegated cgroup setup without needing root on the development machine. They set the kernel to panic on any out-of-memory kill, so memory tests must set `vm.panic_on_oom` to 0.

Integration tests skip with a clear message when a prerequisite is missing, unless `ELYTRA_REQUIRE_INTEGRATION` is set, as it is in CI.

Security tests must each show that an attack fails. Tests are named by file and function; `service` is the NixOS VM test.

| Attack | Tests |
|---|---|
| Read a host file outside the closure, and list store paths outside it | `runtime::the_host_is_out_of_reach`, `runtime::runs_with_a_large_closure` |
| Write to `/nix/store`, and confirm the host is unchanged | `runtime::the_store_is_read_only` |
| Connect to a listener on the host's loopback, a private address and the internet | `runtime::the_host_is_out_of_reach` |
| Exceed the memory and task limits while another sandbox keeps working, and check that the error names the limit | `service` |
| Exceed the disk limit while another sandbox keeps working | `runtime::disk_use_is_limited`, `runtime::disk_use_is_limited_on_tmpfs`. The command gets "No space left on device", and the sandbox carries on |
| Use more CPU than the limit | `service` |
| Leave a child running in a new session after a timeout | `shell::timeouts_kill_everything_the_command_started` |
| Call the server with no token, a wrong token, a revoked token, and a token in the URL | `http::requests_need_a_valid_token`, `http::revoking_a_token_ends_access_and_shells`, the property test `auth::only_the_token_itself_is_accepted`, and `service`, as another local user |
| Call it with a foreign `Host` and a foreign `Origin`, each with a valid token | `http::foreign_hosts_and_origins_are_refused`, which also checks for CORS headers |
| Use another client's `shell_id`, and check that the error matches an unknown ID | `http::shells_belong_to_their_client` |
| Find a token in the logs, at any log level | `http::tokens_are_never_logged`, `mcp::a_client_can_come_back_to_its_shell` |
| Reach the daemon's own port from inside a sandbox | `mcp::sandboxes_reach_neither_the_daemon_nor_its_environment` with no network, and `mcp::the_proxy_reaches_only_allowed_hosts` with the proxy |
| Use the proxy to reach a non-allowlisted host, a special-use address, another port, or plain HTTP | `mcp::the_proxy_reaches_only_allowed_hosts`, and the unit tests in `proxy::tests` |
| Use an allowlist of `*` to reach a special-use address or another port | `proxy::tests::a_star_still_refuses_special_use_addresses_and_other_ports` |
| Rebind an allowlisted name to a local address after the proxy checked it | `proxy::tests::names_are_resolved_once_and_the_checked_address_is_used`, `proxy::tests::names_with_special_use_addresses_are_refused` |
| Use a redirect from an allowlisted host to reach another one | `proxy::tests::redirects_are_not_followed` |
| Pass Nix syntax, path traversal and leading dashes as package names | `environment::rejects_anything_else`, the property test `environment::anything_accepted_is_a_plain_attribute_path`, `environment::rejects_unusable_packages` |
| Send malformed, long or unknown requests for packages from a sandbox, or send one after the call ended | `manager::tests::bad_requests_change_nothing`, `manager::tests::channels_close_with_their_call`, `daemon::commands_can_add_packages` |
| Write to store paths that were added to a running sandbox | `daemon::commands_can_add_packages` |
| Find daemon environment variables inside a sandbox | `mcp::sandboxes_reach_neither_the_daemon_nor_its_environment`, `runtime::the_host_is_out_of_reach` |
| Break the wrapper that runs commands and saves their state | The property test `shell::arbitrary_commands_do_not_break_the_shell`, and the other tests in `shell` |
| Take the daemon's port, or a socket it passes on | `service` checks that only systemd and the daemon hold the port, and `mcp::uses_the_socket_from_systemd_and_keeps_it_from_sandboxes` that the socket is close-on-exec |
| Start the daemon without limits | `service`, as another local user without a delegated cgroup |

Each threat in the [threat model](#threat-model) is covered as follows:

| Threat | Tests |
|---|---|
| Reading or changing host files | `runtime::the_host_is_out_of_reach`, `runtime::the_store_is_read_only` |
| Kernel exploitation | `runtime::the_host_is_out_of_reach` checks that system calls go to gVisor and that the sandbox has no capabilities. An escape from gVisor is a residual risk |
| Reaching local services or the internet | `runtime::the_host_is_out_of_reach`, `mcp::sandboxes_reach_neither_the_daemon_nor_its_environment`, `mcp::the_proxy_reaches_only_allowed_hosts`, `proxy::tests` |
| Exhausting memory, CPU, processes or disk | `service`, `runtime::disk_use_is_limited`, `shell::large_output_is_truncated`, `shell::timeouts_kill_everything_the_command_started`, `manager::tests::the_number_of_shells_is_limited` |
| Running code on the host through Nix | The package name tests above, and `environment::refuses_packages_that_are_not_cached` |
| Asking for packages from inside a sandbox | `manager::tests::bad_requests_change_nothing`, `daemon::commands_can_add_packages` |
| Another local user or process calling the server | `http::requests_need_a_valid_token`, `http::unauthenticated_bodies_are_not_read`, `service` |
| A web page calling the server, including by DNS rebinding | `http::foreign_hosts_and_origins_are_refused`, `http::an_empty_origin_list_refuses_every_origin` |
| Another client using someone's shell | `http::shells_belong_to_their_client`, `runtime::tests::ids_are_random_and_safe_in_paths` |
| A stolen token | `http::revoking_a_token_ends_access_and_shells`, `auth::tests::stores_only_hashes_privately`, `http::tokens_are_never_logged` |
| Flooding the server | `http::too_many_connections_wait`, `http::slow_clients_are_cut_off`, `http::large_bodies_are_refused`, `manager::tests::the_number_of_shells_is_limited` |
| Sandboxed code attacking its own shell state | A residual risk |

## Implementation plan

Each step ends in something that works and is tested. Steps 1–6 make a usable server. **Don't run untrusted code until step 7 is complete.**

### Step 1: Project skeleton

- Add the flake with a pinned nixpkgs, dev shell and package, and the Cargo project with its subcommands.
- Add configuration parsing and logging to stderr.
- Add `nix flake check` with formatting, Clippy and unit tests, and run it in CI.

**Done when:** `nix build` produces a binary, `nix flake check` passes, and an invalid config gives a clear error.

### Step 2: Environment builder

- Write `nix/environment.nix`, name validation and the build steps above.
- Add GC roots, environment reuse and shared builds.

**Done when:** tests build an environment from names, reuse it on a second request, reject unknown and malformed names, and refuse a package that isn't cached. The GC root keeps the closure alive.

### Step 3: Run a sandbox

- Generate the OCI bundle from Rust types.
- Write `__launch` with the store view, but without cgroups.
- Wrap `runsc` run, exec, list and delete.
- Add idempotent teardown.

**Done when:** a test starts a sandbox with more than 300 store paths, runs a command, sees only the closure, fails to write to the store, hits the disk limit, and leaves nothing behind after teardown.

### Step 4: Shell semantics

- Add the wrapper, persistent state, output capture and truncation.
- Add timeouts and the kill sequence.

**Done when:** tests cover every row of the persistence table, exit codes, separate stdout and stderr, large output, a background child holding the pipe, and killing a child in a new session.

### Step 5: Manager and cleanup

- Add the registry, ownership by client, per-shell ordering, sandbox limits, idle expiry and maximum lifetime.
- Drop environments that no shell has used for a configurable time.
- Add the startup lock and cleanup of leftover sandboxes.

**Done when:** unit tests cover ownership and expiry with a fake runtime and a simulated clock, including that a call restarts the idle period, and an integration test kills the daemon with `SIGKILL`, restarts it, and finds no leftover processes or files.

### Step 6: MCP server over HTTP

- Add tokens: the `token` commands, hashed storage, reload and revocation.
- Add the HTTP listener with the request checks and limits above.
- Add the three tools, with the client identity passed to the manager.
- Add progress, and cancellation when the response stream closes.

Authentication goes in with the listener. No commit should serve tools without it.

**Done when:** a test client can create a shell, disconnect, reconnect and find its files, state and background processes intact, cancel a command by disconnecting, and destroy the shell, using both the `2025-11-25` and `2026-07-28` revisions. Every HTTP security test above passes. A real MCP client works with the documented setup.

### Step 7: Resource limits and service

- Add cgroup setup, per-sandbox limits and `cgroup.kill` teardown.
- Add `elytra doctor` and the refusal to start without enforcement.
- Add the NixOS module, with socket activation, and VM tests. One test checks that a second local user is refused without a token.

**Done when:** VM tests show that memory, task and CPU limits hold, that one sandbox running out of memory doesn't affect the daemon or another sandbox, and that the daemon won't start without delegation.

### Step 8: Security tests and documentation

- Complete the security tests listed above.
- Fuzz or property-test name validation and the wrapper's handling of arbitrary commands.
- Write the README: installation, client and token setup, use behind a reverse proxy, configuration, threat model and residual risks.

**Done when:** every threat in the threat model has a passing test or is listed as a residual risk.

### Step 9: Optional features

These don't depend on each other:

- Named host mounts. *Done.*
- The egress proxy, with tests for rebinding, redirects and special-use addresses. *Done.*
- KVM platform support, with a benchmark comparing it to systrap. *Done.*
- OAuth, if a client that needs it has to be supported. *Not done:* the clients Elytra was tested with accept a bearer token in a header, and none that must be supported needs OAuth. [Authentication](#authentication) describes how it could be added.

## Verification status

Checked with a prototype using a recent nixpkgs `gvisor` package. Step references show where each open item is resolved.

| Claim | Status |
|---|---|
| Rootless `runsc` starts a sandbox from a Nix closure | Verified, on systrap and KVM, by integration tests |
| Mounting each path separately fails at about 256 mounts | Verified |
| Single-mount store view, with exec and delete from outside | Verified with 1,011 paths, and by an integration test with more than 300 |
| Store paths mounted after the sandbox started reach it, read-only, if the view is shared and mounts are moved into it | Verified with a prototype, which also showed that a remount doesn't reach the copies, and by an integration test |
| `runsc exec --pass-fd` gives a command a host socket that it can read and write | Verified, by an integration test |
| Saved working directory, variables and exit codes | Verified, by integration tests |
| Killing the client leaves the command running; the kill sequence stops it | Verified, by integration tests |
| Disk-backed overlay enforces its size limit | Verified, by an integration test |
| `config.json` limits are ignored when rootless | Verified for memory and tasks |
| Downloads allowed but builds refused when realising output paths | Verified, by an integration test |
| Allowlist proxy over a Unix socket with `--network=none` | Verified by an integration test with `curl`, which also reaches a host on the internet when `ELYTRA_TEST_INTERNET` is set |
| Named mounts, with symbolic links and Unix sockets in them kept inside the sandbox | Verified by an integration test |
| `rmcp` builds with the nixpkgs Rust toolchain | Verified |
| Leftover sandboxes of a killed daemon are removed, including ones that were still starting | Verified, by integration tests |
| Memory and task limits through a delegated cgroup | Verified by a NixOS VM test: exceeding either one ends only that sandbox, the error names the limit, and the daemon and other sandboxes carry on |
| The daemon refuses to start without a delegated cgroup | Verified by a NixOS VM test, as a second local user |
| A second local user is refused without a token | Verified by a NixOS VM test |
| `cgroup.kill` stops a running sandbox, and `runsc delete` then succeeds | Verified |
| CPU limits | Verified in a NixOS VM: a sandbox with two busy processes and a limit of half a core uses about half a core |
| Private directory under `$TMPDIR` with a disk-backed overlay on tmpfs | Verified, by an integration test |
| Bearer tokens checked in `axum` and the client identity reaching a tool handler | Verified |
| Foreign `Host` and `Origin` rejected with `enforce_origin_validation()` | Verified |
| One endpoint serving revisions `2025-11-25` and `2026-07-28` without sessions | Verified, by integration tests with the `rmcp` client, and with Claude Code |
| Closing the response stream cancels the tool call | Verified for both revisions, by integration tests |
| Token reload and revocation | Verified, by integration tests |
| Socket activation | Verified by a NixOS VM test, which checks that only systemd and the daemon hold the port, and by an integration test that checks the socket is close-on-exec |

## Open questions

1. Are the default limits right? They are estimates and need testing with real workloads.
2. Is loopback enough, or do clients need to connect from other machines? A reverse proxy covers that for v1, but built-in TLS may be worth adding.
3. Should there be dedicated file upload and download tools? `shell` with `stdin` handles small text files but is awkward for binary data.
4. Does any client that must be supported accept only OAuth? If so, OAuth moves from optional to required.
5. How should an operator free abandoned shells before they expire? For now that means revoking the client's token or restarting the daemon. A local admin command may be needed.
6. The in-sandbox forwarder is `socat`, which adds a package to every shell in proxy mode. A small static binary shipped with Elytra would avoid that, at the cost of putting it in every sandbox's store view.
