# Elytra

Elytra is an MCP server that gives an LLM a shell in a [gVisor](https://gvisor.dev) sandbox, with tools from a pinned nixpkgs. It runs as a daemon on your machine, and serves MCP over HTTP to clients that present a token.

- **Isolated.** Commands run under gVisor's kernel, see only the Nix store paths of the packages they asked for, read-only, and have no network, or only HTTPS to hosts the operator allows.
- **Limited.** Each sandbox gets its own cgroup with limits on memory, CPU and processes, a size-capped disk, and time and output limits on every command.
- **Like a shell.** Files, the working directory, exported variables and background processes persist between calls, and survive the client disconnecting.
- **No root and no images.** Packages come from the Nix binary cache, by name, when a shell is created or later from inside it. The daemon runs as an ordinary user.

The [design](docs/design.md) describes how it works and why.

## Tools

| Tool | Does |
|---|---|
| `create_shell` | Starts a sandbox with the base packages (bash, coreutils, grep, sed, awk, find, tar, gzip, procps and CA certificates), any nixpkgs attributes the client names, such as `jq` or `python3Packages.requests`, and any of the operator's [host directories](#host-directories) it asks for. Returns a `shell_id` |
| `shell` | Runs a bash command in a shell, with optional input and timeout. Returns the exit code, output, duration and working directory |
| `destroy_shell` | Deletes a shell and its files |

Commands in a shell can add packages with `elytra-install`, such as `elytra-install jq python3Packages.requests`. Their programs are on `PATH` as soon as it finishes, in that command and every later one. The daemon prepares the packages, with the same checks and `packages.policy` as `create_shell`, and mounts them in the sandbox, read-only. Shells have no `nix` command.

A shell that isn't used for four hours, or that is a day old, is deleted.

## Installation

Elytra is a Nix flake, for x86_64 and aarch64 Linux. It needs cgroups v2, unprivileged user namespaces and a Nix daemon with access to a binary cache.

### NixOS

```nix
{
  inputs.elytra.url = "github:kernelmethod/Elytra";

  outputs = { nixpkgs, elytra, ... }: {
    nixosConfigurations.example = nixpkgs.lib.nixosSystem {
      modules = [
        elytra.nixosModules.default
        {
          services.elytra = {
            enable = true;
            settings.limits.memory = "4GiB";
          };
        }
      ];
    };
  };
}
```

The module runs Elytra as the `elytra` user. systemd holds `127.0.0.1:7357` (`services.elytra.listen`) and starts the service on the first connection, in a cgroup delegated to it. `services.elytra.settings` takes the [configuration](#configuration). Create tokens as the service's user:

```sh
sudo -u elytra elytra --config /etc/elytra/config.toml token create laptop
```

### Other Linux systems

Install the package with `nix profile install github:kernelmethod/Elytra`, or build it with `nix build`. Elytra pins its own Nix, nixpkgs and gVisor, so it needs nothing else from the system.

Elytra refuses to start unless it can enforce its limits, which takes a cgroup subtree delegated to it. Run it as a systemd service with `Delegate=yes` and `OOMPolicy=continue`, preferably as a user of its own and with a socket unit holding the port. `nix/module.nix` is the reference: its service and socket units carry over to other systems.

`elytra doctor` checks everything the daemon needs, as the user that will run it, and says what is missing:

```console
$ elytra doctor
ok       nix: the Nix store has the pinned nixpkgs
ok       gvisor: runsc version ...
ok       user namespaces: this user can create them and mount in them
ok       limits: the cgroup /sys/fs/cgroup/... is delegated
ok       state directory: ... can be used
ok       port: 127.0.0.1:7357 is free
warning  tokens: no client has a token yet; create one with `elytra token create <client>`
```

On Ubuntu, AppArmor stops unprivileged programs from mounting in a user namespace, unless `kernel.apparmor_restrict_unprivileged_userns` is 0.

For development without a delegated cgroup, `limits.enforcement = "none"` runs sandboxes without limits on memory, CPU and processes. Don't run untrusted code that way.

## Clients and tokens

Each client gets a token of its own:

```sh
elytra token create laptop     # prints the token once; only its hash is kept
elytra token list              # shows the clients and when their tokens were made
elytra token revoke laptop     # ends the client's access and deletes its shells
```

Changes take effect within a second, without a restart. Clients send the token in the `Authorization` header to `http://127.0.0.1:7357/mcp`. For Claude Code:

```sh
claude mcp add --transport http elytra http://127.0.0.1:7357/mcp \
  --header "Authorization: Bearer <token>"
```

Other clients that support the streamable HTTP transport and custom headers work the same way. Elytra supports MCP revisions `2025-11-25` and `2026-07-28`, without sessions. It doesn't support OAuth.

Anything that can read a client's configuration can use its token. Give each client its own token, so that one can be revoked without the others.

## Behind a reverse proxy

Elytra only listens on loopback and doesn't do TLS. To reach it from another machine, put a reverse proxy or a tunnel in front of it, which terminates TLS, and add the name clients use to `http.allowed_hosts`. Otherwise Elytra refuses requests whose `Host` isn't a loopback name, which protects against DNS rebinding.

```toml
[http]
allowed_hosts = ["elytra.example.com"]
```

With Caddy:

```
elytra.example.com {
    reverse_proxy 127.0.0.1:7357
}
```

With nginx, turn off buffering, so that progress and keep-alive messages arrive as they are sent, and allow for the longest command:

```nginx
location /mcp {
    proxy_pass http://127.0.0.1:7357;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_buffering off;
    proxy_read_timeout 15m;
}
```

A command that is still running after 35 seconds gets a server-sent event stream, with a comment every 15 seconds, so idle timeouts of proxies don't end it. If the connection breaks, the command is cancelled.

Browsers send an `Origin` header, which Elytra refuses unless it is in `http.allowed_origins`. Only add origins for browser-based clients you trust.

## Configuration

A TOML file, by default `elytra/config.toml` in `$XDG_CONFIG_HOME`, or the file given with `--config`. Every key is optional, and unknown keys are an error. These are the defaults:

```toml
[daemon]
# state_dir = "..."         default: elytra-<uid> in $TMPDIR

[http]
listen = "127.0.0.1:7357"   # loopback addresses only
allowed_hosts = []          # added to the loopback names, for a reverse proxy
allowed_origins = []        # browser origins, such as "https://app.example.com"
max_body = "1MiB"

[auth]
# tokens_file = "..."       default: $XDG_CONFIG_HOME/elytra/tokens.toml

[sandbox]
platform = "systrap"        # or "kvm", which needs access to /dev/kvm; see the design for a comparison
max_sandboxes = 16
max_sandboxes_per_client = 8
idle_timeout = "4h"         # how long an unused shell is kept
max_lifetime = "24h"

[limits]
enforcement = "required"    # or "none", for development only
memory = "2GiB"             # per sandbox, including gVisor itself; no swap
cpus = 2
tasks = 1024                # processes and threads, including gVisor's own
disk = "4GiB"               # files written in the sandbox
default_timeout = "2m"      # for a command
max_timeout = "10m"

[packages]
policy = "any"              # or "allowlist", for only `allow`, or "none"
extra = []                  # added to the base set in every shell
allow = []
keep_unused = "7d"          # how long to keep an environment no shell uses

[network]
mode = "none"               # or "proxy"
allow_hosts = []            # for the proxy; "*" for every host
```

A sandbox that exceeds its memory or task limit is stopped with its files, and the client is told which limit it hit. The limits are ceilings, not reservations: size `max_sandboxes` for the host.

Packages must be in the binary cache: Elytra never builds them. The first shell with a new set of packages waits for them to download, and so does `elytra-install`, within the command's timeout.

### Network

By default, sandboxes have no network apart from their own loopback interface. With the proxy, they can reach chosen hosts over HTTPS:

```toml
[network]
mode = "proxy"
allow_hosts = ["github.com", "*.githubusercontent.com", "pypi.org", "files.pythonhosted.org"]
```

`HTTPS_PROXY` and its relatives point to a forwarder in the sandbox, which relays to a proxy in the daemon. The proxy only makes HTTPS tunnels, with `CONNECT`, to port 443 of the listed names. `*.example.com` covers the names under `example.com` but not `example.com` itself, and `*` covers every name, so that sandboxes can reach any HTTPS site on the internet. It refuses names that resolve to private, loopback or other special-use addresses, and connects to the address it checked, so DNS rebinding can't reach local services. Programs that ignore the proxy variables have no network.

The proxy can't be combined with host directories. Every shell gets `socat`, which is the forwarder.

### Host directories

By default, sandboxes see no host directory. The operator can name directories that clients may ask for by name, when they create a shell:

```toml
[mounts.docs]
source = "/srv/docs"        # on the host; must be a directory
target = "/docs"            # in the sandbox

[mounts.out]
source = "/srv/elytra-out"
target = "/workspace/out"
writable = true             # read-only otherwise
```

Clients see the names and targets, never the host's paths. Anything in a sandbox that uses a writable mount can change or delete the files in it, at once and for good, and what it writes there doesn't count toward the disk limit. Files it creates belong to the user that runs the daemon. Symbolic links in a mount can't lead out of it.

## Security

Elytra treats everything in a sandbox, and every tool argument, as untrusted, since an LLM can be prompt-injected or run a hostile dependency. It treats every local user and process, and every web page in a local browser, as untrusted until it presents a token. The [threat model](docs/design.md#threat-model) lists each threat and its mitigation, and the [tests](docs/design.md#testing) show that the attacks fail.

What Elytra doesn't protect against:

- **A gVisor escape** gives the attacker the privileges of the user that runs the daemon. Run it as a user of its own, as the NixOS module does.
- **A token gives full use of the tools.** MCP clients often keep tokens in plain-text configuration, and anything that can read that file can use the server as that client.
- **Requests with the same token aren't isolated from each other**, apart from shell IDs being secret. Clients that mustn't share shells need their own tokens.
- **Loopback traffic isn't encrypted.** If the daemon isn't running and nothing holds its port, another local user can listen on it and collect tokens from clients that connect. Socket activation, as in the NixOS module, keeps the port held.
- **Code in a sandbox can change that sandbox's saved state**, such as its variables and working directory. This only affects that sandbox, and Elytra never interprets the state.
- **With the proxy, data can be sent to any allowed host**, which with `*` is any HTTPS site. The proxy checks the name a tunnel is opened to, not the name inside TLS, so a content delivery network that serves an allowed name may serve others at the same addresses.
- **Package downloads use the host's disk and bandwidth**, and any client, or code in its sandbox through `elytra-install`, can ask for any package in nixpkgs unless `packages.policy` says otherwise.
- **Limits include gVisor's own use**, so a sandbox has a little less than its memory limit, and its task limit only approximates the number of processes in it.

## Development

```sh
nix develop        # shell with the Rust toolchain
cargo test         # unit and integration tests
nix flake check    # formatting, Clippy, unit tests and the NixOS VM test, as in CI
nix build
```

To release, set the version in `Cargo.toml`, commit, and push a tag `v<version>`. CI runs its checks on the tag, then publishes a GitHub release. Install a release with `github:kernelmethod/Elytra/v<version>`.

Integration tests need a working Nix store, a binary cache and unprivileged user namespaces, and skip themselves if something is missing. Set `ELYTRA_REQUIRE_INTEGRATION=1` to make that a failure. The VM test checks the NixOS service, its limits and its refusals, and needs KVM.
