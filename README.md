# Elytra

Nix + gVisor-mediated sandbox MCP server.

Status: early development; see the [design](docs/design.md) for the plan. The security tests and the documentation of residual risks are still to come.

## On NixOS

```nix
{
  inputs.elytra.url = "github:kernelmethod/Elytra";

  outputs = { nixpkgs, elytra, ... }: {
    nixosConfigurations.example = nixpkgs.lib.nixosSystem {
      modules = [
        elytra.nixosModules.default
        { services.elytra.enable = true; }
      ];
    };
  };
}
```

systemd holds `127.0.0.1:7357` and starts the service on the first connection, in a cgroup of its own where Elytra enforces each sandbox's limits. `services.elytra.settings` takes the configuration below. Create tokens as the service's user:

```sh
sudo -u elytra elytra --config /etc/elytra/config.toml token create laptop
```

## Elsewhere

Elytra needs a cgroup v2 subtree delegated to it, to limit each sandbox's memory, CPU and processes. Without one it refuses to start: run it as a systemd service with `Delegate=yes` and `OOMPolicy=continue`. `elytra doctor` checks for this and everything else it needs.

```sh
elytra token create laptop    # prints the token once
elytra daemon                 # serves http://127.0.0.1:7357/mcp
```

Clients send the token in the `Authorization` header. For Claude Code:

```sh
claude mcp add --transport http elytra http://127.0.0.1:7357/mcp \
  --header "Authorization: Bearer <token>"
```

`elytra token list` shows the clients, and `elytra token revoke laptop` ends a client's access and its shells, without a restart. The configuration is read from `elytra/config.toml` in `$XDG_CONFIG_HOME`; the design lists the settings.

For development without a delegated cgroup, `limits.enforcement = "none"` runs sandboxes without limits. Don't run untrusted code that way.

## Development

```sh
nix develop        # shell with the Rust toolchain
cargo test         # unit and integration tests
nix flake check    # formatting, Clippy, unit tests and the NixOS VM test, as in CI
nix build
```

The VM test checks the service, its limits and its refusals in a virtual machine, and needs KVM.

Integration tests need a working Nix store, a binary cache and unprivileged user namespaces, and skip themselves if something is missing. Set `ELYTRA_REQUIRE_INTEGRATION=1` to make that a failure.
