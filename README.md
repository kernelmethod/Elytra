# Elytra

Nix + gVisor-mediated sandbox MCP server.

Status: early development; see the [design](docs/design.md) for the plan. **Don't run untrusted code yet**: limits on memory, CPU and processes are missing, and the daemon only runs without them if `limits.enforcement = "none"` is set.

## Trying it out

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

## Development

```sh
nix develop        # shell with the Rust toolchain
cargo test         # unit and integration tests
nix flake check    # formatting, Clippy and unit tests, as in CI
nix build
```

Integration tests need a working Nix store, a binary cache and unprivileged user namespaces, and skip themselves if something is missing. Set `ELYTRA_REQUIRE_INTEGRATION=1` to make that a failure.
