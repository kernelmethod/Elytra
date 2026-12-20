# Elytra

Nix + gVisor-mediated sandbox MCP server.

Status: early development. The daemon can manage sandboxes but doesn't accept connections yet; see the [design](docs/design.md) for the plan.

## Development

```sh
nix develop        # shell with the Rust toolchain
cargo test         # unit and integration tests
nix flake check    # formatting, Clippy and unit tests, as in CI
nix build
```

Integration tests need a working Nix store, a binary cache and unprivileged user namespaces, and skip themselves if something is missing. Set `ELYTRA_REQUIRE_INTEGRATION=1` to make that a failure.
