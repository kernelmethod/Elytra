{
  lib,
  rustPlatform,
  gvisor,
  nix,
  nixpkgs,
}:
let
  cargo = (lib.importTOML ../Cargo.toml).package;
in
rustPlatform.buildRustPackage {
  pname = cargo.name;
  inherit (cargo) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.lock
      ../Cargo.toml
      ./environment.nix
      ../src
      ../tests
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  # Compiled into the binary, so that the same Elytra always uses the same Nix,
  # packages and gVisor.
  ELYTRA_NIXPKGS = "${nixpkgs}";
  ELYTRA_NIX_BIN = "${nix}/bin";
  ELYTRA_RUNSC = "${gvisor}/bin/runsc";

  meta = {
    inherit (cargo) description;
    mainProgram = "elytra";
    platforms = lib.platforms.linux;
  };
}
