{
  description = "MCP server that gives an LLM a shell in a gVisor sandbox with tools from Nix";

  # This nixpkgs both builds Elytra and supplies the packages in its sandboxes.
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;
      forAllSystems =
        f:
        lib.genAttrs [ "x86_64-linux" "aarch64-linux" ] (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      packages = forAllSystems (
        _: pkgs: {
          default = pkgs.callPackage ./nix/package.nix { inherit nixpkgs; };
        }
      );

      devShells = forAllSystems (
        system: pkgs: {
          default = pkgs.mkShell {
            inputsFrom = [ self.packages.${system}.default ];
            packages = [
              pkgs.clippy
              pkgs.nixfmt
              pkgs.rust-analyzer
              pkgs.rustfmt
            ];
            inherit (self.packages.${system}.default) ELYTRA_NIXPKGS ELYTRA_NIX_BIN ELYTRA_RUNSC;
          };
        }
      );

      nixosModules.default = import ./nix/module.nix self;

      checks = forAllSystems (
        system: pkgs:
        let
          package = self.packages.${system}.default;
        in
        # The VM test needs KVM, and CI only has x86_64 machines with it.
        lib.optionalAttrs (system == "x86_64-linux") {
          service = import ./nix/tests/service.nix { inherit pkgs self nixpkgs; };
        }
        // {
          # Building the package runs the unit tests.
          inherit package;

          clippy = package.overrideAttrs (old: {
            pname = "${old.pname}-clippy";
            nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
            buildPhase = "cargo clippy --offline --all-targets -- --deny warnings";
            doCheck = false;
            installPhase = "touch $out";
          });

          format =
            pkgs.runCommand "elytra-format"
              {
                nativeBuildInputs = [
                  pkgs.cargo
                  pkgs.nixfmt
                  pkgs.rustfmt
                ];
              }
              ''
                cd ${self}
                cargo fmt --check
                nixfmt --check flake.nix nix/*.nix nix/tests/*.nix
                touch $out
              '';
        }
      );

      formatter = forAllSystems (_: pkgs: pkgs.nixfmt);
    };
}
