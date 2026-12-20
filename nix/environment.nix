# Resolves package names to derivations and describes the environment that holds
# them. Elytra evaluates this file with `nix-instantiate --eval --json` and then
# realises the result itself, so that nothing but the environment's symlink tree
# is ever built.
#
# `names` is a JSON array of attribute paths. It comes from the client, so it is
# only ever treated as data.
#
# The NixOS tests set `asDerivation` to build an environment ahead of time,
# because the test machines can't download anything.
{
  nixpkgs,
  system,
  names,
  asDerivation ? false,
}:
let
  # Explicit `config` and `overlays` keep the user's own nixpkgs configuration
  # from changing the result.
  pkgs = import nixpkgs {
    inherit system;
    config = { };
    overlays = [ ];
  };
  inherit (pkgs) lib;

  # Python looks for modules next to its own executable, after following
  # symlinks. So the modules that a package imports have to be linked into the
  # environment, and the interpreter has to be copied there.
  mkEnv =
    packages:
    pkgs.buildEnv {
      name = "elytra-env";
      paths = lib.unique (
        lib.concatMap (package: [ package ] ++ package.requiredPythonModules or [ ]) packages
      );
      postBuild = ''
        for python in "$out"/bin/python*; do
          if [[ "''${python##*/}" =~ ^python(3(\.[0-9]+)?)?$ ]]; then
            cp --remove-destination "$(readlink --canonicalize "$python")" "$python"
          fi
        done
      '';
    };

  # Looks a name up without letting a `throw` escape, such as the one nixpkgs
  # uses for a package that was removed.
  resolve =
    name:
    let
      found = builtins.tryEval (lib.attrByPath (lib.splitString "." name) null pkgs);
      package = found.value;
      # The outputs buildEnv would link, which can differ from the default one.
      outputs =
        let
          chosen = lib.concatMap (c: c.paths) (mkEnv [ package ]).chosenOutputs;
          paths = map (output: output.outPath) chosen;
        in
        builtins.tryEval (builtins.deepSeq paths paths);
      meta = package.meta or { };
      reason =
        if meta.unfree or false then
          "unfree"
        else if meta.broken or false then
          "broken"
        else if meta.insecure or false then
          "insecure"
        else if meta.unsupported or false then
          "unsupported"
        else
          "other";
    in
    if !found.success then
      {
        status = "unavailable";
        reason = "removed";
      }
    else if package == null then
      { status = "unknown"; }
    else if !lib.isDerivation package then
      { status = "not_a_package"; }
    else if !outputs.success then
      {
        status = "unavailable";
        inherit reason;
      }
    else
      {
        status = "ok";
        outputs = map builtins.unsafeDiscardStringContext outputs.value;
        inherit package;
      };

  resolved = map (name: { inherit name; } // resolve name) (builtins.fromJSON names);
  env = mkEnv (map (entry: entry.package) resolved);
in
if asDerivation then
  env
else
  {
    packages = map (entry: removeAttrs entry [ "package" ]) resolved;
    environment = if lib.all (entry: entry.status == "ok") resolved then env.drvPath else null;
  }
