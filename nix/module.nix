# The NixOS service. systemd holds the port and starts Elytra on the first
# connection, and gives it a delegated cgroup to enforce limits with.
flake:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.elytra;
  format = pkgs.formats.toml { };
  directory = "/var/lib/elytra";
  configFile = format.generate "elytra.toml" (
    lib.recursiveUpdate {
      daemon.state_dir = "${directory}/state";
      auth.tokens_file = "${directory}/tokens.toml";
      http.listen = cfg.listen;
    } cfg.settings
  );
  platform = cfg.settings.sandbox.platform or "systrap";
in
{
  options.services.elytra = {
    enable = lib.mkEnableOption "Elytra, an MCP server that gives clients shells in gVisor sandboxes";

    package = lib.mkOption {
      type = lib.types.package;
      default = flake.packages.${pkgs.stdenv.hostPlatform.system}.default;
      defaultText = lib.literalExpression "elytra.packages.\${system}.default";
      description = "The Elytra package. It pins the Nix, nixpkgs and gVisor that sandboxes use.";
    };

    listen = lib.mkOption {
      type = lib.types.str;
      default = "127.0.0.1:7357";
      description = ''
        The loopback address and port. systemd holds the port even while Elytra
        isn't running, so another local user can't take it and collect tokens.
      '';
    };

    settings = lib.mkOption {
      inherit (format) type;
      default = { };
      example = {
        limits.memory = "4GiB";
        packages.extra = [ "git" ];
      };
      description = ''
        Elytra's configuration, as described in its README. The state
        directory, the tokens file and the address are set by this module.
      '';
    };
  };

  config = lib.mkIf cfg.enable {
    users.users.elytra = {
      isSystemUser = true;
      group = "elytra";
      home = directory;
    };
    users.groups.elytra = { };
    # Before the service first starts, so that tokens can be created.
    systemd.tmpfiles.settings.elytra.${directory}.d = {
      user = "elytra";
      group = "elytra";
      mode = "0700";
    };

    # Also lets `elytra --config /etc/elytra/config.toml token create` find the
    # tokens file.
    environment.etc."elytra/config.toml".source = configFile;
    environment.systemPackages = [ cfg.package ];

    systemd.sockets.elytra = {
      description = "Elytra MCP server socket";
      wantedBy = [ "sockets.target" ];
      listenStreams = [ cfg.listen ];
    };

    systemd.services.elytra = {
      description = "Elytra MCP server";
      requires = [ "elytra.socket" ];
      after = [
        "elytra.socket"
        "nix-daemon.socket"
      ];
      restartTriggers = [ configFile ];
      # Nix keeps its cache under the home directory.
      environment.HOME = directory;
      serviceConfig = {
        ExecStart = "${lib.getExe cfg.package} daemon --config /etc/elytra/config.toml";
        User = "elytra";
        Group = "elytra";
        SupplementaryGroups = lib.optional (platform == "kvm") "kvm";
        StateDirectory = "elytra";
        StateDirectoryMode = "0700";
        UMask = "0077";
        Restart = "on-failure";

        # Elytra creates a cgroup for each sandbox, with its limits, inside
        # this one.
        Delegate = true;
        # A sandbox running out of memory must not stop the service.
        OOMPolicy = "continue";

        # Sandboxes need user namespaces and their own mounts, and Elytra
        # needs to write to its cgroup. So namespaces stay allowed, and nothing
        # is mounted over /proc or the cgroup file system: a user namespace
        # can't mount /proc where parts of it are hidden.
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        ProtectKernelModules = true;
        ProtectClock = true;
        ProtectHostname = true;
        RestrictRealtime = true;
        LockPersonality = true;
        RestrictAddressFamilies = [
          "AF_UNIX"
          "AF_INET"
          "AF_INET6"
          "AF_NETLINK"
        ];
      };
    };
  };
}
