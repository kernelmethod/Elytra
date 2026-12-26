# Runs the NixOS service in a VM, which gives it a delegated cgroup, and checks
# that its limits hold and that other local users get nothing from it.
{
  pkgs,
  self,
  nixpkgs,
}:
let
  inherit (pkgs) lib;

  # The test machine can't download anything, so the environment every shell
  # gets is built here. These are `BASE_PACKAGES` in src/environment.rs, sorted.
  baseEnvironment = import ../environment.nix {
    nixpkgs = "${nixpkgs}";
    inherit (pkgs.stdenv.hostPlatform) system;
    names = builtins.toJSON [
      "bash"
      "cacert"
      "coreutils"
      "findutils"
      "gawk"
      "gnugrep"
      "gnused"
      "gnutar"
      "gzip"
      "procps"
    ];
    asDerivation = true;
  };

  mcpCall = pkgs.writers.writePython3Bin "mcp-call" { } (builtins.readFile ./mcp-call.py);
in
pkgs.testers.runNixOSTest {
  name = "elytra-service";

  nodes.machine = {
    imports = [ self.nixosModules.default ];

    services.elytra = {
      enable = true;
      settings.limits = {
        memory = "256MiB";
        cpus = 0.5;
        tasks = 256;
      };
    };

    users.users.bob.isNormalUser = true;
    environment.systemPackages = [
      mcpCall
      pkgs.iproute2
    ];
    nix.settings.substituters = lib.mkForce [ ];

    # The test framework makes any out-of-memory kill a kernel panic.
    boot.kernel.sysctl."vm.panic_on_oom" = lib.mkForce 0;
    virtualisation = {
      cores = 2;
      memorySize = 3072;
      diskSize = 4096;
      additionalPaths = [ baseEnvironment ];
    };
  };

  testScript = ''
    import json
    import re
    import shlex
    import time

    SERVICE = "/sys/fs/cgroup/system.slice/elytra.service"
    CONFIG = "--config /etc/elytra/config.toml"


    def call(tool, arguments, token=None, user="root"):
        environment = f"ELYTRA_TOKEN={shlex.quote(token)}" if token else ""
        output = machine.succeed(
            f"runuser -u {user} -- env {environment} "
            f"mcp-call {tool} {shlex.quote(json.dumps(arguments))}"
        )
        return json.loads(output)


    def ok(response):
        assert response["status"] == 200, response
        result = response["result"]
        assert not result.get("isError"), result
        return result["structuredContent"]


    def error(response):
        assert response["status"] == 200, response
        result = response["result"]
        assert result.get("isError"), result
        return result["content"][0]["text"]


    def sandboxes():
        output = machine.succeed(f"ls {SERVICE} | grep '^sandbox-' || true")
        return set(output.split())


    def create():
        before = sandboxes()
        shell = ok(call("create_shell", {}, alice))["shell_id"]
        (cgroup,) = sandboxes() - before
        return shell, f"{SERVICE}/{cgroup}"


    def run(shell, command):
        arguments = {"shell_id": shell, "command": command, "timeout_seconds": 300}
        return call("shell", arguments, alice)


    def cpu_usage(cgroup):
        stat = machine.succeed(f"cat {cgroup}/cpu.stat")
        return int(stat.split()[1])


    machine.wait_for_unit("elytra.socket")

    with subtest("doctor finds nothing missing in a delegated cgroup"):
        machine.succeed(
            "systemd-run --wait --pipe --quiet -p User=elytra -p Delegate=yes "
            f"-p Environment=HOME=/var/lib/elytra elytra {CONFIG} doctor >&2"
        )

    with subtest("systemd holds the port and starts the service on demand"):
        machine.fail("systemctl is-active elytra.service")
        alice = machine.succeed(
            f"runuser -u elytra -- elytra {CONFIG} token create alice"
        ).strip()
        shell, _ = create()
        machine.succeed("systemctl is-active elytra.service")
        holders = machine.succeed("ss -Htlnp 'sport = :7357'")
        assert set(re.findall(r'\("([^"]+)"', holders)) == {"systemd", "elytra"}, holders
        ok(call("destroy_shell", {"shell_id": shell}, alice))

    with subtest("another local user gets nothing without a token"):
        assert call("create_shell", {}, user="bob")["status"] == 401
        fake = "elytra_" + "0" * 64
        assert call("create_shell", {}, fake, user="bob")["status"] == 401
        machine.fail("runuser -u bob -- cat /var/lib/elytra/tokens.toml")

    with subtest("the daemon won't start without delegation"):
        machine.succeed(
            "cat > /home/bob/config.toml << EOF\n"
            "[daemon]\n"
            'state_dir = "/home/bob/state"\n'
            "[http]\n"
            'listen = "127.0.0.1:0"\n'
            "EOF\n"
            "chown bob /home/bob/config.toml"
        )
        refusal = machine.fail(
            "runuser -u bob -- elytra --config /home/bob/config.toml daemon 2>&1"
        )
        assert "isn't delegated" in refusal, refusal
        assert "limits.enforcement" in refusal, refusal
        machine.fail("test -e /home/bob/state")

    with subtest("running out of memory ends only that sandbox"):
        survivor, survivor_cgroup = create()
        ok(run(survivor, "echo kept > file"))
        main_pid = machine.succeed("systemctl show -P MainPID elytra.service")
        victim, victim_cgroup = create()
        message = error(run(victim, "head -c 1G /dev/zero | tail"))
        assert "limit on memory" in message, message
        machine.fail(f"test -e {victim_cgroup}")
        assert ok(run(survivor, "cat file"))["stdout"] == "kept\n"
        assert machine.succeed("systemctl show -P MainPID elytra.service") == main_pid
        machine.succeed("systemctl is-active elytra.service")

    with subtest("a fork bomb hits the task limit"):
        bomber, bomber_cgroup = create()
        message = error(run(bomber, "bomb() { bomb | bomb & }; bomb; sleep 60"))
        assert "limit on processes and threads" in message, message
        machine.fail(f"test -e {bomber_cgroup}")
        assert ok(run(survivor, "cat file"))["stdout"] == "kept\n"

    with subtest("a sandbox gets half a core"):
        spinner, spinner_cgroup = create()
        ok(run(spinner, "for i in 1 2; do (while :; do :; done) > /dev/null 2>&1 & done"))
        time.sleep(2)
        before = cpu_usage(spinner_cgroup)
        time.sleep(10)
        cores = (cpu_usage(spinner_cgroup) - before) / 10e6
        print(f"the sandbox used {cores:.2f} cores")
        assert 0.3 < cores < 0.6, cores
        ok(call("destroy_shell", {"shell_id": spinner}, alice))
        machine.fail(f"test -e {spinner_cgroup}")

    with subtest("the port stays held while the service is stopped"):
        machine.succeed("systemctl stop elytra.service")
        holders = machine.succeed("ss -Htlnp 'sport = :7357'")
        assert "systemd" in holders and "elytra" not in holders, holders
        shell, _ = create()
        ok(call("destroy_shell", {"shell_id": shell}, alice))
  '';
}
