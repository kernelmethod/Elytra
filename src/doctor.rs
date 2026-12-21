//! `elytra doctor`: finds what would stop the daemon from starting, or from
//! working, and says how to fix it.

use std::{
    fmt, fs,
    io::{self, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use crate::{
    auth,
    config::{Config, Enforcement, Platform},
    daemon::{default_state_dir, lock},
    files::check_private_directory,
    runtime::{RUNSC, cgroup},
};

/// How a check went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    Ok,
    /// Works, but probably not as intended.
    Warning,
    /// Stops the daemon from starting or from running sandboxes.
    Failure,
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `pad` keeps the width that a format string asks for.
        f.pad(match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Failure => "FAILED",
        })
    }
}

pub struct Check {
    pub name: &'static str,
    pub outcome: Outcome,
    pub message: String,
}

fn check(name: &'static str, outcome: Outcome, message: impl Into<String>) -> Check {
    Check {
        name,
        outcome,
        message: message.into(),
    }
}

/// Runs every check. `launcher` is the `elytra` binary.
pub fn run(config: &Config, launcher: &Path) -> Vec<Check> {
    let mut checks = vec![nix(), runsc(), user_namespaces(launcher)];
    if config.sandbox.platform == Platform::Kvm {
        checks.push(kvm());
    }
    if !config.mounts.is_empty() {
        checks.push(mounts(config));
    }
    checks.extend([
        cgroups(config.limits.enforcement),
        state_directory(config.daemon.state_dir.as_deref()),
        port(config),
        tokens(config),
    ]);
    checks
}

fn mounts(config: &Config) -> Check {
    const NAME: &str = "mounts";
    for (name, mount) in &config.mounts {
        let source = mount.source.display();
        match fs::read_dir(&mount.source) {
            Ok(_) => {}
            Err(error) => {
                let message = format!("mounts.{name}.source {source} can't be used: {error}");
                return check(NAME, Outcome::Failure, message);
            }
        }
    }
    check(
        NAME,
        Outcome::Ok,
        "every source is a directory this user can read",
    )
}

fn nix() -> Check {
    const NAME: &str = "nix";
    let output = Command::new(Path::new(crate::environment::NIX_BIN).join("nix-store"))
        .args(["--check-validity", crate::environment::NIXPKGS])
        .stdin(Stdio::null())
        .output();
    match output {
        Ok(output) if output.status.success() => {
            check(NAME, Outcome::Ok, "the Nix store has the pinned nixpkgs")
        }
        Ok(output) => check(
            NAME,
            Outcome::Failure,
            format!(
                "the Nix store doesn't have the pinned nixpkgs, or can't be used: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ),
        ),
        Err(error) => check(NAME, Outcome::Failure, format!("couldn't run Nix: {error}")),
    }
}

fn runsc() -> Check {
    const NAME: &str = "gvisor";
    match Command::new(RUNSC).arg("--version").output() {
        Ok(output) if output.status.success() => {
            let version = String::from_utf8_lossy(&output.stdout);
            let version = version.lines().next().unwrap_or_default().to_owned();
            check(NAME, Outcome::Ok, version)
        }
        Ok(output) => check(
            NAME,
            Outcome::Failure,
            format!("runsc failed: {}", output.status),
        ),
        Err(error) => check(
            NAME,
            Outcome::Failure,
            format!("couldn't run runsc: {error}"),
        ),
    }
}

/// Starts runsc the way a sandbox starts, with a store path mounted.
fn user_namespaces(launcher: &Path) -> Check {
    const NAME: &str = "user namespaces";
    let result = (|| -> Result<(), String> {
        let directory = tempfile::tempdir().map_err(|error| error.to_string())?;
        let output =
            launch_runsc_version(launcher, directory.path()).map_err(|error| error.to_string())?;
        if output.status.success() && output.stdout == b"ok\n" {
            Ok(())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
        }
    })();
    match result {
        Ok(()) => check(
            NAME,
            Outcome::Ok,
            "this user can create them and mount in them",
        ),
        Err(error) => check(
            NAME,
            Outcome::Failure,
            format!(
                "{error}; the kernel or a security module doesn't allow unprivileged user \
                 namespaces, such as with kernel.unprivileged_userns_clone = 0, or \
                 AppArmor's kernel.apparmor_restrict_unprivileged_userns = 1"
            ),
        ),
    }
}

/// Has `__launch` mount runsc's store path in `directory` and run
/// `runsc --version`, as a sandbox would start.
pub fn launch_runsc_version(launcher: &Path, directory: &Path) -> io::Result<Output> {
    let store = directory.join("store");
    let stage = directory.join("stage");
    fs::create_dir(&store)?;
    fs::create_dir(&stage)?;
    let store_path: PathBuf = Path::new(RUNSC).iter().take(4).collect();
    let mut child = Command::new(launcher)
        .arg("__launch")
        .arg("--store")
        .arg(&store)
        .arg("--stage")
        .arg(&stage)
        .args(["--", RUNSC, "--version"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        // It exits when its input ends, after the first request.
        let _ = writeln!(stdin, "{}\n", store_path.display());
    }
    child.wait_with_output()
}

fn kvm() -> Check {
    const NAME: &str = "kvm";
    match fs::File::options().read(true).write(true).open("/dev/kvm") {
        Ok(_) => check(NAME, Outcome::Ok, "/dev/kvm can be used"),
        Err(error) => check(
            NAME,
            Outcome::Failure,
            format!(
                "sandbox.platform is \"kvm\", but /dev/kvm can't be used: {error}; add the \
                 user to the group that owns it, or use \"systrap\""
            ),
        ),
    }
}

fn cgroups(enforcement: Enforcement) -> Check {
    const NAME: &str = "limits";
    if enforcement == Enforcement::None {
        return check(
            NAME,
            Outcome::Warning,
            "limits.enforcement is \"none\", so sandboxes can exhaust the host's memory, CPU \
             and process IDs",
        );
    }
    match cgroup::check_own_delegation() {
        Ok(base) => check(
            NAME,
            Outcome::Ok,
            format!("the cgroup {} is delegated", base.display()),
        ),
        Err(error) => check(
            NAME,
            Outcome::Failure,
            format!(
                "{error}. This is the cgroup of `elytra doctor` itself: to check the \
                 daemon's, run doctor the way the daemon runs, such as with `systemd-run \
                 --pty --wait -p Delegate=yes -p User=<user> elytra doctor`"
            ),
        ),
    }
}

fn state_directory(configured: Option<&Path>) -> Check {
    const NAME: &str = "state directory";
    let path = configured.map_or_else(default_state_dir, PathBuf::from);
    if !path.exists() {
        return check(
            NAME,
            Outcome::Ok,
            format!("{} will be created", path.display()),
        );
    }
    if let Err(error) = check_private_directory(&path) {
        return check(NAME, Outcome::Failure, error);
    }
    match lock(&path) {
        Ok(_) => check(NAME, Outcome::Ok, format!("{} can be used", path.display())),
        Err(error) => check(NAME, Outcome::Warning, format!("{error:#}")),
    }
}

fn port(config: &Config) -> Check {
    const NAME: &str = "port";
    let address = config.http.listen;
    match TcpListener::bind(address) {
        Ok(_) => check(NAME, Outcome::Ok, format!("{address} is free")),
        Err(error) => check(
            NAME,
            Outcome::Warning,
            format!(
                "{address} is in use: {error}; that is fine if it is the daemon, or \
                 systemd holding the port for it"
            ),
        ),
    }
}

fn tokens(config: &Config) -> Check {
    const NAME: &str = "tokens";
    let path = match config.auth.tokens_file() {
        Ok(path) => path,
        Err(error) => return check(NAME, Outcome::Failure, format!("{error:#}")),
    };
    match auth::list(&path) {
        Ok(clients) if clients.is_empty() => check(
            NAME,
            Outcome::Warning,
            "no client has a token yet; create one with `elytra token create <client>`",
        ),
        Ok(clients) => check(
            NAME,
            Outcome::Ok,
            format!("clients with a token: {}", clients.len()),
        ),
        Err(error) => check(NAME, Outcome::Failure, format!("{error:#}")),
    }
}
