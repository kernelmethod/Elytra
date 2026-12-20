//! Limits on what a sandbox can use, enforced by cgroups v2.
//!
//! runsc ignores the limits in `config.json` when it runs without root, so
//! Elytra manages a delegated cgroup subtree itself:
//!
//! ```text
//! <the daemon's cgroup>/
//! ├── daemon/               the daemon itself
//! └── sandbox-<id>/         everything that runs a sandbox
//! ```
//!
//! A cgroup that has processes of its own can't pass controllers on to its
//! children, which is why the daemon moves into one of them.

use std::{
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use tokio::time::{Instant, sleep};

use super::SandboxId;
use crate::config::{ByteSize, Limits};

/// Where the cgroup v2 hierarchy is mounted.
const ROOT: &str = "/sys/fs/cgroup";

const CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

/// The scheduling period that the CPU limit is a share of, in microseconds.
const CPU_PERIOD: u64 = 100_000;

/// How long the processes of a killed cgroup may take to disappear.
const KILL_TIMEOUT: Duration = Duration::from_secs(10);

const PREFIX: &str = "sandbox-";

/// A limit that a sandbox can exceed, which ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Limit {
    Memory,
    Tasks,
}

/// Why cgroups can't be used.
#[derive(Debug, thiserror::Error)]
pub enum CgroupError {
    #[error("this system doesn't use cgroups v2")]
    NotV2,
    #[error(
        "the cgroup {} isn't delegated to this user: {reason}; run the daemon as a \
         systemd service with Delegate=yes",
        .path.display()
    )]
    NotDelegated { path: PathBuf, reason: String },
    #[error(
        "other processes are in the cgroup {}; run the daemon in a cgroup of its own, \
         such as a systemd service with Delegate=yes",
        .0.display()
    )]
    Shared(PathBuf),
}

/// The limits for each sandbox.
#[derive(Debug, Clone)]
struct SandboxLimits {
    memory: ByteSize,
    cpus: f64,
    tasks: u32,
}

/// Creates and removes a cgroup for each sandbox.
#[derive(Debug, Clone)]
pub struct Cgroups {
    base: PathBuf,
    limits: SandboxLimits,
}

impl Cgroups {
    /// Takes over the cgroup that this process is in, which must be delegated
    /// to its user and not shared with other processes.
    pub fn take_over(limits: &Limits) -> Result<Self, CgroupError> {
        let base = own_cgroup()?;
        check_delegation(&base)?;
        let not_delegated = |reason: String| CgroupError::NotDelegated {
            path: base.clone(),
            reason,
        };

        // A daemon that was killed may have left this. Its processes would have
        // been killed with it.
        let daemon = base.join("daemon");
        match fs::create_dir(&daemon) {
            Err(error) if error.kind() != io::ErrorKind::AlreadyExists => {
                return Err(not_delegated(format!("couldn't create a cgroup: {error}")));
            }
            _ => {}
        }
        fs::write(daemon.join("cgroup.procs"), "0")
            .map_err(|error| not_delegated(format!("couldn't move into a cgroup: {error}")))?;

        let controllers = CONTROLLERS.map(|name| format!("+{name}")).join(" ");
        if let Err(error) = fs::write(base.join("cgroup.subtree_control"), controllers) {
            return Err(
                if error.raw_os_error() == Some(rustix::io::Errno::BUSY.raw_os_error()) {
                    CgroupError::Shared(base)
                } else {
                    not_delegated(format!("couldn't enable the controllers: {error}"))
                },
            );
        }
        Ok(Self {
            base,
            limits: SandboxLimits {
                memory: limits.memory,
                cpus: limits.cpus,
                tasks: limits.tasks,
            },
        })
    }

    /// Creates a sandbox's cgroup, with its limits.
    pub(super) fn create(&self, id: &SandboxId) -> io::Result<PathBuf> {
        let path = self.path(id);
        fs::create_dir(&path)?;
        let limits = &self.limits;
        let quota = (limits.cpus * CPU_PERIOD as f64).round().max(1000.0);
        for (file, value) in [
            ("memory.max", limits.memory.bytes().to_string()),
            // Anything that has been swapped out still counts.
            ("memory.swap.max", "0".into()),
            // The sandbox can't go on without whichever process gets killed.
            ("memory.oom.group", "1".into()),
            ("pids.max", limits.tasks.to_string()),
            ("cpu.max", format!("{quota:.0} {CPU_PERIOD}")),
        ] {
            match fs::write(path.join(file), value) {
                // There is no swap accounting, so there is nothing to limit.
                Err(error)
                    if file == "memory.swap.max" && error.kind() == io::ErrorKind::NotFound => {}
                result => result?,
            }
        }
        Ok(path)
    }

    /// Stops every process of a sandbox, however it behaves, and removes its
    /// cgroup. Succeeds if there is none.
    pub(super) async fn destroy(&self, id: &SandboxId) -> io::Result<()> {
        let path = self.path(id);
        match fs::write(path.join("cgroup.kill"), "1") {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            result => result?,
        }
        let started = Instant::now();
        while is_populated(&path)? {
            if started.elapsed() > KILL_TIMEOUT {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "the processes of a sandbox didn't stop",
                ));
            }
            sleep(Duration::from_millis(10)).await;
        }
        match fs::remove_dir(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            result => result,
        }
    }

    /// Finds the cgroups of sandboxes.
    pub(super) fn sandboxes(&self) -> io::Result<Vec<SandboxId>> {
        let mut ids = Vec::new();
        for entry in fs::read_dir(&self.base)? {
            let name = entry?.file_name();
            let id = name.to_str().and_then(|name| name.strip_prefix(PREFIX));
            ids.extend(id.and_then(SandboxId::parse));
        }
        Ok(ids)
    }

    /// Tells whether a sandbox ended because it exceeded a limit. This has to
    /// be asked before the sandbox is destroyed.
    pub(super) fn exceeded(&self, id: &SandboxId) -> Option<Limit> {
        let path = self.path(id);
        let count = |file: &str, key: &str| {
            let events = fs::read_to_string(path.join(file)).ok()?;
            events.lines().find_map(|line| {
                let (name, count) = line.split_once(' ')?;
                (name == key).then(|| count.parse::<u64>().ok()).flatten()
            })
        };
        if count("memory.events", "oom_kill").is_some_and(|n| n > 0) {
            Some(Limit::Memory)
        } else if count("pids.events", "max").is_some_and(|n| n > 0) {
            Some(Limit::Tasks)
        } else {
            None
        }
    }

    fn path(&self, id: &SandboxId) -> PathBuf {
        self.base.join(format!("{PREFIX}{id}"))
    }
}

/// Finds this process's cgroup.
fn own_cgroup() -> Result<PathBuf, CgroupError> {
    let membership = fs::read_to_string("/proc/self/cgroup").map_err(|_| CgroupError::NotV2)?;
    // In cgroups v2, there is only the unified hierarchy, with ID 0.
    let path = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or(CgroupError::NotV2)?;
    let base = Path::new(ROOT).join(path.trim_start_matches('/'));
    if !base.join("cgroup.controllers").exists() {
        return Err(CgroupError::NotV2);
    }
    Ok(base)
}

/// Checks without changing anything. Used by `elytra doctor` as well.
pub fn check_delegation(base: &Path) -> Result<(), CgroupError> {
    let not_delegated = |reason: String| CgroupError::NotDelegated {
        path: base.to_owned(),
        reason,
    };
    let available = fs::read_to_string(base.join("cgroup.controllers"))
        .map_err(|error| not_delegated(format!("couldn't read its controllers: {error}")))?;
    let available: Vec<_> = available.split_whitespace().collect();
    let missing: Vec<_> = CONTROLLERS
        .into_iter()
        .filter(|name| !available.contains(name))
        .collect();
    if !missing.is_empty() {
        let missing = missing.join(", ");
        return Err(not_delegated(format!("it lacks the controllers {missing}")));
    }
    for file in ["cgroup.procs", "cgroup.subtree_control"] {
        rustix::fs::access(base.join(file), rustix::fs::Access::WRITE_OK)
            .map_err(|_| not_delegated(format!("{file} isn't writable")))?;
    }
    Ok(())
}

/// Checks this process's own cgroup.
pub fn check_own_delegation() -> Result<PathBuf, CgroupError> {
    let base = own_cgroup()?;
    check_delegation(&base)?;
    Ok(base)
}

fn is_populated(path: &Path) -> io::Result<bool> {
    let events = match fs::read_to_string(path.join("cgroup.events")) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        result => result?,
    };
    Ok(events.lines().any(|line| line == "populated 1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cgroups(base: &Path) -> Cgroups {
        Cgroups {
            base: base.into(),
            limits: SandboxLimits {
                memory: ByteSize::mib(256),
                cpus: 1.5,
                tasks: 64,
            },
        }
    }

    /// A directory stands in for the cgroup file system.
    #[tokio::test]
    async fn sandbox_cgroups_get_their_limits() {
        let dir = tempfile::tempdir().unwrap();
        let cgroups = cgroups(dir.path());
        let id = SandboxId::random();
        let path = cgroups.path(&id);
        assert!(cgroups.create(&id).is_ok());
        let read = |file: &str| fs::read_to_string(path.join(file)).unwrap();
        assert_eq!(read("memory.max"), "268435456");
        assert_eq!(read("cpu.max"), "150000 100000");
        assert_eq!(read("pids.max"), "64");
        assert_eq!(read("memory.oom.group"), "1");
        assert_eq!(cgroups.sandboxes().unwrap(), std::slice::from_ref(&id));

        assert_eq!(cgroups.exceeded(&id), None);
        fs::write(path.join("pids.events"), "max 3\n").unwrap();
        assert_eq!(cgroups.exceeded(&id), Some(Limit::Tasks));
        fs::write(path.join("memory.events"), "low 0\noom 1\noom_kill 1\n").unwrap();
        assert_eq!(cgroups.exceeded(&id), Some(Limit::Memory));

        // Removing it is up to the kernel, which a directory doesn't do.
        assert!(cgroups.destroy(&id).await.is_err());
        let other = SandboxId::random();
        cgroups.destroy(&other).await.unwrap();
    }

    #[test]
    fn delegation_needs_controllers_and_write_access() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path();
        fs::write(
            base.join("cgroup.controllers"),
            "cpuset cpu io memory pids\n",
        )
        .unwrap();
        for file in ["cgroup.procs", "cgroup.subtree_control"] {
            fs::write(base.join(file), "").unwrap();
        }
        check_delegation(base).unwrap();

        fs::write(base.join("cgroup.controllers"), "cpu io\n").unwrap();
        let error = check_delegation(base).unwrap_err().to_string();
        assert!(
            error.contains("lacks the controllers memory, pids"),
            "{error}"
        );
    }
}
