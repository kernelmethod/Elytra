//! Real sandboxes for tests.

use std::{
    collections::BTreeSet,
    fs,
    future::pending,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::{Duration, Instant},
};

use elytra::{
    config::{ByteSize, Packages, Platform},
    environment::{BuildLimits, Environment, EnvironmentBuilder},
    runtime::{CommandResult, HostMount, Runtime, RuntimeOptions, SandboxId, ShellCommand},
};
use tempfile::TempDir;

use super::{has_nix_store, names, prerequisite};

pub const ELYTRA: &str = env!("CARGO_BIN_EXE_elytra");
pub const RUNSC: &str = env!("ELYTRA_RUNSC");
pub const DISK: ByteSize = ByteSize::mib(32);

/// A runtime and an environment in a state directory of their own.
pub struct Fixture {
    pub runtime: Runtime,
    pub environment: Arc<Environment>,
    pub state: TempDir,
}

impl Fixture {
    /// Returns `None` if the test can't run here.
    pub async fn new(packages: &[&str]) -> Option<Self> {
        Self::in_directory(tempfile::tempdir().unwrap(), packages).await
    }

    pub async fn in_directory(state: TempDir, packages: &[&str]) -> Option<Self> {
        Self::on_platform(state, packages, Platform::Systrap).await
    }

    pub async fn on_platform(
        state: TempDir,
        packages: &[&str],
        platform: Platform,
    ) -> Option<Self> {
        if !can_run_sandboxes() {
            return None;
        }
        let environment = EnvironmentBuilder::new(
            &state.path().join("envs"),
            Packages::default(),
            BuildLimits::default(),
        )
        .unwrap()
        .get(&names(packages))
        .await
        .unwrap();
        let runtime = runtime_on(state.path(), ELYTRA, platform);
        Some(Self {
            runtime,
            environment,
            state,
        })
    }

    pub async fn start(&self) -> SandboxId {
        self.start_with(&[]).await
    }

    pub async fn start_with(&self, mounts: &[HostMount]) -> SandboxId {
        let id = SandboxId::random();
        self.runtime
            .start(&id, &self.environment, mounts)
            .await
            .unwrap();
        id
    }

    pub async fn bash(&self, id: &SandboxId, script: &str) -> Output {
        let mut command = self.runtime.exec(id, &["bash", "-c", script]);
        tokio::time::timeout(Duration::from_secs(60), command.output())
            .await
            .expect("the command should finish")
            .unwrap()
    }

    /// Runs a command in the sandbox's shell.
    pub async fn run(&self, id: &SandboxId, command: &str) -> CommandResult {
        self.run_for(id, command, Duration::from_secs(60)).await
    }

    pub async fn run_for(&self, id: &SandboxId, command: &str, timeout: Duration) -> CommandResult {
        let command = ShellCommand {
            command: command.into(),
            stdin: String::new(),
            timeout,
        };
        self.runtime
            .run(id, &self.environment, &command, pending())
            .await
            .unwrap()
    }

    /// Runs a script that should succeed and returns what it printed.
    #[track_caller]
    pub fn check(output: &Output) -> &str {
        assert!(output.status.success(), "{output:?}");
        std::str::from_utf8(&output.stdout).unwrap().trim_end()
    }

    pub fn leftover_files(&self) -> Vec<PathBuf> {
        let sandboxes = fs::read_dir(self.state.path().join("sandboxes")).unwrap();
        sandboxes.map(|entry| entry.unwrap().path()).collect()
    }
}

impl Drop for Fixture {
    /// Stops what a failed test left running.
    fn drop(&mut self) {
        for path in self.leftover_files() {
            let _ = Command::new(RUNSC)
                .arg("--rootless")
                .arg(format!(
                    "--root={}",
                    self.state.path().join("runsc").display()
                ))
                .args(["delete", "--force"])
                .arg(path.file_name().unwrap())
                .output();
        }
    }
}

pub fn runtime(state: &Path, launcher: &str) -> Runtime {
    runtime_on(state, launcher, Platform::Systrap)
}

pub fn runtime_on(state: &Path, launcher: &str, platform: Platform) -> Runtime {
    Runtime::new(RuntimeOptions {
        state_dir: state.into(),
        launcher: launcher.into(),
        platform,
        disk: DISK,
        cgroups: None,
        proxy: None,
    })
    .unwrap()
}

pub fn can_run_sandboxes() -> bool {
    has_nix_store() && has_user_namespaces()
}

/// Some systems allow the namespace but not mounting in it, so this mounts
/// something.
fn has_user_namespaces() -> bool {
    let view = tempfile::tempdir().unwrap();
    let runsc = Path::new(RUNSC).strip_prefix("/nix/store").unwrap();
    fs::create_dir(view.path().join(runsc.iter().next().unwrap())).unwrap();
    let output = Command::new(ELYTRA)
        .args(["__launch", "--view"])
        .arg(view.path())
        .args(["--", RUNSC, "--version"])
        .output()
        .unwrap();
    prerequisite(
        output.status.success(),
        "no support for unprivileged user namespaces",
    )
}

/// Finds the host processes that belong to the sandbox with this main process,
/// by their user namespace, command line or mounts.
pub fn host_processes(state: &Path, main: Option<u32>) -> BTreeSet<u32> {
    let namespace = |pid: u32| fs::read_link(format!("/proc/{pid}/ns/user")).ok();
    let sandbox = main.and_then(namespace);
    let state = state.to_str().unwrap();
    let mentions_state = |pid: u32, file: &str| {
        fs::read(format!("/proc/{pid}/{file}"))
            .is_ok_and(|contents| String::from_utf8_lossy(&contents).contains(state))
    };
    fs::read_dir("/proc")
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().to_str()?.parse().ok())
        .filter(|&pid| {
            (sandbox.is_some() && namespace(pid) == sandbox)
                || mentions_state(pid, "cmdline")
                || mentions_state(pid, "mountinfo")
        })
        .collect()
}

/// Waits for processes to go away, because the kernel may take a moment.
pub async fn assert_exit(processes: &BTreeSet<u32>) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let alive: Vec<_> = processes
            .iter()
            .filter(|pid| Path::new(&format!("/proc/{pid}")).exists())
            .collect();
        if alive.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "still running: {alive:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
