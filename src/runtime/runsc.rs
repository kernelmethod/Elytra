//! The `runsc` command line.

use std::{
    ffi::OsString,
    os::fd::{AsRawFd, BorrowedFd},
    path::{Path, PathBuf},
    process::{Output, Stdio},
};

use serde::{Deserialize, Deserializer};
use tokio::process::Command;

use super::{
    RuntimeError, SandboxId,
    bundle::{AWAIT_INIT, INSTALL_FD},
};
use crate::config::{ByteSize, Platform};

/// The pinned `runsc`.
pub(crate) const RUNSC: &str = env!("ELYTRA_RUNSC");

/// A sandbox as runsc sees it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Container {
    pub id: String,
    pub status: ContainerStatus,
    /// The sandbox's main process on the host, if it is running.
    #[serde(deserialize_with = "pid")]
    pub pid: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ContainerStatus {
    Creating,
    Created,
    Running,
    Paused,
    Stopped,
}

/// runsc uses -1 for a sandbox that stopped.
fn pid<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    let pid = i64::deserialize(deserializer)?;
    Ok(u32::try_from(pid).ok().filter(|&pid| pid != 0))
}

pub(super) struct Runsc {
    /// Where runsc keeps its own state.
    root: PathBuf,
    platform: Platform,
    /// Whether sandboxes may connect to Unix sockets in their mounts, which is
    /// how they reach the proxy.
    host_sockets: bool,
}

impl Runsc {
    pub(super) fn new(root: PathBuf, platform: Platform, host_sockets: bool) -> Self {
        Self {
            root,
            platform,
            host_sockets,
        }
    }

    /// The option that says where runsc keeps its state. Every process of every
    /// sandbox that runs code outside gVisor has it as an argument.
    pub(super) fn root_option(&self) -> OsString {
        let mut option = OsString::from("--root=");
        option.push(&self.root);
        option
    }

    /// The options that every invocation uses.
    fn options(&self) -> Vec<OsString> {
        let platform = match self.platform {
            Platform::Systrap => "--platform=systrap",
            Platform::Kvm => "--platform=kvm",
        };
        vec![
            self.root_option(),
            "--rootless".into(),
            // Elytra manages cgroups, so runsc must not move the sandbox.
            "--ignore-cgroups".into(),
            "--network=none".into(),
            platform.into(),
        ]
    }

    /// Returns the command line that starts a sandbox. It has to be run by
    /// `__launch`, which provides the store that the bundle refers to.
    pub(super) fn run(
        &self,
        id: &SandboxId,
        bundle: &Path,
        overlay: &Path,
        disk: ByteSize,
        log: &Path,
    ) -> Vec<OsString> {
        let mut overlay_option = OsString::from("--overlay2=root:dir=");
        overlay_option.push(overlay);
        overlay_option.push(format!(",size={}", disk.bytes()));
        let mut log_option = OsString::from("--log=");
        log_option.push(log);

        let mut args = vec![RUNSC.into()];
        args.extend(self.options());
        args.extend([overlay_option, log_option]);
        if self.host_sockets {
            args.push("--host-uds=open".into());
        }
        args.extend(["run", "--detach", "--bundle"].map(OsString::from));
        args.extend([bundle.into(), id.as_str().into()]);
        args
    }

    pub(super) fn exec(&self, id: &SandboxId, args: &[&str]) -> Command {
        let mut command = self.command();
        command.args(["exec", id.as_str()]).args(args);
        command
    }

    /// Prepares the command described by a file. Its process ID in the sandbox
    /// is written to `pid_file` if it starts. It gets `channel` as descriptor
    /// [`INSTALL_FD`], which only stays open in the daemon while the command
    /// does.
    ///
    /// Other users on the host can see command lines, so this is the way to run
    /// anything that comes from a client.
    pub(super) fn exec_file(
        &self,
        id: &SandboxId,
        process: &Path,
        pid_file: &Path,
        channel: BorrowedFd<'_>,
    ) -> Command {
        let mut command = self.command();
        let channel = channel.as_raw_fd();
        command
            .args(["exec", "--process"])
            .arg(process)
            .arg("--internal-pid-file")
            .arg(pid_file)
            .arg(format!("--pass-fd={channel}:{INSTALL_FD}"))
            .arg(id.as_str());
        // runsc has to inherit the descriptor. Clearing the flag only in the
        // child keeps it from reaching other programs that start meanwhile.
        #[expect(unsafe_code)]
        // SAFETY: this only makes a system call, which is safe after `fork`. The
        // descriptor stays open until the command has started.
        unsafe {
            command.pre_exec(move || {
                let channel = BorrowedFd::borrow_raw(channel);
                rustix::io::fcntl_setfd(channel, rustix::io::FdFlags::empty())?;
                Ok(())
            });
        }
        command
    }

    /// Prepares one of Elytra's own scripts. Unlike with `exec`, the sandbox
    /// can't prevent this by deleting the initial working directory.
    pub(super) fn script(&self, id: &SandboxId, script: &str, args: &[&str]) -> Command {
        let mut command = self.command();
        command
            .args(["exec", "--cwd=/", id.as_str()])
            .args(["bash", "--norc", "-c", script, "bash"])
            .args(args);
        command
    }

    /// Waits until a sandbox's first process is ready.
    pub(super) async fn await_init(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        run(self.script(id, AWAIT_INIT, &[]), "start the sandbox")
            .await
            .map(drop)
    }

    pub(super) async fn list(&self) -> Result<Vec<Container>, RuntimeError> {
        const ACTION: &str = "list the sandboxes";

        let mut command = self.command();
        command.args(["list", "--format=json"]);
        let output = run(command, ACTION).await?;
        parse_list(&output.stdout).map_err(|error| {
            tracing::error!(%error, "unexpected output from `runsc list`");
            RuntimeError::Failed(ACTION)
        })
    }

    /// Stops a sandbox and removes runsc's record of it. Succeeds if there is
    /// no such sandbox.
    pub(super) async fn delete(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        let mut command = self.command();
        command.args(["delete", "--force", id.as_str()]);
        run(command, "stop the sandbox").await.map(drop)
    }

    fn command(&self) -> Command {
        let mut command = Command::new(RUNSC);
        command
            .args(self.options())
            .env_clear()
            .stdin(Stdio::null())
            .kill_on_drop(true);
        command
    }
}

fn parse_list(json: &[u8]) -> serde_json::Result<Vec<Container>> {
    // runsc prints `null` if there are none.
    let containers: Option<_> = serde_json::from_slice(json)?;
    Ok(containers.unwrap_or_default())
}

async fn run(mut command: Command, action: &'static str) -> Result<Output, RuntimeError> {
    let output = command.output().await.map_err(|error| {
        tracing::error!(%error, "couldn't run runsc");
        RuntimeError::Failed(action)
    })?;
    if !output.status.success() {
        let log = String::from_utf8_lossy(&output.stderr);
        tracing::error!(status = %output.status, log = log.trim_end(), "couldn't {action}");
        return Err(RuntimeError::Failed(action));
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_lists() {
        assert_eq!(parse_list(b"null\n").unwrap(), []);
        let list = br#"[
            {"ociVersion": "1.2.1", "id": "a", "status": "running", "pid": 7, "bundle": "/a"},
            {"ociVersion": "1.2.1", "id": "b", "status": "stopped", "pid": -1, "bundle": "/b"}
        ]"#;
        let container = |id: &str, status, pid| Container {
            id: id.into(),
            status,
            pid,
        };
        assert_eq!(
            parse_list(list).unwrap(),
            [
                container("a", ContainerStatus::Running, Some(7)),
                container("b", ContainerStatus::Stopped, None),
            ]
        );
    }

    #[test]
    fn run_options() {
        let runsc = Runsc::new("/state/runsc".into(), Platform::Kvm, false);
        let id = SandboxId::random();
        let proxied = Runsc::new("/state/runsc".into(), Platform::Kvm, true);
        let with_sockets = proxied.run(
            &id,
            Path::new("/state/bundle"),
            Path::new("/state/overlay"),
            ByteSize::mib(1),
            Path::new("/state/log"),
        );
        assert_eq!(with_sockets[8], "--host-uds=open");
        let args = runsc.run(
            &id,
            Path::new("/state/bundle"),
            Path::new("/state/overlay"),
            ByteSize::mib(1),
            Path::new("/state/log"),
        );
        assert_eq!(
            args,
            [
                RUNSC,
                "--root=/state/runsc",
                "--rootless",
                "--ignore-cgroups",
                "--network=none",
                "--platform=kvm",
                "--overlay2=root:dir=/state/overlay,size=1048576",
                "--log=/state/log",
                "run",
                "--detach",
                "--bundle",
                "/state/bundle",
                id.as_str(),
            ]
        );
    }
}
