//! Makes separate processes in a sandbox behave like one shell.
//!
//! Each command runs in a bash process of its own, which starts by restoring the
//! state of the last one. Code in the sandbox can change that state, as well as
//! how the scripts here behave, so nothing the host does relies on either: their
//! output is limited, and a script that fails or hangs costs the sandbox its
//! life.

use std::{
    fs, io,
    os::fd::{AsFd, OwnedFd},
    path::{Path, PathBuf},
    pin::pin,
    process::Stdio,
    time::{Duration, Instant},
};

use tokio::{
    io::AsyncWriteExt,
    process::{Child, ChildStdin},
    time::{sleep, timeout},
};

use super::{
    ContainerStatus, Runtime, RuntimeError, SandboxId, bundle,
    output::{Capture, StreamOutput},
    random_id,
};
use crate::{environment::Environment, files::remove_directory};

/// The longest command, in bytes.
pub const MAX_COMMAND: usize = 64 * 1024;

/// Evaluates `prepare.bash` and then the command, which is on the first line so
/// that line numbers in error messages are right. Bash reads the whole group at
/// once, so that `set -v` doesn't print the rest of it.
const DRIVER: &str = r#"{ eval "$1"; __elytra_command=$2; shift 2; eval "$__elytra_command"; { __elytra_code=$?; set +evx; } 2> /dev/null; __elytra_finish "$__elytra_code"; }"#;
const PREPARE: &str = include_str!("scripts/prepare.bash");
const FINISH: &str = include_str!("scripts/finish.bash");
const KILL: &str = include_str!("scripts/kill.bash");

const ACTION: &str = "run the command";

/// How long a command may take to react to `SIGTERM`, in tenths of a second.
const TERM_GRACE: u8 = 20;

/// How long Elytra's own scripts may take before the sandbox counts as broken.
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(15);

/// How long `runsc exec` may take to exit after its command was killed.
const EXIT_GRACE: Duration = Duration::from_secs(2);

/// How long to wait for the rest of the output after a command finishes. The
/// end of the stream may never come, because background processes can hold it
/// open.
const DRAIN: Duration = Duration::from_millis(200);

/// A command for the shell, as the client sent it.
///
/// This can't be printed for debugging, because it may contain secrets.
#[derive(Clone, PartialEq, Eq)]
pub struct ShellCommand {
    pub command: String,
    pub stdin: String,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandResult {
    pub ending: Ending,
    pub stdout: StreamOutput,
    pub stderr: StreamOutput,
    pub duration: Duration,
    /// Where the next command will start.
    pub cwd: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The command finished with this exit code.
    Exited(i32),
    TimedOut,
    Cancelled,
}

/// The files that describe a call, which are deleted when it is over.
struct CallFiles(PathBuf);

impl CallFiles {
    fn create(sandbox: &Path, call: &str, process: &bundle::Process) -> io::Result<Self> {
        let directory = sandbox.join(format!("call-{call}"));
        // This fails if the sandbox has been destroyed, instead of creating its
        // directory again. Only the daemon's user can access that directory.
        fs::create_dir(&directory)?;
        let files = Self(directory);
        fs::write(files.process(), serde_json::to_vec(process)?)?;
        Ok(files)
    }

    fn process(&self) -> PathBuf {
        self.0.join("process.json")
    }

    fn pid(&self) -> PathBuf {
        self.0.join("pid")
    }

    /// Returns the command's process ID in the sandbox, which is also its
    /// process group. There is none if it hasn't started.
    fn group(&self) -> Option<u32> {
        fs::read_to_string(self.pid()).ok()?.trim().parse().ok()
    }
}

impl Drop for CallFiles {
    fn drop(&mut self) {
        if let Err(error) = remove_directory(&self.0) {
            tracing::warn!(%error, "couldn't remove the files of a call");
        }
    }
}

impl Runtime {
    /// Runs a command in a sandbox's shell, with the working directory and
    /// exported variables that the previous one left. Only one can run in a
    /// sandbox at a time.
    ///
    /// The command and the processes it started are killed if it takes too long
    /// or if `cancelled` completes. Dropping the future instead leaves them
    /// running, so only do that if the sandbox is about to be destroyed.
    ///
    /// The command gets `channel` as descriptor [`INSTALL_FD`](super::INSTALL_FD),
    /// for `elytra-install` to ask for packages through.
    ///
    /// If this returns [`RuntimeError::SandboxDied`], the sandbox still has to
    /// be destroyed, but can't be used for anything else.
    pub async fn run(
        &self,
        id: &SandboxId,
        environment: &Environment,
        command: &ShellCommand,
        cancelled: impl Future<Output = ()>,
        channel: OwnedFd,
    ) -> Result<CommandResult, RuntimeError> {
        if command.command.len() > MAX_COMMAND {
            return Err(RuntimeError::InvalidCommand("is too long"));
        }
        if command.command.contains('\0') {
            return Err(RuntimeError::InvalidCommand("contains a null character"));
        }

        let call = random_id();
        let args = ["--norc", "-c", DRIVER, "bash", PREPARE, &command.command];
        let proxied = self.0.proxy.is_some();
        let process = bundle::Process::for_call(environment, &args, &call, proxied);
        let files = CallFiles::create(&self.0.directory(id), &call, &process).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                RuntimeError::SandboxDied
            } else {
                error.into()
            }
        })?;

        let started = Instant::now();
        let mut client = self
            .0
            .runsc
            .exec_file(id, &files.process(), &files.pid(), channel.as_fd())
            .stdin(if command.stdin.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| {
                tracing::error!(%id, %error, "couldn't run runsc");
                RuntimeError::Failed(ACTION)
            })?;
        // Whoever holds the other end must see it close once the sandbox's
        // processes have let go of theirs.
        drop(channel);
        let stdin = client.stdin.take();
        let pipes = client.stdout.take().zip(client.stderr.take());
        let (stdout_pipe, stderr_pipe) = pipes.ok_or(RuntimeError::Failed(ACTION))?;

        let mut stdout = Capture::default();
        let mut stderr = Capture::default();
        let (ending, duration) = {
            let mut transfer = pin!(async {
                let (_, stdout, stderr) = tokio::join!(
                    feed(stdin, &command.stdin),
                    stdout.fill(stdout_pipe),
                    stderr.fill(stderr_pipe),
                );
                if let Err(error) = stdout.and(stderr) {
                    tracing::warn!(%id, %error, "couldn't read a command's output");
                }
            });
            let mut transferred = false;
            let mut supervision = pin!(async {
                let ending = supervise(&mut client, &files, command.timeout, cancelled).await;
                if !matches!(ending, Some(Ending::Exited(_))) {
                    self.stop(id, &call, &files, &mut client).await?;
                }
                Ok::<_, RuntimeError>((ending, started.elapsed()))
            });
            let result = loop {
                tokio::select! {
                    result = &mut supervision => break result?,
                    () = &mut transfer, if !transferred => transferred = true,
                }
            };
            if !transferred {
                let _ = timeout(DRAIN, transfer).await;
            }
            result
        };
        let (stdout, stderr) = (stdout.finish(), stderr.finish());

        let Some(ending) = ending else {
            tracing::error!(%id, log = stderr.text.trim_end(), "couldn't {ACTION}");
            return Err(if self.is_running(id).await? {
                RuntimeError::Failed(ACTION)
            } else {
                self.cause_of_death(id)
            });
        };
        // The state that a killed command saved is gone by now.
        let cwd = self.script(id, FINISH, &[&call]).await?;
        Ok(CommandResult {
            ending,
            stdout,
            stderr,
            duration,
            cwd,
        })
    }

    /// Kills a command and everything it started.
    async fn stop(
        &self,
        id: &SandboxId,
        call: &str,
        files: &CallFiles,
        client: &mut Child,
    ) -> Result<(), RuntimeError> {
        // The command may be just about to start.
        let has_started = async {
            while files.group().is_none() {
                sleep(Duration::from_millis(10)).await;
            }
        };
        tokio::select! {
            _ = client.wait() => {}
            _ = timeout(SCRIPT_TIMEOUT, has_started) => {}
        }
        if let Some(group) = files.group() {
            let args = [call, &group.to_string(), &TERM_GRACE.to_string()];
            self.script(id, KILL, &args).await?;
        }
        if timeout(EXIT_GRACE, client.wait()).await.is_err() {
            return Err(self.give_up(id, "a command didn't stop").await);
        }
        Ok(())
    }

    /// Runs one of the scripts above and returns what it printed. If that
    /// doesn't work, nothing else in the sandbox can be expected to.
    async fn script(
        &self,
        id: &SandboxId,
        script: &str,
        args: &[&str],
    ) -> Result<String, RuntimeError> {
        let mut stdout = Capture::default();
        let mut stderr = Capture::default();
        let result = timeout(SCRIPT_TIMEOUT, async {
            let mut client = self
                .0
                .runsc
                .script(id, script, args)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()?;
            let pipes = client.stdout.take().zip(client.stderr.take());
            let (stdout_pipe, stderr_pipe) =
                pipes.ok_or_else(|| io::Error::other("runsc has no output"))?;
            tokio::try_join!(stdout.fill(stdout_pipe), stderr.fill(stderr_pipe))?;
            client.wait().await
        })
        .await;
        let reason = match result {
            Ok(Ok(status)) if status.success() => return Ok(stdout.finish().text),
            Ok(Ok(status)) => format!("{status}: {}", stderr.finish().text.trim_end()),
            Ok(Err(error)) => error.to_string(),
            Err(_) => "timed out".into(),
        };
        Err(self
            .give_up(id, &format!("a script failed: {reason}"))
            .await)
    }

    /// Destroys a sandbox that no longer works as it should.
    async fn give_up(&self, id: &SandboxId, reason: &str) -> RuntimeError {
        tracing::warn!(%id, reason, "the sandbox died or is broken");
        // The cgroup that knows why goes away with the sandbox.
        let cause = self.cause_of_death(id);
        if let Err(error) = self.destroy(id).await {
            tracing::error!(%id, %error, "couldn't destroy a broken sandbox");
        }
        cause
    }

    /// Explains why a sandbox stopped working, if a limit says why.
    fn cause_of_death(&self, id: &SandboxId) -> RuntimeError {
        let cgroups = self.0.cgroups.as_ref();
        match cgroups.and_then(|cgroups| cgroups.exceeded(id)) {
            Some(limit) => RuntimeError::LimitExceeded(limit),
            None => RuntimeError::SandboxDied,
        }
    }

    async fn is_running(&self, id: &SandboxId) -> Result<bool, RuntimeError> {
        let sandboxes = self.list().await?;
        Ok(sandboxes
            .iter()
            .any(|sandbox| sandbox.id == id.as_str() && sandbox.status == ContainerStatus::Running))
    }
}

/// Waits for a reason to stop waiting. Returns `None` if the client exited
/// without having run the command.
async fn supervise(
    client: &mut Child,
    files: &CallFiles,
    limit: Duration,
    cancelled: impl Future<Output = ()>,
) -> Option<Ending> {
    tokio::select! {
        // The exit code alone doesn't tell whether the command ran, because it
        // may have chosen the same one that runsc uses for its own errors.
        status = client.wait() => {
            let code = status.ok()?.code()?;
            files.group().map(|_| Ending::Exited(code))
        }
        () = sleep(limit) => Some(Ending::TimedOut),
        () = cancelled => Some(Ending::Cancelled),
    }
}

/// Writes the command's input. It may not read all of it, which is fine.
async fn feed(stdin: Option<ChildStdin>, data: &str) {
    if let Some(mut stdin) = stdin {
        let _ = stdin.write_all(data.as_bytes()).await;
    }
}
