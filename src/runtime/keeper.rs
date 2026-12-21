//! Talks to a sandbox's `__launch` process, which keeps its view of the store.
//! `launch.rs` describes the requests and answers.

use std::{
    fmt::Write as _,
    path::PathBuf,
    process::{ExitStatus, Stdio},
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    process::{Child, ChildStderr, ChildStdin, ChildStdout, Command},
};

/// The longest answer that is read.
const MAX_ANSWER: u64 = 4096;

/// A running `__launch` process. Dropping this kills it, after which no more
/// store paths can be added to the sandbox. The sandbox goes on running.
pub(super) struct Keeper {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Why a request failed.
#[derive(Debug, thiserror::Error)]
pub(super) enum KeeperError {
    /// The request was refused, and the process can still be used.
    #[error("{0}")]
    Refused(String),
    /// The process no longer works.
    #[error("{0}")]
    Broken(String),
}

impl Keeper {
    /// Runs `command`, which starts `__launch`, and has it mount `closure` and
    /// start the sandbox. If that fails, the error has the details.
    pub(super) async fn start(mut command: Command, closure: &[PathBuf]) -> Result<Self, String> {
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("couldn't run the launcher: {error}"))?;
        let (Some(stdin), Some(stdout), Some(stderr)) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take())
        else {
            return Err("the launcher has no standard input or output".into());
        };
        let mut keeper = Self {
            child,
            stdin,
            stdout: BufReader::new(stdout),
        };
        match keeper.request(closure).await {
            Ok(()) => Ok(keeper),
            Err(error) => Err(keeper.failure(error, stderr).await),
        }
    }

    /// Mounts the paths of `closure` that the sandbox doesn't have yet.
    pub(super) async fn mount(&mut self, closure: &[PathBuf]) -> Result<(), KeeperError> {
        self.request(closure).await
    }

    async fn request(&mut self, closure: &[PathBuf]) -> Result<(), KeeperError> {
        let mut request = Vec::new();
        for path in closure {
            request.extend_from_slice(path.as_os_str().as_encoded_bytes());
            request.push(b'\n');
        }
        request.push(b'\n');
        // The process may have exited, in which case its answer says why.
        let written = async {
            self.stdin.write_all(&request).await?;
            self.stdin.flush().await
        }
        .await;

        let mut answer = String::new();
        let read = (&mut self.stdout)
            .take(MAX_ANSWER)
            .read_line(&mut answer)
            .await
            .map_err(|error| KeeperError::Broken(format!("couldn't read the answer: {error}")))?;
        match answer.strip_suffix('\n') {
            Some("ok") => Ok(()),
            Some(answer) => match answer.strip_prefix("error: ") {
                Some(message) => Err(KeeperError::Refused(message.into())),
                None => Err(KeeperError::Broken(format!("unexpected answer {answer:?}"))),
            },
            None if read == 0 => Err(KeeperError::Broken(match written {
                Ok(()) => "the launcher exited".into(),
                Err(error) => format!("the launcher exited: {error}"),
            })),
            None => Err(KeeperError::Broken("the answer is too long".into())),
        }
    }

    /// Explains why the process failed to start the sandbox, once it has exited.
    async fn failure(mut self, error: KeeperError, mut stderr: ChildStderr) -> String {
        // It may not have exited if it answered something unexpected. If it
        // did exit, it wrote its error before its output ended.
        let _ = self.child.start_kill();
        let mut log = Vec::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_end(&mut log).await;
        let status: Option<ExitStatus> = self.child.wait().await.ok();
        let mut message = error.to_string();
        if let Some(status) = status {
            let _ = write!(message, " ({status})");
        }
        let log = String::from_utf8_lossy(&log);
        let log = log.trim_end();
        if !log.is_empty() {
            let _ = write!(message, ": {log}");
        }
        message
    }
}
