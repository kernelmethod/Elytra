//! Starts sandboxes, runs commands in them and removes them again.

mod bundle;
pub mod cgroup;
mod keeper;
pub mod launch;
mod output;
mod processes;
mod runsc;
mod shell;

use std::{
    borrow::Borrow,
    collections::{BTreeSet, HashMap},
    fmt,
    fs::{self, File},
    io,
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::Duration,
};

use tokio::{
    net::UnixListener,
    process::Command,
    sync::{Mutex as AsyncMutex, oneshot},
    task::JoinHandle,
};

use crate::{
    config::{ByteSize, Platform},
    environment::Environment,
    files::{create_private_directory, remove_directory},
    proxy::Proxy,
};

use cgroup::{Cgroups, Limit};
use keeper::{Keeper, KeeperError};
use runsc::Runsc;

pub use bundle::{HostMount, INSTALL_FD, PROFILE, WORKDIR};
pub use output::{KEEP_OUTPUT, StreamOutput};
pub(crate) use runsc::RUNSC;
pub use runsc::{Container, ContainerStatus};
pub use shell::{CommandResult, Ending, MAX_COMMAND, ShellCommand};

/// How long a sandbox may take to start. It normally takes well under a second.
const START_TIMEOUT: Duration = Duration::from_secs(60);

/// How long mounting more store paths in a sandbox may take.
const MOUNT_TIMEOUT: Duration = Duration::from_secs(60);

/// Names a sandbox and its directory. IDs can't be guessed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SandboxId(String);

impl SandboxId {
    pub fn random() -> Self {
        Self(random_id())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Recognises the IDs that `random` creates, and the 32 hex digits that
    /// earlier versions used, so that sandboxes they left are cleaned up.
    fn parse(name: &str) -> Option<Self> {
        let current =
            name.len() == ID_LENGTH && name.bytes().all(|byte| ID_ALPHABET.contains(&byte));
        let legacy = name.len() == 32
            && name
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        (current || legacy).then(|| Self(name.into()))
    }
}

/// Lets a map be searched for an ID that a client sent.
impl Borrow<str> for SandboxId {
    fn borrow(&self) -> &str {
        &self.0
    }
}

/// Characters of IDs: safe in URLs, paths and command lines, never a leading
/// `-` that a program could take for an option, and in one case, so that
/// nothing is lost when an ID is retyped.
const ID_ALPHABET: &[u8; 36] = b"0123456789abcdefghijklmnopqrstuvwxyz";

/// Gives 14 × log2(36) ≈ 72.4 bits of entropy.
const ID_LENGTH: usize = 14;

#[expect(
    clippy::expect_used,
    reason = "IDs must not be guessable, so there is no safe way to go on"
)]
fn random_id() -> String {
    // Bytes from 252 up are dropped, so that every character is equally
    // likely: 252 is the largest multiple of 36 that fits in a byte.
    const LIMIT: u8 = 252;
    let mut id = String::with_capacity(ID_LENGTH);
    while id.len() < ID_LENGTH {
        let mut bytes = [0; 2 * ID_LENGTH];
        getrandom::fill(&mut bytes).expect("the kernel always provides random bytes");
        id.extend(
            bytes
                .into_iter()
                .filter(|&byte| byte < LIMIT)
                .filter_map(|byte| usize::from(byte).checked_rem(ID_ALPHABET.len()))
                .filter_map(|index| ID_ALPHABET.get(index))
                .map(|&character| char::from(character)),
        );
    }
    id.truncate(ID_LENGTH);
    id
}

impl fmt::Display for SandboxId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeOptions {
    /// Where sandboxes are kept. Must be absolute.
    pub state_dir: PathBuf,
    /// The `elytra` binary, which is run again as `elytra __launch`.
    pub launcher: PathBuf,
    pub platform: Platform,
    /// How much each sandbox can write to its file system.
    pub disk: ByteSize,
    /// Limits everything else, if set.
    pub cgroups: Option<Cgroups>,
    /// Gives sandboxes HTTPS to allowlisted hosts, if set. Otherwise they have
    /// no network.
    pub proxy: Option<Proxy>,
}

/// Why an operation on a sandbox failed.
///
/// As with environments, details that could reveal host paths are logged
/// instead of being part of the message.
#[derive(Debug, thiserror::Error)]
pub enum RuntimeError {
    #[error("couldn't {0}")]
    Failed(&'static str),
    #[error(
        "starting the sandbox took longer than {}",
        humantime::format_duration(START_TIMEOUT)
    )]
    TimedOut,
    #[error("couldn't prepare the sandbox's files")]
    Io(#[from] io::Error),
    #[error("starting the sandbox was interrupted")]
    Interrupted,
    #[error("the sandbox stopped working, so its files and processes are lost")]
    SandboxDied,
    #[error(
        "the sandbox exceeded its limit on {}, so it was stopped and its files and processes \
         are lost",
        match .0 { Limit::Memory => "memory", Limit::Tasks => "processes and threads" }
    )]
    LimitExceeded(Limit),
    #[error("the command {0}")]
    InvalidCommand(&'static str),
}

/// Manages sandboxes in a state directory. Clones share their state.
#[derive(Clone)]
pub struct Runtime(Arc<Inner>);

struct Inner {
    sandboxes: PathBuf,
    launcher: PathBuf,
    disk: ByteSize,
    runsc: Runsc,
    cgroups: Option<Cgroups>,
    proxy: Option<Proxy>,
    /// Serves each sandbox's proxy socket, along with its tunnels.
    proxy_tasks: Mutex<HashMap<SandboxId, JoinHandle<()>>>,
    /// Can add store paths to each sandbox.
    keepers: Mutex<HashMap<SandboxId, Arc<AsyncMutex<Keeper>>>>,
}

impl Runtime {
    pub fn new(options: RuntimeOptions) -> io::Result<Self> {
        let state_dir = &options.state_dir;
        // runsc separates the parts of its `--overlay2` option with these and
        // has no way to escape them.
        if !state_dir.is_absolute()
            || state_dir
                .as_os_str()
                .as_encoded_bytes()
                .iter()
                .any(|byte| matches!(byte, b',' | b':'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the state directory must be an absolute path without `,` or `:`",
            ));
        }

        let sandboxes = state_dir.join("sandboxes");
        let runsc_root = state_dir.join("runsc");
        create_private_directory(&sandboxes)?;
        create_private_directory(&runsc_root)?;
        Ok(Self(Arc::new(Inner {
            sandboxes,
            launcher: options.launcher,
            disk: options.disk,
            runsc: Runsc::new(runsc_root, options.platform, options.proxy.is_some()),
            cgroups: options.cgroups,
            proxy: options.proxy,
            proxy_tasks: Mutex::default(),
            keepers: Mutex::default(),
        })))
    }

    /// Starts a sandbox that has the environment's tools.
    ///
    /// Nothing is left behind if this fails or if its future is dropped.
    pub async fn start(
        &self,
        id: &SandboxId,
        environment: &Environment,
        mounts: &[HostMount],
    ) -> Result<(), RuntimeError> {
        let (sender, receiver) = oneshot::channel();
        let runtime = self.clone();
        let id = id.clone();
        let environment = environment.clone();
        let mounts = mounts.to_vec();
        // Interrupting runsc halfway could leave processes that it has no
        // record of, so this always runs to completion.
        tokio::spawn(async move {
            let clean_up = async || {
                if let Err(error) = runtime.destroy(&id).await {
                    tracing::error!(%id, %error, "couldn't clean up after an unfinished start");
                }
            };
            let result =
                tokio::time::timeout(START_TIMEOUT, runtime.0.start(&id, &environment, &mounts))
                    .await
                    .unwrap_or(Err(RuntimeError::TimedOut));
            if let Err(error) = &result {
                tracing::error!(%id, %error, "the sandbox didn't start");
            }
            if result.is_err() {
                clean_up().await;
            }
            // Nobody is waiting for the sandbox any more.
            if let Err(Ok(())) = sender.send(result) {
                clean_up().await;
            }
        });
        receiver.await.unwrap_or(Err(RuntimeError::Interrupted))
    }

    /// Makes the store paths of `environment` available in a running sandbox,
    /// besides the ones it has. Programs already running there see them too.
    ///
    /// This always runs to completion, even if its future is dropped.
    pub async fn add(&self, id: &SandboxId, environment: &Environment) -> Result<(), RuntimeError> {
        const ACTION: &str = "add the packages to the sandbox";

        let keeper = self.0.keepers().get(id).cloned();
        let keeper = keeper.ok_or(RuntimeError::Failed(ACTION))?;
        let inner = Arc::clone(&self.0);
        let id = id.clone();
        let closure = environment.closure.clone();
        // Stopping halfway would leave an answer that the next request would
        // take for its own.
        let task = tokio::spawn(async move {
            let mut keeper = keeper.lock().await;
            let error = match tokio::time::timeout(MOUNT_TIMEOUT, keeper.mount(&closure)).await {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(KeeperError::Refused(error))) => error,
                Ok(Err(KeeperError::Broken(error))) => {
                    inner.keepers().remove(&id);
                    error
                }
                Err(_) => {
                    inner.keepers().remove(&id);
                    "timed out".into()
                }
            };
            tracing::error!(%id, error, "couldn't {ACTION}");
            Err(RuntimeError::Failed(ACTION))
        });
        task.await.unwrap_or(Err(RuntimeError::Failed(ACTION)))
    }

    /// Prepares a command that runs `args` in a sandbox, in the initial working
    /// directory and with the initial environment variables. The program is
    /// looked up in the sandbox's `PATH`.
    ///
    /// Killing the resulting process doesn't stop the command in the sandbox.
    pub fn exec(&self, id: &SandboxId, args: &[&str]) -> Command {
        self.0.runsc.exec(id, args)
    }

    /// Lists every sandbox that runsc knows about, including ones that stopped.
    pub async fn list(&self) -> Result<Vec<Container>, RuntimeError> {
        self.0.runsc.list().await
    }

    /// Stops a sandbox and deletes its files.
    ///
    /// This works in any state, including when the sandbox is already gone. If
    /// it fails, it can be tried again.
    pub async fn destroy(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        if let Some(task) = self.0.proxy_tasks().remove(id) {
            task.abort();
        }
        self.0.keepers().remove(id);
        // This works even if runsc doesn't respond.
        if let Some(cgroups) = &self.0.cgroups {
            cgroups.destroy(id).await?;
        }
        self.0.runsc.delete(id).await?;
        remove_directory(&self.0.directory(id))?;
        Ok(())
    }

    /// Destroys every sandbox in the state directory. They are from a daemon that
    /// didn't shut down properly, so nothing else may be using the directory.
    pub async fn destroy_leftovers(&self) -> Result<(), RuntimeError> {
        // A sandbox that was just being started may not be in runsc's records
        // yet, and could still appear there later. So the processes come first.
        processes::kill_by_argument(&self.0.runsc.root_option()).await?;

        let mut ids = BTreeSet::new();
        for entry in fs::read_dir(&self.0.sandboxes)? {
            let name = entry?.file_name();
            match name.to_str().and_then(SandboxId::parse) {
                Some(id) => _ = ids.insert(id),
                None => tracing::warn!(?name, "ignoring an unknown file among the sandboxes"),
            }
        }
        if let Some(cgroups) = &self.0.cgroups {
            ids.extend(cgroups.sandboxes()?);
        }
        let records = self.list().await?;
        ids.extend(
            records
                .iter()
                .filter_map(|sandbox| SandboxId::parse(&sandbox.id)),
        );
        for id in &ids {
            tracing::info!(%id, "destroying a leftover sandbox");
            self.destroy(id).await?;
        }
        Ok(())
    }
}

impl Inner {
    fn directory(&self, id: &SandboxId) -> PathBuf {
        self.sandboxes.join(id.as_str())
    }

    fn proxy_tasks(&self) -> std::sync::MutexGuard<'_, HashMap<SandboxId, JoinHandle<()>>> {
        self.proxy_tasks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn keepers(&self) -> std::sync::MutexGuard<'_, HashMap<SandboxId, Arc<AsyncMutex<Keeper>>>> {
        self.keepers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens the sandbox's socket to the proxy, in a directory of its own, and
    /// returns the directory.
    fn open_proxy(&self, id: &SandboxId, proxy: &Proxy) -> io::Result<PathBuf> {
        let directory = self.directory(id).join("proxy");
        create_private_directory(&directory)?;
        // A socket's path can only be about 100 bytes long, and the state
        // directory's may be longer, so the socket is bound through a
        // descriptor of its directory.
        let handle = File::open(&directory)?;
        let path = format!("/proc/self/fd/{}/socket", handle.as_raw_fd());
        let listener = UnixListener::bind(path)?;
        let task = proxy.serve(listener, id.to_string());
        self.proxy_tasks().insert(id.clone(), task);
        Ok(directory)
    }

    async fn start(
        &self,
        id: &SandboxId,
        environment: &Environment,
        mounts: &[HostMount],
    ) -> Result<(), RuntimeError> {
        const ACTION: &str = "start the sandbox";

        let directory = self.directory(id);
        let bundle = directory.join("bundle");
        let overlay = directory.join("overlay");
        let store = directory.join("store");
        let stage = directory.join("stage");
        let log = directory.join("runsc.log");
        for directory in [&overlay, &store, &stage] {
            create_private_directory(directory)?;
        }
        let proxy = match &self.proxy {
            Some(proxy) => Some(self.open_proxy(id, proxy)?),
            None => None,
        };
        bundle::create(&bundle, environment, &store, mounts, proxy.as_deref())?;

        let mut command = Command::new(&self.launcher);
        command.arg("__launch");
        if let Some(cgroups) = &self.cgroups {
            command.arg("--cgroup").arg(cgroups.create(id)?);
        }
        command
            .arg("--store")
            .arg(&store)
            .arg("--stage")
            .arg(&stage)
            .arg("--")
            .args(self.runsc.run(id, &bundle, &overlay, self.disk, &log))
            .env_clear();
        let keeper = Keeper::start(command, &environment.closure)
            .await
            .map_err(|launcher| {
                tracing::error!(
                    %id,
                    launcher,
                    runsc = read_log(&log).trim_end(),
                    "couldn't {ACTION}"
                );
                RuntimeError::Failed(ACTION)
            })?;
        self.keepers()
            .insert(id.clone(), Arc::new(AsyncMutex::new(keeper)));
        self.runsc.await_init(id).await
    }
}

/// Returns runsc's log, or nothing if it never got as far as writing one.
fn read_log(path: &Path) -> String {
    fs::read(path)
        .map(|log| String::from_utf8_lossy(&log).into_owned())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_random_and_safe_in_paths() {
        let id = SandboxId::random();
        assert_eq!(id.as_str().len(), ID_LENGTH);
        assert!(
            id.as_str()
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        );
        assert_ne!(id, SandboxId::random());

        assert_eq!(SandboxId::parse(id.as_str()), Some(id));
        let legacy = "0123456789abcdef0123456789abcdef";
        assert_eq!(SandboxId::parse(legacy).unwrap().as_str(), legacy);
        for name in [
            "",
            "..",
            "0123",
            "-0123456789abc",
            "0123456789abcD",
            "0123456789ab_d",
            &"a".repeat(ID_LENGTH + 1),
            &"g".repeat(32),
            &"A".repeat(32),
        ] {
            assert_eq!(SandboxId::parse(name), None, "{name}");
        }
    }

    #[test]
    fn ids_use_every_character_evenly() {
        let mut counts = [0_u32; 36];
        let ids = 2000;
        for _ in 0..ids {
            for byte in random_id().bytes() {
                let index = ID_ALPHABET.iter().position(|&c| c == byte).unwrap();
                counts[index] += 1;
            }
        }
        // Each character is expected 2000 × 14 / 36 ≈ 778 times, with a
        // standard deviation of about 28.
        let expected = (ids * ID_LENGTH as u32) / 36;
        for (count, character) in counts.iter().zip(ID_ALPHABET) {
            assert!(
                count.abs_diff(expected) < 200,
                "{} appeared {count} times",
                char::from(*character)
            );
        }
    }

    #[test]
    fn rejects_state_directories_that_runsc_would_misread() {
        for state_dir in ["relative", "/a,b", "/a:b"] {
            let result = Runtime::new(RuntimeOptions {
                state_dir: state_dir.into(),
                launcher: "/unused".into(),
                platform: Platform::Systrap,
                disk: ByteSize::mib(1),
                cgroups: None,
                proxy: None,
            });
            assert!(result.is_err(), "{state_dir}");
        }
    }
}
