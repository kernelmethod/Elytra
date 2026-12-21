//! Keeps track of shells: who owns them, how many there are, and when they end.
//!
//! A shell belongs to the client that created it. To anyone else it doesn't
//! exist. It outlives the client's connections and ends when the client destroys
//! it, when it hasn't been used for a while, when it gets too old, or when its
//! sandbox dies.

use std::{
    collections::{BTreeSet, HashMap, HashSet},
    fmt,
    future::pending,
    os::{fd::OwnedFd, unix::net::UnixStream as StdUnixStream},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Duration,
};

use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Mutex as AsyncMutex, OwnedMutexGuard, oneshot, watch},
    time::{Instant, sleep, timeout},
};

use crate::{
    config::{Limits, Sandbox},
    environment::{Environment, EnvironmentBuilder, EnvironmentError, PackageName},
    runtime::{CommandResult, HostMount, Runtime, RuntimeError, SandboxId, ShellCommand},
};

/// How long a request waits for a shell to be gone. This continues in the
/// background if it takes longer.
const TEARDOWN_WAIT: Duration = Duration::from_secs(30);

/// The longest pause between attempts to destroy a sandbox.
const MAX_RETRY_DELAY: Duration = Duration::from_secs(60);

/// What the manager needs to run shells. Tests replace it.
pub trait Backend: Send + Sync + 'static {
    fn prepare(
        &self,
        packages: &[PackageName],
    ) -> impl Future<Output = Result<Arc<Environment>, Arc<EnvironmentError>>> + Send;

    /// Starts a sandbox, or leaves nothing behind.
    fn start(
        &self,
        id: &SandboxId,
        environment: &Environment,
        mounts: &[HostMount],
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Runs a command until it ends or `cancelled` completes. The future is
    /// dropped only if the sandbox is about to be destroyed. The command gets
    /// `channel`, through which it can ask for packages.
    fn run(
        &self,
        id: &SandboxId,
        environment: &Environment,
        command: &ShellCommand,
        cancelled: impl Future<Output = ()> + Send,
        channel: OwnedFd,
    ) -> impl Future<Output = Result<CommandResult, RuntimeError>> + Send;

    /// Makes the store paths of `environment` available in a running sandbox.
    fn add(
        &self,
        id: &SandboxId,
        environment: &Environment,
    ) -> impl Future<Output = Result<(), RuntimeError>> + Send;

    /// Destroys a sandbox in any state, even if it never existed.
    fn destroy(&self, id: &SandboxId) -> impl Future<Output = Result<(), RuntimeError>> + Send;
}

/// Runs shells in real sandboxes.
pub struct SandboxBackend {
    pub environments: EnvironmentBuilder,
    pub runtime: Runtime,
}

impl Backend for SandboxBackend {
    async fn prepare(
        &self,
        packages: &[PackageName],
    ) -> Result<Arc<Environment>, Arc<EnvironmentError>> {
        self.environments.get(packages).await
    }

    async fn start(
        &self,
        id: &SandboxId,
        environment: &Environment,
        mounts: &[HostMount],
    ) -> Result<(), RuntimeError> {
        self.runtime.start(id, environment, mounts).await
    }

    async fn run(
        &self,
        id: &SandboxId,
        environment: &Environment,
        command: &ShellCommand,
        cancelled: impl Future<Output = ()> + Send,
        channel: OwnedFd,
    ) -> Result<CommandResult, RuntimeError> {
        self.runtime
            .run(id, environment, command, cancelled, channel)
            .await
    }

    async fn add(&self, id: &SandboxId, environment: &Environment) -> Result<(), RuntimeError> {
        self.runtime.add(id, environment).await
    }

    async fn destroy(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        self.runtime.destroy(id).await
    }
}

/// An authenticated client.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ClientId {
    name: String,
    /// Tells clients apart that had the same name at different times.
    credential: [u8; 32],
}

impl ClientId {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            credential: [0; 32],
        }
    }

    /// Ties the client to what it proved its identity with. This must not be
    /// secret.
    pub fn with_credential(self, credential: [u8; 32]) -> Self {
        Self { credential, ..self }
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// A command, before the operator's limits are applied.
pub struct CommandRequest {
    pub command: String,
    pub stdin: String,
    /// `None` means the operator's default.
    pub timeout: Option<Duration>,
}

/// Why a request couldn't be carried out. The messages are meant for the client.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ManagerError {
    /// This is also the answer if the shell belongs to another client.
    #[error("there is no shell with this ID; it may have expired")]
    ShellNotFound,
    /// The shell ended while the request was waiting or running.
    #[error("{0}")]
    Closed(CloseReason),
    #[error(
        "you already have {limit} shells, which is the most you can have; \
         destroy one, or wait for the next one to expire in {}",
        humantime::format_duration(*.next_expiry)
    )]
    ClientLimit { limit: u32, next_expiry: Duration },
    #[error(
        "the server already has {limit} shells, which is the most it can have; try again later{}",
        own_expiry(*.next_expiry)
    )]
    TotalLimit {
        limit: u32,
        /// When the client's own next shell expires, if it has any. When those of
        /// others do is none of its business.
        next_expiry: Option<Duration>,
    },
    #[error(transparent)]
    Environment(Arc<EnvironmentError>),
    #[error(transparent)]
    Runtime(Arc<RuntimeError>),
    #[error("the request was interrupted")]
    Interrupted,
}

/// The longest request through a call's channel, in bytes. It fits more than
/// [`MAX_REQUESTED`](crate::environment::MAX_REQUESTED) of the longest names.
const MAX_REQUEST: usize = 16 * 1024;

/// Makes the two ends of a call's channel: one for the daemon, one for the
/// sandbox.
fn channel() -> Result<(UnixStream, OwnedFd), ManagerError> {
    let failed = |error: std::io::Error| {
        tracing::error!(%error, "couldn't create a channel for a call");
        ManagerError::from(RuntimeError::Failed("run the command"))
    };
    let (ours, theirs) = StdUnixStream::pair().map_err(failed)?;
    ours.set_nonblocking(true).map_err(failed)?;
    Ok((UnixStream::from_std(ours).map_err(failed)?, theirs.into()))
}

/// Messages through a call's channel have to fit on a line.
fn one_line(error: &impl fmt::Display) -> String {
    error.to_string().replace(['\n', '\r'], " ")
}

fn list<'a>(names: impl IntoIterator<Item = &'a PackageName>) -> String {
    let names: Vec<_> = names.into_iter().map(PackageName::as_str).collect();
    names.join(", ")
}

fn own_expiry(next: Option<Duration>) -> String {
    next.map(|next| {
        let next = humantime::format_duration(next);
        format!(", or destroy one of yours; the next one expires in {next}")
    })
    .unwrap_or_default()
}

impl From<RuntimeError> for ManagerError {
    fn from(error: RuntimeError) -> Self {
        Self::Runtime(Arc::new(error))
    }
}

/// Why a shell ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CloseReason {
    #[error("the shell was destroyed")]
    Destroyed,
    #[error("the shell expired because it wasn't used for too long")]
    Idle,
    #[error("the shell reached its maximum lifetime")]
    TooOld,
    #[error("the client's access was revoked")]
    Revoked,
    #[error("the sandbox stopped working, so its files and processes are lost")]
    Died,
    #[error("the server is shutting down")]
    ShuttingDown,
    #[error("the shell couldn't be created")]
    NotCreated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Creating,
    Open,
    /// The shell can't be used any more, but still takes up resources.
    Closing(CloseReason),
    Gone(CloseReason),
}

struct Shell {
    id: SandboxId,
    client: ClientId,
    /// Changed only while the registry is locked.
    phase: watch::Sender<Phase>,
    /// Held by whoever uses the sandbox. Waiting requests get it in order.
    turn: Arc<AsyncMutex<()>>,
}

impl Shell {
    /// Waits until the shell stops being usable.
    async fn closing(&self) -> CloseReason {
        let mut phase = self.phase.subscribe();
        let closing = phase.wait_for(|phase| matches!(phase, Phase::Closing(_) | Phase::Gone(_)));
        match closing.await.as_deref() {
            Ok(Phase::Closing(reason) | Phase::Gone(reason)) => *reason,
            // The sender is part of the shell, so there always is a reason.
            _ => CloseReason::Died,
        }
    }

    async fn gone(&self) {
        let mut phase = self.phase.subscribe();
        // This can't fail, for the same reason.
        let _ = phase
            .wait_for(|phase| matches!(phase, Phase::Gone(_)))
            .await;
    }
}

/// A shell's entry in the registry.
struct Entry {
    shell: Arc<Shell>,
    /// Set once the shell is open. Keeps the environment in use.
    environment: Option<Arc<Environment>>,
    /// The packages that the client asked for, which `environment` has.
    packages: BTreeSet<PackageName>,
    /// The environments the shell had before packages were added to it. Their
    /// store paths are still mounted, and may still be in use.
    earlier: Vec<Arc<Environment>>,
    /// Calls that are waiting or running.
    calls: usize,
    /// When the last call ended.
    idle_since: Instant,
    created: Instant,
}

impl Entry {
    /// Returns how long the shell will last if nothing else happens, and why it
    /// will end then.
    fn time_left(&self, limits: &Sandbox) -> (Duration, CloseReason) {
        let until_too_old = limits.max_lifetime.saturating_sub(self.created.elapsed());
        if self.calls == 0 && self.environment.is_some() {
            let until_idle = limits
                .idle_timeout
                .saturating_sub(self.idle_since.elapsed());
            if until_idle < until_too_old {
                return (until_idle, CloseReason::Idle);
            }
        }
        (until_too_old, CloseReason::TooOld)
    }
}

#[derive(Default)]
struct Registry {
    shells: HashMap<SandboxId, Entry>,
    /// The clients that may have shells. `None` means everyone.
    clients: Option<HashSet<ClientId>>,
    shutting_down: bool,
}

/// Manages every shell. Clones share their state.
pub struct Manager<B>(Arc<Inner<B>>);

impl<B> Clone for Manager<B> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

struct Inner<B> {
    backend: B,
    sandbox: Sandbox,
    default_timeout: Duration,
    max_timeout: Duration,
    registry: Mutex<Registry>,
}

/// A call that is waiting or running. While it exists, the shell isn't idle.
struct Call<B> {
    inner: Arc<Inner<B>>,
    shell: Arc<Shell>,
    environment: Arc<Environment>,
}

impl<B> Drop for Call<B> {
    fn drop(&mut self) {
        if let Some(entry) = self.inner.registry().shells.get_mut(&self.shell.id) {
            entry.calls = entry.calls.saturating_sub(1);
            entry.idle_since = Instant::now();
        }
    }
}

impl<B> Inner<B> {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl<B: Backend> Manager<B> {
    pub fn new(backend: B, sandbox: Sandbox, limits: &Limits) -> Self {
        Self(Arc::new(Inner {
            backend,
            sandbox,
            default_timeout: limits.default_timeout,
            max_timeout: limits.max_timeout,
            registry: Mutex::default(),
        }))
    }

    /// Creates a shell that has the packages' tools, besides the usual ones,
    /// and the host directories.
    ///
    /// If the future is dropped, so is the shell.
    pub async fn create(
        &self,
        client: &ClientId,
        packages: &[PackageName],
        mounts: &[HostMount],
    ) -> Result<SandboxId, ManagerError> {
        let (shell, turn) = self.reserve(client)?;
        let (mut sender, receiver) = oneshot::channel();
        let manager = self.clone();
        let packages = packages.to_vec();
        let mounts = mounts.to_vec();
        tokio::spawn(async move {
            let result = manager
                .set_up(&shell, &packages, &mounts, sender.closed())
                .await;
            drop(turn);
            let result = match result {
                Ok(()) => Ok(shell.id.clone()),
                Err(error) => {
                    // Wait, so that the client can try again at once without
                    // reaching the limit.
                    manager.close(&shell, CloseReason::NotCreated);
                    let _ = timeout(TEARDOWN_WAIT, shell.gone()).await;
                    Err(error)
                }
            };
            if let Err(Ok(_)) = sender.send(result) {
                // Nobody knows the ID, so the shell could never be used.
                manager.close(&shell, CloseReason::NotCreated);
            }
        });
        receiver.await.unwrap_or(Err(ManagerError::Interrupted))
    }

    /// Runs a command in a client's shell. Calls to the same shell run one at a
    /// time, in the order in which this was first polled.
    ///
    /// If the future is dropped, the command is killed but the shell stays.
    pub async fn run(
        &self,
        client: &ClientId,
        shell: &str,
        request: CommandRequest,
    ) -> Result<CommandResult, ManagerError> {
        let call = self.begin_call(client, shell)?;
        let turn = tokio::select! {
            turn = Arc::clone(&call.shell.turn).lock_owned() => turn,
            reason = call.shell.closing() => return Err(ManagerError::Closed(reason)),
        };
        let command = ShellCommand {
            command: request.command,
            stdin: request.stdin,
            timeout: request
                .timeout
                .unwrap_or(self.0.default_timeout)
                .min(self.0.max_timeout),
        };

        let (ours, theirs) = channel()?;

        let (mut sender, receiver) = oneshot::channel();
        let manager = self.clone();
        tokio::spawn(async move {
            let shell = Arc::clone(&call.shell);
            // This ends when the command and everything it started have let go
            // of the channel, or with the call.
            let requests = async {
                manager.answer_requests(&shell, ours).await;
                pending().await
            };
            let result = tokio::select! {
                biased;
                reason = shell.closing() => Err(ManagerError::Closed(reason)),
                result = manager.0.backend.run(
                    &shell.id,
                    &call.environment,
                    &command,
                    sender.closed(),
                    theirs,
                ) => match result {
                    Err(error @ (RuntimeError::SandboxDied | RuntimeError::LimitExceeded(_))) => {
                        manager.close(&shell, CloseReason::Died);
                        Err(error.into())
                    }
                    result => result.map_err(Into::into),
                },
                result = requests => result,
            };
            drop(turn);
            drop(call);
            let _ = sender.send(result);
        });
        receiver.await.unwrap_or(Err(ManagerError::Interrupted))
    }

    /// Destroys a client's shell, and whatever is running in it.
    ///
    /// Succeeds if there is no such shell, because that is what the client wants.
    pub async fn destroy(&self, client: &ClientId, shell: &str) -> Result<(), ManagerError> {
        let Some(shell) = self.find(client, shell) else {
            return Ok(());
        };
        self.close(&shell, CloseReason::Destroyed);
        timeout(TEARDOWN_WAIT, shell.gone()).await.map_err(|_| {
            RuntimeError::Failed("stop the sandbox yet; it can't be used any more").into()
        })
    }

    /// Lets only these clients have shells, and destroys those of all others. It
    /// doesn't wait until they are gone.
    pub fn set_clients(&self, clients: HashSet<ClientId>) {
        let mut registry = self.0.registry();
        for entry in registry.shells.values() {
            if !clients.contains(&entry.shell.client) {
                self.close_locked(&entry.shell, CloseReason::Revoked);
            }
        }
        registry.clients = Some(clients);
    }

    /// Destroys every shell and refuses to create more.
    pub async fn shut_down(&self) {
        self.0.registry().shutting_down = true;
        self.close_all(CloseReason::ShuttingDown).await;
    }

    /// Ends the shells that have expired. This has to be called regularly. It
    /// doesn't wait until they are gone.
    pub fn expire(&self) {
        let registry = self.0.registry();
        for entry in registry.shells.values() {
            let (left, reason) = entry.time_left(&self.0.sandbox);
            if left.is_zero() {
                self.close_locked(&entry.shell, reason);
            }
        }
    }

    pub fn backend(&self) -> &B {
        &self.0.backend
    }

    /// Adds a shell that has yet to be set up, if the limits allow it.
    fn reserve(
        &self,
        client: &ClientId,
    ) -> Result<(Arc<Shell>, OwnedMutexGuard<()>), ManagerError> {
        let limits = &self.0.sandbox;
        let now = Instant::now();
        let mut registry = self.0.registry();
        if registry.shutting_down {
            return Err(ManagerError::Closed(CloseReason::ShuttingDown));
        }
        // The client may have been revoked since it was authenticated.
        let clients = registry.clients.as_ref();
        if clients.is_some_and(|clients| !clients.contains(client)) {
            return Err(ManagerError::Closed(CloseReason::Revoked));
        }

        let own = || {
            let entries = registry.shells.values();
            entries.filter(|entry| entry.shell.client == *client)
        };
        let next_expiry = own()
            .map(|entry| {
                let (left, _) = entry.time_left(limits);
                // Never too early, and without a long fraction.
                Duration::from_secs(left.as_secs().saturating_add(1))
            })
            .min();
        let at_limit = |count: usize, limit: u32| count >= limit as usize;
        if let Some(next_expiry) = next_expiry
            && at_limit(own().count(), limits.max_sandboxes_per_client)
        {
            return Err(ManagerError::ClientLimit {
                limit: limits.max_sandboxes_per_client,
                next_expiry,
            });
        }
        if at_limit(registry.shells.len(), limits.max_sandboxes) {
            return Err(ManagerError::TotalLimit {
                limit: limits.max_sandboxes,
                next_expiry,
            });
        }

        let turn = Arc::<AsyncMutex<()>>::default();
        let guard = Arc::clone(&turn)
            .try_lock_owned()
            .map_err(|_| ManagerError::Interrupted)?;
        let shell = Arc::new(Shell {
            id: SandboxId::random(),
            client: client.clone(),
            phase: watch::Sender::new(Phase::Creating),
            turn,
        });
        registry.shells.insert(
            shell.id.clone(),
            Entry {
                shell: Arc::clone(&shell),
                environment: None,
                packages: BTreeSet::new(),
                earlier: Vec::new(),
                calls: 0,
                idle_since: now,
                created: now,
            },
        );
        Ok((shell, guard))
    }

    async fn set_up(
        &self,
        shell: &Shell,
        packages: &[PackageName],
        mounts: &[HostMount],
        abandoned: impl Future<Output = ()>,
    ) -> Result<(), ManagerError> {
        // Downloading packages may take minutes, so don't insist on finishing.
        let environment = tokio::select! {
            biased;
            reason = shell.closing() => return Err(ManagerError::Closed(reason)),
            () = abandoned => return Err(ManagerError::Interrupted),
            environment = self.0.backend.prepare(packages) => {
                environment.map_err(ManagerError::Environment)?
            }
        };
        self.0
            .backend
            .start(&shell.id, &environment, mounts)
            .await?;

        let mut registry = self.0.registry();
        let phase = *shell.phase.borrow();
        if let Phase::Closing(reason) | Phase::Gone(reason) = phase {
            return Err(ManagerError::Closed(reason));
        }
        // Shells are removed only after closing, so this one is there.
        let entry = registry.shells.get_mut(&shell.id);
        let entry = entry.ok_or(ManagerError::Interrupted)?;
        entry.environment = Some(environment);
        entry.packages = packages.iter().cloned().collect();
        entry.idle_since = Instant::now();
        shell.phase.send_replace(Phase::Open);
        tracing::info!(id = %shell.id, client = %shell.client, "created a shell");
        Ok(())
    }

    /// Answers the requests that a call's commands send through `channel`, one
    /// at a time, until it closes. Any command can send anything, so nothing
    /// here trusts the requests.
    async fn answer_requests(&self, shell: &Shell, channel: UnixStream) {
        let (reader, mut writer) = channel.into_split();
        let mut reader = BufReader::new(reader);
        loop {
            let mut line = Vec::new();
            let limit = u64::try_from(MAX_REQUEST).unwrap_or(u64::MAX);
            let Ok(read) = (&mut reader).take(limit).read_until(b'\n', &mut line).await else {
                return;
            };
            if read == 0 {
                return;
            }
            let complete = line.pop() == Some(b'\n');
            let answer = if complete {
                match self.answer(shell, &line).await {
                    Ok((path, message)) => format!("ok {}\n{message}\n", path.display()),
                    Err(message) => format!("error\n{message}\n"),
                }
            } else {
                // The rest of the line would be taken for another request.
                format!("error\nthe request is longer than {MAX_REQUEST} bytes\n")
            };
            if writer.write_all(answer.as_bytes()).await.is_err() || !complete {
                return;
            }
        }
    }

    /// Answers one request: `install` and package names. Returns the store path
    /// of the shell's environment and a message, which has no line breaks.
    async fn answer(&self, shell: &Shell, request: &[u8]) -> Result<(PathBuf, String), String> {
        let request = String::from_utf8_lossy(request);
        let mut words = request.split_ascii_whitespace();
        if words.next() != Some("install") {
            return Err("unknown request".into());
        }
        let names = words
            .map(str::parse)
            .collect::<Result<BTreeSet<PackageName>, _>>()
            .map_err(|error| one_line(&error))?;
        if names.is_empty() {
            return Err("name at least one package".into());
        }

        let (current, mut packages) = {
            let registry = self.0.registry();
            let entry = registry.shells.get(&shell.id);
            let entry = entry.ok_or_else(|| ManagerError::ShellNotFound.to_string())?;
            let current = entry.environment.clone();
            (
                current.ok_or("the shell isn't ready")?,
                entry.packages.clone(),
            )
        };
        let new: Vec<_> = names.difference(&packages).cloned().collect();
        packages.extend(new.iter().cloned());
        let requested: Vec<_> = packages.iter().cloned().collect();
        let environment = self
            .0
            .backend
            .prepare(&requested)
            .await
            .map_err(|error| one_line(&error))?;
        if environment.id == current.id {
            return Ok((
                current.path.clone(),
                format!("already in this shell: {}", list(&names)),
            ));
        }
        self.0
            .backend
            .add(&shell.id, &environment)
            .await
            .map_err(|error| one_line(&error))?;

        let mut registry = self.0.registry();
        let entry = registry.shells.get_mut(&shell.id);
        let entry = entry.ok_or_else(|| ManagerError::ShellNotFound.to_string())?;
        // Another call can't have changed it, because calls take turns.
        if let Some(earlier) = entry.environment.replace(Arc::clone(&environment)) {
            entry.earlier.push(earlier);
        }
        entry.packages = packages;
        tracing::info!(
            id = %shell.id,
            client = %shell.client,
            packages = list(&new),
            "added packages to a shell"
        );
        Ok((environment.path.clone(), format!("added {}", list(&new))))
    }

    /// Finds a client's shell. Another client's is as good as none.
    fn find(&self, client: &ClientId, shell: &str) -> Option<Arc<Shell>> {
        let registry = self.0.registry();
        let entry = registry.shells.get(shell)?;
        (entry.shell.client == *client).then(|| Arc::clone(&entry.shell))
    }

    fn begin_call(&self, client: &ClientId, shell: &str) -> Result<Call<B>, ManagerError> {
        let mut registry = self.0.registry();
        registry
            .shells
            .get_mut(shell)
            .filter(|entry| entry.shell.client == *client)
            .filter(|entry| *entry.shell.phase.borrow() == Phase::Open)
            .and_then(|entry| {
                let environment = entry.environment.clone()?;
                entry.calls = entry.calls.saturating_add(1);
                Some(Call {
                    inner: Arc::clone(&self.0),
                    shell: Arc::clone(&entry.shell),
                    environment,
                })
            })
            .ok_or(ManagerError::ShellNotFound)
    }

    async fn close_all(&self, reason: CloseReason) {
        let shells: Vec<_> = {
            let registry = self.0.registry();
            let shells = registry.shells.values().map(|entry| &entry.shell);
            shells
                .inspect(|shell| self.close_locked(shell, reason))
                .cloned()
                .collect()
        };
        let all_gone = async {
            for shell in &shells {
                shell.gone().await;
            }
        };
        if timeout(TEARDOWN_WAIT, all_gone).await.is_err() {
            tracing::error!(?reason, "some sandboxes couldn't be destroyed in time");
        }
    }

    fn close(&self, shell: &Arc<Shell>, reason: CloseReason) {
        let _registry = self.0.registry();
        self.close_locked(shell, reason);
    }

    /// Makes a shell unusable and starts to tear it down, unless that has already
    /// happened. The registry has to be locked.
    fn close_locked(&self, shell: &Arc<Shell>, reason: CloseReason) {
        let first = shell.phase.send_if_modified(|phase| {
            let first = matches!(phase, Phase::Creating | Phase::Open);
            if first {
                *phase = Phase::Closing(reason);
            }
            first
        });
        if first {
            tracing::info!(id = %shell.id, client = %shell.client, ?reason, "closing a shell");
            tokio::spawn(self.clone().tear_down(Arc::clone(shell), reason));
        }
    }

    /// Destroys a shell's sandbox. Until that works, it counts towards the limits.
    async fn tear_down(self, shell: Arc<Shell>, reason: CloseReason) {
        // Whoever is using the sandbox stops when the phase changes.
        let _turn = shell.turn.lock().await;
        let mut delay = Duration::from_secs(1);
        while let Err(error) = self.0.backend.destroy(&shell.id).await {
            tracing::error!(id = %shell.id, %error, "couldn't destroy a sandbox, will try again");
            sleep(delay).await;
            delay = delay.saturating_mul(2).min(MAX_RETRY_DELAY);
        }
        let mut registry = self.0.registry();
        registry.shells.remove(&shell.id);
        shell.phase.send_replace(Phase::Gone(reason));
    }
}

#[cfg(test)]
mod tests;
