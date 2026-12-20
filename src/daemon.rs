//! Starting up, regular maintenance and shutting down.

use std::{
    env,
    fs::{self, File, TryLockError},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, anyhow, bail};
use rustix::process::getuid;
use tokio::{
    signal::unix::{SignalKind, signal},
    task::{JoinHandle, spawn_blocking},
    time::{MissedTickBehavior, interval},
};

use crate::{
    auth::TokenFile,
    config::{Config, Enforcement, NetworkMode, Packages, Platform},
    environment::{BuildLimits, EnvironmentBuilder},
    files::{check_private_directory, create_private_directory},
    http::{self, Server, ServerLimits},
    manager::{Manager, SandboxBackend},
    proxy::Proxy,
    runtime::{
        Runtime, RuntimeOptions,
        cgroup::{self, Cgroups},
    },
};

/// Added to errors that mean the limits can't be enforced.
const ENFORCEMENT_HINT: &str = "can't enforce the limits on memory, CPU and tasks; `elytra doctor` \
     explains what is missing. For development only, limits.enforcement = \"none\" runs without them";

/// How often to look for expired shells, which is also how late they may end.
const EXPIRY_INTERVAL: Duration = Duration::from_secs(5);

/// How often to look for changed tokens, apart from when a request comes in.
const TOKEN_INTERVAL: Duration = Duration::from_secs(1);

/// How often to look for unused environments.
const ENVIRONMENT_INTERVAL: Duration = Duration::from_secs(60);

/// Everything that runs in the background, except for the server.
pub struct Daemon {
    manager: Manager<SandboxBackend>,
    maintenance: JoinHandle<()>,
    /// Keeps other daemons out of the state directory until this is dropped.
    _lock: File,
}

impl Daemon {
    /// Takes over the state directory and removes what an earlier daemon left
    /// there. `launcher` is the `elytra` binary.
    pub async fn start(config: &Config, launcher: PathBuf) -> anyhow::Result<Self> {
        check_supported(config)?;

        let state_dir = open_state_dir(config.daemon.state_dir.as_deref())?;
        let lock = lock(&state_dir)?;
        let cgroups = match config.limits.enforcement {
            Enforcement::Required => {
                Some(Cgroups::take_over(&config.limits).context(ENFORCEMENT_HINT)?)
            }
            Enforcement::None => None,
        };

        let runtime = Runtime::new(RuntimeOptions {
            state_dir: state_dir.clone(),
            launcher,
            platform: config.sandbox.platform,
            disk: config.limits.disk,
            cgroups,
            proxy: match config.network.mode {
                NetworkMode::None => None,
                NetworkMode::Proxy => Some(Proxy::new(&config.network.allow_hosts)),
            },
        })
        .context("couldn't prepare the state directory")?;
        runtime
            .destroy_leftovers()
            .await
            .context("couldn't clean up after an earlier daemon")?;

        let packages = Packages {
            extra: config.extra_packages(),
            ..config.packages.clone()
        };
        let environments =
            EnvironmentBuilder::new(&state_dir.join("envs"), packages, BuildLimits::default())
                .context("couldn't prepare the state directory")?;
        let backend = SandboxBackend {
            environments: environments.clone(),
            runtime,
        };
        let manager = Manager::new(backend, config.sandbox.clone(), &config.limits);
        let maintenance = tokio::spawn(maintain(
            manager.clone(),
            environments,
            config.packages.keep_unused,
        ));
        tracing::info!(state_dir = %state_dir.display(), "cleaned up the state directory");
        Ok(Self {
            manager,
            maintenance,
            _lock: lock,
        })
    }

    pub fn manager(&self) -> &Manager<SandboxBackend> {
        &self.manager
    }

    /// Destroys every shell.
    pub async fn shut_down(self) {
        self.manager.shut_down().await;
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.maintenance.abort();
    }
}

/// Runs the daemon until it is told to stop.
pub async fn run(config: &Config, launcher: PathBuf) -> anyhow::Result<()> {
    // From here on, these signals don't end the process by themselves.
    let mut terminate = signal(SignalKind::terminate())?;
    let mut interrupt = signal(SignalKind::interrupt())?;
    let stop = async {
        tokio::select! {
            _ = terminate.recv() => {}
            _ = interrupt.recv() => {}
        }
    };
    tokio::pin!(stop);

    let daemon = tokio::select! {
        daemon = Daemon::start(config, launcher) => daemon?,
        // The next start cleans up the rest.
        () = &mut stop => return Ok(()),
    };
    let manager = daemon.manager().clone();
    let tokens = config.auth.tokens_file()?;
    let tokens = TokenFile::open(tokens, move |clients| manager.set_clients(clients))?;
    let tokens = Arc::new(tokens);
    let listener = http::listen(config.http.listen).await?;

    // Revoked clients lose their shells even if they don't make requests.
    let refresh = tokio::spawn({
        let tokens = Arc::clone(&tokens);
        async move {
            let mut timer = interval(TOKEN_INTERVAL);
            loop {
                timer.tick().await;
                let tokens = Arc::clone(&tokens);
                if spawn_blocking(move || tokens.refresh()).await.is_err() {
                    tracing::error!("checking the tokens failed");
                }
            }
        }
    });
    let server = Server::new(
        daemon.manager().clone(),
        tokens,
        config,
        ServerLimits::default(),
    );
    let address = listener.local_addr()?;
    tracing::info!(url = %format!("http://{address}{}", http::PATH), "ready");
    let shut_down = async {
        tracing::info!("shutting down");
        refresh.abort();
        daemon.shut_down().await;
    };
    server.serve(listener, stop, shut_down).await;
    Ok(())
}

/// Refuses settings that have no effect yet. Ignoring them would leave out a
/// protection or a feature that the operator asked for.
fn check_supported(config: &Config) -> anyhow::Result<()> {
    match config.limits.enforcement {
        // Before anything changes, such as the state directory.
        Enforcement::Required => _ = cgroup::check_own_delegation().context(ENFORCEMENT_HINT)?,
        Enforcement::None => tracing::warn!(
            "limits.enforcement is \"none\", so sandboxes can exhaust the host's memory, CPU \
             and process IDs; don't run untrusted code"
        ),
    }
    if config.sandbox.platform == Platform::Kvm {
        fs::File::options()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .context("sandbox.platform is \"kvm\", but /dev/kvm can't be used")?;
    }
    for (name, mount) in &config.mounts {
        let source = mount.source.display();
        let metadata = fs::metadata(&mount.source)
            .with_context(|| format!("mounts.{name}.source {source} can't be used"))?;
        if !metadata.is_dir() {
            bail!("mounts.{name}.source {source} isn't a directory");
        }
    }
    Ok(())
}

/// Where the state is kept unless the configuration says otherwise.
pub(crate) fn default_state_dir() -> PathBuf {
    // Others can create this first if `$TMPDIR` is shared, which is why it is
    // checked before use.
    env::temp_dir().join(format!("elytra-{}", getuid().as_raw()))
}

/// Creates the state directory if necessary, and returns its canonical path.
fn open_state_dir(configured: Option<&Path>) -> anyhow::Result<PathBuf> {
    let path = configured.map_or_else(default_state_dir, Path::to_owned);
    create_private_directory(&path)
        .with_context(|| format!("couldn't create {}", path.display()))?;
    check_private_directory(&path)
        .map_err(|error| anyhow!(error).context("the state directory isn't safe to use"))?;
    // Leftover processes are recognised by this path, so it must not depend on
    // how the operator wrote it.
    fs::canonicalize(&path).with_context(|| format!("couldn't resolve {}", path.display()))
}

pub(crate) fn lock(state_dir: &Path) -> anyhow::Result<File> {
    let path = state_dir.join("daemon.lock");
    let describe = || format!("couldn't lock {}", path.display());
    let file = File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .with_context(describe)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(TryLockError::WouldBlock) => {
            bail!("another daemon is already using {}", state_dir.display())
        }
        Err(TryLockError::Error(error)) => Err(error).with_context(describe),
    }
}

async fn maintain(
    manager: Manager<SandboxBackend>,
    environments: EnvironmentBuilder,
    keep_unused: Duration,
) {
    let mut expiry = interval(EXPIRY_INTERVAL);
    let mut cleanup = interval(ENVIRONMENT_INTERVAL);
    for timer in [&mut expiry, &mut cleanup] {
        timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
    }
    loop {
        tokio::select! {
            _ = expiry.tick() => manager.expire(),
            _ = cleanup.tick() => {
                let environments = environments.clone();
                let result = spawn_blocking(move || environments.remove_unused(keep_unused)).await;
                match result {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => {
                        tracing::warn!(%error, "couldn't remove unused environments");
                    }
                    Err(error) => tracing::error!(%error, "removing unused environments failed"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    fn unsupported(text: &str) -> String {
        check_supported(&toml::from_str(text).unwrap())
            .unwrap_err()
            .to_string()
    }

    #[test]
    fn settings_without_effect_are_refused() {
        let no_limits = "[limits]\nenforcement = \"none\"\n";
        let error = unsupported(&format!(
            "{no_limits}[mounts.a]\nsource = \"/nonexistent\"\ntarget = \"/b\""
        ));
        assert!(
            error.contains("mounts.a.source /nonexistent can't be used"),
            "{error}"
        );
        let error = unsupported(&format!(
            "{no_limits}[mounts.a]\nsource = \"/dev/null\"\ntarget = \"/b\""
        ));
        assert!(error.contains("isn't a directory"), "{error}");
        check_supported(&toml::from_str(no_limits).unwrap()).unwrap();
        let mount = format!("{no_limits}[mounts.a]\nsource = \"/\"\ntarget = \"/b\"");
        check_supported(&toml::from_str(&mount).unwrap()).unwrap();
    }

    #[test]
    fn one_daemon_per_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state");
        let state_dir = open_state_dir(Some(&path)).unwrap();
        let first = lock(&state_dir).unwrap();
        let error = lock(&state_dir).unwrap_err().to_string();
        assert!(error.contains("another daemon"), "{error}");
        drop(first);
        lock(&state_dir).unwrap();
    }

    #[test]
    fn state_directories_have_one_name() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        create_private_directory(&real).unwrap();
        symlink(&real, dir.path().join("link")).unwrap();
        let direct = open_state_dir(Some(&real.join("state"))).unwrap();
        let indirect = open_state_dir(Some(&dir.path().join("link/state/"))).unwrap();
        assert_eq!(direct, indirect);
    }
}
