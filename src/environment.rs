//! Turns package names into a Nix environment that a sandbox can use.
//!
//! Names come from untrusted clients. They are checked against a strict pattern
//! and then handed to a fixed Nix expression as JSON, never as Nix code.
//!
//! A request may download packages but never compile them. Packages are realised
//! by *output path*, which Nix can only fetch, not build. Only the symlink tree
//! that joins them is built locally.

use std::{
    collections::{BTreeSet, HashMap},
    env::consts::ARCH,
    ffi::OsString,
    fmt, fs, io,
    os::unix::fs::symlink,
    path::{Path, PathBuf},
    process::{Output, Stdio},
    str::FromStr,
    sync::{Arc, Mutex, MutexGuard, PoisonError, Weak},
    time::{Duration, SystemTime},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{
    process::Command,
    sync::{Semaphore, watch},
};

use crate::{
    config::{PackagePolicy, Packages},
    files::{create_private_directory, remove_directory},
};

/// The nixpkgs that packages come from, pinned by `flake.lock`.
pub(crate) const NIXPKGS: &str = env!("ELYTRA_NIXPKGS");

/// The directory holding the pinned Nix commands.
pub(crate) const NIX_BIN: &str = env!("ELYTRA_NIX_BIN");

const EXPRESSION: &str = include_str!("../nix/environment.nix");

/// Packages in every environment. The shell wrapper and the kill sequence rely
/// on `bash` and `coreutils`, so operators can add to this set but not remove
/// from it.
pub const BASE_PACKAGES: [&str; 10] = [
    "bash",
    "cacert",
    "coreutils",
    "findutils",
    "gawk",
    "gnugrep",
    "gnused",
    "gnutar",
    "gzip",
    "procps",
];

/// The most packages a client can request at once.
pub const MAX_REQUESTED: usize = 64;

/// A nixpkgs attribute path that is safe to pass to Nix, such as `jq` or
/// `python3Packages.requests`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct PackageName(String);

impl PackageName {
    const MAX_LENGTH: usize = 128;

    /// For names that Elytra itself uses, which are known to be valid.
    pub(crate) fn from_static(name: &'static str) -> Self {
        Self(name.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "invalid package name {0:?}; use a nixpkgs attribute name such as `jq` or `python3Packages.requests`"
)]
pub struct InvalidPackageName(String);

impl TryFrom<String> for PackageName {
    type Error = InvalidPackageName;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = name.len() <= Self::MAX_LENGTH
            && name.split('.').all(|part| {
                !part.is_empty()
                    && !part.starts_with('-')
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
            });
        if valid {
            Ok(Self(name))
        } else {
            // The name is echoed back, so don't let it be arbitrarily long.
            Err(InvalidPackageName(
                name.chars().take(Self::MAX_LENGTH).collect(),
            ))
        }
    }
}

impl FromStr for PackageName {
    type Err = InvalidPackageName;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        name.to_owned().try_into()
    }
}

impl fmt::Display for PackageName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An environment on disk, kept alive by a garbage collector root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Environment {
    /// Names the environment's directory. The same packages from the same
    /// nixpkgs always have the same ID.
    pub id: String,
    /// The store path with the merged `bin`, `share` and so on.
    pub path: PathBuf,
    /// Every store path the environment needs, including `path`.
    pub closure: Vec<PathBuf>,
    /// Holds an empty mount point for each path in `closure`.
    pub view: PathBuf,
}

/// Why an environment couldn't be provided.
///
/// The messages are meant for the client. Nix's own output, which can be long
/// and can mention host paths, is logged instead.
#[derive(Debug, thiserror::Error)]
pub enum EnvironmentError {
    #[error("too many packages: {0} requested, at most {MAX_REQUESTED} allowed")]
    TooMany(usize),
    #[error("the operator doesn't allow these packages: {}", list(.0))]
    NotAllowed(Vec<PackageName>),
    #[error("nixpkgs has no packages with these names: {}", list(.0))]
    Unknown(Vec<PackageName>),
    #[error("these packages can't be used: {}", list(.0))]
    Unavailable(Vec<UnavailablePackage>),
    #[error("these packages aren't in the binary cache and won't be built: {}", list(.0))]
    NotCached(Vec<PackageName>),
    #[error("two of the packages contain the same file: {0}")]
    Conflict(String),
    #[error("preparing the packages took longer than {}", humantime::format_duration(*.0))]
    TimedOut(Duration),
    #[error("couldn't {0}")]
    Nix(&'static str),
    #[error("couldn't store the environment")]
    Io(#[from] io::Error),
    #[error("preparing the packages was interrupted")]
    Interrupted,
}

/// A package that exists in nixpkgs but that nixpkgs refuses to provide.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnavailablePackage {
    pub name: PackageName,
    pub reason: UnavailableReason,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnavailableReason {
    Broken,
    Insecure,
    Removed,
    Unfree,
    Unsupported,
    Other,
}

impl fmt::Display for UnavailablePackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self.reason {
            UnavailableReason::Broken => "marked as broken",
            UnavailableReason::Insecure => "marked as insecure",
            UnavailableReason::Removed => "removed or renamed",
            UnavailableReason::Unfree => "unfree license",
            UnavailableReason::Unsupported => "not supported on this platform",
            UnavailableReason::Other => "rejected by nixpkgs",
        };
        write!(f, "{} ({reason})", self.name)
    }
}

fn list<T: fmt::Display>(items: &[T]) -> String {
    let items: Vec<_> = items.iter().map(T::to_string).collect();
    items.join(", ")
}

/// Limits on the work that requests can cause.
#[derive(Debug, Clone)]
pub struct BuildLimits {
    /// How long one environment may take, not counting time spent queueing.
    pub timeout: Duration,
    /// How many environments may be prepared at the same time.
    pub concurrency: usize,
}

impl Default for BuildLimits {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(10 * 60),
            concurrency: 4,
        }
    }
}

type BuildResult = Result<Arc<Environment>, Arc<EnvironmentError>>;

/// Provides environments, reusing them when possible. Clones share their state.
#[derive(Clone)]
pub struct EnvironmentBuilder(Arc<Inner>);

struct Inner {
    directory: PathBuf,
    packages: Packages,
    limits: BuildLimits,
    slots: Semaphore,
    state: Mutex<State>,
}

/// What is going on with each environment, by ID.
#[derive(Default)]
struct State {
    /// Environments being prepared. A request for one of these waits for the
    /// existing work instead of repeating it.
    pending: HashMap<String, watch::Receiver<Option<BuildResult>>>,
    /// Environments that were provided. The ones that still exist are in use.
    provided: HashMap<String, Weak<Environment>>,
}

impl State {
    /// Records that an environment is in use. Every user gets the same copy, so
    /// that the last one can be recognised.
    fn share(&mut self, environment: Environment) -> Arc<Environment> {
        let entry = self.provided.entry(environment.id.clone()).or_default();
        if let Some(existing) = entry.upgrade()
            && *existing == environment
        {
            return existing;
        }
        let environment = Arc::new(environment);
        *entry = Arc::downgrade(&environment);
        environment
    }
}

/// Starts the name of an environment that is being removed.
const REMOVING: &str = "removing-";

/// Removes an entry from `pending`, even if preparing the environment panics.
struct Pending {
    inner: Arc<Inner>,
    id: String,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.inner.state().pending.remove(&self.id);
    }
}

impl EnvironmentBuilder {
    /// Keeps environments in `directory`, which is created on first use. Only
    /// one builder may use a directory at a time.
    pub fn new(directory: &Path, packages: Packages, limits: BuildLimits) -> io::Result<Self> {
        Ok(Self(Arc::new(Inner {
            // Nix stores the location of garbage collector roots.
            directory: std::path::absolute(directory)?,
            packages,
            slots: Semaphore::new(limits.concurrency),
            limits,
            state: Mutex::default(),
        })))
    }

    /// Returns an environment with the base packages, the operator's extra
    /// packages and the requested ones.
    ///
    /// Dropping the future doesn't stop the work, because other requests may be
    /// waiting for it and the result is reused.
    pub async fn get(&self, requested: &[PackageName]) -> BuildResult {
        let names = self.0.select(requested)?;
        let id = environment_id(&names);

        let mut result = {
            let mut state = self.0.state();
            if let Some(result) = state.pending.get(&id) {
                result.clone()
            } else {
                let (sender, receiver) = watch::channel(None);
                state.pending.insert(id.clone(), receiver.clone());
                let entry = Pending {
                    inner: Arc::clone(&self.0),
                    id,
                };
                tokio::spawn(async move {
                    let result = entry.inner.provide(&entry.id, &names).await;
                    // This comes before the end of `entry`, so that there is no
                    // moment when the environment looks unused.
                    let result = result.map(|environment| entry.inner.state().share(environment));
                    drop(entry);
                    let _ = sender.send(Some(result.map_err(Arc::new)));
                });
                receiver
            }
        };
        let result = result.wait_for(Option::is_some).await;
        result
            .ok()
            .and_then(|result| result.clone())
            .unwrap_or_else(|| Err(Arc::new(EnvironmentError::Interrupted)))
    }

    /// Removes the environments that nobody has used for this long, as well as
    /// what interrupted builds left behind. Their store paths stay until the next
    /// garbage collection.
    ///
    /// An environment is in use as long as a copy of the `Arc` from `get` exists.
    /// When it was last used is only known as exactly as this is called often.
    pub fn remove_unused(&self, keep: Duration) -> io::Result<()> {
        let entries = match fs::read_dir(&self.0.directory) {
            Ok(entries) => entries,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error),
        };
        for entry in entries {
            // Leave anything alone that can't be from here.
            let Ok(name) = entry?.file_name().into_string() else {
                continue;
            };
            let id = name.strip_prefix(REMOVING).unwrap_or(&name);
            if !is_environment_id(id) {
                continue;
            }
            let doomed = self.0.directory.join(format!("{REMOVING}{id}"));
            if *name == *id {
                let mut state = self.0.state();
                if state.pending.contains_key(id) {
                    continue;
                }
                let directory = self.0.directory.join(id);
                if state.provided.get(id).is_some_and(|e| e.strong_count() > 0) {
                    mark_used(&directory)?;
                    continue;
                }
                if last_used(&directory)?.is_some_and(|elapsed| elapsed <= keep) {
                    continue;
                }
                // The rest can take a while, so requests don't wait for it. They
                // will build the environment again.
                remove_directory(&doomed)?;
                fs::rename(&directory, &doomed)?;
                state.provided.remove(id);
                tracing::info!(id, "removing unused environment");
            }
            remove_directory(&doomed)?;
        }
        Ok(())
    }
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Applies the operator's policy, then returns the full, sorted set of names.
    fn select(&self, requested: &[PackageName]) -> Result<BTreeSet<PackageName>, EnvironmentError> {
        if requested.len() > MAX_REQUESTED {
            return Err(EnvironmentError::TooMany(requested.len()));
        }

        let mut names: BTreeSet<_> = BASE_PACKAGES
            .into_iter()
            .map(|name| PackageName(name.to_owned()))
            .chain(self.packages.extra.iter().cloned())
            .collect();

        let refused: Vec<_> = requested
            .iter()
            .filter(|name| {
                !names.contains(name)
                    && match self.packages.policy {
                        PackagePolicy::Any => false,
                        PackagePolicy::Allowlist => !self.packages.allow.contains(name),
                        PackagePolicy::None => true,
                    }
            })
            .cloned()
            .collect();
        if !refused.is_empty() {
            return Err(EnvironmentError::NotAllowed(refused));
        }

        names.extend(requested.iter().cloned());
        Ok(names)
    }

    /// Loads the environment if it exists, and otherwise builds it.
    async fn provide(
        &self,
        id: &str,
        names: &BTreeSet<PackageName>,
    ) -> Result<Environment, EnvironmentError> {
        let directory = self.directory.join(id);
        if let Some(environment) = load(id, &directory)? {
            mark_used(&directory)?;
            return Ok(environment);
        }

        let _slot = self
            .slots
            .acquire()
            .await
            .map_err(|_| EnvironmentError::Interrupted)?;
        // What's there now, if anything, was left by an interrupted build.
        remove_directory(&directory)?;
        create_private_directory(&directory)?;

        tracing::info!(
            id,
            packages = list(&Vec::from_iter(names)),
            "preparing environment"
        );
        let result = tokio::time::timeout(self.limits.timeout, build(id, &directory, names))
            .await
            .unwrap_or(Err(EnvironmentError::TimedOut(self.limits.timeout)));
        if let Err(error) = &result {
            let error = error as &dyn std::error::Error;
            tracing::warn!(id, error, "couldn't prepare environment");
            if let Err(error) = remove_directory(&directory) {
                tracing::warn!(id, %error, "couldn't remove incomplete environment");
            }
        }
        result
    }
}

/// Hashes everything that decides what an environment contains.
fn environment_id(names: &BTreeSet<PackageName>) -> String {
    let mut hasher = Sha256::new();
    for part in [NIXPKGS, ARCH, EXPRESSION]
        .into_iter()
        .chain(names.iter().map(PackageName::as_str))
    {
        // The separator can't appear in any part.
        hasher.update(part);
        hasher.update([0]);
    }
    hasher
        .finalize()
        .iter()
        .take(16)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn is_environment_id(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Records that an environment is being used now. The time is kept in a file, to
/// outlast the daemon.
fn mark_used(directory: &Path) -> io::Result<()> {
    fs::File::options()
        .append(true)
        .open(directory.join("paths"))?
        .set_modified(SystemTime::now())
}

/// Returns how long ago an environment was used, or `None` if it isn't finished.
fn last_used(directory: &Path) -> io::Result<Option<Duration>> {
    match fs::metadata(directory.join("paths")) {
        // The clock may have been set back.
        Ok(metadata) => Ok(Some(metadata.modified()?.elapsed().unwrap_or_default())),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Reads a finished environment. Returns `None` if there isn't one, or if its
/// store path is gone.
fn load(id: &str, directory: &Path) -> io::Result<Option<Environment>> {
    let closure = match fs::read_to_string(directory.join("paths")) {
        Ok(closure) => closure,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let path = match fs::read_link(directory.join("root")) {
        Ok(path) if path.try_exists()? => path,
        Ok(_) => return Ok(None),
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    Ok(Some(Environment {
        id: id.to_owned(),
        path,
        closure: closure.lines().map(PathBuf::from).collect(),
        view: directory.join("view"),
    }))
}

async fn build(
    id: &str,
    directory: &Path,
    names: &BTreeSet<PackageName>,
) -> Result<Environment, EnvironmentError> {
    let evaluation = evaluate(names).await?;
    let (outputs, derivation) = evaluation.check()?;

    // Root the packages until the environment refers to them, so a garbage
    // collection at the wrong moment can't remove them again.
    let downloads = directory.join("downloads");
    fs::create_dir(&downloads)?;
    download(&outputs, &downloads.join("package")).await?;

    let root = directory.join("root");
    link(&derivation, &root).await?;
    fs::remove_dir_all(&downloads)?;

    let path = fs::read_link(&root)?;
    let closure = closure(&path).await?;
    let view = directory.join("view");
    create_mount_points(&closure, &view)?;

    // `load` takes this file to mean that everything else is in place, so it
    // comes last and appears in one step.
    let mut contents = OsString::new();
    for path in &closure {
        contents.push(path);
        contents.push("\n");
    }
    let partial = directory.join("paths.tmp");
    fs::write(&partial, contents.as_encoded_bytes())?;
    fs::rename(&partial, directory.join("paths"))?;

    Ok(Environment {
        id: id.to_owned(),
        path,
        closure,
        view,
    })
}

/// What `environment.nix` returns.
#[derive(Debug, Deserialize)]
struct Evaluation {
    packages: Vec<EvaluatedPackage>,
    /// The environment's derivation, if every package is usable.
    environment: Option<String>,
}

#[derive(Debug, Deserialize)]
struct EvaluatedPackage {
    name: PackageName,
    #[serde(flatten)]
    status: PackageStatus,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum PackageStatus {
    Ok { outputs: Vec<String> },
    Unknown,
    NotAPackage,
    Unavailable { reason: UnavailableReason },
}

/// Which package each output path belongs to.
type Outputs = Vec<(String, PackageName)>;

impl Evaluation {
    /// Returns the packages' outputs and the environment's derivation, or the
    /// reason there isn't one.
    fn check(self) -> Result<(Outputs, String), EnvironmentError> {
        let mut outputs = Vec::new();
        let mut unknown = Vec::new();
        let mut unavailable = Vec::new();
        for EvaluatedPackage { name, status } in self.packages {
            match status {
                PackageStatus::Ok { outputs: paths } => {
                    outputs.extend(paths.into_iter().map(|path| (path, name.clone())));
                }
                PackageStatus::Unknown | PackageStatus::NotAPackage => unknown.push(name),
                PackageStatus::Unavailable { reason } => {
                    unavailable.push(UnavailablePackage { name, reason });
                }
            }
        }
        if !unknown.is_empty() {
            return Err(EnvironmentError::Unknown(unknown));
        }
        if !unavailable.is_empty() {
            return Err(EnvironmentError::Unavailable(unavailable));
        }
        let derivation = self
            .environment
            .ok_or(EnvironmentError::Nix("evaluate the packages"))?;
        Ok((outputs, derivation))
    }
}

async fn evaluate(names: &BTreeSet<PackageName>) -> Result<Evaluation, EnvironmentError> {
    const ACTION: &str = "evaluate the packages";

    let names: Vec<_> = names.iter().map(PackageName::as_str).collect();
    let names = serde_json::to_string(&names).map_err(|error| {
        tracing::error!(%error, "couldn't serialise the package names");
        EnvironmentError::Nix(ACTION)
    })?;
    let mut command = nix("nix-instantiate");
    command
        .args(["--eval", "--strict", "--json", "--read-write-mode"])
        // Evaluation can read only nixpkgs, sees no environment variables, and
        // can't start builds.
        .args(["--option", "restrict-eval", "true"])
        .args(["--option", "allow-import-from-derivation", "false"])
        .args(["--option", "nix-path", ""])
        .args(["-I", &format!("nixpkgs={NIXPKGS}")])
        .args(["--expr", EXPRESSION])
        .args(["--argstr", "nixpkgs", NIXPKGS])
        .args(["--argstr", "system", &format!("{ARCH}-linux")])
        .args(["--argstr", "names", &names]);
    let output = run(command, ACTION).await?;
    if !output.status.success() {
        return Err(failed(ACTION, &output));
    }
    serde_json::from_slice(&output.stdout).map_err(|error| {
        tracing::error!(%error, "unexpected output from the Nix expression");
        EnvironmentError::Nix(ACTION)
    })
}

/// Fetches output paths from the binary caches and roots them at `root`,
/// `root-2` and so on.
async fn download(outputs: &Outputs, root: &Path) -> Result<(), EnvironmentError> {
    const ACTION: &str = "download the packages";

    let mut command = nix("nix-store");
    command
        // Continue after a failure, to report every missing package at once.
        .args(["--realise", "--keep-going", "--add-root"])
        .arg(root)
        .args(outputs.iter().map(|(path, _)| path));
    let output = run(command, ACTION).await?;
    if output.status.success() {
        return Ok(());
    }

    let log = String::from_utf8_lossy(&output.stderr);
    let mut missing: Vec<_> = outputs
        .iter()
        .filter(|(path, _)| {
            log.contains(&format!(
                "path '{path}' is required, but there is no substituter"
            ))
        })
        .map(|(_, name)| name.clone())
        .collect();
    missing.dedup();
    if missing.is_empty() {
        return Err(failed(ACTION, &output));
    }
    Err(EnvironmentError::NotCached(missing))
}

/// Builds the environment's symlink tree and roots it at `root`.
///
/// The packages are already in the store, so a request can't cause anything
/// else to be built here, apart from nixpkgs' own helper script for the tree.
async fn link(derivation: &str, root: &Path) -> Result<(), EnvironmentError> {
    const ACTION: &str = "combine the packages";

    let mut command = nix("nix-store");
    command
        .args(["--realise", "--max-jobs", "1", "--builders", ""])
        .arg("--add-root")
        .arg(root)
        .arg(derivation);
    let output = run(command, ACTION).await?;
    if output.status.success() {
        return Ok(());
    }
    match conflict(&String::from_utf8_lossy(&output.stderr)) {
        Some(files) => Err(EnvironmentError::Conflict(files)),
        None => Err(failed(ACTION, &output)),
    }
}

/// Finds the two clashing files in the log of a failed environment build.
fn conflict(log: &str) -> Option<String> {
    let mut files = log
        .lines()
        .skip_while(|line| !line.contains("contain a conflicting subpath"))
        .skip(1)
        .map(|line| line.trim_matches([' ', '`', '\'']));
    let first = files.next()?.strip_suffix("' and")?;
    let second = files.next()?;
    Some(format!("{first} and {second}"))
}

async fn closure(path: &Path) -> Result<Vec<PathBuf>, EnvironmentError> {
    const ACTION: &str = "list the environment's contents";

    let mut command = nix("nix-store");
    command.args(["--query", "--requisites"]).arg(path);
    let output = run(command, ACTION).await?;
    if !output.status.success() {
        return Err(failed(ACTION, &output));
    }
    let closure = String::from_utf8(output.stdout).map_err(|_| EnvironmentError::Nix(ACTION))?;
    Ok(closure.lines().map(PathBuf::from).collect())
}

/// Prepares a pinned Nix command. Its arguments are never seen by a shell.
fn nix(program: &str) -> Command {
    let mut command = Command::new(Path::new(NIX_BIN).join(program));
    command.stdin(Stdio::null()).kill_on_drop(true);
    // These would change how nixpkgs evaluates. Restricted evaluation already
    // hides them, so this is a second line of defence.
    for (name, _) in std::env::vars_os() {
        if name == "NIX_PATH" || name.as_encoded_bytes().starts_with(b"NIXPKGS_") {
            command.env_remove(name);
        }
    }
    command
}

async fn run(mut command: Command, action: &'static str) -> Result<Output, EnvironmentError> {
    command.output().await.map_err(|error| {
        let program = command.as_std().get_program();
        tracing::error!(?program, %error, "couldn't run Nix");
        EnvironmentError::Nix(action)
    })
}

fn failed(action: &'static str, output: &Output) -> EnvironmentError {
    let log = String::from_utf8_lossy(&output.stderr);
    tracing::error!(status = %output.status, log = log.trim_end(), "couldn't {action}");
    EnvironmentError::Nix(action)
}

/// Creates an empty directory or file for each store path, for it to be mounted
/// on. Nothing can be mounted on a symlink, so those are copied.
fn create_mount_points(closure: &[PathBuf], view: &Path) -> io::Result<()> {
    fs::create_dir(view)?;
    for path in closure {
        let name = path
            .file_name()
            .ok_or_else(|| io::Error::other(format!("unexpected store path {}", path.display())))?;
        let mount_point = view.join(name);
        let kind = fs::symlink_metadata(path)?.file_type();
        if kind.is_symlink() {
            symlink(fs::read_link(path)?, mount_point)?;
        } else if kind.is_dir() {
            fs::create_dir(mount_point)?;
        } else {
            fs::File::create_new(mount_point)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(names: &[&str]) -> Vec<PackageName> {
        names.iter().map(|name| name.parse().unwrap()).collect()
    }

    fn inner(packages: Packages) -> Arc<Inner> {
        EnvironmentBuilder::new(Path::new("/unused"), packages, BuildLimits::default())
            .unwrap()
            .0
    }

    #[test]
    fn accepts_attribute_names() {
        for name in [
            "jq",
            "_7zz",
            "gcc-unwrapped",
            "python3Packages.requests",
            "python3Packages.3to2",
            "a.b.c",
        ] {
            assert_eq!(name.parse::<PackageName>().unwrap().as_str(), name);
        }
        assert!("a".repeat(128).parse::<PackageName>().is_ok());
    }

    #[test]
    fn rejects_anything_else() {
        for name in [
            "",
            ".",
            "jq.",
            ".jq",
            "a..b",
            "-jq",
            "--option",
            "a.-b",
            "a b",
            "jq\n",
            "jq\0",
            "../etc",
            "/nix/store",
            "nixpkgs#jq",
            "jq^out",
            "${builtins.currentTime}",
            "(import <nixpkgs> {}).jq",
            "a\"b",
            "a;b",
            "a'b",
            "jq\u{e9}",
        ] {
            assert!(name.parse::<PackageName>().is_err(), "{name:?}");
        }
        assert!("a".repeat(129).parse::<PackageName>().is_err());
    }

    /// What a name may contain: dot-separated parts of letters, digits, `_`
    /// and `-`, none of them starting with `-`.
    const NAME: &str = "[A-Za-z0-9_][A-Za-z0-9_-]{0,9}(\\.[A-Za-z0-9_][A-Za-z0-9_-]{0,9}){0,3}";

    proptest::proptest! {
        #[test]
        fn names_from_the_grammar_are_accepted(name in NAME) {
            let parsed = name.parse::<PackageName>().unwrap();
            proptest::prop_assert_eq!(parsed.as_str(), name);
        }

        /// Whatever is accepted can't be read as Nix syntax, a path or an
        /// option, and whatever is refused is echoed back only in part.
        #[test]
        fn anything_accepted_is_a_plain_attribute_path(
            name in proptest::prop_oneof![
                proptest::string::string_regex(".{0,200}").unwrap(),
                proptest::string::string_regex("[a-z.${}()\"'/ -]{0,20}").unwrap(),
                proptest::strategy::Strategy::prop_map(NAME, |name| format!("{name}\n")),
            ],
        ) {
            match name.parse::<PackageName>() {
                Ok(parsed) => {
                    let name = parsed.as_str();
                    proptest::prop_assert!(name.len() <= PackageName::MAX_LENGTH);
                    let plain = name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'));
                    proptest::prop_assert!(plain);
                    proptest::prop_assert!(!name.starts_with(['-', '.']));
                    proptest::prop_assert!(!name.ends_with('.') && !name.contains(".."));
                    proptest::prop_assert!(!name.contains(".-"));
                }
                Err(error) => {
                    // Escaped, a character takes at most 10, as in `\u{10ffff}`.
                    let shown = error.to_string().chars().count();
                    proptest::prop_assert!(shown < PackageName::MAX_LENGTH * 10 + 120);
                }
            }
        }
    }

    #[test]
    fn rejected_names_are_shortened_in_the_message() {
        let error = "é".repeat(10_000).parse::<PackageName>().unwrap_err();
        assert!(error.to_string().chars().count() < 300);
    }

    #[test]
    fn selection_is_sorted_without_duplicates() {
        let inner = inner(Packages {
            extra: names(&["git"]),
            ..Packages::default()
        });
        let selected = inner.select(&names(&["jq", "bash", "jq", "git"])).unwrap();
        assert_eq!(selected.len(), BASE_PACKAGES.len() + 2);
        assert_eq!(selected, inner.select(&names(&["git", "jq"])).unwrap());
    }

    #[test]
    fn policy_limits_requests() {
        let mut packages = Packages {
            policy: PackagePolicy::Allowlist,
            extra: names(&["git"]),
            allow: names(&["jq"]),
            ..Packages::default()
        };
        let allowlist = inner(packages.clone());
        assert!(allowlist.select(&names(&["jq", "git", "bash"])).is_ok());
        match allowlist.select(&names(&["jq", "curl"])) {
            Err(EnvironmentError::NotAllowed(refused)) => assert_eq!(refused, names(&["curl"])),
            other => panic!("{other:?}"),
        }

        packages.policy = PackagePolicy::None;
        let none = inner(packages);
        assert!(none.select(&names(&["git"])).is_ok());
        assert!(none.select(&names(&["jq"])).is_err());
    }

    #[test]
    fn requests_have_a_size_limit() {
        let many = vec!["jq".parse().unwrap(); MAX_REQUESTED + 1];
        assert!(matches!(
            inner(Packages::default()).select(&many),
            Err(EnvironmentError::TooMany(_))
        ));
    }

    #[test]
    fn id_depends_on_the_names() {
        let id = |list: &[&str]| environment_id(&names(list).into_iter().collect());
        assert_eq!(id(&["a", "b"]), id(&["b", "a"]));
        assert_ne!(id(&["a", "b"]), id(&["ab"]));
        assert_eq!(id(&["a"]).len(), 32);
    }

    #[test]
    fn explains_conflicts() {
        let log = "\
building '/nix/store/x-elytra-env.drv'...
pkgs.buildEnv error: two given paths contain a conflicting subpath:
  `/nix/store/a-clang/bin/cc' and
  `/nix/store/b-gcc/bin/cc'
hint: this may be caused by two different versions of the same package";
        assert_eq!(
            conflict(log).unwrap(),
            "/nix/store/a-clang/bin/cc and /nix/store/b-gcc/bin/cc"
        );
        assert_eq!(conflict("error: builder failed"), None);
    }

    #[test]
    fn unfinished_environments_are_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        assert_eq!(load("id", dir.path()).unwrap(), None);

        symlink("/", &root).unwrap();
        assert_eq!(load("id", dir.path()).unwrap(), None);

        fs::write(dir.path().join("paths"), "/a\n/b\n").unwrap();
        let environment = load("id", dir.path()).unwrap().unwrap();
        assert_eq!(environment.closure, [Path::new("/a"), Path::new("/b")]);

        // As if the store path had been deleted.
        fs::remove_file(&root).unwrap();
        symlink(dir.path().join("missing"), &root).unwrap();
        assert_eq!(load("id", dir.path()).unwrap(), None);
    }

    #[test]
    fn unused_environments_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let builder =
            EnvironmentBuilder::new(dir.path(), Packages::default(), BuildLimits::default())
                .unwrap();
        let create = |character: &str, age: u64| {
            let id = character.repeat(32);
            let directory = dir.path().join(&id);
            fs::create_dir(&directory).unwrap();
            symlink("/", directory.join("root")).unwrap();
            fs::write(directory.join("paths"), "/a\n").unwrap();
            let file = fs::File::options()
                .append(true)
                .open(directory.join("paths"))
                .unwrap();
            let used = SystemTime::now() - Duration::from_secs(age);
            file.set_modified(used).unwrap();
            id
        };
        let recent = create("a", 50);
        let old = create("b", 200);
        let in_use = create("c", 200);
        let pending = create("d", 200);
        let environment = load(&in_use, &dir.path().join(&in_use)).unwrap().unwrap();
        let environment = builder.0.state().share(environment);
        let (_sender, receiver) = watch::channel(None);
        builder.0.state().pending.insert(pending.clone(), receiver);
        // An interrupted build and an interrupted removal.
        fs::create_dir_all(dir.path().join("e".repeat(32)).join("downloads")).unwrap();
        fs::create_dir(dir.path().join(format!("{REMOVING}{}", "f".repeat(32)))).unwrap();
        // Something else entirely.
        fs::create_dir(dir.path().join("precious")).unwrap();

        let keep = Duration::from_secs(100);
        let entries = || {
            let mut names: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect();
            names.sort();
            names
        };
        builder.remove_unused(keep).unwrap();
        assert_eq!(entries(), [&*recent, &in_use, &pending, "precious"]);
        assert!(!dir.path().join(old).exists());

        // The time counts from the last use, not from the first.
        drop(environment);
        builder.remove_unused(keep).unwrap();
        assert!(dir.path().join(&in_use).exists());
        builder.remove_unused(Duration::ZERO).unwrap();
        assert_eq!(entries(), [&*pending, "precious"]);
    }

    #[test]
    fn users_share_one_copy() {
        let environment = Environment {
            id: "id".into(),
            path: "/a".into(),
            closure: Vec::new(),
            view: "/view".into(),
        };
        let mut state = State::default();
        let first = state.share(environment.clone());
        assert!(Arc::ptr_eq(&first, &state.share(environment.clone())));
        drop(first);
        assert_eq!(*state.share(environment.clone()), environment);
    }

    #[test]
    fn mount_points_match_the_kind_of_store_path() {
        let dir = tempfile::tempdir().unwrap();
        let store = |name: &str| dir.path().join(name);
        fs::create_dir(store("directory")).unwrap();
        fs::write(store("directory/file"), "contents").unwrap();
        fs::write(store("file"), "contents").unwrap();
        symlink("/nix/store/target", store("symlink")).unwrap();

        let view = dir.path().join("view");
        let closure = [store("directory"), store("file"), store("symlink")];
        create_mount_points(&closure, &view).unwrap();

        assert_eq!(fs::read_dir(view.join("directory")).unwrap().count(), 0);
        assert_eq!(fs::read(view.join("file")).unwrap(), b"");
        assert_eq!(
            fs::read_link(view.join("symlink")).unwrap(),
            Path::new("/nix/store/target")
        );
    }
}
