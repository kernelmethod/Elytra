//! Client tokens: creating, storing and checking them.
//!
//! Only hashes are stored. A fast hash is enough, because tokens are random and
//! too long to guess.

use std::{
    collections::{BTreeMap, HashSet},
    fmt,
    fs::{self, File},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    str::FromStr,
    sync::{Mutex, PoisonError},
    time::SystemTime,
};

use anyhow::{Context, anyhow, bail};
use axum::http::{HeaderMap, header::AUTHORIZATION};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{files::create_private_directory, manager::ClientId};

/// Helps secret scanners recognise a token.
const PREFIX: &str = "elytra_";

/// Turns a request into the client that sent it.
pub trait Authenticator: Send + Sync + 'static {
    /// Returns `None` if the request doesn't prove who sent it.
    fn authenticate(&self, headers: &HeaderMap) -> impl Future<Output = Option<ClientId>> + Send;
}

/// What an operator calls a client.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ClientName(String);

impl TryFrom<String> for ClientName {
    type Error = String;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = (1..=64).contains(&name.len())
            && !name.starts_with(['-', '.'])
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'));
        if valid {
            Ok(Self(name))
        } else {
            Err("invalid client name; use up to 64 letters, digits, `-`, `_` and `.`".into())
        }
    }
}

impl FromStr for ClientName {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        name.to_owned().try_into()
    }
}

impl From<ClientName> for String {
    fn from(name: ClientName) -> Self {
        name.0
    }
}

impl fmt::Display for ClientName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// The SHA-256 hash of a token.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
struct TokenHash([u8; 32]);

impl TokenHash {
    fn of(token: &str) -> Self {
        Self(Sha256::digest(token).into())
    }
}

impl TryFrom<String> for TokenHash {
    type Error = &'static str;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        const INVALID: &str = "invalid token hash";

        let digits = text.strip_prefix("sha256:").ok_or(INVALID)?;
        if digits.len() != 64 || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(INVALID);
        }
        let mut hash = [0; 32];
        for (byte, digits) in hash.iter_mut().zip(digits.as_bytes().chunks(2)) {
            let digits = std::str::from_utf8(digits).map_err(|_| INVALID)?;
            *byte = u8::from_str_radix(digits, 16).map_err(|_| INVALID)?;
        }
        Ok(Self(hash))
    }
}

impl From<TokenHash> for String {
    fn from(hash: TokenHash) -> Self {
        format!("sha256:{}", hex(&hash.0))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The contents of the token file.
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Tokens {
    #[serde(default)]
    clients: BTreeMap<ClientName, Entry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// When the token was created, as an RFC 3339 timestamp.
    created: String,
    hash: TokenHash,
}

impl Tokens {
    /// Reads the file. If there is none, there are no tokens.
    fn load(path: &Path) -> anyhow::Result<Self> {
        let describe = || format!("couldn't read {}", path.display());
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error).with_context(describe),
        };
        // Whoever can write to this file can give themselves access.
        if metadata.mode() & 0o022 != 0 || ![0, getuid().as_raw()].contains(&metadata.uid()) {
            bail!("other users can change {}", path.display());
        }
        let text = fs::read_to_string(path).with_context(describe)?;
        toml::from_str(&text).map_err(|error| {
            // The full error would quote the file.
            let message = error.message();
            anyhow!("invalid token file {}: {message}", path.display())
        })
    }

    /// Replaces the file in one step, so that the daemon never sees half of it.
    fn save(&self, path: &Path) -> anyhow::Result<()> {
        let partial = path.with_extension("toml.tmp");
        let write = || -> io::Result<()> {
            // Left by an interrupted attempt. The caller holds the lock.
            match fs::remove_file(&partial) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
            let text = toml::to_string(self).map_err(io::Error::other)?;
            let mut file = File::options()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&partial)?;
            file.write_all(text.as_bytes())?;
            file.sync_all()?;
            fs::rename(&partial, path)
        };
        write().with_context(|| format!("couldn't write {}", path.display()))
    }

    fn find(&self, token: &str) -> Option<ClientId> {
        let hash = TokenHash::of(token);
        // Look at every entry, so that the time doesn't depend on the match.
        let mut found = None;
        for (name, entry) in &self.clients {
            if bool::from(entry.hash.0.ct_eq(&hash.0)) {
                found = Some(client_id(name, entry));
            }
        }
        found
    }

    fn client_ids(&self) -> HashSet<ClientId> {
        let clients = self.clients.iter();
        clients
            .map(|(name, entry)| client_id(name, entry))
            .collect()
    }
}

/// A new token for an old name is a new client, which can't use the shells of
/// the old one.
fn client_id(name: &ClientName, entry: &Entry) -> ClientId {
    ClientId::new(name.0.clone()).with_credential(entry.hash.0)
}

/// Changes the token file while nobody else does.
fn update<T>(
    path: &Path,
    change: impl FnOnce(&mut Tokens) -> anyhow::Result<T>,
) -> anyhow::Result<T> {
    // If this is a symlink, keep it and replace what it points to.
    let path = fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
    let directory = path.parent().context("the token file needs a directory")?;
    let describe = || format!("couldn't lock {}", directory.display());
    create_private_directory(directory).with_context(describe)?;
    let lock = File::open(directory).with_context(describe)?;
    lock.lock().with_context(describe)?;

    let mut tokens = Tokens::load(&path)?;
    let result = change(&mut tokens)?;
    tokens.save(&path)?;
    Ok(result)
}

/// Creates a token for a new client. This is the only time it can be seen.
pub fn create(path: &Path, client: &ClientName) -> anyhow::Result<String> {
    let mut random = [0; 32];
    getrandom::fill(&mut random).context("the kernel has no random bytes")?;
    let token = format!("{PREFIX}{}", hex(&random));
    let entry = Entry {
        created: humantime::format_rfc3339_seconds(SystemTime::now()).to_string(),
        hash: TokenHash::of(&token),
    };
    update(path, |tokens| {
        if tokens.clients.contains_key(client) {
            bail!("{client} already has a token; revoke it first to replace it");
        }
        tokens.clients.insert(client.clone(), entry);
        Ok(())
    })?;
    Ok(token)
}

/// Lists the clients that have a token, and when each was created.
pub fn list(path: &Path) -> anyhow::Result<Vec<(ClientName, String)>> {
    let clients = Tokens::load(path)?.clients.into_iter();
    Ok(clients.map(|(name, entry)| (name, entry.created)).collect())
}

pub fn revoke(path: &Path, client: &ClientName) -> anyhow::Result<()> {
    update(path, |tokens| {
        let removed = tokens.clients.remove(client);
        removed
            .map(drop)
            .with_context(|| format!("{client} has no token"))
    })
}

/// Tells versions of a file apart. The inode number changes with every update
/// made by the functions above.
#[derive(Debug, PartialEq, Eq)]
struct Version {
    device: u64,
    inode: u64,
    size: u64,
    changed: (i64, i64),
}

impl Version {
    fn of(path: &Path) -> Result<Option<Self>, io::ErrorKind> {
        match fs::metadata(path) {
            Ok(metadata) => Ok(Some(Self {
                device: metadata.dev(),
                inode: metadata.ino(),
                size: metadata.size(),
                changed: (metadata.ctime(), metadata.ctime_nsec()),
            })),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.kind()),
        }
    }
}

/// Checks bearer tokens against the token file, which may change at any time.
pub struct TokenFile {
    path: PathBuf,
    state: Mutex<State>,
    on_change: Box<dyn Fn(HashSet<ClientId>) + Send + Sync>,
}

struct State {
    version: Result<Option<Version>, io::ErrorKind>,
    tokens: Tokens,
}

impl TokenFile {
    /// Calls `on_change` with the clients that have a token, now and whenever
    /// that changes.
    pub fn open(
        path: PathBuf,
        on_change: impl Fn(HashSet<ClientId>) + Send + Sync + 'static,
    ) -> anyhow::Result<Self> {
        let version = Version::of(&path);
        let tokens = Tokens::load(&path)?;
        if tokens.clients.is_empty() {
            tracing::warn!(
                "no client has a token, so every request will be rejected; \
                 create one with `elytra token create <client>`"
            );
        }
        on_change(tokens.client_ids());
        Ok(Self {
            path,
            state: Mutex::new(State { version, tokens }),
            on_change: Box::new(on_change),
        })
    }

    /// Reads the file again if it has changed.
    ///
    /// If that doesn't work, no token is valid until it does. Shells are kept,
    /// because nothing says that their clients were revoked.
    pub fn refresh(&self) {
        drop(self.refreshed());
    }

    fn refreshed(&self) -> std::sync::MutexGuard<'_, State> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let version = Version::of(&self.path);
        if version != state.version {
            // The version comes from before reading. If the file changes in
            // between, it is read once more.
            state.version = version;
            state.tokens = match Tokens::load(&self.path) {
                Ok(tokens) => {
                    tracing::info!(clients = tokens.clients.len(), "reloaded the tokens");
                    (self.on_change)(tokens.client_ids());
                    tokens
                }
                Err(error) => {
                    tracing::error!("rejecting every request: {error:#}");
                    Tokens::default()
                }
            };
        }
        state
    }
}

impl Authenticator for TokenFile {
    async fn authenticate(&self, headers: &HeaderMap) -> Option<ClientId> {
        let token = bearer_token(headers)?;
        self.refreshed().tokens.find(token)
    }
}

/// Returns the token, unless there is none or more than one.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| token.trim_start_matches(' '))
}

#[cfg(test)]
mod tests {
    use std::{os::unix::fs::PermissionsExt, sync::Arc};

    use super::*;

    fn name(name: &str) -> ClientName {
        name.parse().unwrap()
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(AUTHORIZATION, value.parse().unwrap());
        }
        headers
    }

    /// A token file in a directory of its own.
    fn setup() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("elytra/tokens.toml");
        (dir, path)
    }

    async fn accepts(file: &TokenFile, token: &str) -> bool {
        let headers = headers(&[&format!("Bearer {token}")]);
        file.authenticate(&headers).await.is_some()
    }

    #[test]
    fn checks_client_names() {
        for valid in ["a", "laptop", "Work_laptop-2.local", &"a".repeat(64)] {
            assert!(valid.parse::<ClientName>().is_ok(), "{valid}");
        }
        for invalid in ["", "-a", ".a", "a b", "a/b", "a\n", "é", &"a".repeat(65)] {
            assert!(invalid.parse::<ClientName>().is_err(), "{invalid:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(32))]

        /// Names are TOML keys in the tokens file, so they must come back as
        /// they went in.
        #[test]
        fn client_names_survive_the_tokens_file(
            names in proptest::collection::btree_set("[A-Za-z0-9_][A-Za-z0-9._-]{0,63}", 1..5),
        ) {
            let (_dir, path) = setup();
            for client in &names {
                create(&path, &name(client)).unwrap();
            }
            let listed: Vec<String> = list(&path)
                .unwrap()
                .into_iter()
                .map(|(client, _)| client.into())
                .collect();
            proptest::prop_assert_eq!(listed, names.into_iter().collect::<Vec<_>>());
        }

        /// Only the exact token, after the scheme, is accepted.
        #[test]
        fn only_the_token_itself_is_accepted(value in "[ -~]{0,90}") {
            let (_dir, path) = setup();
            let token = create(&path, &name("laptop")).unwrap();
            let file = TokenFile::open(path, |_| {}).unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            for value in [value.clone(), format!("Bearer {value}"), format!("Bearer {token}{value}")] {
                let headers = headers(&[&value]);
                let accepted = runtime.block_on(file.authenticate(&headers)).is_some();
                let exact = bearer_token(&headers) == Some(token.as_str());
                proptest::prop_assert_eq!(accepted, exact, "{}", value);
            }
        }

        #[test]
        fn client_names_are_plain(client in ".{0,80}") {
            if let Ok(parsed) = client.parse::<ClientName>() {
                let parsed: String = parsed.into();
                proptest::prop_assert!(parsed.len() <= 64);
                proptest::prop_assert!(!parsed.starts_with(['-', '.']));
                let plain = parsed
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
                proptest::prop_assert!(plain);
            }
        }
    }

    #[test]
    fn stores_only_hashes_privately() {
        let (_dir, path) = setup();
        let token = create(&path, &name("laptop")).unwrap();
        assert_eq!(token.len(), PREFIX.len() + 64);
        assert!(token.starts_with(PREFIX));
        assert_ne!(token, create(&path, &name("desktop")).unwrap());

        let contents = fs::read_to_string(&path).unwrap();
        assert!(!contents.contains(&token[PREFIX.len()..]), "{contents}");
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let directory = fs::read_dir(path.parent().unwrap()).unwrap();
        assert_eq!(directory.count(), 1);
    }

    #[test]
    fn tokens_are_created_listed_and_revoked() {
        let (_dir, path) = setup();
        assert!(list(&path).unwrap().is_empty());
        create(&path, &name("b")).unwrap();
        create(&path, &name("a")).unwrap();
        let error = create(&path, &name("a")).unwrap_err().to_string();
        assert!(error.contains("already has a token"), "{error}");
        let names = || {
            let clients = list(&path).unwrap().into_iter();
            clients.map(|(name, _)| name.0).collect::<Vec<_>>()
        };
        assert_eq!(names(), ["a", "b"]);

        revoke(&path, &name("a")).unwrap();
        assert_eq!(names(), ["b"]);
        let error = revoke(&path, &name("a")).unwrap_err().to_string();
        assert!(error.contains("a has no token"), "{error}");
    }

    #[test]
    fn simultaneous_changes_are_all_kept() {
        let (_dir, path) = setup();
        std::thread::scope(|scope| {
            for i in 0..16 {
                let path = &path;
                scope.spawn(move || create(path, &name(&format!("client-{i}"))).unwrap());
            }
        });
        assert_eq!(list(&path).unwrap().len(), 16);
    }

    #[test]
    fn symlinks_are_kept() {
        let (dir, path) = setup();
        create(&path, &name("a")).unwrap();
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        create(&link, &name("b")).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(list(&path).unwrap().len(), 2);
    }

    #[test]
    fn rejects_files_that_others_can_change() {
        let (_dir, path) = setup();
        create(&path, &name("a")).unwrap();
        for (mode, accepted) in [(0o600, true), (0o644, true), (0o620, false), (0o602, false)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert_eq!(list(&path).is_ok(), accepted, "{mode:o}");
        }
    }

    #[test]
    fn errors_do_not_quote_the_file() {
        let (_dir, path) = setup();
        create(&path, &name("a")).unwrap();
        let contents = fs::read_to_string(&path).unwrap();
        fs::write(&path, contents.replace("sha256:", "sha256:secret")).unwrap();
        let error = format!("{:#}", list(&path).unwrap_err());
        assert!(error.contains("invalid token"), "{error}");
        assert!(!error.contains("secret"), "{error}");
    }

    #[test]
    fn reads_one_bearer_token() {
        assert_eq!(bearer_token(&headers(&["Bearer abc"])), Some("abc"));
        assert_eq!(bearer_token(&headers(&["bearer  abc"])), Some("abc"));
        for invalid in [
            &[][..],
            &["abc"],
            &["Basic abc"],
            &["Bearer"],
            &["Bearer a", "Bearer a"],
        ] {
            assert_eq!(bearer_token(&headers(invalid)), None, "{invalid:?}");
        }
    }

    #[tokio::test]
    async fn changes_take_effect_at_once() {
        let (_dir, path) = setup();
        let current = Arc::new(Mutex::new(HashSet::new()));
        let file = TokenFile::open(path.clone(), {
            let current = Arc::clone(&current);
            move |clients| *current.lock().unwrap() = clients
        })
        .unwrap();
        assert!(!accepts(&file, "").await);

        let first = create(&path, &name("a")).unwrap();
        assert!(accepts(&file, &first).await);
        assert!(!accepts(&file, &first[..first.len() - 1]).await);
        assert!(!accepts(&file, &first.to_uppercase()).await);
        let before = current.lock().unwrap().clone();
        assert_eq!(before.len(), 1);

        // The same name with another token is another client.
        revoke(&path, &name("a")).unwrap();
        let second = create(&path, &name("a")).unwrap();
        assert!(!accepts(&file, &first).await);
        assert!(accepts(&file, &second).await);
        assert!(current.lock().unwrap().is_disjoint(&before));

        revoke(&path, &name("a")).unwrap();
        file.refresh();
        assert!(current.lock().unwrap().is_empty());
        assert!(!accepts(&file, &second).await);
    }

    #[tokio::test]
    async fn a_broken_file_locks_everyone_out_but_keeps_shells() {
        let (_dir, path) = setup();
        let token = create(&path, &name("a")).unwrap();
        let calls = Arc::new(Mutex::new(0));
        let file = TokenFile::open(path.clone(), {
            let calls = Arc::clone(&calls);
            move |_| *calls.lock().unwrap() += 1
        })
        .unwrap();
        assert!(accepts(&file, &token).await);

        let contents = fs::read(&path).unwrap();
        fs::write(&path, "nonsense").unwrap();
        assert!(!accepts(&file, &token).await);
        assert_eq!(*calls.lock().unwrap(), 1);
        fs::write(&path, contents).unwrap();
        assert!(accepts(&file, &token).await);
    }
}
