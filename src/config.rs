//! The configuration file.
//!
//! Every key is optional and unknown keys are rejected, so a typo can't quietly
//! leave a protection at its default.

use std::{
    collections::BTreeMap,
    fs, io,
    net::{Ipv6Addr, SocketAddr},
    path::{Component, Path, PathBuf},
    str::FromStr,
    time::Duration,
};

use serde::{Deserialize, Deserializer, de};

use crate::environment::PackageName;

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub daemon: Daemon,
    pub http: Http,
    pub auth: Auth,
    pub sandbox: Sandbox,
    pub limits: Limits,
    pub packages: Packages,
    pub network: Network,
    pub mounts: BTreeMap<String, Mount>,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Daemon {
    /// `None` means a private directory under `$TMPDIR`.
    pub state_dir: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http {
    pub listen: SocketAddr,
    /// Accepted `Host` values besides the loopback names.
    pub allowed_hosts: Vec<String>,
    pub allowed_origins: Vec<String>,
    pub max_body: ByteSize,
}

#[derive(Debug, Clone, Default, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Auth {
    /// `None` means `elytra/tokens.toml` in the user's configuration directory.
    pub tokens_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Sandbox {
    pub platform: Platform,
    pub max_sandboxes: u32,
    pub max_sandboxes_per_client: u32,
    #[serde(deserialize_with = "duration")]
    pub idle_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub max_lifetime: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Systrap,
    Kvm,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub enforcement: Enforcement,
    pub memory: ByteSize,
    pub cpus: f64,
    pub tasks: u32,
    pub disk: ByteSize,
    #[serde(deserialize_with = "duration")]
    pub default_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub max_timeout: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Enforcement {
    /// Refuse to start unless cgroup limits can be applied.
    Required,
    /// Run without cgroup limits. For development only.
    None,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Packages {
    pub policy: PackagePolicy,
    /// Packages added to every environment.
    pub extra: Vec<PackageName>,
    /// What clients may request when `policy` is `allowlist`.
    pub allow: Vec<PackageName>,
    /// How long to keep an environment that no shell uses.
    #[serde(deserialize_with = "duration")]
    pub keep_unused: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PackagePolicy {
    Any,
    Allowlist,
    None,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub mode: NetworkMode,
    pub allow_hosts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetworkMode {
    None,
    Proxy,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Mount {
    pub source: PathBuf,
    pub target: PathBuf,
    #[serde(default)]
    pub writable: bool,
}

impl Default for Http {
    fn default() -> Self {
        Self {
            listen: SocketAddr::from(([127, 0, 0, 1], 7357)),
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            max_body: ByteSize::mib(1),
        }
    }
}

impl Default for Sandbox {
    fn default() -> Self {
        Self {
            platform: Platform::Systrap,
            max_sandboxes: 16,
            max_sandboxes_per_client: 8,
            idle_timeout: Duration::from_secs(4 * 60 * 60),
            max_lifetime: Duration::from_secs(24 * 60 * 60),
        }
    }
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            enforcement: Enforcement::Required,
            memory: ByteSize::gib(2),
            cpus: 2.0,
            tasks: 1024,
            disk: ByteSize::gib(4),
            default_timeout: Duration::from_secs(2 * 60),
            max_timeout: Duration::from_secs(10 * 60),
        }
    }
}

impl Default for Packages {
    fn default() -> Self {
        Self {
            policy: PackagePolicy::Any,
            extra: Vec::new(),
            allow: Vec::new(),
            keep_unused: Duration::from_secs(7 * 24 * 60 * 60),
        }
    }
}

impl Default for Network {
    fn default() -> Self {
        Self {
            mode: NetworkMode::None,
            allow_hosts: Vec::new(),
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("couldn't read {}", path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("invalid configuration in {}", path.display())]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("invalid configuration in {}: {message}", path.display())]
    Invalid { path: PathBuf, message: String },
}

impl Auth {
    /// Where the tokens are.
    pub fn tokens_file(&self) -> anyhow::Result<PathBuf> {
        match &self.tokens_file {
            Some(path) => Ok(path.clone()),
            None => Ok(config_directory()?.join("elytra/tokens.toml")),
        }
    }
}

/// The user's configuration directory.
pub fn config_directory() -> anyhow::Result<PathBuf> {
    // The XDG specification says to ignore relative paths.
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| Some(std::env::home_dir()?.join(".config")))
        .ok_or_else(|| anyhow::anyhow!("couldn't find the home directory; pass --config"))
}

impl Config {
    /// The packages in every shell besides the base set: the operator's, and
    /// what Elytra itself needs in a sandbox.
    pub fn extra_packages(&self) -> Vec<PackageName> {
        let mut extra = self.packages.extra.clone();
        if self.network.mode == NetworkMode::Proxy {
            // The forwarder to the proxy.
            extra.push(PackageName::from_static("socat"));
        }
        extra
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        let config: Self = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        config.validate().map_err(|message| ConfigError::Invalid {
            path: path.to_owned(),
            message,
        })?;
        Ok(config)
    }

    /// Checks what the types can't express.
    fn validate(&self) -> Result<(), String> {
        fn ensure(condition: bool, message: &str) -> Result<(), String> {
            condition.then_some(()).ok_or_else(|| message.to_owned())
        }

        ensure(
            self.http.listen.ip().is_loopback(),
            "http.listen must be a loopback address; use a reverse proxy or an SSH tunnel for remote access",
        )?;

        for (key, is_zero) in [
            ("http.max_body", self.http.max_body.bytes() == 0),
            ("sandbox.max_sandboxes", self.sandbox.max_sandboxes == 0),
            (
                "sandbox.max_sandboxes_per_client",
                self.sandbox.max_sandboxes_per_client == 0,
            ),
            ("sandbox.idle_timeout", self.sandbox.idle_timeout.is_zero()),
            ("sandbox.max_lifetime", self.sandbox.max_lifetime.is_zero()),
            ("limits.memory", self.limits.memory.bytes() == 0),
            ("limits.tasks", self.limits.tasks == 0),
            ("limits.disk", self.limits.disk.bytes() == 0),
            (
                "limits.default_timeout",
                self.limits.default_timeout.is_zero(),
            ),
        ] {
            ensure(!is_zero, &format!("{key} must be greater than zero"))?;
        }
        ensure(
            self.limits.cpus.is_finite() && self.limits.cpus > 0.0,
            "limits.cpus must be greater than zero",
        )?;
        ensure(
            self.limits.default_timeout <= self.limits.max_timeout,
            "limits.default_timeout must not exceed limits.max_timeout",
        )?;

        // An ignored allowlist would look like a restriction that isn't there.
        ensure(
            self.packages.allow.is_empty() || self.packages.policy == PackagePolicy::Allowlist,
            "packages.allow only works with packages.policy = \"allowlist\"",
        )?;

        for host in &self.http.allowed_hosts {
            ensure(
                is_authority(host),
                &format!(
                    "http.allowed_hosts: `{host}` must be a host name, optionally with a port"
                ),
            )?;
        }
        for origin in &self.http.allowed_origins {
            let authority = origin
                .strip_prefix("https://")
                .or_else(|| origin.strip_prefix("http://"));
            ensure(
                authority.is_some_and(is_authority),
                &format!(
                    "http.allowed_origins: `{origin}` must be a scheme and a host name, \
                     optionally with a port, like \"https://example.com\""
                ),
            )?;
        }

        ensure(
            self.network.mode == NetworkMode::None || self.mounts.is_empty(),
            "network.mode = \"proxy\" can't be combined with mounts",
        )?;
        match self.network.mode {
            NetworkMode::None => ensure(
                self.network.allow_hosts.is_empty(),
                "network.allow_hosts only works with network.mode = \"proxy\"",
            )?,
            NetworkMode::Proxy => ensure(
                !self.network.allow_hosts.is_empty(),
                "network.mode = \"proxy\" needs at least one host in network.allow_hosts",
            )?,
        }
        for host in &self.network.allow_hosts {
            ensure(
                host == crate::proxy::ANY_HOST || crate::proxy::is_host_name(host, true),
                &format!(
                    "network.allow_hosts: `{host}` must be a host name, such as \"example.com\", \
                     \"*.example.com\" for the names under it, or \"*\" for every name; \
                     addresses aren't allowed"
                ),
            )?;
        }
        for (name, mount) in &self.mounts {
            ensure(
                is_mount_name(name),
                &format!(
                    "mounts.{name}: a name must have 1 to 64 letters, digits, `_` and `-`, \
                     and not start with `-`"
                ),
            )?;
            for (key, path) in [("source", &mount.source), ("target", &mount.target)] {
                ensure(
                    path.is_absolute() && !path.components().any(|c| c == Component::ParentDir),
                    &format!("mounts.{name}.{key} must be an absolute path without `..`"),
                )?;
            }
            ensure(
                !RESERVED_TARGETS
                    .iter()
                    .any(|reserved| mount.target.starts_with(reserved))
                    && mount.target != Path::new("/"),
                &format!(
                    "mounts.{name}.target can't be `/` or in {}, which Elytra needs",
                    RESERVED_TARGETS.join(", ")
                ),
            )?;
            for (other, other_mount) in &self.mounts {
                ensure(
                    other == name || !mount.target.starts_with(&other_mount.target),
                    &format!("mounts.{name}.target is inside mounts.{other}.target"),
                )?;
            }
        }
        Ok(())
    }
}

/// Where mounts would hide what sandboxes need, or what the shell relies on.
const RESERVED_TARGETS: [&str; 8] = [
    "/bin", "/dev", "/etc", "/nix", "/proc", "/run", "/sys", "/usr",
];

fn is_mount_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// Accepts a host name or address, with an optional port, and nothing else.
fn is_authority(text: &str) -> bool {
    let (valid_host, port) = match text.strip_prefix('[') {
        Some(rest) => match rest.split_once(']') {
            Some((address, port)) => (address.parse::<Ipv6Addr>().is_ok(), port),
            None => (false, ""),
        },
        None => {
            let (host, port) = text.find(':').map_or((text, ""), |i| text.split_at(i));
            let valid = !host.is_empty()
                && host
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'));
            (valid, port)
        }
    };
    let valid_port = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|port| port.parse::<u16>().is_ok());
    valid_host && valid_port
}

fn duration<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Duration, D::Error> {
    let text = String::deserialize(deserializer)?;
    humantime::parse_duration(&text).map_err(|error| {
        de::Error::custom(format!(
            "invalid duration `{text}`: {error}; write it like \"90s\", \"2m\" or \"4h\""
        ))
    })
}

/// A number of bytes, written like `512MiB`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct ByteSize(u64);

impl ByteSize {
    const UNITS: [(&str, u32); 5] = [("KiB", 10), ("MiB", 20), ("GiB", 30), ("TiB", 40), ("B", 0)];

    pub const fn mib(count: u64) -> Self {
        Self(count << 20)
    }

    pub const fn gib(count: u64) -> Self {
        Self(count << 30)
    }

    pub const fn bytes(self) -> u64 {
        self.0
    }
}

impl FromStr for ByteSize {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::UNITS
            .iter()
            .find_map(|(unit, shift)| Some((text.strip_suffix(unit)?, shift)))
            .and_then(|(count, shift)| {
                let count: u64 = count.trim_end().parse().ok()?;
                count.checked_mul(1 << shift).map(Self)
            })
            .ok_or_else(|| {
                format!("invalid size `{text}`; write a whole number and a unit, like \"512MiB\" or \"4GiB\"")
            })
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error;

    use super::*;

    fn load(text: &str) -> Result<Config, String> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, text).unwrap();
        Config::load(&path).map_err(|error| match error.source() {
            Some(source) => format!("{error}: {source}"),
            None => error.to_string(),
        })
    }

    #[track_caller]
    fn assert_rejected(text: &str, expected: &str) {
        let error = load(text).unwrap_err();
        assert!(error.contains(expected), "{error:?} lacks {expected:?}");
    }

    #[test]
    fn empty_file_gives_the_defaults() {
        assert_eq!(load("").unwrap(), Config::default());
    }

    #[test]
    fn defaults_written_out_match_the_defaults() {
        let config = load(
            r#"
            [http]
            listen = "127.0.0.1:7357"
            allowed_hosts = []
            allowed_origins = []
            max_body = "1MiB"

            [sandbox]
            platform = "systrap"
            max_sandboxes = 16
            max_sandboxes_per_client = 8
            idle_timeout = "4h"
            max_lifetime = "24h"

            [limits]
            enforcement = "required"
            memory = "2GiB"
            cpus = 2
            tasks = 1024
            disk = "4GiB"
            default_timeout = "2m"
            max_timeout = "10m"

            [packages]
            policy = "any"
            extra = []
            allow = []
            keep_unused = "7d"

            [network]
            mode = "none"
            allow_hosts = []
            "#,
        );
        assert_eq!(config.unwrap(), Config::default());
    }

    #[test]
    fn reads_values_that_differ_from_the_defaults() {
        let config = load(
            r#"
            [daemon]
            state_dir = "/var/lib/elytra"
            [http]
            listen = "[::1]:80"
            [limits]
            enforcement = "none"
            cpus = 1.5
            [packages]
            policy = "allowlist"
            extra = ["git"]
            allow = ["python3Packages.requests"]
            [mounts.example]
            source = "/path/to/project"
            target = "/mnt/example"
            "#,
        )
        .unwrap();
        assert_eq!(config.daemon.state_dir, Some("/var/lib/elytra".into()));
        assert!(config.http.listen.is_ipv6());
        assert_eq!(config.limits.enforcement, Enforcement::None);
        assert_eq!(config.limits.cpus, 1.5);
        assert_eq!(config.packages.extra[0].as_str(), "git");
        assert!(!config.mounts["example"].writable);
    }

    #[test]
    fn rejects_unknown_keys() {
        assert_rejected("[limits]\nmemroy = \"1GiB\"", "unknown field `memroy`");
        assert_rejected("[limit]", "unknown field `limit`");
        assert_rejected(
            "[mounts.a]\nsource = \"/a\"\ntarget = \"/b\"\nreadonly = true",
            "unknown field `readonly`",
        );
    }

    #[test]
    fn errors_point_at_the_line() {
        assert_rejected("[limits]\nmemory = \"2GB\"", "line 2");
    }

    #[test]
    fn rejects_bad_values() {
        assert_rejected("[limits]\nmemory = \"2GB\"", "invalid size `2GB`");
        assert_rejected("[limits]\nmax_timeout = \"soon\"", "invalid duration");
        assert_rejected("[sandbox]\nplatform = \"ptrace\"", "unknown variant");
        assert_rejected("[packages]\nextra = [\"a b\"]", "invalid package name");
    }

    #[test]
    fn rejects_malformed_hosts_and_origins() {
        let hosts = |list: &str| load(&format!("[http]\nallowed_hosts = [{list}]"));
        assert!(hosts(r#""a.example", "a.example:8080", "[::1]:80", "10.0.0.1""#).is_ok());
        for host in ["", "a/b", "http://a", "a:b", "a:", "::1", "[::1", "a b"] {
            assert!(hosts(&format!("{host:?}")).is_err(), "{host}");
        }
        let origins = |list: &str| load(&format!("[http]\nallowed_origins = [{list}]"));
        assert!(origins(r#""https://a.example", "http://localhost:3000""#).is_ok());
        for origin in [
            "a.example",
            "https://",
            "https://a/",
            "ftp://a",
            "https://a:*",
            "null",
        ] {
            assert!(origins(&format!("{origin:?}")).is_err(), "{origin}");
        }
    }

    #[test]
    fn rejects_non_loopback_addresses() {
        assert_rejected("[http]\nlisten = \"0.0.0.0:7357\"", "loopback");
        assert_rejected("[http]\nlisten = \"[::]:7357\"", "loopback");
    }

    #[test]
    fn rejects_zero_and_inconsistent_limits() {
        assert_rejected("[limits]\ntasks = 0", "limits.tasks must be greater");
        assert_rejected("[limits]\nmemory = \"0B\"", "limits.memory must be greater");
        assert_rejected("[limits]\ncpus = nan", "limits.cpus must be greater");
        assert_rejected(
            "[limits]\ndefault_timeout = \"1h\"",
            "must not exceed limits.max_timeout",
        );
    }

    #[test]
    fn rejects_an_allowlist_that_would_be_ignored() {
        assert_rejected("[packages]\nallow = [\"jq\"]", "packages.policy");
        assert_rejected("[network]\nallow_hosts = [\"a.example\"]", "network.mode");
    }

    #[test]
    fn checks_the_hosts_for_the_proxy() {
        assert_rejected("[network]\nmode = \"proxy\"", "needs at least one host");
        for host in [
            "1.2.3.4",
            "[::1]",
            "https://a.example",
            "a.example:443",
            "**",
            "*.",
            "a.*.example",
        ] {
            assert_rejected(
                &format!("[network]\nmode = \"proxy\"\nallow_hosts = [\"{host}\"]"),
                "must be a host name",
            );
        }
        load("[network]\nmode = \"proxy\"\nallow_hosts = [\"a.example\", \"*.b.example\"]")
            .unwrap();
        load("[network]\nmode = \"proxy\"\nallow_hosts = [\"*\"]").unwrap();
    }

    #[test]
    fn rejects_bad_mounts() {
        assert_rejected(
            "[mounts.a]\nsource = \"a\"\ntarget = \"/b\"",
            "mounts.a.source must be an absolute path",
        );
        assert_rejected(
            "[mounts.a]\nsource = \"/a\"\ntarget = \"/b/../nix\"",
            "mounts.a.target must be an absolute path",
        );
        assert_rejected(
            "[network]\nmode = \"proxy\"\n[mounts.a]\nsource = \"/a\"\ntarget = \"/b\"",
            "can't be combined with mounts",
        );
        for target in [
            "/",
            "/nix",
            "/nix/store/x",
            "/proc/self",
            "/run/elytra",
            "/etc",
            "/dev",
        ] {
            assert_rejected(
                &format!("[mounts.a]\nsource = \"/a\"\ntarget = \"{target}\""),
                "mounts.a.target can't be `/` or in",
            );
        }
        for name in ["\"-a\"", "\"a.b\"", "\"a b\"", "\"\""] {
            assert_rejected(
                &format!("[mounts.{name}]\nsource = \"/a\"\ntarget = \"/b\""),
                "a name must have 1 to 64",
            );
        }
        assert_rejected(
            "[mounts.a]\nsource = \"/a\"\ntarget = \"/b\"\n\
             [mounts.b]\nsource = \"/c\"\ntarget = \"/b/c\"",
            "mounts.b.target is inside mounts.a.target",
        );
        // Elsewhere, including in the working directory, is fine.
        load(
            "[mounts.a]\nsource = \"/a\"\ntarget = \"/workspace/a\"\n\
             [mounts.b]\nsource = \"/a\"\ntarget = \"/srv\"\nwritable = true",
        )
        .unwrap();
    }

    #[test]
    fn parses_sizes() {
        for (text, bytes) in [
            ("0B", 0),
            ("17B", 17),
            ("3KiB", 3 << 10),
            ("1 MiB", 1 << 20),
            ("2TiB", 2 << 40),
        ] {
            assert_eq!(text.parse(), Ok(ByteSize(bytes)), "{text}");
        }
        for text in ["", "5", "MiB", "-1MiB", "1.5GiB", "1gib", "99999999999TiB"] {
            assert!(text.parse::<ByteSize>().is_err(), "{text}");
        }
    }
}
