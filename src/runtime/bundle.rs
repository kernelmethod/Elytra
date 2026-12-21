//! The OCI bundle: what a sandbox's file system and first process look like.

use std::{
    fs, io, iter,
    os::unix::fs::{PermissionsExt, symlink},
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::{environment::Environment, files::create_private_directory};

/// The initial working directory.
pub const WORKDIR: &str = "/workspace";

/// A symlink to the shell's latest environment, whose `bin` comes first in
/// `PATH`. `elytra-install` points it to a new one.
pub const PROFILE: &str = "/nix/var/nix/profiles/default";

/// The descriptor through which `elytra-install` asks for packages.
pub const INSTALL_FD: u32 = 99;

/// Asks the daemon for packages. It has to be on `PATH`, but outside the store.
const INSTALL: &str = include_str!("scripts/install.sh");
const INSTALL_PATH: &str = "usr/bin/elytra-install";

const HOME: &str = "/root";

/// Process 1 keeps the sandbox running and reaps orphans, which `sleep` alone
/// wouldn't do.
///
/// gVisor doesn't protect process 1 from signals sent inside the sandbox, so
/// without the `trap`, `pkill bash` would end the sandbox. `SIGKILL` still does.
/// The file tells `AWAIT_INIT` that the `trap` is in place.
const INIT: &str = "trap '' HUP INT QUIT TERM USR1 USR2 ALRM PIPE
: > /run/elytra/ready
while :; do sleep infinity & wait; done";

/// Where the proxy's socket is in a sandbox.
const PROXY_DIRECTORY: &str = "/run/elytra/proxy";

/// Starts the forwarder to the proxy, and restarts it if it stops. Commands
/// are let in once it listens, or after five seconds.
const START_FORWARDER: &str = "trap '' HUP INT QUIT TERM USR1 USR2 ALRM PIPE
(while :; do
  socat TCP-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/run/elytra/proxy/socket
  sleep 1
done) > /dev/null 2>&1 &
for i in $(seq 500); do
  grep -q ' 0100007F:0C38 ' /proc/net/tcp 2> /dev/null && break
  sleep 0.01
done
";

/// The proxy's address, for the programs that look for it.
const PROXY_VARIABLES: [&str; 6] = [
    "HTTPS_PROXY",
    "https_proxy",
    "HTTP_PROXY",
    "http_proxy",
    "ALL_PROXY",
    "all_proxy",
];

/// A script that waits until process 1 is ready, because runsc doesn't.
pub(super) const AWAIT_INIT: &str = "until [ -e /run/elytra/ready ]; do sleep 0.01; done";

/// Identifies the processes that a call started, as an environment variable.
pub(super) const MARKER: &str = "ELYTRA_CALL";

/// A host directory that the operator lets sandboxes use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostMount {
    pub source: PathBuf,
    /// An absolute path in the sandbox.
    pub target: PathBuf,
    pub writable: bool,
}

/// The part of the OCI runtime specification that Elytra uses.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Spec {
    oci_version: &'static str,
    process: Process,
    root: Root,
    hostname: &'static str,
    mounts: Vec<Mount>,
    linux: Linux,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Process {
    terminal: bool,
    user: User,
    args: Vec<String>,
    env: Vec<String>,
    cwd: &'static str,
    capabilities: Capabilities,
    no_new_privileges: bool,
}

#[derive(Debug, Serialize)]
struct User {
    uid: u32,
    gid: u32,
}

/// Every set is empty.
#[derive(Debug, Default, Serialize)]
struct Capabilities {
    bounding: [&'static str; 0],
    effective: [&'static str; 0],
    inheritable: [&'static str; 0],
    permitted: [&'static str; 0],
    ambient: [&'static str; 0],
}

#[derive(Debug, Serialize)]
struct Root {
    path: &'static str,
    readonly: bool,
}

#[derive(Debug, Serialize)]
struct Mount {
    destination: PathBuf,
    #[serde(rename = "type")]
    kind: &'static str,
    source: PathBuf,
    options: &'static [&'static str],
}

#[derive(Debug, Serialize)]
struct Linux {
    namespaces: Vec<Namespace>,
}

#[derive(Debug, Serialize)]
struct Namespace {
    #[serde(rename = "type")]
    kind: &'static str,
}

impl Process {
    /// Describes a process that runs bash with these arguments.
    fn new(environment: &Environment, args: &[&str], cwd: &'static str, proxied: bool) -> Self {
        let path = environment.path.display();
        let bash = format!("{path}/bin/bash");
        // The environment's own `bin` keeps Elytra's scripts working if the
        // profile is gone.
        Self {
            terminal: false,
            // This is the daemon's user on the host.
            user: User { uid: 0, gid: 0 },
            args: iter::once(bash)
                .chain(args.iter().map(|&arg| arg.into()))
                .collect(),
            // The complete environment. Nothing comes from the daemon's.
            env: [
                format!("PATH={PROFILE}/bin:{path}/bin:/usr/bin"),
                format!("HOME={HOME}"),
                "USER=root".into(),
                "LANG=C.UTF-8".into(),
                format!("SSL_CERT_FILE={path}/etc/ssl/certs/ca-bundle.crt"),
            ]
            .into_iter()
            .chain(proxied.then(proxy_variables).into_iter().flatten())
            .collect(),
            cwd,
            capabilities: Capabilities::default(),
            no_new_privileges: true,
        }
    }

    /// Describes a process that belongs to a call.
    pub(super) fn for_call(
        environment: &Environment,
        args: &[&str],
        call: &str,
        proxied: bool,
    ) -> Self {
        // A working directory that doesn't exist would be an error, and the
        // sandbox can delete any other.
        let mut process = Self::new(environment, args, "/", proxied);
        process.env.push(format!("{MARKER}={call}"));
        process
    }
}

fn proxy_variables() -> Vec<String> {
    let address = format!("http://{}", crate::proxy::ADDRESS);
    PROXY_VARIABLES
        .iter()
        .map(|name| format!("{name}={address}"))
        .chain(["NO_PROXY", "no_proxy"].map(|name| format!("{name}=localhost,127.0.0.1,::1")))
        .collect()
}

impl Spec {
    /// `store` is the host directory that becomes `/nix/store`. `proxy` is the
    /// host directory with the proxy's socket, if the sandbox uses it.
    fn new(
        environment: &Environment,
        store: &Path,
        host_mounts: &[HostMount],
        proxy: Option<&Path>,
    ) -> Self {
        let mut mounts = vec![
            Mount {
                destination: "/proc".into(),
                kind: "proc",
                source: "proc".into(),
                options: &["nosuid", "nodev", "noexec"],
            },
            Mount {
                destination: "/dev".into(),
                kind: "tmpfs",
                source: "tmpfs".into(),
                options: &["nosuid"],
            },
            Mount {
                destination: "/nix/store".into(),
                kind: "bind",
                source: store.to_owned(),
                options: &["rbind", "ro", "nosuid", "nodev"],
            },
        ];
        if let Some(proxy) = proxy {
            mounts.push(Mount {
                destination: PROXY_DIRECTORY.into(),
                kind: "bind",
                source: proxy.to_owned(),
                options: &["rbind", "ro", "nosuid", "nodev", "noexec"],
            });
        }
        // The overlay is only for the root, so writes reach the host.
        mounts.extend(host_mounts.iter().map(|mount| Mount {
            destination: mount.target.clone(),
            kind: "bind",
            source: mount.source.clone(),
            options: if mount.writable {
                &["rbind", "rw", "nosuid", "nodev"]
            } else {
                &["rbind", "ro", "nosuid", "nodev"]
            },
        }));
        Self {
            oci_version: "1.2.1",
            process: Process::new(
                environment,
                &["-c", &init(proxy.is_some())],
                WORKDIR,
                proxy.is_some(),
            ),
            root: Root {
                path: "rootfs",
                // Writes go to the overlay, not to `rootfs`.
                readonly: false,
            },
            hostname: "elytra",
            mounts,
            linux: Linux {
                // The network namespace prevents any use of the host's network.
                namespaces: ["pid", "network", "ipc", "uts", "mount"]
                    .map(|kind| Namespace { kind })
                    .into(),
            },
        }
    }
}

fn init(proxied: bool) -> String {
    if proxied {
        format!("{START_FORWARDER}{INIT}")
    } else {
        INIT.into()
    }
}

/// Writes a bundle to `directory`, which must not exist yet. `store` is the
/// directory that becomes `/nix/store`, and `proxy` the directory with the
/// proxy's socket, if the sandbox uses it.
pub(super) fn create(
    directory: &Path,
    environment: &Environment,
    store: &Path,
    mounts: &[HostMount],
    proxy: Option<&Path>,
) -> io::Result<()> {
    create_private_directory(directory)?;
    let spec = serde_json::to_vec_pretty(&Spec::new(environment, store, mounts, proxy))?;
    fs::write(directory.join("config.json"), spec)?;
    let root = directory.join("rootfs");
    create_root(&root, environment)?;
    // The configuration only allows absolute targets without `..`.
    for mount in mounts {
        let relative = mount
            .target
            .strip_prefix("/")
            .unwrap_or(mount.target.as_path());
        fs::create_dir_all(root.join(relative))?;
    }
    if proxy.is_some() {
        fs::create_dir_all(root.join(PROXY_DIRECTORY.trim_start_matches('/')))?;
    }
    Ok(())
}

fn create_root(root: &Path, environment: &Environment) -> io::Result<()> {
    for directory in [
        "bin",
        "dev",
        "etc",
        "nix/store",
        "nix/var/nix/profiles",
        "proc",
        "root",
        "run/elytra",
        "sys",
        "tmp",
        "usr/bin",
        "var/tmp",
        "workspace",
    ] {
        fs::create_dir_all(root.join(directory))?;
    }
    for directory in ["tmp", "var/tmp"] {
        fs::set_permissions(root.join(directory), fs::Permissions::from_mode(0o1777))?;
    }
    // gVisor mounts a file system in memory on `/tmp` if it is empty, where
    // writes would escape the disk limit.
    fs::write(root.join("tmp/.elytra"), "")?;

    symlink(environment.path.join("bin/sh"), root.join("bin/sh"))?;
    symlink(environment.path.join("bin/env"), root.join("usr/bin/env"))?;
    symlink(
        &environment.path,
        root.join(PROFILE.trim_start_matches('/')),
    )?;
    let install = root.join(INSTALL_PATH);
    fs::write(&install, INSTALL)?;
    fs::set_permissions(&install, fs::Permissions::from_mode(0o555))?;
    for (file, contents) in [
        ("passwd", format!("root:x:0:0:root:{HOME}:/bin/sh\n")),
        ("group", "root:x:0:\n".into()),
        ("hosts", "127.0.0.1 localhost\n::1 localhost\n".into()),
    ] {
        fs::write(root.join("etc").join(file), contents)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn environment() -> Environment {
        Environment {
            id: "id".into(),
            path: "/nix/store/x-elytra-env".into(),
            closure: vec!["/nix/store/x-elytra-env".into()],
        }
    }

    #[test]
    fn config_has_the_settings_that_matter() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        create(
            &bundle,
            &environment(),
            Path::new("/state/store"),
            &[],
            None,
        )
        .unwrap();
        let config = fs::read(bundle.join("config.json")).unwrap();
        let config: Value = serde_json::from_slice(&config).unwrap();

        assert_eq!(config["root"], json!({"path": "rootfs", "readonly": false}));
        let process = &config["process"];
        assert_eq!(process["terminal"], false);
        assert_eq!(process["noNewPrivileges"], true);
        assert_eq!(process["cwd"], "/workspace");
        assert_eq!(process["args"][0], "/nix/store/x-elytra-env/bin/bash");
        for set in [
            "bounding",
            "effective",
            "inheritable",
            "permitted",
            "ambient",
        ] {
            assert_eq!(process["capabilities"][set], json!([]), "{set}");
        }
        let namespaces = config["linux"]["namespaces"].as_array().unwrap();
        assert!(namespaces.contains(&json!({"type": "network"})));

        // The store view is the only thing that comes from the host.
        let binds: Vec<_> = config["mounts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|mount| !["proc", "tmpfs"].contains(&mount["type"].as_str().unwrap()))
            .collect();
        assert_eq!(
            binds,
            [&json!({
                "destination": "/nix/store",
                "type": "bind",
                "source": "/state/store",
                "options": ["rbind", "ro", "nosuid", "nodev"],
            })]
        );
    }

    #[test]
    fn host_mounts_are_bound_as_configured() {
        let dir = tempfile::tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        let mounts = [
            HostMount {
                source: "/srv/docs".into(),
                target: "/docs".into(),
                writable: false,
            },
            HostMount {
                source: "/srv/out".into(),
                target: "/workspace/out".into(),
                writable: true,
            },
        ];
        create(&bundle, &environment(), Path::new("/store"), &mounts, None).unwrap();
        let config: Value =
            serde_json::from_slice(&fs::read(bundle.join("config.json")).unwrap()).unwrap();
        let mounts = config["mounts"].as_array().unwrap();
        assert_eq!(
            &mounts[3..],
            [
                json!({
                    "destination": "/docs",
                    "type": "bind",
                    "source": "/srv/docs",
                    "options": ["rbind", "ro", "nosuid", "nodev"],
                }),
                json!({
                    "destination": "/workspace/out",
                    "type": "bind",
                    "source": "/srv/out",
                    "options": ["rbind", "rw", "nosuid", "nodev"],
                }),
            ]
        );
        for target in ["docs", "workspace/out"] {
            assert!(bundle.join("rootfs").join(target).is_dir(), "{target}");
        }
    }

    #[test]
    fn environment_variables_are_a_fixed_list() {
        let env = Spec::new(&environment(), Path::new("/store"), &[], None)
            .process
            .env;
        let names: Vec<_> = env
            .iter()
            .map(|variable| variable.split_once('=').unwrap().0.to_owned())
            .collect();
        assert_eq!(names, ["PATH", "HOME", "USER", "LANG", "SSL_CERT_FILE"]);
        assert_eq!(
            env[0],
            "PATH=/nix/var/nix/profiles/default/bin:/nix/store/x-elytra-env/bin:/usr/bin"
        );
    }

    #[test]
    fn root_is_minimal() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("rootfs");
        create_root(&root, &environment()).unwrap();

        assert_eq!(
            fs::read_link(root.join("bin/sh")).unwrap(),
            Path::new("/nix/store/x-elytra-env/bin/sh")
        );
        let mode = fs::metadata(root.join("tmp")).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o1777);
        assert_ne!(fs::read_dir(root.join("tmp")).unwrap().count(), 0);
        assert_eq!(fs::read_dir(root.join("nix/store")).unwrap().count(), 0);

        // Packages can be added.
        assert_eq!(
            fs::read_link(root.join("nix/var/nix/profiles/default")).unwrap(),
            Path::new("/nix/store/x-elytra-env")
        );
        let install = fs::metadata(root.join("usr/bin/elytra-install")).unwrap();
        assert_eq!(install.permissions().mode() & 0o7777, 0o555);
    }
}
