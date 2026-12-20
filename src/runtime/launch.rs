//! `elytra __launch`: gives a sandbox its view of the Nix store.
//!
//! This is a separate process because only a single-threaded process can create
//! a user namespace, and the daemon has many threads.

use std::{
    convert::Infallible,
    ffi::OsString,
    fs, io,
    os::unix::process::CommandExt,
    path::Path,
    process::{Command, Stdio},
};

use anyhow::Context;
use rustix::{
    io::fcntl_dupfd_cloexec,
    mount::{MountFlags, MountPropagationFlags, mount_bind, mount_change, mount_remount},
    process::{getgid, getuid},
    stdio::{dup2_stderr, stderr},
    thread::{UnshareFlags, unshare_unsafe},
};

const STORE: &str = "/nix/store";

/// Joins `cgroup`, mounts the store paths that `view` has mount points for,
/// then replaces this process with `command`. Returns only if something went
/// wrong.
///
/// The mounts are visible only to `command` and its children, and disappear
/// with them. Everything they start stays in the cgroup.
pub fn launch(
    cgroup: Option<&Path>,
    view: &Path,
    command: &[OsString],
) -> anyhow::Result<Infallible> {
    let (program, args) = command.split_first().context("no command to run")?;
    if let Some(cgroup) = cgroup {
        fs::write(cgroup.join("cgroup.procs"), "0")
            .with_context(|| format!("couldn't join the cgroup {}", cgroup.display()))?;
    }
    enter_namespaces().context("couldn't create a user and mount namespace")?;
    mount_store(view)?;

    // The sandbox's first process inherits these. If one of them led to a file
    // or pipe, code in the sandbox could write to it without any limit. The
    // copy is closed by a successful `exec`.
    let original = fcntl_dupfd_cloexec(stderr(), 3).context("couldn't keep standard error")?;
    let error = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .exec();
    dup2_stderr(&original).context("couldn't restore standard error")?;
    Err(error).with_context(|| format!("couldn't run {}", program.display()))
}

/// Moves this process to its own user and mount namespace, where it may mount.
#[expect(unsafe_code)]
fn enter_namespaces() -> io::Result<()> {
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    // SAFETY: only `UnshareFlags::FILES` has safety requirements.
    unsafe { unshare_unsafe(UnshareFlags::NEWUSER | UnshareFlags::NEWNS) }?;

    // runsc needs to be root here. This is still the same user on the host.
    // The kernel requires `setgroups` to be off before it accepts a group.
    fs::write("/proc/self/setgroups", "deny")?;
    fs::write("/proc/self/uid_map", format!("0 {uid} 1"))?;
    fs::write("/proc/self/gid_map", format!("0 {gid} 1"))?;

    let private = MountPropagationFlags::PRIVATE | MountPropagationFlags::REC;
    mount_change("/", private)?;
    Ok(())
}

/// Mounts each store path on its mount point, read-only.
fn mount_store(view: &Path) -> anyhow::Result<()> {
    let describe = || format!("couldn't read {}", view.display());
    for entry in fs::read_dir(view).with_context(describe)? {
        let entry = entry.with_context(describe)?;
        // Symlinks are copies of the ones in the store.
        if entry.file_type().with_context(describe)?.is_symlink() {
            continue;
        }
        let source = Path::new(STORE).join(entry.file_name());
        let target = entry.path();
        mount_bind(&source, &target)
            .with_context(|| format!("couldn't mount {}", source.display()))?;
        // A bind mount ignores other flags until it is mounted again.
        let flags = MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV;
        mount_remount(&target, flags, "")
            .with_context(|| format!("couldn't make {} read-only", target.display()))?;
    }
    Ok(())
}
