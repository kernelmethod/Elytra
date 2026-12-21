//! `elytra __launch`: gives a sandbox its view of the Nix store, and adds to that
//! view for as long as the sandbox runs.
//!
//! This is a separate process because only a single-threaded process can create
//! a user namespace, and the daemon has many threads. It stays, because store
//! paths can only be mounted for the sandbox from inside its namespaces.
//!
//! The daemon sends requests on standard input. A request is a list of store
//! paths, one per line, followed by an empty line. The answer, on standard
//! output, is a line that is either `ok` or `error: ` and a message. The first
//! request has the paths that the sandbox starts with, and its answer also says
//! whether the sandbox started. The process exits when its input ends.

use std::{
    ffi::{OsStr, OsString},
    fs,
    io::{self, BufRead, Read, Write},
    os::unix::{ffi::OsStrExt, fs::symlink},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use anyhow::{Context, bail};
use rustix::{
    fs::{Mode, OFlags, open},
    mount::{
        MountFlags, MountPropagationFlags, UnmountFlags, mount, mount_bind, mount_change,
        mount_move, mount_remount, unmount,
    },
    process::{getgid, getuid},
    stdio::dup2_stderr,
    thread::{UnshareFlags, unshare_unsafe},
};

const STORE: &str = "/nix/store";

/// The longest request line that is accepted, with its line break. Store paths
/// are much shorter.
const MAX_LINE: u64 = 4096;

/// Joins `cgroup`, mounts the store paths of the first request in `store`, then
/// runs `command`, which starts the sandbox. After that, it mounts the paths of
/// each request until its input ends.
///
/// The mounts are visible only to this process and to what `command` starts,
/// and disappear with them. Everything stays in the cgroup.
pub fn launch(
    cgroup: Option<&Path>,
    store: &Path,
    stage: &Path,
    command: &[OsString],
) -> anyhow::Result<()> {
    let (program, args) = command.split_first().context("no command to run")?;
    if let Some(cgroup) = cgroup {
        fs::write(cgroup.join("cgroup.procs"), "0")
            .with_context(|| format!("couldn't join the cgroup {}", cgroup.display()))?;
    }
    enter_namespaces().context("couldn't create a user and mount namespace")?;
    let view = StoreView::create(store, stage)?;

    let mut input = io::stdin().lock();
    let mut output = io::stdout().lock();
    let paths = read_request(&mut input)?.context("no store paths to start with")?;
    view.add(&paths)?;

    // The sandbox's first process inherits these. If one of them led to a file
    // or pipe, code in the sandbox could write to it without any limit.
    let status = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("couldn't run {}", program.display()))?;
    if !status.success() {
        bail!("{} failed: {status}", program.display());
    }
    writeln!(output, "ok")?;
    output.flush()?;

    // Nobody reads standard error from now on, and it may be closed.
    let null = open("/dev/null", OFlags::WRONLY | OFlags::CLOEXEC, Mode::empty())?;
    dup2_stderr(&null)?;

    while let Some(paths) = read_request(&mut input)? {
        match view.add(&paths) {
            Ok(()) => writeln!(output, "ok")?,
            Err(error) => {
                let message = format!("{error:#}").replace('\n', " ");
                writeln!(output, "error: {message}")?;
            }
        }
        output.flush()?;
    }
    Ok(())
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

/// Reads the store paths of the next request. Returns `None` if the input
/// ended before it.
fn read_request(input: &mut impl BufRead) -> anyhow::Result<Option<Vec<PathBuf>>> {
    let mut paths = Vec::new();
    loop {
        let mut line = Vec::new();
        let read = Read::take(&mut *input, MAX_LINE)
            .read_until(b'\n', &mut line)
            .context("couldn't read a request")?;
        if read == 0 && paths.is_empty() {
            return Ok(None);
        }
        if line.pop() != Some(b'\n') {
            bail!("a request ended early or has a line that is too long");
        }
        if line.is_empty() {
            return Ok(Some(paths));
        }
        paths.push(store_path(OsStr::from_bytes(&line))?);
    }
}

/// Checks that `path` names an entry of the store, and returns it.
fn store_path(path: &OsStr) -> anyhow::Result<PathBuf> {
    let path = Path::new(path);
    let name = path
        .strip_prefix(STORE)
        .ok()
        .filter(|name| name.components().count() == 1)
        .and_then(Path::file_name);
    match name {
        Some(name) => Ok(Path::new(STORE).join(name)),
        None => bail!("{} isn't a store path", path.display()),
    }
}

/// A file system that holds what the sandbox sees in `/nix/store`: an empty
/// directory or file for each store path, with the path mounted on it, or a
/// copy of a symlink.
struct StoreView {
    root: PathBuf,
    /// Where a directory and a file are mounted before they are moved into
    /// `root`, in a part of the tree that isn't shared.
    stage: PathBuf,
}

impl StoreView {
    /// Mounts an empty file system on `root`, whose mounts reach the copies of
    /// it that runsc makes, even after they were made.
    fn create(root: &Path, stage: &Path) -> anyhow::Result<Self> {
        let flags = MountFlags::NOSUID | MountFlags::NODEV;
        for directory in [root, stage] {
            mount("tmpfs", directory, "tmpfs", flags, c"mode=0755").with_context(|| {
                format!("couldn't mount a file system on {}", directory.display())
            })?;
        }
        mount_change(root, MountPropagationFlags::SHARED)
            .with_context(|| format!("couldn't share {}", root.display()))?;
        fs::create_dir(stage.join("directory"))?;
        fs::File::create_new(stage.join("file"))?;
        Ok(Self {
            root: root.to_owned(),
            stage: stage.to_owned(),
        })
    }

    /// Adds the paths that aren't there yet.
    fn add(&self, paths: &[PathBuf]) -> anyhow::Result<()> {
        for path in paths {
            self.add_one(path)
                .with_context(|| format!("couldn't mount {}", path.display()))?;
        }
        Ok(())
    }

    fn add_one(&self, source: &Path) -> anyhow::Result<()> {
        let name = source.file_name().context("not a store path")?;
        let target = self.root.join(name);
        if target.symlink_metadata().is_ok() {
            return Ok(());
        }
        let kind = source.symlink_metadata()?.file_type();
        // Nothing can be mounted on a symlink, so those are copied.
        if kind.is_symlink() {
            symlink(fs::read_link(source)?, &target)?;
            return Ok(());
        }

        // A bind mount ignores other flags until it is mounted again. That
        // second step doesn't reach copies of the mount in other namespaces,
        // which is why it happens before the mount is moved into the view.
        let staged = self
            .stage
            .join(if kind.is_dir() { "directory" } else { "file" });
        mount_bind(source, &staged)?;
        let flags = MountFlags::BIND | MountFlags::RDONLY | MountFlags::NOSUID | MountFlags::NODEV;
        let placed = mount_remount(&staged, flags, "")
            .map_err(io::Error::from)
            .and_then(|()| {
                if kind.is_dir() {
                    fs::create_dir(&target)
                } else {
                    fs::File::create_new(&target).map(drop)
                }
            })
            .and_then(|()| {
                mount_move(&staged, &target).map_err(|error| {
                    let _ = remove(&target, kind.is_dir());
                    error.into()
                })
            });
        if let Err(error) = placed {
            let _ = unmount(&staged, UnmountFlags::DETACH);
            return Err(error.into());
        }
        Ok(())
    }
}

fn remove(path: &Path, is_dir: bool) -> io::Result<()> {
    if is_dir {
        fs::remove_dir(path)
    } else {
        fs::remove_file(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(text: &str) -> anyhow::Result<Option<Vec<PathBuf>>> {
        read_request(&mut text.as_bytes())
    }

    #[test]
    fn reads_requests() {
        assert_eq!(request("").unwrap(), None);
        assert_eq!(request("\n").unwrap(), Some(vec![]));
        let mut input = "/nix/store/a-x\n/nix/store/b-y\n\n/nix/store/c\n\n".as_bytes();
        assert_eq!(
            read_request(&mut input).unwrap().unwrap(),
            [Path::new("/nix/store/a-x"), Path::new("/nix/store/b-y")]
        );
        assert_eq!(
            read_request(&mut input).unwrap().unwrap(),
            [Path::new("/nix/store/c")]
        );
        assert_eq!(read_request(&mut input).unwrap(), None);
    }

    #[test]
    fn rejects_anything_but_store_paths() {
        for line in [
            "/nix/store",
            "/nix/store/",
            "/nix/store/..",
            "/nix/store/.",
            "/nix/store/a/b",
            "/nix/store/../etc",
            "/etc/passwd",
            "nix/store/a",
            "/nix/storex/a",
        ] {
            assert!(request(&format!("{line}\n\n")).is_err(), "{line}");
        }
    }

    #[test]
    fn rejects_unfinished_requests() {
        assert!(request("/nix/store/a\n").is_err());
        assert!(request("/nix/store/a").is_err());
        let long = format!("/nix/store/{}\n\n", "a".repeat(MAX_LINE as usize));
        assert!(request(&long).is_err());
    }
}
