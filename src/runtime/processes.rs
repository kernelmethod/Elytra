//! Finds processes on the host that outlived the daemon that started them.

use std::{
    ffi::OsStr,
    fs, io,
    os::unix::ffi::OsStrExt,
    path::Path,
    time::{Duration, Instant},
};

use rustix::{
    io::Errno,
    process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal},
};
use tokio::time::sleep;

/// How long killed processes may take to disappear.
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

/// Kills every process that has exactly this argument, and waits until they are
/// gone. Processes that they were just starting are found too.
pub(super) async fn kill_by_argument(argument: &OsStr) -> io::Result<()> {
    let deadline = Instant::now() + EXIT_TIMEOUT;
    while kill_once(argument)? {
        if Instant::now() > deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "processes of an earlier daemon didn't stop",
            ));
        }
        sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// Returns whether there were any such processes.
fn kill_once(argument: &OsStr) -> io::Result<bool> {
    let mut found = false;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse().ok()) else {
            continue;
        };
        let Some(pid) = Pid::from_raw(pid) else {
            continue;
        };
        // Most processes don't match, so check that first. But the process may
        // end at any time, and another one could get its ID. Once there is a
        // handle for it, a second look tells whether it is still the same.
        if !has_argument(&entry.path(), argument) {
            continue;
        }
        let process = match pidfd_open(pid, PidfdFlags::empty()) {
            Ok(process) => process,
            Err(Errno::SRCH) => continue,
            Err(error) => return Err(error.into()),
        };
        if !has_argument(&entry.path(), argument) {
            continue;
        }
        match pidfd_send_signal(&process, Signal::KILL) {
            Ok(()) => found = true,
            // It is gone, or belongs to another user, who could otherwise use it
            // to keep the daemon from starting.
            Err(Errno::SRCH | Errno::PERM) => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(found)
}

/// A process that has exited or that can't be inspected has no arguments.
fn has_argument(process: &Path, argument: &OsStr) -> bool {
    fs::read(process.join("cmdline")).is_ok_and(|arguments| {
        arguments
            .split(|&byte| byte == 0)
            .any(|candidate| candidate == argument.as_bytes())
    })
}

#[cfg(test)]
mod tests {
    use std::{os::unix::process::ExitStatusExt, process::Command};

    use super::*;

    #[tokio::test]
    async fn kills_only_processes_with_the_argument() {
        let argument = format!("--test={}", super::super::random_id());
        let start = |argument: &str| {
            Command::new("sh")
                .args(["-c", "read line", "sh", argument])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .unwrap()
        };
        let mut matching = [start(&argument), start(&argument)];
        let mut similar = start(&format!("{argument}0"));

        // They become zombies, which have no arguments.
        kill_by_argument(OsStr::new(&argument)).await.unwrap();
        for process in &mut matching {
            assert_eq!(process.wait().unwrap().signal(), Some(9));
        }
        assert!(similar.try_wait().unwrap().is_none());
        similar.kill().unwrap();
        similar.wait().unwrap();
        kill_by_argument(OsStr::new(&argument)).await.unwrap();
    }
}
