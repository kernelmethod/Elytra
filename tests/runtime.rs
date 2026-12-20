//! Runs real sandboxes. Needs a Nix store, a binary cache and unprivileged user
//! namespaces.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used,
    reason = "a panic is how a test fails"
)]

mod common;

use std::{
    collections::BTreeSet,
    fs,
    net::TcpListener,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

use elytra::{
    environment::Environment,
    runtime::{ContainerStatus, HostMount, SandboxId},
};

use common::{
    prerequisite,
    sandbox::{DISK, ELYTRA, Fixture, RUNSC, assert_exit, host_processes, runtime},
};

#[tokio::test]
async fn runs_with_a_large_closure() {
    let Some(fixture) = Fixture::new(&["texliveSmall"]).await else {
        return;
    };
    let closure = &fixture.environment.closure;
    assert!(closure.len() > 300, "{}", closure.len());
    let id = fixture.start().await;

    let output = fixture.bash(&id, "pdflatex --version").await;
    assert!(Fixture::check(&output).contains("pdfTeX"));

    // Every path is there, with its contents, and nothing else is.
    let output = fixture
        .bash(&id, "ls -A /nix/store; find /nix/store -maxdepth 1 -empty")
        .await;
    let visible: BTreeSet<_> = Fixture::check(&output).lines().collect();
    let expected: BTreeSet<_> = closure
        .iter()
        .map(|path| path.file_name().unwrap().to_str().unwrap())
        .collect();
    assert_eq!(visible, expected);

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn the_host_is_out_of_reach() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    // Only the first of these is in the environment's closure.
    let bash = fs::canonicalize(fixture.environment.path.join("bin/bash")).unwrap();
    let state = fixture.state.path();
    for (path, visible) in [
        (bash.as_path(), true),
        (Path::new(RUNSC), false),
        (Path::new(ELYTRA), false),
        (state, false),
        (&fixture.environment.view, false),
    ] {
        assert!(path.exists(), "{path:?}");
        let output = fixture
            .bash(&id, &format!("test -e '{}'", path.display()))
            .await;
        assert_eq!(output.status.success(), visible, "{path:?}: {output:?}");
    }

    let output = fixture.bash(&id, "cat /etc/passwd; ls -A /").await;
    assert_eq!(
        Fixture::check(&output),
        "root:x:0:0:root:/root:/bin/sh\n\
         bin\ndev\netc\nnix\nproc\nroot\nrun\nsys\ntmp\nusr\nvar\nworkspace"
    );

    // System calls go to gVisor's kernel, not the host's.
    let output = fixture.bash(&id, "cat /proc/version").await;
    let host = fs::read_to_string("/proc/version").unwrap();
    assert_ne!(Fixture::check(&output), host.trim_end());

    // Neither the daemon's variables nor any privileges get in.
    let output = fixture
        .bash(&id, "tr '\\0' '\\n' < /proc/1/environ | cut -d= -f1 | sort")
        .await;
    assert_eq!(
        Fixture::check(&output),
        "HOME\nLANG\nPATH\nSSL_CERT_FILE\nUSER"
    );
    let output = fixture.bash(&id, "grep ^Cap /proc/self/status").await;
    for line in Fixture::check(&output).lines() {
        assert!(line.ends_with("\t0000000000000000"), "{line}");
    }

    // The sandbox has its own loopback interface and no other.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let output = fixture
        .bash(&id, &format!("echo > /dev/tcp/127.0.0.1/{port}"))
        .await;
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Connection refused"), "{stderr}");
    let output = fixture
        .bash(&id, "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '")
        .await;
    assert_eq!(Fixture::check(&output), "lo");
    // So private addresses, the internet and names are out of reach too.
    for address in [
        "10.0.0.1/80",
        "192.168.1.1/80",
        "1.1.1.1/443",
        "example.com/443",
    ] {
        let output = fixture
            .bash(
                &id,
                &format!("timeout 5 bash -c 'echo > /dev/tcp/{address}'"),
            )
            .await;
        assert!(!output.status.success(), "{address}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        let refused = [
            "Network is unreachable",
            "Name or service not known",
            "Temporary failure in name resolution",
        ];
        assert!(
            refused.iter().any(|reason| stderr.contains(reason)),
            "{address}: {stderr}"
        );
    }

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn host_mounts_are_confined() {
    let Some(fixture) = Fixture::new(&["python3"]).await else {
        return;
    };
    let host = tempfile::tempdir().unwrap();
    let (read_only, writable) = (host.path().join("ro"), host.path().join("rw"));
    fs::create_dir(&read_only).unwrap();
    fs::create_dir(&writable).unwrap();
    fs::write(read_only.join("hello"), "hi\n").unwrap();
    // Links that lead out of the mount, on the host.
    let secret = host.path().join("secret");
    fs::write(&secret, "secret\n").unwrap();
    std::os::unix::fs::symlink("../secret", read_only.join("relative")).unwrap();
    std::os::unix::fs::symlink(&secret, read_only.join("absolute")).unwrap();
    // A service on the host, in a mounted directory.
    let _socket = std::os::unix::net::UnixListener::bind(read_only.join("socket")).unwrap();

    let id = fixture
        .start_with(&[
            HostMount {
                source: read_only.clone(),
                target: "/data".into(),
                writable: false,
            },
            HostMount {
                source: writable.clone(),
                target: "/workspace/out".into(),
                writable: true,
            },
        ])
        .await;

    let output = fixture.bash(&id, "cat /data/hello").await;
    assert_eq!(Fixture::check(&output), "hi");
    for script in [
        "touch /data/new",
        "rm /data/hello",
        "cat /data/relative",
        "cat /data/absolute",
    ] {
        let output = fixture.bash(&id, script).await;
        assert!(!output.status.success(), "{script}: {output:?}");
        assert!(!String::from_utf8_lossy(&output.stdout).contains("secret"));
    }
    let connect = "import socket; s = socket.socket(socket.AF_UNIX); s.connect('/data/socket')";
    let output = fixture
        .bash(&id, &format!("python3 -c \"{connect}\""))
        .await;
    assert!(!output.status.success(), "{output:?}");

    let output = fixture
        .bash(
            &id,
            "echo out > /workspace/out/file && cat /workspace/out/file",
        )
        .await;
    assert_eq!(Fixture::check(&output), "out");
    assert_eq!(fs::read_to_string(writable.join("file")).unwrap(), "out\n");
    let owner = std::os::unix::fs::MetadataExt::uid(&fs::metadata(writable.join("file")).unwrap());
    assert_eq!(owner, rustix::process::getuid().as_raw());
    assert_eq!(fs::read_dir(&read_only).unwrap().count(), 4);

    // The host's files stay when the sandbox goes.
    fixture.runtime.destroy(&id).await.unwrap();
    assert_eq!(fs::read_to_string(writable.join("file")).unwrap(), "out\n");
    assert_eq!(fs::read_to_string(read_only.join("hello")).unwrap(), "hi\n");
}

#[tokio::test]
async fn the_store_is_read_only() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let env = fixture.environment.path.display();
    for script in [
        "touch /nix/store/new".to_owned(),
        format!("touch {env}/new"),
        format!("rm {env}/bin/bash"),
        format!("chmod 777 {env}"),
        "mount -o remount,rw /nix/store".to_owned(),
    ] {
        let output = fixture.bash(&id, &script).await;
        assert!(!output.status.success(), "{script}");
    }
    let output = fixture.bash(&id, "touch /nix/store/new").await;
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("Read-only file system"), "{stderr}");

    assert!(!Path::new("/nix/store/new").exists());
    assert!(!fixture.environment.view.join("new").exists());
    assert!(fixture.environment.path.join("bin/bash").exists());

    fixture.runtime.destroy(&id).await.unwrap();
}

async fn assert_disk_limit(fixture: &Fixture) {
    let (id, other) = tokio::join!(fixture.start(), fixture.start());
    let limit = usize::try_from(DISK.bytes()).unwrap();

    // The limit is for all of these together.
    let half = limit / 2;
    let output = fixture
        .bash(&id, &format!("head -c {half} /dev/zero > /workspace/half"))
        .await;
    Fixture::check(&output);
    for directory in ["/workspace", "/tmp", "/var/tmp", "/root", "/etc"] {
        let script = format!(
            "head -c {limit} /dev/zero > {directory}/big; code=$?
             stat -c %s {directory}/big; rm {directory}/big; exit $code"
        );
        let output = fixture.bash(&id, &script).await;
        assert!(!output.status.success(), "{directory}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("No space left on device"), "{stderr}");
        let written: usize = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap();
        assert!(written <= half, "{directory}: {written}");
    }

    // The sandbox still works, and the other one has a limit of its own.
    let output = fixture.bash(&id, "stat -c %s /workspace/half").await;
    assert_eq!(Fixture::check(&output), half.to_string());
    let output = fixture
        .bash(
            &other,
            &format!("head -c {half} /dev/zero > big; stat -c %s big"),
        )
        .await;
    assert_eq!(Fixture::check(&output), half.to_string());
    fixture.runtime.destroy(&id).await.unwrap();
    fixture.runtime.destroy(&other).await.unwrap();
}

#[tokio::test]
async fn disk_use_is_limited() {
    if let Some(fixture) = Fixture::new(&[]).await {
        assert_disk_limit(&fixture).await;
    }
}

/// `$TMPDIR` is often on a tmpfs, so the state directory may be too.
#[tokio::test]
async fn disk_use_is_limited_on_tmpfs() {
    let Ok(state) = tempfile::tempdir_in("/dev/shm") else {
        prerequisite(false, "no writable /dev/shm");
        return;
    };
    if let Some(fixture) = Fixture::in_directory(state, &[]).await {
        assert_disk_limit(&fixture).await;
    }
}

#[tokio::test]
async fn sandboxes_are_separate() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let (first, second) = tokio::join!(fixture.start(), fixture.start());

    // Files last between commands, but aren't shared.
    let output = fixture.bash(&first, "echo hello > file; pwd").await;
    assert_eq!(Fixture::check(&output), "/workspace");
    let output = fixture.bash(&first, "cat file").await;
    assert_eq!(Fixture::check(&output), "hello");
    let output = fixture.bash(&second, "ls -A").await;
    assert_eq!(Fixture::check(&output), "");

    let mut ids: Vec<_> = fixture
        .runtime
        .list()
        .await
        .unwrap()
        .into_iter()
        .inspect(|sandbox| assert_eq!(sandbox.status, ContainerStatus::Running))
        .map(|sandbox| sandbox.id)
        .collect();
    ids.sort();
    let mut expected = [first.as_str(), second.as_str()];
    expected.sort_unstable();
    assert_eq!(ids, expected);

    // Destroying one leaves the other alone.
    fixture.runtime.destroy(&first).await.unwrap();
    let output = fixture.bash(&second, "echo alive").await;
    assert_eq!(Fixture::check(&output), "alive");
    fixture.runtime.destroy(&second).await.unwrap();
}

#[tokio::test]
async fn the_first_process_stays_and_reaps_orphans() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    for signal in ["HUP", "INT", "QUIT", "TERM", "USR1", "USR2", "ALRM", "PIPE"] {
        let output = fixture.bash(&id, &format!("kill -{signal} 1")).await;
        Fixture::check(&output);
    }
    fixture.bash(&id, "pkill bash").await;
    fixture.bash(&id, "pkill sleep").await;

    // Each `sleep` outlives its parent.
    let output = fixture
        .bash(
            &id,
            "for i in 1 2 3; do (sleep 0.1 &); done; sleep 1; ps -eo stat=,args= | grep ^Z",
        )
        .await;
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn teardown_leaves_nothing_behind() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let state = fixture.state.path();
    let id = fixture.start().await;
    let output = fixture
        .bash(&id, "echo data > file; sleep 1000 > /dev/null 2>&1 &")
        .await;
    Fixture::check(&output);

    let main = fixture.runtime.list().await.unwrap()[0].pid.unwrap();
    let processes = host_processes(state, Some(main));
    // At least the sandbox, its file server and one process that runs code.
    assert!(processes.contains(&main) && processes.len() >= 3);

    fixture.runtime.destroy(&id).await.unwrap();
    assert_exit(&processes).await;
    assert_eq!(host_processes(state, None), BTreeSet::new());
    assert_eq!(fixture.runtime.list().await.unwrap(), []);
    assert_eq!(fixture.leftover_files(), [] as [PathBuf; 0]);
    let runsc_files = fs::read_dir(state.join("runsc")).unwrap();
    for entry in runsc_files {
        let name = entry.unwrap().file_name().into_string().unwrap();
        assert!(!name.contains(id.as_str()), "{name}");
    }
    let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
    assert!(!mounts.contains(state.to_str().unwrap()));

    // The environment is untouched and can be used again.
    let again = fixture.start().await;
    let output = fixture.bash(&again, "ls -A").await;
    assert_eq!(Fixture::check(&output), "");
    fixture.runtime.destroy(&again).await.unwrap();
}

#[tokio::test]
async fn teardown_works_in_any_state() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };

    // Never started, and already gone.
    let id = SandboxId::random();
    fixture.runtime.destroy(&id).await.unwrap();
    let id = fixture.start().await;
    fixture.runtime.destroy(&id).await.unwrap();
    fixture.runtime.destroy(&id).await.unwrap();

    // Died by itself.
    let id = fixture.start().await;
    fixture.bash(&id, "kill -KILL 1").await;
    let deadline = Instant::now() + Duration::from_secs(10);
    while fixture.runtime.list().await.unwrap()[0].status != ContainerStatus::Stopped {
        assert!(Instant::now() < deadline, "the sandbox should have stopped");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    fixture.runtime.destroy(&id).await.unwrap();

    assert_eq!(fixture.runtime.list().await.unwrap(), []);
    assert_eq!(fixture.leftover_files(), [] as [PathBuf; 0]);
    assert_eq!(host_processes(fixture.state.path(), None), BTreeSet::new());
}

#[tokio::test]
async fn failed_starts_leave_nothing_behind() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let state = fixture.state.path();

    // The launcher is missing, a store path can't be mounted, and runsc can't
    // find the first process's program.
    let missing_launcher = runtime(state, "/does/not/exist");
    let view = state.join("broken-view");
    fs::create_dir_all(view.join("no-such-store-path")).unwrap();
    let broken_view = Environment {
        view,
        ..(*fixture.environment).clone()
    };
    let broken_path = Environment {
        path: "/nix/store/no-such-store-path".into(),
        ..(*fixture.environment).clone()
    };
    for (runtime, environment) in [
        (&missing_launcher, &*fixture.environment),
        (&fixture.runtime, &broken_view),
        (&fixture.runtime, &broken_path),
    ] {
        let error = runtime
            .start(&SandboxId::random(), environment, &[])
            .await
            .unwrap_err();
        assert_eq!(error.to_string(), "couldn't start the sandbox");
        assert_eq!(fixture.leftover_files(), [] as [PathBuf; 0]);
        assert_eq!(fixture.runtime.list().await.unwrap(), []);
        assert_eq!(host_processes(state, None), BTreeSet::new());
    }
}

#[tokio::test]
async fn abandoned_starts_are_cleaned_up() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = SandboxId::random();
    let start = fixture.runtime.start(&id, &fixture.environment, &[]);
    let result = tokio::time::timeout(Duration::from_millis(20), start).await;
    assert!(result.is_err(), "starting should take longer than that");
    assert_eq!(fixture.leftover_files().len(), 1);

    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let files = fixture.leftover_files();
        let processes = host_processes(fixture.state.path(), None);
        if files.is_empty() && processes.is_empty() {
            break;
        }
        assert!(Instant::now() < deadline, "left: {files:?} {processes:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(fixture.runtime.list().await.unwrap(), []);
}

/// A daemon can be killed while `runsc run` hasn't recorded its sandbox yet.
#[tokio::test]
async fn leftovers_include_unfinished_starts() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let state = fixture.state.path();
    let finished = fixture.start().await;

    // This launcher never gets anywhere. Another process writes it, because a
    // file can't be run while this one might still have it open.
    let launcher = state.join("stuck-launcher");
    let script = "printf '#!%s\\nkill -STOP $$\\n' \"$1\" > \"$2\" && chmod +x \"$2\"";
    let status = Command::new("sh")
        .args(["-c", script, "sh"])
        .arg(fixture.environment.path.join("bin/bash"))
        .arg(&launcher)
        .status()
        .unwrap();
    assert!(status.success());
    let stuck = runtime(state, launcher.to_str().unwrap());
    let unfinished = SandboxId::random();
    let clean_up = async {
        let mentions = |pid: &u32| {
            fs::read(format!("/proc/{pid}/cmdline"))
                .is_ok_and(|args| String::from_utf8_lossy(&args).contains(unfinished.as_str()))
        };
        while !host_processes(state, None).iter().any(mentions) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        fs::create_dir(state.join("sandboxes/unrelated")).unwrap();
        fixture.runtime.destroy_leftovers().await.unwrap();
        assert_eq!(host_processes(state, None), BTreeSet::new());
    };
    let (result, ()) = tokio::join!(
        stuck.start(&unfinished, &fixture.environment, &[]),
        clean_up
    );
    assert!(result.is_err());

    assert_eq!(fixture.runtime.list().await.unwrap(), []);
    let sandboxes = state.join("sandboxes");
    assert!(!sandboxes.join(finished.as_str()).exists());
    assert!(!sandboxes.join(unfinished.as_str()).exists());
    // Only what is certainly a sandbox gets deleted.
    fs::remove_dir(sandboxes.join("unrelated")).unwrap();
}
