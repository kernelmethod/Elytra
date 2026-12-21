//! Runs the daemon with real sandboxes. Needs a Nix store, a binary cache and
//! unprivileged user namespaces.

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
    env, fs,
    io::{BufRead, BufReader, Read},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

use elytra::{
    config::Config,
    daemon::Daemon,
    manager::{ClientId, CommandRequest, Manager, ManagerError, SandboxBackend},
    runtime::CommandResult,
};

use common::{
    daemon::{Setup, names},
    sandbox::{ELYTRA, assert_exit, host_processes},
};

/// Tells `victim` which configuration to use.
const VICTIM: &str = "ELYTRA_TEST_VICTIM";

fn client() -> ClientId {
    ClientId::new("client")
}

async fn run(
    manager: &Manager<SandboxBackend>,
    shell: &str,
    command: &str,
) -> Result<CommandResult, ManagerError> {
    let request = CommandRequest {
        command: command.into(),
        stdin: String::new(),
        timeout: Some(Duration::from_secs(60)),
    };
    manager.run(&client(), shell, request).await
}

/// Finds every process of the sandboxes in a state directory, including the ones
/// that can be recognised only by their user namespace.
fn sandbox_processes(state: &Path) -> BTreeSet<u32> {
    let namespace = |pid: &str| fs::read_link(format!("/proc/{pid}/ns/user")).ok();
    let own = namespace("self");
    let mut processes = host_processes(state, None);
    for pid in processes.clone() {
        let other = namespace(&pid.to_string());
        if other.is_some() && other != own {
            processes.extend(host_processes(state, Some(pid)));
        }
    }
    processes
}

/// Not a test of its own: `cleans_up_after_a_crash` runs this in a separate
/// process, to kill it.
#[tokio::test]
async fn victim() {
    let Some(config) = env::var_os(VICTIM) else {
        return;
    };
    let config = Config::load(Path::new(&config)).unwrap();
    let daemon = Daemon::start(&config, ELYTRA.into()).await.unwrap();
    let manager = daemon.manager();
    let shell = manager.create(&client(), &[], &[]).await.unwrap();
    run(
        manager,
        shell.as_str(),
        "echo data > file; sleep 1000 > /dev/null 2>&1 &",
    )
    .await
    .unwrap();

    println!("\nvictim is ready");
    // The second sandbox is still starting when the process is killed.
    let client = client();
    let (_, _) = tokio::join!(
        run(manager, shell.as_str(), "sleep 1000"),
        manager.create(&client, &[], &[])
    );
}

#[tokio::test]
async fn cleans_up_after_a_crash() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    // Different delays catch the second sandbox at different points.
    for delay in [0, 10, 25, 50, 100, 200, 500] {
        let mut victim = Command::new(env::current_exe().unwrap())
            .args(["victim", "--exact", "--nocapture"])
            .env(VICTIM, setup.config())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdout = BufReader::new(victim.stdout.as_mut().unwrap());
        assert!(
            stdout
                .lines()
                .map_while(Result::ok)
                .any(|line| line == "victim is ready")
        );
        tokio::time::sleep(Duration::from_millis(delay)).await;
        victim.kill().unwrap();
        victim.wait().unwrap();

        // The sandbox survived that.
        let processes = sandbox_processes(&setup.state());
        assert!(processes.len() >= 3, "{processes:?}");
        assert!(!names(&setup.state().join("sandboxes")).is_empty());

        let mut daemon = setup.spawn();
        assert_exit(&processes).await;
        setup.assert_no_sandboxes();
        // Environments are worth keeping.
        assert_eq!(names(&setup.state().join("envs")).len(), 1);

        let pid = daemon.child.id().to_string();
        let status = Command::new("kill").arg(pid).status().unwrap();
        assert!(status.success());
        assert!(daemon.child.wait().unwrap().success());
        setup.assert_no_sandboxes();
    }
}

#[tokio::test]
async fn commands_can_add_packages() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let daemon = setup.start().await;
    let manager = daemon.manager();
    let shell = manager.create(&client(), &[], &[]).await.unwrap();
    let shell = shell.as_str();

    // The package works at once, in the same command. The background process
    // tries after the call has ended.
    let result = run(
        manager,
        shell,
        "(sleep 2; elytra-install tree > /workspace/late 2>&1; echo $? >> /workspace/late) &
         command -v jq || echo none
         elytra-install jq && jq -n '1 + 1' && command -v jq",
    )
    .await
    .unwrap();
    assert_eq!(
        result.stdout.text,
        "none\nelytra-install: added jq\n2\n/nix/var/nix/profiles/default/bin/jq\n",
        "{}",
        result.stderr.text
    );

    // Later commands have it, and its files are as read-only as the rest.
    let result = run(
        manager,
        shell,
        "jq --version | cut -c1-3
         elytra-install jq
         store=$(readlink -f /nix/var/nix/profiles/default)
         touch \"$store/new\" \"$(readlink -f \"$(command -v jq)\")\" || echo read-only",
    )
    .await
    .unwrap();
    assert_eq!(
        result.stdout.text, "jq-\nelytra-install: already in this shell: jq\nread-only\n",
        "{}",
        result.stderr.text
    );

    // Mistakes are explained.
    let result = run(
        manager,
        shell,
        "elytra-install no-such-package; echo $?; elytra-install 'a b'; echo $?",
    )
    .await
    .unwrap();
    assert_eq!(result.stdout.text, "1\n2\n");
    assert!(
        result
            .stderr
            .text
            .contains("nixpkgs has no packages with these names: no-such-package"),
        "{}",
        result.stderr.text
    );

    tokio::time::sleep(Duration::from_secs(3)).await;
    let result = run(manager, shell, "cat /workspace/late; command -v tree")
        .await
        .unwrap();
    assert_eq!(
        result.stdout.text,
        "elytra-install: preparing tree\n\
         elytra-install: Elytra stopped answering; the call may have ended\n1\n"
    );

    daemon.shut_down().await;
    setup.assert_no_sandboxes();
}

#[tokio::test]
async fn only_one_daemon_can_use_a_state_directory() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let daemon = setup.start().await;
    let shell = daemon.manager().create(&client(), &[], &[]).await.unwrap();

    let mut second = Command::new(ELYTRA)
        .arg("daemon")
        .arg("--config")
        .arg(setup.config())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = String::new();
    let pipe = second.stderr.as_mut().unwrap();
    pipe.read_to_string(&mut stderr).unwrap();
    assert!(!second.wait().unwrap().success());
    assert!(stderr.contains("another daemon is already"), "{stderr}");

    // It left the first one's sandbox alone.
    let result = run(daemon.manager(), shell.as_str(), "echo alive").await;
    assert_eq!(result.unwrap().stdout.text, "alive\n");

    // Shutting down ends running commands and leaves nothing behind.
    let processes = sandbox_processes(&setup.state());
    let manager = daemon.manager().clone();
    let (result, ()) = tokio::join!(run(&manager, shell.as_str(), "sleep 1000"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        daemon.shut_down().await;
    });
    assert!(matches!(result, Err(ManagerError::Closed(_))), "{result:?}");
    assert_exit(&processes).await;
    setup.assert_no_sandboxes();
}

#[tokio::test]
async fn idle_shells_expire() {
    let Some(setup) = Setup::new("[sandbox]\nidle_timeout = \"3s\"") else {
        return;
    };
    let daemon = setup.start().await;
    let shell = daemon.manager().create(&client(), &[], &[]).await.unwrap();
    let result = run(daemon.manager(), shell.as_str(), "echo hello").await;
    assert_eq!(result.unwrap().stdout.text, "hello\n");

    let deadline = Instant::now() + Duration::from_secs(20);
    while !names(&setup.state().join("sandboxes")).is_empty() {
        assert!(Instant::now() < deadline, "the shell should have expired");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let error = run(daemon.manager(), shell.as_str(), "true").await;
    assert!(
        matches!(error, Err(ManagerError::ShellNotFound)),
        "{error:?}"
    );
    daemon.shut_down().await;
    setup.assert_no_sandboxes();
}
