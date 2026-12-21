//! These run on a simulated clock, which skips ahead when nothing else is left
//! to do.

use std::{collections::BTreeSet, sync::atomic::AtomicU32, sync::atomic::Ordering};

use tokio::{io::AsyncWriteExt, time::advance};

use super::*;
use crate::runtime::{Ending, StreamOutput};

const HOUR: Duration = Duration::from_secs(60 * 60);
const SECOND: Duration = Duration::from_secs(1);

/// Pretends to run sandboxes and records what happens.
#[derive(Default)]
struct Fake {
    sandboxes: Mutex<BTreeSet<SandboxId>>,
    log: Arc<Mutex<Vec<String>>>,
    /// How long `prepare` and `start` take.
    delay: Mutex<Duration>,
    failing_starts: AtomicU32,
    failing_destroys: AtomicU32,
}

impl Fake {
    fn log(&self, event: impl Into<String>) {
        self.log.lock().unwrap().push(event.into());
    }

    fn take_log(&self) -> Vec<String> {
        std::mem::take(&mut self.log.lock().unwrap())
    }

    fn sandboxes(&self) -> usize {
        self.sandboxes.lock().unwrap().len()
    }

    async fn delay(&self) {
        let delay = *self.delay.lock().unwrap();
        sleep(delay).await;
    }
}

fn count_down(counter: &AtomicU32) -> bool {
    let update = counter.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
    update.is_ok()
}

impl Backend for Fake {
    /// Names the environment after the packages. `missing` doesn't exist.
    async fn prepare(
        &self,
        packages: &[PackageName],
    ) -> Result<Arc<Environment>, Arc<EnvironmentError>> {
        self.delay().await;
        let missing = PackageName::from_static("missing");
        if packages.contains(&missing) {
            return Err(Arc::new(EnvironmentError::Unknown(vec![missing])));
        }
        let mut names: Vec<_> = packages.iter().map(PackageName::as_str).collect();
        names.sort_unstable();
        names.dedup();
        let id = format!("env[{}]", names.join(","));
        Ok(Arc::new(Environment {
            path: format!("/nix/store/{id}").into(),
            id,
            closure: Vec::new(),
        }))
    }

    async fn start(
        &self,
        id: &SandboxId,
        _environment: &Environment,
        _mounts: &[HostMount],
    ) -> Result<(), RuntimeError> {
        self.delay().await;
        if count_down(&self.failing_starts) {
            return Err(RuntimeError::Failed("start the sandbox"));
        }
        self.sandboxes.lock().unwrap().insert(id.clone());
        Ok(())
    }

    /// Understands `sleep <seconds>` and `die`, and `send <request>`, whose
    /// answer is the output. `keep` keeps the channel, as a background process
    /// would. Anything else ends at once.
    async fn run(
        &self,
        id: &SandboxId,
        environment: &Environment,
        command: &ShellCommand,
        cancelled: impl Future<Output = ()> + Send,
        channel: OwnedFd,
    ) -> Result<CommandResult, RuntimeError> {
        let text = &command.command;
        if text == "die" || !self.sandboxes.lock().unwrap().contains(id) {
            return Err(RuntimeError::SandboxDied);
        }
        let channel = StdUnixStream::from(channel);
        channel.set_nonblocking(true).unwrap();
        let mut channel = UnixStream::from_std(channel).unwrap();
        if let Some(request) = text.strip_prefix("send ") {
            channel
                .write_all(format!("{request}\n").as_bytes())
                .await
                .unwrap();
            // Every answer has two lines.
            let mut reader = BufReader::new(channel);
            let mut answer = String::new();
            for _ in 0..2 {
                reader.read_line(&mut answer).await.unwrap();
            }
            return Ok(CommandResult {
                ending: Ending::Exited(0),
                stdout: StreamOutput {
                    text: answer,
                    omitted: 0,
                },
                stderr: StreamOutput::default(),
                duration: Duration::ZERO,
                cwd: environment.id.clone(),
            });
        }
        if text == "keep" {
            let log = Arc::clone(&self.log);
            tokio::spawn(async move {
                let mut rest = Vec::new();
                channel.read_to_end(&mut rest).await.unwrap();
                log.lock().unwrap().push("channel closed".into());
            });
        }
        self.log(format!("start {text}"));
        let seconds = text
            .strip_prefix("sleep ")
            .map_or(0, |n| n.parse().unwrap());
        let ending = tokio::select! {
            () = sleep(Duration::from_secs(seconds)) => Ending::Exited(0),
            () = sleep(command.timeout) => Ending::TimedOut,
            () = cancelled => Ending::Cancelled,
        };
        self.log(format!("end {text}: {ending:?}"));
        Ok(CommandResult {
            ending,
            stdout: StreamOutput::default(),
            stderr: StreamOutput::default(),
            duration: Duration::ZERO,
            cwd: "/workspace".into(),
        })
    }

    /// Fails for an environment with `unmountable`.
    async fn add(&self, _id: &SandboxId, environment: &Environment) -> Result<(), RuntimeError> {
        self.delay().await;
        if environment.id.contains("unmountable") {
            return Err(RuntimeError::Failed("add the packages to the sandbox"));
        }
        self.log(format!("add {}", environment.id));
        Ok(())
    }

    async fn destroy(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        if count_down(&self.failing_destroys) {
            return Err(RuntimeError::Failed("stop the sandbox"));
        }
        self.sandboxes.lock().unwrap().remove(id);
        Ok(())
    }
}

fn manager() -> Manager<Fake> {
    let sandbox = Sandbox {
        max_sandboxes: 3,
        max_sandboxes_per_client: 2,
        ..Sandbox::default()
    };
    Manager::new(Fake::default(), sandbox, &Limits::default())
}

fn client(name: &str) -> ClientId {
    ClientId::new(name)
}

impl Manager<Fake> {
    async fn open(&self, name: &str) -> String {
        let id = self.create(&client(name), &[], &[]).await.unwrap();
        id.as_str().to_owned()
    }

    async fn call(&self, name: &str, shell: &str, command: &str) -> Result<Ending, ManagerError> {
        let request = CommandRequest {
            command: command.into(),
            stdin: String::new(),
            timeout: None,
        };
        let result = self.run(&client(name), shell, request).await?;
        Ok(result.ending)
    }

    /// Lets time pass like the daemon does, then lets everything settle.
    async fn pass(&self, time: Duration) {
        advance(time).await;
        self.expire();
        sleep(Duration::from_millis(1)).await;
    }

    fn shells(&self) -> usize {
        self.0.registry().shells.len()
    }
}

#[track_caller]
fn assert_not_found(result: Result<Ending, ManagerError>) {
    assert!(
        matches!(result, Err(ManagerError::ShellNotFound)),
        "{result:?}"
    );
}

#[track_caller]
fn assert_closed(result: Result<Ending, ManagerError>, expected: CloseReason) {
    match result {
        Err(ManagerError::Closed(reason)) => assert_eq!(reason, expected),
        other => panic!("{other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn shells_belong_to_the_client_that_created_them() {
    let manager = manager();
    let shell = manager.open("alice").await;
    assert_eq!(
        manager.call("alice", &shell, "true").await.unwrap(),
        Ending::Exited(0)
    );

    // Someone else's shell looks like one that doesn't exist.
    let theirs = manager.call("bob", &shell, "true").await.unwrap_err();
    let unknown = SandboxId::random();
    let unknown = manager.call("bob", unknown.as_str(), "true").await;
    assert_eq!(format!("{theirs:?}"), format!("{:?}", unknown.unwrap_err()));
    for id in ["", "../x", &shell[1..], &shell.to_uppercase()] {
        assert_not_found(manager.call("alice", id, "true").await);
    }

    // Destroying it does nothing, and looks the same as well.
    let unknown = SandboxId::random();
    manager
        .destroy(&client("bob"), unknown.as_str())
        .await
        .unwrap();
    manager.destroy(&client("bob"), &shell).await.unwrap();
    manager.call("alice", &shell, "true").await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn unused_shells_expire() {
    let manager = manager();
    let shell = manager.open("alice").await;
    manager.pass(4 * HOUR - SECOND).await;
    assert_eq!(manager.backend().sandboxes(), 1);
    manager.pass(SECOND).await;
    assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
    assert_not_found(manager.call("alice", &shell, "true").await);
}

#[tokio::test(start_paused = true)]
async fn calls_restart_the_idle_period() {
    let manager = manager();
    let shell = manager.open("alice").await;
    for _ in 0..3 {
        manager.pass(3 * HOUR).await;
        manager.call("alice", &shell, "true").await.unwrap();
    }

    // It counts from the end of a call, not from its start.
    manager.call("alice", &shell, "sleep 100").await.unwrap();
    manager.pass(4 * HOUR - SECOND).await;
    assert_eq!(manager.shells(), 1);

    // Calls by others don't count.
    assert_not_found(manager.call("bob", &shell, "true").await);
    manager.pass(SECOND).await;
    assert_eq!(manager.shells(), 0);
}

#[tokio::test(start_paused = true)]
async fn running_calls_keep_a_shell() {
    let sandbox = Sandbox {
        idle_timeout: Duration::from_secs(10),
        ..Sandbox::default()
    };
    let manager = Manager::new(Fake::default(), sandbox, &Limits::default());
    let shell = manager.open("alice").await;
    let time = async {
        for _ in 0..50 {
            manager.pass(SECOND).await;
        }
        assert_eq!(manager.shells(), 1);
    };
    let (result, ()) = tokio::join!(manager.call("alice", &shell, "sleep 60"), time);
    assert_eq!(result.unwrap(), Ending::Exited(0));
    manager.pass(10 * SECOND).await;
    assert_eq!(manager.shells(), 0);
}

#[tokio::test(start_paused = true)]
async fn shells_have_a_maximum_lifetime() {
    let manager = manager();
    let shell = manager.open("alice").await;
    for _ in 0..23 {
        manager.pass(HOUR).await;
        manager.call("alice", &shell, "true").await.unwrap();
    }
    // Not even a running command extends it.
    let (result, ()) = tokio::join!(
        manager.call("alice", &shell, "sleep 100"),
        manager.pass(HOUR)
    );
    assert_closed(result, CloseReason::TooOld);
    assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
}

/// An operator may write a huge duration to mean "never".
#[tokio::test(start_paused = true)]
async fn limits_can_be_practically_infinite() {
    let sandbox = Sandbox {
        max_sandboxes: 1,
        idle_timeout: Duration::MAX,
        max_lifetime: Duration::MAX,
        ..Sandbox::default()
    };
    let manager = Manager::new(Fake::default(), sandbox, &Limits::default());
    let shell = manager.open("alice").await;
    manager.pass(1000 * HOUR).await;
    manager.call("alice", &shell, "true").await.unwrap();
    let error = manager
        .create(&client("alice"), &[], &[])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("expires in"), "{error}");
}

#[tokio::test(start_paused = true)]
async fn calls_to_one_shell_take_turns() {
    let manager = manager();
    let first = manager.open("alice").await;
    let second = manager.open("alice").await;
    let started = Instant::now();
    let (a, b, c, d) = tokio::join!(
        manager.call("alice", &first, "sleep 30"),
        manager.call("alice", &first, "sleep 20"),
        manager.call("alice", &first, "sleep 10"),
        manager.call("alice", &second, "sleep 59"),
    );
    for result in [a, b, c, d] {
        assert_eq!(result.unwrap(), Ending::Exited(0));
    }
    assert_eq!(started.elapsed().as_secs(), 60);
    assert_eq!(
        manager.backend().take_log(),
        [
            "start sleep 30",
            "start sleep 59",
            "end sleep 30: Exited(0)",
            "start sleep 20",
            "end sleep 20: Exited(0)",
            "start sleep 10",
            "end sleep 59: Exited(0)",
            "end sleep 10: Exited(0)",
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn timeouts_are_capped_and_exclude_waiting() {
    let manager = manager();
    let shell = manager.open("alice").await;
    let run = async |seconds: u64, timeout: Option<Duration>| {
        let request = CommandRequest {
            command: format!("sleep {seconds}"),
            stdin: String::new(),
            timeout,
        };
        let result = manager.run(&client("alice"), &shell, request).await;
        result.unwrap().ending
    };
    // The defaults are two minutes, and at most ten.
    assert_eq!(run(119, None).await, Ending::Exited(0));
    assert_eq!(run(121, None).await, Ending::TimedOut);
    assert_eq!(run(599, Some(HOUR)).await, Ending::Exited(0));
    assert_eq!(run(601, Some(HOUR)).await, Ending::TimedOut);
    let short = Some(5 * SECOND);
    assert_eq!(
        tokio::join!(run(60, None), run(4, short)),
        (Ending::Exited(0), Ending::Exited(0))
    );
}

#[tokio::test(start_paused = true)]
async fn abandoned_calls_are_cancelled() {
    let manager = manager();
    let shell = manager.open("alice").await;

    let running = timeout(5 * SECOND, manager.call("alice", &shell, "sleep 60"));
    let waiting = timeout(2 * SECOND, manager.call("alice", &shell, "never"));
    let (running, waiting) = tokio::join!(running, waiting);
    assert!(running.is_err() && waiting.is_err());

    // The shell is still there, and its next call waits for the cancellation.
    manager.call("alice", &shell, "next").await.unwrap();
    assert_eq!(
        manager.backend().take_log(),
        [
            "start sleep 60",
            "end sleep 60: Cancelled",
            "start next",
            "end next: Exited(0)"
        ]
    );
    // It isn't considered busy any more.
    manager.pass(4 * HOUR).await;
    assert_eq!(manager.shells(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_number_of_shells_is_limited() {
    let manager = manager();
    let first = manager.open("alice").await;
    manager.pass(HOUR).await;
    manager.open("alice").await;

    let error = manager
        .create(&client("alice"), &[], &[])
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "you already have 2 shells, which is the most you can have; destroy one, or wait for \
         the next one to expire in 3h"
    );

    // Others aren't told when the shells of someone else expire.
    manager.open("bob").await;
    let error = manager
        .create(&client("carol"), &[], &[])
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "the server already has 3 shells, which is the most it can have; try again later"
    );
    let error = manager.create(&client("bob"), &[], &[]).await.unwrap_err();
    assert!(
        matches!(
            error,
            ManagerError::TotalLimit {
                next_expiry: Some(_),
                ..
            }
        ),
        "{error:?}"
    );

    // There is room as soon as a shell has been destroyed.
    manager.destroy(&client("alice"), &first).await.unwrap();
    manager.open("carol").await;
}

#[tokio::test(start_paused = true)]
async fn shells_that_are_being_created_count() {
    let manager = manager();
    *manager.backend().delay.lock().unwrap() = 10 * SECOND;
    let alice = client("alice");
    let (a, b, c) = tokio::join!(
        manager.create(&alice, &[], &[]),
        manager.create(&alice, &[], &[]),
        manager.create(&alice, &[], &[]),
    );
    assert!(a.is_ok() && b.is_ok());
    assert!(matches!(c, Err(ManagerError::ClientLimit { .. })), "{c:?}");
}

#[tokio::test(start_paused = true)]
async fn failed_creation_leaves_nothing_behind() {
    let manager = manager();
    let fake = manager.backend();
    fake.failing_starts.store(5, Ordering::SeqCst);
    for _ in 0..5 {
        let error = manager
            .create(&client("alice"), &[], &[])
            .await
            .unwrap_err();
        assert!(matches!(error, ManagerError::Runtime(_)), "{error:?}");
        assert_eq!(manager.shells(), 0);
    }
    manager.open("alice").await;
}

#[tokio::test(start_paused = true)]
async fn abandoned_creation_leaves_nothing_behind() {
    let manager = manager();
    *manager.backend().delay.lock().unwrap() = 10 * SECOND;
    // While preparing the environment, and while starting the sandbox.
    for seconds in [5, 15] {
        let create = timeout(seconds * SECOND, async {
            manager.create(&client("alice"), &[], &[]).await
        });
        assert!(create.await.is_err());
        sleep(20 * SECOND).await;
        assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
    }
}

#[tokio::test(start_paused = true)]
async fn destroying_a_shell_ends_its_calls() {
    let manager = manager();
    let shell = manager.open("alice").await;
    let alice = client("alice");
    let destroy = async {
        sleep(5 * SECOND).await;
        manager.destroy(&alice, &shell).await.unwrap();
        assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
    };
    let (running, waiting, ()) = tokio::join!(
        manager.call("alice", &shell, "sleep 60"),
        manager.call("alice", &shell, "never"),
        destroy
    );
    assert_closed(running, CloseReason::Destroyed);
    assert_closed(waiting, CloseReason::Destroyed);
    assert_eq!(manager.backend().take_log(), ["start sleep 60"]);

    // Doing it again is fine.
    manager.destroy(&alice, &shell).await.unwrap();
    assert_not_found(manager.call("alice", &shell, "true").await);
}

#[tokio::test(start_paused = true)]
async fn dead_sandboxes_end_their_shell() {
    let manager = manager();
    let shell = manager.open("alice").await;
    let (died, waiting) = tokio::join!(
        manager.call("alice", &shell, "die"),
        manager.call("alice", &shell, "true")
    );
    assert!(
        matches!(&died, Err(ManagerError::Runtime(error)) if matches!(**error, RuntimeError::SandboxDied)),
        "{died:?}"
    );
    assert_closed(waiting, CloseReason::Died);
    assert_not_found(manager.call("alice", &shell, "true").await);
    sleep(SECOND).await;
    assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
}

#[tokio::test(start_paused = true)]
async fn revoking_a_client_ends_only_its_shells() {
    let manager = manager();
    let alice = manager.open("alice").await;
    let bob = manager.open("bob").await;
    *manager.backend().delay.lock().unwrap() = 10 * SECOND;
    let creator = client("alice");
    let revoke = async {
        sleep(5 * SECOND).await;
        manager.set_clients([client("bob")].into());
        sleep(SECOND).await;
        assert_eq!((manager.backend().sandboxes(), manager.shells()), (1, 1));
    };
    let (running, created, ()) = tokio::join!(
        manager.call("alice", &alice, "sleep 60"),
        manager.create(&creator, &[], &[]),
        revoke
    );
    assert_closed(running, CloseReason::Revoked);
    assert_closed(created.map(|_| Ending::Exited(0)), CloseReason::Revoked);
    manager.call("bob", &bob, "true").await.unwrap();

    // A request that was let in just before the client was revoked.
    let late = manager.create(&creator, &[], &[]).await;
    assert_closed(late.map(|_| Ending::Exited(0)), CloseReason::Revoked);

    // A client with the same name but another token doesn't inherit anything.
    let new = client("bob").with_credential([1; 32]);
    manager.set_clients([client("bob"), new.clone()].into());
    manager.destroy(&new, &bob).await.unwrap();
    manager.call("bob", &bob, "true").await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn shutting_down_ends_everything() {
    let manager = manager();
    let shell = manager.open("alice").await;
    manager.open("bob").await;
    let (running, ()) = tokio::join!(
        manager.call("alice", &shell, "sleep 60"),
        manager.shut_down()
    );
    assert_closed(running, CloseReason::ShuttingDown);
    assert_eq!((manager.backend().sandboxes(), manager.shells()), (0, 0));
    let error = manager.create(&client("bob"), &[], &[]).await.unwrap_err();
    assert!(matches!(
        error,
        ManagerError::Closed(CloseReason::ShuttingDown)
    ));
}

#[tokio::test(start_paused = true)]
async fn sandboxes_that_resist_count_until_they_are_gone() {
    let manager = manager();
    let shell = manager.open("alice").await;
    manager.open("alice").await;
    manager
        .backend()
        .failing_destroys
        .store(3, Ordering::SeqCst);

    let alice = client("alice");
    let destroy = manager.destroy(&alice, &shell);
    let meanwhile = async {
        sleep(3 * SECOND).await;
        // The shell is unusable at once, but not yet gone.
        assert_not_found(manager.call("alice", &shell, "true").await);
        let error = manager.create(&alice, &[], &[]).await.unwrap_err();
        assert!(matches!(error, ManagerError::ClientLimit { .. }));
    };
    let (destroyed, ()) = tokio::join!(destroy, meanwhile);
    destroyed.unwrap();
    manager.open("alice").await;

    // A request doesn't wait for ever.
    let shell = manager.open("bob").await;
    manager
        .backend()
        .failing_destroys
        .store(100, Ordering::SeqCst);
    let error = manager.destroy(&client("bob"), &shell).await.unwrap_err();
    assert!(matches!(error, ManagerError::Runtime(_)), "{error:?}");
}

impl Manager<Fake> {
    /// Sends a request through a call's channel, and returns the answer.
    async fn send(&self, shell: &str, request: &str) -> String {
        let request = CommandRequest {
            command: format!("send {request}"),
            stdin: String::new(),
            timeout: None,
        };
        let result = self.run(&client("alice"), shell, request).await.unwrap();
        result.stdout.text
    }

    /// The environment of a shell, and how many it had before.
    fn environments(&self, shell: &str) -> (String, usize) {
        let registry = self.0.registry();
        let entry = &registry.shells[shell];
        let id = entry.environment.as_ref().unwrap().id.clone();
        (id, entry.earlier.len())
    }
}

#[tokio::test(start_paused = true)]
async fn calls_can_add_packages() {
    let manager = manager();
    let shell = manager
        .create(&client("alice"), &[PackageName::from_static("git")], &[])
        .await
        .unwrap();
    let shell = shell.as_str();
    assert_eq!(manager.environments(shell), ("env[git]".into(), 0));

    assert_eq!(
        manager.send(shell, "install jq").await,
        "ok /nix/store/env[git,jq]\nadded jq\n"
    );
    assert_eq!(
        manager.send(shell, "install  ripgrep   jq git").await,
        "ok /nix/store/env[git,jq,ripgrep]\nadded ripgrep\n"
    );
    assert_eq!(
        manager.backend().take_log(),
        ["add env[git,jq]", "add env[git,jq,ripgrep]"]
    );
    // Earlier environments stay in use, because their paths are still mounted.
    assert_eq!(
        manager.environments(shell),
        ("env[git,jq,ripgrep]".into(), 2)
    );

    // Commands from now on run in the new environment.
    let request = CommandRequest {
        command: "send install git".into(),
        stdin: String::new(),
        timeout: None,
    };
    let result = manager.run(&client("alice"), shell, request).await.unwrap();
    assert_eq!(result.cwd, "env[git,jq,ripgrep]");
    assert_eq!(
        result.stdout.text,
        "ok /nix/store/env[git,jq,ripgrep]\nalready in this shell: git\n"
    );
    assert_eq!(manager.backend().take_log(), [] as [String; 0]);
}

#[tokio::test(start_paused = true)]
async fn bad_requests_change_nothing() {
    let manager = manager();
    let shell = manager.open("alice").await;
    for (request, answer) in [
        ("hello", "unknown request"),
        ("", "unknown request"),
        ("install", "name at least one package"),
        (
            "install jq a;b",
            "invalid package name \"a;b\"; use a nixpkgs attribute name such as `jq` or \
             `python3Packages.requests`",
        ),
        (
            "install jq missing",
            "nixpkgs has no packages with these names: missing",
        ),
        (
            "install unmountable",
            "couldn't add the packages to the sandbox",
        ),
    ] {
        assert_eq!(
            manager.send(&shell, request).await,
            format!("error\n{answer}\n"),
            "{request}"
        );
    }
    let long = format!("install {}", "a".repeat(MAX_REQUEST));
    assert_eq!(
        manager.send(&shell, &long).await,
        "error\nthe request is longer than 16384 bytes\n"
    );
    assert_eq!(manager.environments(&shell), ("env[]".into(), 0));
}

#[tokio::test(start_paused = true)]
async fn channels_close_with_their_call() {
    let manager = manager();
    let shell = manager.open("alice").await;
    manager.call("alice", &shell, "keep").await.unwrap();
    sleep(Duration::from_millis(1)).await;
    let log = manager.backend().take_log();
    assert!(log.contains(&"channel closed".to_owned()), "{log:?}");
}
