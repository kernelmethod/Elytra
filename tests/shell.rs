//! Runs commands in real sandboxes, as a client would. Needs a Nix store, a
//! binary cache and unprivileged user namespaces.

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
    fs,
    future::pending,
    process::Command,
    time::{Duration, Instant},
};

use elytra::runtime::{
    CommandResult, ContainerStatus, Ending, MAX_COMMAND, RuntimeError, SandboxId, ShellCommand,
    StreamOutput,
};

use common::sandbox::{Fixture, no_channel};

const LONG: Duration = Duration::from_secs(60);

/// A timeout that is long enough for a command to get going on a busy machine.
const LIMIT: Duration = Duration::from_secs(2);

/// Checks a command that should succeed and print only this.
#[track_caller]
fn assert_prints(result: &CommandResult, stdout: &str) {
    assert_eq!(result.ending, Ending::Exited(0), "{result:?}");
    assert_eq!(result.stdout.text, stdout, "{result:?}");
    assert_eq!(result.stderr.text, "", "{result:?}");
}

/// Lists the processes in a sandbox, apart from its first one, what that one
/// started, and this command's own.
async fn processes(fixture: &Fixture, id: &SandboxId) -> Vec<String> {
    let output = fixture.bash(id, "ps -eo args=").await;
    Fixture::check(&output)
        .lines()
        .filter(|args| {
            !args.contains("/run/elytra/ready")
                && *args != "sleep infinity"
                && !args.starts_with("ps ")
        })
        .map(Into::into)
        .collect()
}

#[tokio::test]
async fn files_directory_variables_and_processes_persist() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let result = fixture.run(&id, "pwd; echo $#").await;
    assert_prints(&result, "/workspace\n0\n");
    assert_eq!(result.cwd, "/workspace");

    let result = fixture
        .run(
            &id,
            "echo data > file
             mkdir -p 'a b/c'; cd 'a b/c'
             export PLAIN=1 LINES=$'two\nlines \\' \\\" $HOME' BYTES=$'\\xff' PATH=$PATH:/extra
             declare -rx CONSTANT=2
             unset LANG
             (while :; do echo x >> /workspace/ticks; sleep 0.1; done) > /dev/null 2>&1 &",
        )
        .await;
    assert_prints(&result, "");
    assert_eq!(result.cwd, "/workspace/a b/c");

    let result = fixture
        .run(
            &id,
            "cat /workspace/file; pwd
             echo \"$PLAIN $CONSTANT ${LANG-unset} ${PATH##*:} ${ELYTRA_CALL:+marked}\"
             echo \"$LINES\"; printf %s \"$BYTES\" | od -An -tx1
             env | grep -c ^PLAIN=
             cd - ",
        )
        .await;
    assert_prints(
        &result,
        "data\n/workspace/a b/c\n1 2 unset /extra marked\ntwo\nlines ' \" $HOME\n ff\n1\n/workspace\n",
    );
    assert_eq!(result.cwd, "/workspace");

    let count = "wc -l < /workspace/ticks";
    let before: u32 = fixture
        .run(&id, count)
        .await
        .stdout
        .text
        .trim()
        .parse()
        .unwrap();
    let result = fixture.run(&id, &format!("sleep 1; {count}")).await;
    let after: u32 = result.stdout.text.trim().parse().unwrap();
    assert!(after > before, "{before} {after}");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn other_shell_state_does_not_persist() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let result = fixture
        .run(
            &id,
            "unexported=1; function f { :; }; export -f f; alias ll=ls
             shopt -s nullglob; set -euo pipefail -o noclobber",
        )
        .await;
    assert_prints(&result, "");
    let result = fixture
        .run(
            &id,
            "echo \"${unexported-unset}\"; type -t f ll; shopt -q nullglob; echo $? $-",
        )
        .await;
    assert_prints(&result, "unset\n1 hBc\n");

    fixture.runtime.destroy(&id).await.unwrap();
}

/// State is saved however a command ends, unless it was killed.
#[tokio::test]
async fn state_is_saved_after_unusual_commands() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    for (index, (command, code, stdout, stderr)) in [
        ("exit 3", 3, "", ""),
        ("set -e; false; echo no", 1, "", ""),
        (
            "set -u; echo $nope",
            127,
            "",
            "bash: line 1: nope: unbound variable\n",
        ),
        ("trap 'echo bye' EXIT; (exit 4)", 4, "bye\n", ""),
        ("set -x; true", 0, "", "++ true\n"),
        ("set -v; echo a", 0, "a\n", ""),
        ("set -C -f -o posix; IFS=/", 0, "", ""),
        ("cd() { :; }; export() { :; }; pwd() { :; }", 0, "", ""),
        ("PATH=/nowhere", 0, "", ""),
        ("export HUGE=$(printf %3000000s)", 0, "", ""),
        ("unset HUGE; exec 1>&- 2>&-", 0, "", ""),
        ("declare -r ELYTRA_CALL", 0, "", ""),
        ("kill -TERM $$", 143, "", ""),
    ]
    .into_iter()
    .enumerate()
    {
        let result = fixture
            .run(&id, &format!("declare -x N={index}; {command}"))
            .await;
        assert_eq!(result.ending, Ending::Exited(code), "{command}: {result:?}");
        assert_eq!(result.stdout.text, stdout, "{command}");
        // Tracing includes the `declare`.
        let stderr_text = result.stderr.text.trim_start_matches("++ declare");
        assert_eq!(stderr_text, stderr, "{command}");

        let result = fixture.run(&id, "echo $N").await;
        assert_prints(&result, &format!("{index}\n"));
    }

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn lost_state_is_reported() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    // The working directory is deleted, then also the initial one.
    let result = fixture.run(&id, "mkdir gone; cd gone; rmdir ../gone").await;
    assert_eq!(result.cwd, "/workspace/gone");
    let result = fixture.run(&id, "pwd").await;
    assert_eq!(result.stdout.text, "/workspace\n");
    assert_eq!(
        result.stderr.text,
        "elytra: /workspace/gone is gone; the working directory is now /workspace\n"
    );
    fixture.run(&id, "rm -r /workspace").await;
    let result = fixture.run(&id, "pwd").await;
    assert_eq!(result.stdout.text, "/\n");
    assert!(result.stderr.text.contains("/workspace is gone"));

    // The saved state is deleted. The next call works, and so does saving after
    // that.
    fixture.run(&id, "export A=1; mkdir /workspace").await;
    let result = fixture.run(&id, "rm -r /run/elytra").await;
    assert!(
        result.stderr.text.contains("elytra: couldn't save"),
        "{result:?}"
    );
    assert_eq!(result.cwd, "/workspace");
    let result = fixture.run(&id, "echo ${A-unset}; export A=2").await;
    assert_prints(&result, "unset\n");
    assert_prints(&fixture.run(&id, "echo $A").await, "2\n");

    // The disk is full.
    let fill = "cat /dev/zero > /workspace/big 2> /dev/null; export A=3";
    let result = fixture.run(&id, fill).await;
    assert!(
        result.stderr.text.contains("elytra: couldn't save"),
        "{result:?}"
    );
    assert_prints(&fixture.run(&id, "echo $A; rm /workspace/big").await, "2\n");
    assert_prints(&fixture.run(&id, "export A=4").await, "");
    assert_prints(&fixture.run(&id, "echo $A").await, "4\n");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn exit_codes_and_streams_are_exact() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    // runsc uses 128 itself, for when it can't run a command.
    for code in [0, 1, 2, 126, 127, 128, 137, 255] {
        let result = fixture.run(&id, &format!("(exit {code})")).await;
        assert_eq!(result.ending, Ending::Exited(code));
        let result = fixture.run(&id, &format!("exit {code}")).await;
        assert_eq!(result.ending, Ending::Exited(code));
    }

    let result = fixture.run(&id, "echo out; echo err >&2").await;
    assert_eq!(
        (&*result.stdout.text, &*result.stderr.text),
        ("out\n", "err\n")
    );

    // Errors have the line numbers of the command.
    let result = fixture.run(&id, "true\nnonesuch").await;
    assert_eq!(result.ending, Ending::Exited(127));
    assert_eq!(
        result.stderr.text,
        "bash: line 2: nonesuch: command not found\n"
    );
    let result = fixture.run(&id, "true\nif").await;
    assert_eq!(result.ending, Ending::Exited(2));
    assert!(result.stderr.text.contains("syntax error"), "{result:?}");
    assert_prints(&fixture.run(&id, "").await, "");
    assert_prints(&fixture.run(&id, "# comment").await, "");
    assert_prints(&fixture.run(&id, "cat << END\nhello\nEND").await, "hello\n");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn input_and_long_commands() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;
    let run = async |command: String, stdin: String| {
        let command = ShellCommand {
            command,
            stdin,
            timeout: LONG,
        };
        fixture
            .runtime
            .run(&id, &fixture.environment, &command, pending(), no_channel())
            .await
    };

    let result = run("cat".into(), String::new()).await.unwrap();
    assert_prints(&result, "");
    let result = run("cat".into(), "línea\n".into()).await.unwrap();
    assert_prints(&result, "línea\n");
    // More than a pipe holds, both read and ignored.
    let big = "x".repeat(1_000_000);
    let result = run("wc -c".into(), big.clone()).await.unwrap();
    assert_prints(&result, "1000000\n");
    let result = run("echo done".into(), big).await.unwrap();
    assert_prints(&result, "done\n");

    let longest = "echo ok".to_owned() + &" ".repeat(MAX_COMMAND - 7);
    assert_prints(&run(longest.clone(), String::new()).await.unwrap(), "ok\n");
    for invalid in [longest + " ", "echo \0".into()] {
        let error = run(invalid, String::new()).await.unwrap_err();
        assert!(matches!(error, RuntimeError::InvalidCommand(_)));
    }

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn large_output_is_truncated() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let result = fixture
        .run(
            &id,
            "echo first; head -c 100000000 /dev/zero | tr '\\0' x; echo last
             head -c 70000 /dev/zero | tr '\\0' y >&2",
        )
        .await;
    assert_eq!(result.ending, Ending::Exited(0));
    let StreamOutput { text, omitted } = &result.stdout;
    assert_eq!(*omitted, 100_000_000 + 11 - 65536);
    assert!(text.starts_with("first\nxxx") && text.ends_with("xxxlast\n"));
    assert!(text.contains(&format!("x\n[{omitted} bytes omitted]\nx")));
    assert!(text.len() < 66_000);
    assert_eq!(result.stderr.omitted, 70_000 - 65536);

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn background_children_do_not_delay_the_result() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let started = Instant::now();
    let result = fixture.run(&id, "sleep 30 & echo done").await;
    assert_prints(&result, "done\n");
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(result.duration < Duration::from_secs(10));
    assert_eq!(processes(&fixture, &id).await, ["sleep 30"]);

    // One that keeps writing doesn't either.
    let started = Instant::now();
    let result = fixture.run(&id, "yes & echo done >&2").await;
    assert_eq!(result.stderr.text, "done\n");
    assert!(started.elapsed() < Duration::from_secs(10));

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn timeouts_kill_everything_the_command_started() {
    let Some(fixture) = Fixture::new(&["util-linux"]).await else {
        return;
    };
    let id = fixture.start().await;
    fixture
        .run(&id, "export A=1; sleep 1001 > /dev/null 2>&1 &")
        .await;

    // Children in the same process group, in another group, in another session,
    // and one that ignores `SIGTERM`.
    let result = fixture
        .run_for(
            &id,
            "export A=2; cd /tmp; echo started
             sleep 1002 &
             setsid sleep 1003 &
             (set -m; sleep 1004 &)
             (trap '' TERM; sleep 1005) &
             (setsid bash -c 'trap \"\" TERM; sleep 1006; :' &)
             sleep 1007",
            LIMIT,
        )
        .await;
    assert_eq!(result.ending, Ending::TimedOut);
    assert_eq!(result.stdout.text, "started\n");
    assert!(result.duration >= LIMIT);
    assert!(result.duration < Duration::from_secs(10));
    assert_eq!(result.cwd, "/workspace");
    // Only what an earlier call started is still there.
    assert_eq!(processes(&fixture, &id).await, ["sleep 1001"]);

    // Nothing of the killed command's state was kept.
    let result = fixture.run(&id, "echo $A; pwd; ls /run/elytra").await;
    assert_prints(&result, "1\n/workspace\ncwd\nenv\nready\n");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn commands_get_a_chance_to_clean_up() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let script = "(trap 'sleep 0.2; echo cleaned up; exit' TERM; while :; do sleep 0.1; done)";
    let result = fixture.run_for(&id, script, LIMIT).await;
    assert_eq!(result.ending, Ending::TimedOut);
    assert_eq!(result.stdout.text, "cleaned up\n");

    // But not for long.
    let script = "trap 'sleep 1000; echo no' TERM; while :; do sleep 0.1; done";
    let result = fixture.run_for(&id, script, LIMIT).await;
    assert_eq!(result.ending, Ending::TimedOut);
    assert_eq!(result.stdout.text, "");
    assert!(result.duration < Duration::from_secs(10), "{result:?}");
    assert!(processes(&fixture, &id).await.is_empty());

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn cancelling_kills_the_command() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    // At once, around when the command starts, and while it runs.
    for delay in [0, 5, 10, 20, 500] {
        let command = ShellCommand {
            command: "echo x >> file; sleep 1000".into(),
            stdin: String::new(),
            timeout: LONG,
        };
        let cancelled = tokio::time::sleep(Duration::from_millis(delay));
        let result = fixture
            .runtime
            .run(&id, &fixture.environment, &command, cancelled, no_channel())
            .await
            .unwrap();
        assert_eq!(result.ending, Ending::Cancelled);
        assert!(processes(&fixture, &id).await.is_empty(), "{delay}");
    }
    assert_prints(&fixture.run(&id, "echo alive").await, "alive\n");

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn fork_bombs_are_stopped() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    // This keeps a limited number of processes running, each of them short-lived.
    let script = "f() { sleep 0.05; f & }; for i in {1..20}; do f & done; wait; sleep 1000";
    let result = fixture.run_for(&id, script, LONG / 60).await;
    assert_eq!(result.ending, Ending::TimedOut);
    assert!(processes(&fixture, &id).await.is_empty());

    fixture.runtime.destroy(&id).await.unwrap();
}

#[tokio::test]
async fn a_dead_sandbox_is_recognised() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let run = async |id: &SandboxId, command: &str| {
        let command = ShellCommand {
            command: command.into(),
            stdin: String::new(),
            timeout: LONG,
        };
        fixture
            .runtime
            .run(id, &fixture.environment, &command, pending(), no_channel())
            .await
    };

    // It dies during a command, between two, or was never there.
    let first = fixture.start().await;
    let error = run(&first, "kill -KILL 1; sleep 1000").await.unwrap_err();
    assert!(matches!(error, RuntimeError::SandboxDied), "{error:?}");

    let second = fixture.start().await;
    let wait = "(until [ -e /tmp/die ]; do sleep 0.05; done; kill -KILL 1) > /dev/null 2>&1 &";
    let result = run(&second, wait).await;
    assert_eq!(result.unwrap().ending, Ending::Exited(0));
    fixture.bash(&second, "touch /tmp/die").await;
    let is_running = async || {
        let sandboxes = fixture.runtime.list().await.unwrap();
        sandboxes.iter().any(|sandbox| {
            sandbox.id == second.as_str() && sandbox.status == ContainerStatus::Running
        })
    };
    let deadline = Instant::now() + LONG;
    while is_running().await {
        assert!(Instant::now() < deadline, "the sandbox should have died");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let error = run(&second, "true").await.unwrap_err();
    assert!(matches!(error, RuntimeError::SandboxDied), "{error:?}");

    let error = run(&SandboxId::random(), "true").await.unwrap_err();
    assert!(matches!(error, RuntimeError::SandboxDied), "{error:?}");

    for id in [first, second] {
        fixture.runtime.destroy(&id).await.unwrap();
    }
    assert!(fixture.leftover_files().is_empty());
}

/// Any user on the host can list processes and their arguments.
#[tokio::test]
async fn commands_are_not_visible_on_the_host() {
    let Some(fixture) = Fixture::new(&[]).await else {
        return;
    };
    let id = fixture.start().await;

    let look = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let output = Command::new("ps").args(["-eo", "args"]).output().unwrap();
        String::from_utf8_lossy(&output.stdout).into_owned()
    };
    let (result, visible) = tokio::join!(fixture.run(&id, "sleep 1; : s3cr3t"), look);
    assert_prints(&result, "");
    assert!(visible.contains(id.as_str()), "{visible}");
    assert!(!visible.contains("s3cr3t"));

    // The file that held the command is gone too.
    let sandbox = &fixture.leftover_files()[0];
    let calls: Vec<_> = fs::read_dir(sandbox)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| name.starts_with("call-"))
        .collect();
    assert_eq!(calls, [] as [String; 0]);

    fixture.runtime.destroy(&id).await.unwrap();
}

/// Pieces that could confuse the wrapper that runs a command and saves its state.
const PIECES: &[&str] = &[
    "'",
    "\"",
    "`",
    "\\",
    "$(",
    "(",
    ")",
    "{",
    "}",
    ";",
    "&",
    "|",
    "\n",
    "#",
    " ",
    "\r",
    "<< EOF\n",
    "EOF",
    "exit 3",
    "return 4",
    "exec 1>&-",
    "exec 2>&-",
    "exec 0<&-",
    "set -e",
    "set -u",
    "set -o pipefail",
    "trap 'echo trapped' EXIT",
    "cd /tmp",
    "cd /",
    "export A=1",
    "unset PWD",
    "shopt -s extglob",
    "alias echo=false",
    "kill $$",
    "kill -STOP $$",
    "ELYTRA",
    "/run/elytra/ready",
    "printf '\\0'",
    "echo é",
];

fn arbitrary_command() -> impl proptest::strategy::Strategy<Value = String> {
    use proptest::prelude::*;
    let piece = prop_oneof![
        3 => proptest::sample::select(PIECES).prop_map(str::to_owned),
        1 => "\\PC{0,8}",
    ];
    proptest::collection::vec(piece, 0..12).prop_map(|pieces| pieces.concat())
}

/// Quotes text for bash.
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// Whatever a command contains, the call ends, and the next one runs in a working
/// shell with the variables from before.
#[test]
fn arbitrary_commands_do_not_break_the_shell() {
    use proptest::test_runner::{Config, TestRunner};

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let Some(fixture) = runtime.block_on(Fixture::new(&[])) else {
        return;
    };
    let id = runtime.block_on(fixture.start());
    assert_prints(&runtime.block_on(fixture.run(&id, "export KEPT=kept")), "");

    let config = Config {
        cases: 48,
        failure_persistence: None,
        ..Config::default()
    };
    let mut runner = TestRunner::new(config);
    runner
        .run(
            &(arbitrary_command(), "[^\\x00]{0,200}"),
            |(command, text)| {
                let result = runtime.block_on(fixture.run_for(&id, &command, LIMIT));
                assert!(
                    result.duration < LIMIT + Duration::from_secs(10),
                    "{result:?}"
                );

                let result = runtime.block_on(fixture.run(&id, "echo \"$KEPT\""));
                assert_prints(&result, "kept\n");
                // Any text survives the trip into the sandbox and back.
                let echo = format!("printf %s {}", quote(&text));
                let result = runtime.block_on(fixture.run(&id, &echo));
                assert_prints(&result, &text);
                Ok(())
            },
        )
        .unwrap();

    runtime.block_on(fixture.runtime.destroy(&id)).unwrap();
}
