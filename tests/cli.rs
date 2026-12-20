//! Runs the binary.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used,
    reason = "a panic is how a test fails"
)]

use std::{fs, process::Command};

fn elytra(args: &[&str], config: &str) -> (bool, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.toml");
    fs::write(&path, config).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_elytra"))
        .args(args)
        .arg("--config")
        .arg(&path)
        // Nothing may touch the real configuration.
        .env("XDG_CONFIG_HOME", dir.path())
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    (output.status.success(), stderr)
}

#[test]
fn invalid_config_gives_a_clear_error() {
    let (success, stderr) = elytra(&["daemon"], "[limits]\nmemroy = \"1GiB\"\n");
    assert!(!success);
    for expected in [
        "config.toml",
        "line 2",
        "unknown field `memroy`",
        "`memory`",
    ] {
        assert!(stderr.contains(expected), "{stderr:?} lacks {expected:?}");
    }
}

#[test]
fn missing_config_is_an_error_when_requested() {
    let output = Command::new(env!("CARGO_BIN_EXE_elytra"))
        .args(["daemon", "--config", "/does/not/exist.toml"])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("couldn't read /does/not/exist.toml"),
        "{stderr}"
    );
}

#[test]
fn missing_default_config_is_fine() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_elytra"))
        .arg("daemon")
        .env("XDG_CONFIG_HOME", dir.path())
        .output()
        .unwrap();
    // The defaults ask for limits, which the daemon can't enforce yet.
    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(stderr.contains("limits.enforcement"), "{stderr}");
}

#[test]
fn doctor_reports_every_check() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let settings = format!(
        "[daemon]\nstate_dir = {:?}\n[auth]\ntokens_file = {:?}\n[http]\nlisten = \"127.0.0.1:0\"\n\
         [mounts.a]\nsource = {:?}\ntarget = \"/a\"\n",
        dir.path().join("state"),
        dir.path().join("tokens.toml"),
        dir.path(),
    );
    fs::write(&config, settings).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_elytra"))
        .args(["doctor", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    let report = String::from_utf8(output.stdout).unwrap();
    for name in [
        "nix",
        "gvisor",
        "user namespaces",
        "limits",
        "state directory",
        "port",
        "tokens",
        "mounts",
    ] {
        let line = report
            .lines()
            .find(|line| line[9..].starts_with(&format!("{name}: ")));
        assert!(line.is_some(), "{name}: {report}");
    }
    assert!(
        report.contains("warning  tokens: no client has a token"),
        "{report}"
    );
    assert!(
        report.contains("ok       mounts: every source is a directory this user can read"),
        "{report}"
    );
    // It succeeds unless something fails, and changes nothing.
    assert_eq!(
        output.status.success(),
        !report.contains("FAILED"),
        "{report}"
    );
    assert!(!dir.path().join("state").exists());
}

#[test]
fn tokens_are_created_listed_and_revoked() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    let tokens = dir.path().join("tokens.toml");
    fs::write(&config, format!("[auth]\ntokens_file = {tokens:?}\n")).unwrap();
    let run = |args: &[&str]| {
        let output = Command::new(env!("CARGO_BIN_EXE_elytra"))
            .args(args)
            .arg("--config")
            .arg(&config)
            .output()
            .unwrap();
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        (output.status.success(), stdout, stderr)
    };

    let (success, token, stderr) = run(&["token", "create", "laptop"]);
    assert!(success, "{stderr}");
    // Only the token goes to standard output, so that it can be captured.
    assert!(
        token.starts_with("elytra_") && token.lines().count() == 1,
        "{token}"
    );
    assert!(stderr.contains("only time"), "{stderr}");
    assert!(!fs::read_to_string(&tokens).unwrap().contains(token.trim()));

    let (success, list, _) = run(&["token", "list"]);
    assert!(success);
    assert!(list.starts_with("laptop\t20"), "{list}");

    let (success, _, stderr) = run(&["token", "create", "a/b"]);
    assert!(!success);
    assert!(stderr.contains("invalid client name"), "{stderr}");

    assert!(run(&["token", "revoke", "laptop"]).0);
    let (success, _, stderr) = run(&["token", "revoke", "laptop"]);
    assert!(!success);
    assert!(stderr.contains("laptop has no token"), "{stderr}");
    assert_eq!(run(&["token", "list"]).1, "");
}
