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
        .output()
        .unwrap();
    assert!(output.stdout.is_empty());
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
fn every_subcommand_parses() {
    for args in [
        &["doctor"][..],
        &["token", "create", "laptop"],
        &["token", "list"],
        &["token", "revoke", "laptop"],
    ] {
        let (success, stderr) = elytra(args, "");
        assert!(!success);
        assert!(
            stderr.contains("isn't implemented yet"),
            "{args:?}: {stderr}"
        );
    }
}
