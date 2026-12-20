//! Shared by the integration tests.

#[allow(dead_code, reason = "not every test uses the daemon")]
pub mod daemon;
#[allow(dead_code, reason = "not every test uses sandboxes")]
pub mod sandbox;

use std::{
    env,
    path::Path,
    process::{Command, Output},
};

use elytra::environment::PackageName;

/// Runs one of the Nix commands that Elytra itself uses.
pub fn nix_store(args: &[&str]) -> Output {
    Command::new(Path::new(env!("ELYTRA_NIX_BIN")).join("nix-store"))
        .args(args)
        .output()
        .unwrap()
}

/// Returns whether a test can run. If it can't, this says why, and panics if
/// the integration tests are required.
pub fn prerequisite(met: bool, missing: &str) -> bool {
    if !met {
        assert!(
            env::var_os("ELYTRA_REQUIRE_INTEGRATION").is_none(),
            "ELYTRA_REQUIRE_INTEGRATION is set, but there is {missing}"
        );
        eprintln!("skipped: there is {missing}");
    }
    met
}

pub fn has_nix_store() -> bool {
    let output = nix_store(&["--check-validity", env!("ELYTRA_NIXPKGS")]);
    prerequisite(output.status.success(), "no usable Nix store")
}

pub fn names(names: &[&str]) -> Vec<PackageName> {
    names.iter().map(|name| name.parse().unwrap()).collect()
}
