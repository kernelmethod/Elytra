//! Builds real environments. Needs a Nix store and a binary cache.
//!
//! Each test uses its own set of packages, because the resulting store paths
//! would otherwise be kept alive by the other tests' garbage collector roots.

use std::{
    env, fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
    time::Duration,
};

use elytra::{
    config::Packages,
    environment::{
        BASE_PACKAGES, BuildLimits, EnvironmentBuilder, EnvironmentError, PackageName,
        UnavailableReason,
    },
};
use tempfile::TempDir;

/// Runs one of the Nix commands that Elytra itself uses.
fn nix_store(args: &[&str]) -> Output {
    Command::new(Path::new(env!("ELYTRA_NIX_BIN")).join("nix-store"))
        .args(args)
        .output()
        .unwrap()
}

/// Returns a builder with its directory, or `None` if the test can't run here.
fn builder() -> Option<(EnvironmentBuilder, TempDir)> {
    if !nix_store(&["--check-validity", env!("ELYTRA_NIXPKGS")])
        .status
        .success()
    {
        assert!(
            env::var_os("ELYTRA_REQUIRE_INTEGRATION").is_none(),
            "ELYTRA_REQUIRE_INTEGRATION is set, but there is no usable Nix store"
        );
        eprintln!("skipped: no usable Nix store");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    Some((builder_in(dir.path(), BuildLimits::default()), dir))
}

fn builder_in(dir: &Path, limits: BuildLimits) -> EnvironmentBuilder {
    EnvironmentBuilder::new(&dir.join("envs"), Packages::default(), limits).unwrap()
}

fn names(names: &[&str]) -> Vec<PackageName> {
    names.iter().map(|name| name.parse().unwrap()).collect()
}

fn entries(dir: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    entries
}

#[tokio::test]
async fn builds_an_environment_from_names() {
    let Some((builder, _dir)) = builder() else {
        return;
    };
    let environment = builder
        .get(&names(&["jq", "python3Packages.requests"]))
        .await
        .unwrap();

    let output = Command::new(environment.path.join("bin/jq"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(output.status.success());
    // This needs the module's own dependencies, also in a child process.
    let output = Command::new(environment.path.join("bin/python3"))
        .args([
            "-c",
            "import subprocess, sys, requests; \
             subprocess.run([sys.executable, '-c', 'import requests'], check=True)",
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    for program in [
        "bash", "env", "find", "grep", "sed", "awk", "ps", "tar", "gzip",
    ] {
        assert!(
            environment.path.join("bin").join(program).exists(),
            "{program}"
        );
    }
    assert!(
        environment
            .path
            .join("etc/ssl/certs/ca-bundle.crt")
            .exists()
    );

    // The closure is complete, and the view has a mount point for all of it.
    assert!(environment.closure.len() > BASE_PACKAGES.len());
    assert!(environment.closure.contains(&environment.path));
    let mut expected: Vec<_> = environment
        .closure
        .iter()
        .map(|path| environment.view.join(path.file_name().unwrap()))
        .collect();
    expected.sort();
    assert_eq!(entries(&environment.view), expected);
}

#[tokio::test]
async fn reuses_an_environment() {
    let Some((builder, dir)) = builder() else {
        return;
    };
    let first = builder.get(&names(&["tree", "file"])).await.unwrap();
    let marker = first.view.join("marker");
    fs::write(&marker, "").unwrap();

    // Another order, and a new builder, as after a restart. It has no time to
    // build anything.
    let restarted = builder_in(
        dir.path(),
        BuildLimits {
            timeout: Duration::ZERO,
            ..BuildLimits::default()
        },
    );
    let second = restarted.get(&names(&["file", "tree"])).await.unwrap();
    assert_eq!(first, second);
    assert!(marker.exists());
}

#[tokio::test]
async fn simultaneous_requests_share_one_build() {
    let Some((builder, _dir)) = builder() else {
        return;
    };
    let request = names(&["which"]);
    let abandoned = tokio::time::timeout(Duration::from_millis(50), builder.get(&request)).await;
    assert!(abandoned.is_err(), "the build should still be running");

    let (first, second) = tokio::join!(builder.get(&request), builder.get(&request));
    assert!(Arc::ptr_eq(&first.unwrap(), &second.unwrap()));
}

#[tokio::test]
async fn the_root_protects_the_closure() {
    let Some((builder, dir)) = builder() else {
        return;
    };
    let environment = builder.get(&names(&["hello", "lolcat"])).await.unwrap();
    let path = environment.path.to_str().unwrap();

    let root = dir.path().join("envs").join(&environment.id).join("root");
    for member in &environment.closure {
        let roots = nix_store(&["--query", "--roots", member.to_str().unwrap()]);
        let roots = String::from_utf8(roots.stdout).unwrap();
        assert!(
            roots.contains(root.to_str().unwrap()),
            "{member:?}: {roots}"
        );
    }

    assert!(!nix_store(&["--delete", path]).status.success());
    assert!(environment.path.exists());

    // Without the root, the same command succeeds. The environment is then
    // built again instead of being reused.
    fs::remove_file(&root).unwrap();
    assert!(nix_store(&["--delete", path]).status.success());
    assert!(!environment.path.exists());
    let rebuilt = builder.get(&names(&["hello", "lolcat"])).await.unwrap();
    assert_eq!(environment, rebuilt);
    assert!(rebuilt.path.exists());
}

#[tokio::test]
async fn rejects_unusable_packages() {
    let Some((builder, dir)) = builder() else {
        return;
    };

    let error = builder
        .get(&names(&[
            "jq",
            "no-such-package",
            "lib.version",
            "writeText",
        ]))
        .await
        .unwrap_err();
    match &*error {
        EnvironmentError::Unknown(unknown) => {
            assert_eq!(
                *unknown,
                names(&["lib.version", "no-such-package", "writeText"])
            );
        }
        other => panic!("{other:?}"),
    }

    let error = builder
        .get(&names(&["unrar", "python27"]))
        .await
        .unwrap_err();
    match &*error {
        EnvironmentError::Unavailable(packages) => {
            let reasons: Vec<_> = packages.iter().map(|package| package.reason).collect();
            assert_eq!(
                reasons,
                [UnavailableReason::Removed, UnavailableReason::Unfree]
            );
        }
        other => panic!("{other:?}"),
    }

    let error = builder.get(&names(&["gcc", "clang"])).await.unwrap_err();
    assert!(
        matches!(&*error, EnvironmentError::Conflict(_)),
        "{error:?}"
    );

    // Failures leave nothing behind.
    assert_eq!(entries(&dir.path().join("envs")), [] as [PathBuf; 0]);
}

#[tokio::test]
async fn refuses_packages_that_are_not_cached() {
    let Some((builder, dir)) = builder() else {
        return;
    };
    // Hydra never builds this, but building it here would only take a moment.
    let uncached = "hello.inputDerivation";
    let error = builder.get(&names(&["jq", uncached])).await.unwrap_err();
    match &*error {
        EnvironmentError::NotCached(packages) => assert_eq!(*packages, names(&[uncached])),
        other => panic!("{other:?}"),
    }
    assert_eq!(entries(&dir.path().join("envs")), [] as [PathBuf; 0]);
}

#[tokio::test]
async fn slow_builds_time_out() {
    let Some((_, dir)) = builder() else {
        return;
    };
    let limits = BuildLimits {
        timeout: Duration::from_millis(1),
        ..BuildLimits::default()
    };
    let error = builder_in(dir.path(), limits)
        .get(&names(&["cowsay"]))
        .await
        .unwrap_err();
    assert!(
        matches!(&*error, EnvironmentError::TimedOut(_)),
        "{error:?}"
    );
    assert_eq!(entries(&dir.path().join("envs")), [] as [PathBuf; 0]);
}
