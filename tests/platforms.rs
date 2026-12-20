//! Runs sandboxes on gVisor's KVM platform, and compares it with systrap. Needs
//! what the other integration tests need, and access to `/dev/kvm`.
//!
//! The comparison is a benchmark, which runs only when asked for:
//! `cargo test --release --test platforms -- --ignored --nocapture`.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::cast_precision_loss,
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
    process::Command,
    time::{Duration, Instant},
};

use elytra::{config::Platform, runtime::Ending};

use common::sandbox::Fixture;

fn has_kvm() -> bool {
    let usable = fs::File::options()
        .read(true)
        .write(true)
        .open("/dev/kvm")
        .is_ok();
    if !usable {
        // KVM is optional, so this is never required.
        eprintln!("skipped: /dev/kvm can't be used");
    }
    usable
}

async fn fixture(platform: Platform) -> Option<Fixture> {
    Fixture::on_platform(tempfile::tempdir().unwrap(), &[], platform).await
}

#[tokio::test]
async fn kvm_runs_sandboxes() {
    if !has_kvm() {
        return;
    }
    let Some(fixture) = fixture(Platform::Kvm).await else {
        return;
    };
    let id = fixture.start().await;

    let processes = Command::new("ps").args(["-eo", "args"]).output().unwrap();
    let processes = String::from_utf8(processes.stdout).unwrap();
    assert!(
        processes
            .lines()
            .any(|line| line.contains(id.as_str()) && line.contains("--platform=kvm")),
        "{processes}"
    );

    // The shell works as it does on systrap.
    let result = fixture
        .run(&id, "cd /tmp && export A=1 && echo started")
        .await;
    assert_eq!(result.stdout.text, "started\n");
    let result = fixture.run(&id, "echo $A $PWD; cat /proc/version").await;
    assert_eq!(result.ending, Ending::Exited(0));
    let host = fs::read_to_string("/proc/version").unwrap();
    let mut lines = result.stdout.text.lines();
    assert_eq!(lines.next(), Some("1 /tmp"));
    assert_ne!(lines.next(), Some(host.trim_end()));
    let result = fixture
        .run_for(&id, "sleep 100", Duration::from_secs(1))
        .await;
    assert_eq!(result.ending, Ending::TimedOut);

    fixture.runtime.destroy(&id).await.unwrap();
    assert!(fixture.leftover_files().is_empty());
}

/// Workloads, as commands in a shell.
const WORKLOADS: [(&str, &str); 5] = [
    ("a command that does nothing", "true"),
    (
        "CPU: a loop in bash",
        "i=0; while [ $i -lt 300000 ]; do i=$((i + 1)); done",
    ),
    (
        "system calls: 200,000 one-byte reads and writes",
        "dd if=/dev/zero of=/dev/null bs=1 count=200000 2> /dev/null",
    ),
    (
        "processes: 300 programs started",
        "for i in $(seq 300); do env true; done",
    ),
    (
        "files: write and read 16 MiB, four times",
        "for i in 1 2 3 4; do \
         dd if=/dev/zero of=big bs=1M count=16 2> /dev/null && cat big > /dev/null && rm big; done",
    ),
];

const RUNS: usize = 5;

fn median(mut durations: Vec<Duration>) -> Duration {
    durations.sort();
    durations[durations.len() / 2]
}

/// Times starting a sandbox and each workload, as the median of a few runs.
async fn measure(platform: Platform) -> Vec<Duration> {
    let fixture = fixture(platform).await.unwrap();
    let mut starts = Vec::new();
    for _ in 0..RUNS {
        let started = Instant::now();
        let id = fixture.start().await;
        starts.push(started.elapsed());
        fixture.runtime.destroy(&id).await.unwrap();
    }
    let mut results = vec![median(starts)];

    let id = fixture.start().await;
    for (_, command) in WORKLOADS {
        let mut durations = Vec::new();
        for _ in 0..RUNS {
            let result = fixture.run(&id, command).await;
            assert_eq!(result.ending, Ending::Exited(0), "{command}: {result:?}");
            durations.push(result.duration);
        }
        results.push(median(durations));
    }
    fixture.runtime.destroy(&id).await.unwrap();
    results
}

#[tokio::test]
#[ignore = "a benchmark, which takes a while"]
async fn compare_platforms() {
    if !has_kvm() || fixture(Platform::Systrap).await.is_none() {
        return;
    }
    let systrap = measure(Platform::Systrap).await;
    let kvm = measure(Platform::Kvm).await;
    let names =
        std::iter::once("starting a sandbox").chain(WORKLOADS.iter().map(|(name, _)| *name));
    println!("\n| Workload | systrap | KVM | KVM / systrap |\n|---|---|---|---|");
    for ((name, systrap), kvm) in names.zip(systrap).zip(kvm) {
        let ratio = kvm.as_secs_f64() / systrap.as_secs_f64();
        println!(
            "| {name} | {} ms | {} ms | {ratio:.2} |",
            systrap.as_millis(),
            kvm.as_millis()
        );
    }
}
