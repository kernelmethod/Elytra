//! The daemon with real sandboxes, configured for tests.

use std::{
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex},
    thread,
};

use elytra::{auth, config::Config, daemon::Daemon};
use tempfile::TempDir;

use super::sandbox::{ELYTRA, can_run_sandboxes, host_processes};

/// A configuration file and the state directory it names.
pub struct Setup {
    directory: TempDir,
}

/// The real program, running.
pub struct Running {
    pub child: Child,
    /// Where it serves MCP.
    pub url: String,
    /// What it has logged so far.
    pub log: Arc<Mutex<String>>,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Setup {
    /// Returns `None` if the test can't run here. The settings are added to the
    /// configuration file.
    pub fn new(settings: &str) -> Option<Self> {
        if !can_run_sandboxes() {
            return None;
        }
        let setup = Self {
            directory: tempfile::tempdir().unwrap(),
        };
        let config = format!(
            "[daemon]\nstate_dir = {:?}\n[auth]\ntokens_file = {:?}\n[http]\nlisten = \"127.0.0.1:0\"\n\
             [limits]\nenforcement = \"none\"\n{settings}",
            setup.state(),
            setup.tokens(),
        );
        fs::write(setup.config(), config).unwrap();
        Some(setup)
    }

    pub fn config(&self) -> PathBuf {
        self.directory.path().join("config.toml")
    }

    pub fn state(&self) -> PathBuf {
        self.directory.path().join("state")
    }

    pub fn tokens(&self) -> PathBuf {
        self.directory.path().join("tokens.toml")
    }

    pub fn token(&self, client: &str) -> String {
        auth::create(&self.tokens(), &client.parse().unwrap()).unwrap()
    }

    pub async fn start(&self) -> Daemon {
        let config = Config::load(&self.config()).unwrap();
        Daemon::start(&config, ELYTRA.into()).await.unwrap()
    }

    /// Starts the real program and waits until it is ready.
    pub fn spawn(&self) -> Running {
        self.spawn_with_env(&[])
    }

    pub fn spawn_with_env(&self, env: &[(&str, &str)]) -> Running {
        let mut command = Command::new(ELYTRA);
        command.envs(env.iter().copied());
        self.spawn_command(command)
    }

    /// Starts the real program through `wrapper`, which runs it with its
    /// arguments, as `systemd-socket-activate` does.
    pub fn spawn_through(&self, wrapper: &Path, arguments: &[&str]) -> Running {
        let mut command = Command::new(wrapper);
        command.args(arguments).arg(ELYTRA);
        self.spawn_command(command)
    }

    fn spawn_command(&self, mut command: Command) -> Running {
        let mut child = command
            .arg("daemon")
            .arg("--config")
            .arg(self.config())
            .env("NO_COLOR", "1")
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut lines = BufReader::new(child.stderr.take().unwrap()).lines();
        let log = Arc::new(Mutex::new(String::new()));
        let mut url = None;
        for line in lines.by_ref().map_while(Result::ok) {
            log.lock().unwrap().push_str(&format!("{line}\n"));
            if line.contains(" ready ") {
                let address = line.split("url=").nth(1).unwrap();
                url = Some(address.trim().to_owned());
                break;
            }
        }
        let Some(url) = url else {
            let status = child.wait().unwrap();
            panic!("the daemon didn't start: {status}: {}", log.lock().unwrap());
        };
        // Keep reading, or the daemon would block once the pipe is full.
        thread::spawn({
            let log = Arc::clone(&log);
            move || {
                for line in lines.map_while(Result::ok) {
                    log.lock().unwrap().push_str(&format!("{line}\n"));
                }
            }
        });
        Running { child, url, log }
    }

    pub fn assert_no_sandboxes(&self) {
        assert_eq!(
            host_processes(&self.state(), None),
            std::collections::BTreeSet::new()
        );
        assert_eq!(names(&self.state().join("sandboxes")), [] as [String; 0]);
        let records = names(&self.state().join("runsc"));
        assert!(
            !records.iter().any(|name| name.contains("sandbox")),
            "{records:?}"
        );
    }
}

pub fn names(directory: &Path) -> Vec<String> {
    fs::read_dir(directory)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect()
}
