use std::{env, ffi::OsString, io, path::PathBuf, process::ExitCode};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use elytra::{
    auth::{self, ClientName},
    config::{Config, config_directory},
    daemon,
    doctor::{self, Outcome},
    runtime::launch,
};
use tracing_subscriber::{EnvFilter, filter::LevelFilter};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Configuration file [default: elytra/config.toml in the user's configuration directory]
    #[arg(long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the server
    Daemon,
    /// Manage client tokens
    #[command(subcommand)]
    Token(TokenCommand),
    /// Check prerequisites and report what would stop the daemon from starting
    Doctor,
    /// Internal helper that starts a sandbox
    #[command(name = "__launch", hide = true)]
    Launch {
        /// Cgroup to join first
        #[arg(long, value_name = "DIRECTORY")]
        cgroup: Option<PathBuf>,
        /// Empty directory to hold the sandbox's view of the store
        #[arg(long, value_name = "DIRECTORY")]
        store: PathBuf,
        /// Empty directory to prepare mounts in
        #[arg(long, value_name = "DIRECTORY")]
        stage: PathBuf,
        /// Command to run once the first store paths are mounted
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a token for a client and print it once
    Create { client: ClientName },
    /// List the clients that have tokens
    List,
    /// Revoke a client's token, and end its shells
    Revoke { client: ClientName },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Standard output is reserved for command results, such as a new token.
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                // rmcp reports every request at this level.
                .parse_lossy(env::var("RUST_LOG").unwrap_or_else(|_| "info,rmcp=warn".into())),
        )
        .init();

    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> anyhow::Result<()> {
    let command = match cli.command {
        // This must stay ahead of anything that could start a thread.
        Command::Launch {
            cgroup,
            store,
            stage,
            command,
        } => return launch::launch(cgroup.as_deref(), &store, &stage, &command),
        command => command,
    };
    let config = load_config(cli.config)?;
    match command {
        Command::Launch { .. } => bail!("unreachable"),
        Command::Daemon => run_daemon(&config),
        Command::Token(command) => run_token(&config, command),
        Command::Doctor => run_doctor(&config),
    }
}

fn run_token(config: &Config, command: TokenCommand) -> anyhow::Result<()> {
    let path = config.auth.tokens_file()?;
    match command {
        TokenCommand::Create { client } => {
            let token = auth::create(&path, &client)?;
            println!("{token}");
            eprintln!(
                "This is the only time the token is shown. Clients send it in the header \
                 `Authorization: Bearer <token>`."
            );
        }
        TokenCommand::List => {
            for (client, created) in auth::list(&path)? {
                println!("{client}\t{created}");
            }
        }
        TokenCommand::Revoke { client } => {
            auth::revoke(&path, &client)?;
            eprintln!("Revoked. A running daemon ends the client's shells within a second.");
        }
    }
    Ok(())
}

fn run_doctor(config: &Config) -> anyhow::Result<()> {
    let launcher = env::current_exe().context("couldn't find this program's own path")?;
    let checks = doctor::run(config, &launcher);
    for check in &checks {
        println!("{:<8} {}: {}", check.outcome, check.name, check.message);
    }
    if checks.iter().any(|check| check.outcome == Outcome::Failure) {
        bail!("the daemon can't start or can't run sandboxes");
    }
    Ok(())
}

fn run_daemon(config: &Config) -> anyhow::Result<()> {
    let launcher = env::current_exe().context("couldn't find this program's own path")?;
    tokio::runtime::Runtime::new()
        .context("couldn't start the async runtime")?
        .block_on(daemon::run(config, launcher))
}

/// A missing file is an error only if the user asked for that file.
fn load_config(path: Option<PathBuf>) -> anyhow::Result<Config> {
    if let Some(path) = path {
        return Ok(Config::load(&path)?);
    }
    let path = default_config_path()?;
    if !path
        .try_exists()
        .with_context(|| format!("couldn't check for {}", path.display()))?
    {
        tracing::debug!(path = %path.display(), "no configuration file, using the defaults");
        return Ok(Config::default());
    }
    Ok(Config::load(&path)?)
}

fn default_config_path() -> anyhow::Result<PathBuf> {
    Ok(config_directory()?.join("elytra/config.toml"))
}
