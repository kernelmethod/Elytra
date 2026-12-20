use std::{env, ffi::OsString, io, path::PathBuf, process::ExitCode};

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use elytra::{config::Config, daemon, runtime::launch};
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
        /// Directory with a mount point for each store path
        #[arg(long, value_name = "DIRECTORY")]
        view: PathBuf,
        /// Command to run once the store paths are mounted
        #[arg(last = true, required = true)]
        command: Vec<OsString>,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Create a token for a client and print it once
    Create { client: String },
    /// List the clients that have tokens
    List,
    /// Revoke a client's token
    Revoke { client: String },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Standard output is reserved for command results, such as a new token.
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            EnvFilter::builder()
                .with_default_directive(LevelFilter::INFO.into())
                .from_env_lossy(),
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
    // This must stay ahead of anything that could start a thread.
    if let Command::Launch { view, command } = &cli.command {
        match launch::launch(view, command)? {}
    }

    let config = load_config(cli.config)?;
    let name = match cli.command {
        Command::Daemon => return run_daemon(&config),
        Command::Token(TokenCommand::Create { .. }) => "token create",
        Command::Token(TokenCommand::List) => "token list",
        Command::Token(TokenCommand::Revoke { .. }) => "token revoke",
        Command::Doctor => "doctor",
        Command::Launch { .. } => unreachable!("handled above"),
    };
    bail!("`elytra {name}` isn't implemented yet");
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
    // The XDG specification says to ignore relative paths.
    let directory = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| Some(env::home_dir()?.join(".config")))
        .context("couldn't find the home directory; pass --config")?;
    Ok(directory.join("elytra/config.toml"))
}
