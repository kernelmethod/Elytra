//! The MCP tools.
//!
//! A handler serves one request. Which client sent it is decided in `http.rs`.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use axum::http::request;
use rmcp::{
    ErrorData, RoleServer, ServerHandler,
    model::{
        CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
        JsonObject, ListToolsResult, PaginatedRequestParams, ProgressNotificationParam,
        ServerCapabilities, ServerConfig, Tool, ToolAnnotations,
    },
    service::RequestContext,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use tokio::time::{Instant, interval_at};

use crate::{
    config::{Config, Enforcement, NetworkMode, PackagePolicy},
    environment::{BASE_PACKAGES, EnvironmentError, MAX_REQUESTED, PackageName},
    manager::{Backend, ClientId, CloseReason, CommandRequest, Manager, ManagerError},
    runtime::{Ending, HostMount, KEEP_OUTPUT, MAX_COMMAND, RuntimeError, WORKDIR},
};

/// How often a client hears that its request is still being worked on.
const PROGRESS_INTERVAL: Duration = Duration::from_secs(5);

const INSTRUCTIONS: &str = "\
Runs commands in a sandboxed Linux shell. Call `create_shell` first, pass the `shell_id` it \
returns to `shell`, and call `destroy_shell` when you are finished.";

/// Tells the LLM how it can get software, which depends on the configuration.
fn instructions(policy: PackagePolicy, network: NetworkMode) -> String {
    const REQUEST: &str = " Software comes from nixpkgs, by attribute name, such as `jq` or \
                           `python3Packages.numpy`. Name the packages you need in \
                           `create_shell`'s `packages`. To add more to a running shell, run \
                           `elytra-install NAME...` in it: their programs are on `PATH` as soon \
                           as it finishes, in every command. Shells have no `nix` command.";
    let packages = match policy {
        PackagePolicy::Any => REQUEST.into(),
        PackagePolicy::Allowlist => format!("{REQUEST} The operator allows only some packages."),
        PackagePolicy::None => {
            " Shells have only the packages that `create_shell` lists, and no more can be added."
                .into()
        }
    };
    let managers = match network {
        NetworkMode::None => {
            " Shells have no network, so `pip`, `npm` and other package managers can't download \
             anything."
        }
        NetworkMode::Proxy => {
            " Package managers such as `pip` and `npm` can download only from the \
             `allowed_hosts` that `create_shell` returns, over HTTPS through the proxy, and what \
             they install is deleted with the shell."
        }
    };
    format!("{INSTRUCTIONS}{packages}{managers}")
}

/// Answers MCP requests.
pub struct Handler<B> {
    manager: Manager<B>,
    settings: Arc<Settings>,
}

impl<B> Clone for Handler<B> {
    fn clone(&self) -> Self {
        Self {
            manager: self.manager.clone(),
            settings: Arc::clone(&self.settings),
        }
    }
}

/// What clients are told about the configuration.
struct Settings {
    /// The packages in every shell.
    packages: BTreeSet<String>,
    network: &'static str,
    allowed_hosts: Vec<String>,
    limits: LimitsInfo,
    idle_timeout: Duration,
    max_lifetime: Duration,
    /// The host directories that clients may ask for, by name.
    mounts: BTreeMap<String, HostMount>,
    instructions: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateShell {
    #[serde(default)]
    packages: Vec<String>,
    #[serde(default)]
    mounts: BTreeSet<String>,
}

/// A mount as the client sees it, without the host's path.
#[derive(Debug, Serialize)]
struct MountInfo {
    name: String,
    path: String,
    writable: bool,
}

#[derive(Debug, Serialize)]
struct CreatedShell {
    shell_id: String,
    workdir: &'static str,
    packages: BTreeSet<String>,
    network: &'static str,
    allowed_hosts: Vec<String>,
    limits: LimitsInfo,
    idle_timeout: String,
    max_lifetime: String,
    mounts: Vec<MountInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct LimitsInfo {
    /// Whether the limits on memory, CPUs and tasks are in effect.
    enforced: bool,
    memory_bytes: u64,
    cpus: f64,
    tasks: u32,
    disk_bytes: u64,
    default_timeout_seconds: u64,
    max_timeout_seconds: u64,
    output_bytes_per_stream: usize,
}

/// This can't be printed for debugging, because it may contain secrets.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunCommand {
    shell_id: String,
    command: String,
    timeout_seconds: Option<u64>,
    #[serde(default)]
    stdin: String,
}

#[derive(Debug, Serialize)]
struct CommandOutput {
    exit_code: Option<i32>,
    stdout: String,
    stderr: String,
    stdout_truncated: u64,
    stderr_truncated: u64,
    timed_out: bool,
    duration_ms: u64,
    cwd: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DestroyShell {
    shell_id: String,
}

/// An error that the LLM gets to see.
#[derive(Debug)]
struct ToolError {
    /// Stable, so that clients can rely on it.
    code: &'static str,
    message: String,
}

impl ToolError {
    fn new(code: &'static str, message: impl ToString) -> Self {
        Self {
            code,
            message: message.to_string(),
        }
    }
}

impl From<ManagerError> for ToolError {
    fn from(error: ManagerError) -> Self {
        let code = match &error {
            ManagerError::ShellNotFound => "shell_not_found",
            ManagerError::Closed(reason) => match reason {
                CloseReason::Destroyed
                | CloseReason::Idle
                | CloseReason::TooOld
                | CloseReason::Revoked => "shell_not_found",
                CloseReason::Died => "sandbox_died",
                CloseReason::ShuttingDown | CloseReason::NotCreated => "internal",
            },
            ManagerError::ClientLimit { .. } | ManagerError::TotalLimit { .. } => "limit_reached",
            ManagerError::Environment(error) => match **error {
                EnvironmentError::TooMany(_) => "invalid_argument",
                EnvironmentError::Unknown(_) => "unknown_package",
                EnvironmentError::NotAllowed(_) | EnvironmentError::Unavailable(_) => {
                    "package_unavailable"
                }
                EnvironmentError::NotCached(_) => "package_not_cached",
                EnvironmentError::Conflict(_)
                | EnvironmentError::TimedOut(_)
                | EnvironmentError::Nix(_)
                | EnvironmentError::Io(_)
                | EnvironmentError::Interrupted => "environment_failed",
            },
            ManagerError::Runtime(error) => match **error {
                RuntimeError::InvalidCommand(_) => "invalid_argument",
                RuntimeError::SandboxDied | RuntimeError::LimitExceeded(_) => "sandbox_died",
                RuntimeError::Failed(_)
                | RuntimeError::TimedOut
                | RuntimeError::Io(_)
                | RuntimeError::Interrupted => "internal",
            },
            ManagerError::Interrupted => "internal",
        };
        Self::new(code, error)
    }
}

impl<B: Backend> Handler<B> {
    pub fn new(manager: Manager<B>, config: &Config) -> Self {
        let limits = &config.limits;
        let extra = config.extra_packages();
        let packages = BASE_PACKAGES
            .into_iter()
            .chain(extra.iter().map(PackageName::as_str));
        let settings = Settings {
            packages: packages.map(Into::into).collect(),
            network: match config.network.mode {
                NetworkMode::None => "none",
                NetworkMode::Proxy => "proxy",
            },
            allowed_hosts: config.network.allow_hosts.clone(),
            limits: LimitsInfo {
                enforced: limits.enforcement == Enforcement::Required,
                memory_bytes: limits.memory.bytes(),
                cpus: limits.cpus,
                tasks: limits.tasks,
                disk_bytes: limits.disk.bytes(),
                default_timeout_seconds: whole_seconds(limits.default_timeout),
                max_timeout_seconds: whole_seconds(limits.max_timeout),
                output_bytes_per_stream: KEEP_OUTPUT,
            },
            idle_timeout: config.sandbox.idle_timeout,
            max_lifetime: config.sandbox.max_lifetime,
            mounts: config
                .mounts
                .iter()
                .map(|(name, mount)| {
                    let mount = HostMount {
                        source: mount.source.clone(),
                        target: mount.target.clone(),
                        writable: mount.writable,
                    };
                    (name.clone(), mount)
                })
                .collect(),
            instructions: instructions(config.packages.policy, config.network.mode),
        };
        Self {
            manager,
            settings: Arc::new(settings),
        }
    }

    async fn create_shell(
        &self,
        client: &ClientId,
        arguments: CreateShell,
    ) -> Result<CreatedShell, ToolError> {
        let packages = arguments
            .packages
            .into_iter()
            .map(PackageName::try_from)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| ToolError::new("invalid_argument", error))?;
        let settings = &self.settings;
        let mut mounts = Vec::new();
        let mut infos = Vec::new();
        for name in arguments.mounts {
            let Some(mount) = settings.mounts.get(&name) else {
                let message = format!(
                    "there is no mount named {name:?}; the operator defined {}",
                    describe_mounts(&settings.mounts)
                );
                return Err(ToolError::new("unknown_mount", message));
            };
            infos.push(MountInfo {
                path: mount.target.display().to_string(),
                writable: mount.writable,
                name,
            });
            mounts.push(mount.clone());
        }
        let id = self.manager.create(client, &packages, &mounts).await?;

        let mut all = settings.packages.clone();
        all.extend(packages.iter().map(ToString::to_string));
        Ok(CreatedShell {
            shell_id: id.as_str().into(),
            workdir: WORKDIR,
            packages: all,
            network: settings.network,
            allowed_hosts: settings.allowed_hosts.clone(),
            limits: settings.limits.clone(),
            idle_timeout: humantime::format_duration(settings.idle_timeout).to_string(),
            max_lifetime: humantime::format_duration(settings.max_lifetime).to_string(),
            mounts: infos,
        })
    }

    async fn shell(
        &self,
        client: &ClientId,
        arguments: RunCommand,
    ) -> Result<CommandOutput, ToolError> {
        if arguments.timeout_seconds == Some(0) {
            let message = "`timeout_seconds` must be greater than zero";
            return Err(ToolError::new("invalid_argument", message));
        }
        let request = CommandRequest {
            command: arguments.command,
            stdin: arguments.stdin,
            timeout: arguments.timeout_seconds.map(Duration::from_secs),
        };
        let shell = &arguments.shell_id;
        let result = self.manager.run(client, shell, request).await?;
        Ok(CommandOutput {
            exit_code: match result.ending {
                Ending::Exited(code) => Some(code),
                Ending::TimedOut | Ending::Cancelled => None,
            },
            stdout: result.stdout.text,
            stderr: result.stderr.text,
            stdout_truncated: result.stdout.omitted,
            stderr_truncated: result.stderr.omitted,
            timed_out: result.ending == Ending::TimedOut,
            duration_ms: milliseconds(result.duration),
            cwd: result.cwd,
        })
    }

    async fn destroy_shell(
        &self,
        client: &ClientId,
        arguments: DestroyShell,
    ) -> Result<Value, ToolError> {
        self.manager.destroy(client, &arguments.shell_id).await?;
        Ok(json!({ "destroyed": true }))
    }

    async fn call(
        &self,
        client: &ClientId,
        request: CallToolRequestParams,
    ) -> Result<CallToolResult, ErrorData> {
        let arguments = request.arguments.unwrap_or_default();
        let result = match &*request.name {
            "create_shell" => match parse(arguments) {
                Ok(arguments) => serialize(self.create_shell(client, arguments).await),
                Err(error) => Err(error),
            },
            "shell" => match parse(arguments) {
                Ok(arguments) => serialize(self.shell(client, arguments).await),
                Err(error) => Err(error),
            },
            "destroy_shell" => match parse(arguments) {
                Ok(arguments) => self.destroy_shell(client, arguments).await,
                Err(error) => Err(error),
            },
            _ => return Err(ErrorData::invalid_params("unknown tool", None)),
        };
        Ok(match result {
            Ok(value) => CallToolResult::structured(value),
            Err(ToolError { code, message }) => {
                // Structured content would have to match the output schema.
                CallToolResult::error(vec![ContentBlock::text(format!("{code}: {message}"))])
            }
        })
    }
}

/// Lists the mounts for the client, without the host's paths.
fn describe_mounts(mounts: &BTreeMap<String, HostMount>) -> String {
    if mounts.is_empty() {
        return "none".into();
    }
    let described: Vec<_> = mounts
        .iter()
        .map(|(name, mount)| {
            let access = if mount.writable {
                "writable"
            } else {
                "read-only"
            };
            format!("`{name}` at {} ({access})", mount.target.display())
        })
        .collect();
    described.join(", ")
}

fn milliseconds(duration: Duration) -> u64 {
    duration.as_millis().try_into().unwrap_or(u64::MAX)
}

/// Rounds up, so that a limit of less than a second isn't reported as zero.
fn whole_seconds(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_add(u64::from(duration.subsec_nanos() > 0))
}

/// Arguments that some clients add to every tool call on their own. The LLM
/// can't leave them out, so they are dropped instead of being refused like
/// other unknown arguments.
const CLIENT_ARGUMENTS: &[&str] = &[
    // llama.cpp's llama-server.
    "conversation_id",
];

fn parse<T: DeserializeOwned>(mut arguments: JsonObject) -> Result<T, ToolError> {
    for name in CLIENT_ARGUMENTS {
        arguments.remove(*name);
    }
    serde_json::from_value(Value::Object(arguments))
        .map_err(|error| ToolError::new("invalid_argument", error))
}

fn serialize(result: Result<impl Serialize, ToolError>) -> Result<Value, ToolError> {
    serde_json::to_value(result?).map_err(|error| {
        tracing::error!(%error, "couldn't serialise a result");
        ToolError::new("internal", "couldn't return the result")
    })
}

/// Tells the client every few seconds that its request is still being worked
/// on, if it wants to know. Never completes.
async fn report_progress(context: &RequestContext<RoleServer>, message: &str, at_once: bool) {
    if let Some(token) = context.meta.get_progress_token() {
        let started = Instant::now();
        let first = if at_once {
            started
        } else {
            started.checked_add(PROGRESS_INTERVAL).unwrap_or(started)
        };
        let mut timer = interval_at(first, PROGRESS_INTERVAL);
        loop {
            timer.tick().await;
            // This has to increase every time.
            let progress = started.elapsed().as_secs_f64();
            let mut update = ProgressNotificationParam::new(token.clone(), progress);
            update.message = Some(message.into());
            if context.peer.notify_progress(update).await.is_err() {
                break;
            }
        }
    }
    std::future::pending().await
}

impl<B: Backend> ServerHandler for Handler<B> {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("elytra", env!("CARGO_PKG_VERSION")))
            .with_instructions(self.settings.instructions.clone())
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult::with_all_items(tools(
            &self.settings.mounts,
        )))
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools(&self.settings.mounts)
            .into_iter()
            .find(|tool| tool.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let client = context
            .extensions
            .get::<request::Parts>()
            .and_then(|parts| parts.extensions.get::<ClientId>())
            .ok_or_else(|| ErrorData::internal_error("the client is unknown", None))?
            .clone();
        let (message, at_once) = match &*request.name {
            "create_shell" => ("preparing the packages and the sandbox", true),
            _ => ("still running", false),
        };
        tokio::select! {
            biased;
            result = self.call(&client, request) => result.map(Into::into),
            // Nobody is waiting for the result any more. Dropping the call stops
            // the command, or the creation of the shell.
            () = context.ct.cancelled() => {
                Err(ErrorData::internal_error("the request was cancelled", None))
            }
            () = report_progress(&context, message, at_once) => {
                Err(ErrorData::internal_error("unreachable", None))
            }
        }
    }
}

fn tools(mounts: &BTreeMap<String, HostMount>) -> Vec<Tool> {
    let string = || json!({ "type": "string" });
    let count = || json!({ "type": "integer", "minimum": 0 });
    let mut create_inputs = json!({
        "packages": {
            "type": "array",
            "items": string(),
            "maxItems": MAX_REQUESTED,
            "description": "nixpkgs attribute names of packages to add, such as `jq`, \
                            `nodejs` or `python3Packages.requests`. The first use of a \
                            package may take a while, because it has to be downloaded.",
        },
    });
    // Clients only learn about mounts if there are any.
    if let Some(inputs) = create_inputs.as_object_mut().filter(|_| !mounts.is_empty()) {
        let mounts_input = json!({
            "type": "array",
            "items": { "enum": mounts.keys().collect::<Vec<_>>() },
            "uniqueItems": true,
            "description": format!(
                "Names of host directories to make available in the shell: {}. Changes to a \
                 writable one reach the host at once, and stay after the shell is deleted.",
                describe_mounts(mounts)
            ),
        });
        inputs.insert("mounts".into(), mounts_input);
    }
    vec![
        tool(
            "create_shell",
            "Create a Linux shell in a new sandbox and return its `shell_id`, which the other \
             tools need. Request the packages you need. To add more later, run \
             `elytra-install NAME...` in the shell, with a long enough `timeout_seconds` for the \
             download. Common command-line tools are always there. \
             The result lists the shell's packages, limits and network access. If `network` is \
             \"proxy\", HTTPS to `allowed_hosts` works through the proxy that $HTTPS_PROXY \
             names, and nothing else is reachable; if it is \"none\", there is no network. A \
             shell is deleted, along with its files, when it hasn't been used for `idle_timeout`.",
            ToolAnnotations::new().read_only(false).destructive(false),
            create_inputs,
            &[],
            json!({
                "shell_id": string(),
                "workdir": string(),
                "packages": { "type": "array", "items": string() },
                "network": { "enum": ["none", "proxy"] },
                "allowed_hosts": {
                    "type": "array",
                    "items": string(),
                    "description": "Hosts reachable with HTTPS through the proxy; \
                                    `*.example.com` stands for the names under example.com, \
                                    and `*` for every host on the public internet",
                },
                "limits": {
                    "type": "object",
                    "properties": {
                        "enforced": {
                            "type": "boolean",
                            "description": "Whether the limits on memory, CPUs and tasks are in effect",
                        },
                        "memory_bytes": count(),
                        "cpus": { "type": "number" },
                        "tasks": count(),
                        "disk_bytes": count(),
                        "default_timeout_seconds": count(),
                        "max_timeout_seconds": count(),
                        "output_bytes_per_stream": count(),
                    },
                },
                "idle_timeout": string(),
                "max_lifetime": string(),
                "mounts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "name": string(),
                            "path": string(),
                            "writable": { "type": "boolean" },
                        },
                    },
                },
            }),
        ),
        tool(
            "shell",
            "Run a bash command in a shell. Files, the working directory, exported variables and \
             background processes persist between calls. Unexported variables, functions, aliases \
             and shell options such as `set -e` don't, and neither do the directory and variables \
             set by a command that timed out. Calls to the same shell run one at a time. A nonzero \
             exit code is a normal result. Long output is shortened in the middle. There is no \
             terminal, so interactive programs don't work. Redirect the output of background \
             processes to a file: `server > log 2>&1 &`.",
            ToolAnnotations::new().read_only(false).destructive(true),
            json!({
                "shell_id": { "type": "string", "description": "From `create_shell`" },
                "command": {
                    "type": "string",
                    "maxLength": MAX_COMMAND,
                    "description": "Run by bash. At most 64 KiB; use `stdin` for longer data",
                },
                "timeout_seconds": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "Seconds until the command is killed, along with everything \
                                    it started. `create_shell` returns the default and the \
                                    maximum",
                },
                "stdin": {
                    "type": "string",
                    "description": "The command's standard input, which is empty by default",
                },
            }),
            &["shell_id", "command"],
            json!({
                "exit_code": {
                    "type": ["integer", "null"],
                    "description": "Null if the command was killed",
                },
                "stdout": string(),
                "stderr": string(),
                "stdout_truncated": { "type": "integer", "description": "Bytes left out" },
                "stderr_truncated": { "type": "integer", "description": "Bytes left out" },
                "timed_out": { "type": "boolean" },
                "duration_ms": count(),
                "cwd": { "type": "string", "description": "Where the next command will start" },
            }),
        ),
        tool(
            "destroy_shell",
            "Delete a shell with its files and processes. Call this when you are finished with a \
             shell, because it uses up resources until then. Succeeds if the shell is already gone.",
            ToolAnnotations::new()
                .read_only(false)
                .destructive(true)
                .idempotent(true),
            json!({ "shell_id": string() }),
            &["shell_id"],
            json!({ "destroyed": { "type": "boolean" } }),
        ),
    ]
}

/// Describes a tool. All of its results are always present.
fn tool(
    name: &'static str,
    description: &'static str,
    annotations: ToolAnnotations,
    inputs: Value,
    required: &[&str],
    outputs: Value,
) -> Tool {
    let results: Vec<_> = outputs
        .as_object()
        .map(|outputs| outputs.keys().cloned().collect())
        .unwrap_or_default();
    let input_schema = object([
        ("type", "object".into()),
        ("properties", inputs),
        ("required", required.into()),
        ("additionalProperties", false.into()),
    ]);
    let output_schema = object([
        ("type", "object".into()),
        ("properties", outputs),
        ("required", results.into()),
    ]);
    Tool::new(name, Cow::Borrowed(description), input_schema)
        .with_raw_output_schema(Arc::new(output_schema))
        // Nothing in the sandbox can reach anything but its own files.
        .with_annotations(annotations.open_world(false))
}

fn object<const N: usize>(entries: [(&str, Value); N]) -> JsonObject {
    let entries = entries.into_iter();
    entries.map(|(key, value)| (key.into(), value)).collect()
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    fn keys(value: &Value) -> BTreeSet<String> {
        value.as_object().unwrap().keys().cloned().collect()
    }

    /// The schemas are written by hand, so check them against the types.
    #[test]
    fn output_schemas_match_the_results() {
        let limits = LimitsInfo {
            enforced: true,
            memory_bytes: 1,
            cpus: 1.0,
            tasks: 1,
            disk_bytes: 1,
            default_timeout_seconds: 1,
            max_timeout_seconds: 1,
            output_bytes_per_stream: 1,
        };
        let created = CreatedShell {
            shell_id: String::new(),
            workdir: "",
            packages: BTreeSet::new(),
            network: "",
            allowed_hosts: Vec::new(),
            limits,
            idle_timeout: String::new(),
            max_lifetime: String::new(),
            mounts: Vec::new(),
        };
        let output = CommandOutput {
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            stdout_truncated: 0,
            stderr_truncated: 0,
            timed_out: false,
            duration_ms: 0,
            cwd: String::new(),
        };
        let results = [
            serde_json::to_value(created).unwrap(),
            serde_json::to_value(output).unwrap(),
            json!({ "destroyed": true }),
        ];
        for (tool, result) in tools(&BTreeMap::new()).into_iter().zip(results) {
            let schema = tool.output_schema.unwrap();
            assert_eq!(keys(&schema["properties"]), keys(&result), "{}", tool.name);
            if let Some(limits) = result.get("limits") {
                let properties = &schema["properties"]["limits"]["properties"];
                assert_eq!(keys(properties), keys(limits));
            }
        }
    }

    #[test]
    fn instructions_describe_how_to_get_software() {
        let any = instructions(PackagePolicy::Any, NetworkMode::None);
        assert!(any.starts_with(INSTRUCTIONS));
        assert!(
            any.contains("`packages`")
                && any.contains("`elytra-install NAME...`")
                && any.contains("no network"),
            "{any}"
        );
        assert!(!any.contains("only some"), "{any}");

        let allowlist = instructions(PackagePolicy::Allowlist, NetworkMode::Proxy);
        assert!(allowlist.contains("only some packages"), "{allowlist}");
        assert!(allowlist.contains("`allowed_hosts`"), "{allowlist}");

        let none = instructions(PackagePolicy::None, NetworkMode::None);
        assert!(!none.contains("`packages`."), "{none}");
        assert!(!none.contains("elytra-install"), "{none}");
    }

    #[test]
    fn timeouts_are_reported_in_whole_seconds() {
        assert_eq!(whole_seconds(Duration::from_secs(120)), 120);
        assert_eq!(whole_seconds(Duration::from_millis(1500)), 2);
        assert_eq!(whole_seconds(Duration::from_millis(1)), 1);
        assert_eq!(whole_seconds(Duration::MAX), u64::MAX);
    }

    #[test]
    fn arguments_are_checked() {
        let parse_command = |value: Value| {
            parse::<RunCommand>(value.as_object().unwrap().clone())
                .map(drop)
                .map_err(|error| (error.code, error.message))
        };
        assert!(parse_command(json!({ "shell_id": "a", "command": "b" })).is_ok());
        let complete =
            json!({ "shell_id": "a", "command": "b", "timeout_seconds": 1, "stdin": "" });
        assert!(parse_command(complete).is_ok());
        for (arguments, expected) in [
            (json!({ "shell_id": "a" }), "missing field `command`"),
            (
                json!({ "shell_id": "a", "command": "b", "cwd": "/" }),
                "unknown field `cwd`",
            ),
            (
                json!({ "shell_id": "a", "command": "b", "timeout_seconds": -1 }),
                "invalid value",
            ),
        ] {
            let (code, message) = parse_command(arguments).unwrap_err();
            assert_eq!(code, "invalid_argument");
            assert!(message.contains(expected), "{message}");
        }
    }

    #[test]
    fn errors_have_stable_codes_and_no_details_about_the_host() {
        let io_error = || io::Error::other("/secret/path");
        for (error, expected) in [
            (ManagerError::ShellNotFound, "shell_not_found"),
            (ManagerError::Closed(CloseReason::Died), "sandbox_died"),
            (ManagerError::Closed(CloseReason::Idle), "shell_not_found"),
            (
                ManagerError::ClientLimit {
                    limit: 1,
                    next_expiry: Duration::from_secs(1),
                },
                "limit_reached",
            ),
            (RuntimeError::Io(io_error()).into(), "internal"),
            (
                RuntimeError::InvalidCommand("is too long").into(),
                "invalid_argument",
            ),
            (
                ManagerError::Environment(Arc::new(EnvironmentError::Io(io_error()))),
                "environment_failed",
            ),
        ] {
            let error = ToolError::from(error);
            assert_eq!(error.code, expected);
            assert!(!error.message.contains("secret"), "{}", error.message);
        }
    }
}
