//! The HTTP server, with a fake runtime. Every request here comes from an
//! attacker, unless it has a token.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used,
    reason = "a panic is how a test fails"
)]

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    os::fd::OwnedFd,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use elytra::{
    auth::{self, TokenFile},
    config::Config,
    environment::{Environment, EnvironmentError, PackageName},
    http::{Server, ServerLimits},
    manager::{Backend, Manager},
    runtime::{
        CommandResult, Ending, HostMount, RuntimeError, SandboxId, ShellCommand, StreamOutput,
    },
};
use reqwest::{StatusCode, header};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

/// Pretends to run commands. `sleep <seconds>` takes that long; everything else
/// prints itself.
#[derive(Default)]
struct Fake {
    sandboxes: Mutex<BTreeSet<SandboxId>>,
    /// Commands that are running.
    running: Mutex<BTreeSet<String>>,
    /// Commands that were cancelled.
    cancelled: Mutex<Vec<String>>,
    /// The host directories each sandbox was started with.
    mounts: Mutex<Vec<Vec<HostMount>>>,
}

impl Backend for Fake {
    async fn prepare(
        &self,
        packages: &[PackageName],
    ) -> Result<Arc<Environment>, Arc<EnvironmentError>> {
        if packages.iter().any(|name| name.as_str() == "slow") {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        if let Some(name) = packages.iter().find(|name| name.as_str() == "missing") {
            return Err(Arc::new(EnvironmentError::Unknown(vec![name.clone()])));
        }
        Ok(Arc::new(Environment {
            id: "environment".into(),
            path: "/environment".into(),
            closure: Vec::new(),
        }))
    }

    async fn start(
        &self,
        id: &SandboxId,
        _environment: &Environment,
        mounts: &[HostMount],
    ) -> Result<(), RuntimeError> {
        self.sandboxes.lock().unwrap().insert(id.clone());
        self.mounts.lock().unwrap().push(mounts.to_vec());
        Ok(())
    }

    async fn run(
        &self,
        _id: &SandboxId,
        _environment: &Environment,
        command: &ShellCommand,
        cancelled: impl Future<Output = ()> + Send,
        _channel: OwnedFd,
    ) -> Result<CommandResult, RuntimeError> {
        let text = command.command.clone();
        let seconds = text
            .strip_prefix("sleep ")
            .map_or(0, |n| n.parse().unwrap());
        self.running.lock().unwrap().insert(text.clone());
        let ending = tokio::select! {
            () = tokio::time::sleep(Duration::from_secs(seconds)) => Ending::Exited(0),
            () = tokio::time::sleep(command.timeout) => Ending::TimedOut,
            () = cancelled => {
                self.cancelled.lock().unwrap().push(text.clone());
                Ending::Cancelled
            }
        };
        self.running.lock().unwrap().remove(&text);
        Ok(CommandResult {
            ending,
            stdout: StreamOutput {
                text: format!("{text}\n"),
                omitted: 0,
            },
            stderr: StreamOutput::default(),
            duration: Duration::from_secs(seconds),
            cwd: "/workspace".into(),
        })
    }

    async fn add(&self, _id: &SandboxId, _environment: &Environment) -> Result<(), RuntimeError> {
        Ok(())
    }

    async fn destroy(&self, id: &SandboxId) -> Result<(), RuntimeError> {
        self.sandboxes.lock().unwrap().remove(id);
        Ok(())
    }
}

/// A server on a port of its own.
struct Setup {
    address: SocketAddr,
    manager: Manager<Fake>,
    tokens: PathBuf,
    _directory: TempDir,
    stop: Option<oneshot::Sender<()>>,
}

impl Setup {
    async fn new(config: &str) -> Self {
        Self::with_limits(config, ServerLimits::default()).await
    }

    async fn with_limits(config: &str, limits: ServerLimits) -> Self {
        capture_logs();
        let directory = tempfile::tempdir().unwrap();
        let tokens = directory.path().join("tokens.toml");
        let config: Config = toml::from_str(config).unwrap();
        let manager = Manager::new(Fake::default(), config.sandbox.clone(), &config.limits);
        let authenticator = TokenFile::open(tokens.clone(), {
            let manager = manager.clone();
            move |clients| manager.set_clients(clients)
        })
        .unwrap();
        let server = Server::new(manager.clone(), Arc::new(authenticator), &config, limits);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, stopped) = oneshot::channel();
        let shut_down = {
            let manager = manager.clone();
            async move { manager.shut_down().await }
        };
        tokio::spawn(server.serve(listener, async { _ = stopped.await }, shut_down));
        Self {
            address,
            manager,
            tokens,
            _directory: directory,
            stop: Some(stop),
        }
    }

    fn token(&self, client: &str) -> String {
        let token = auth::create(&self.tokens, &client.parse().unwrap()).unwrap();
        TOKENS.lock().unwrap().push(token.clone());
        token
    }

    fn revoke(&self, client: &str) {
        auth::revoke(&self.tokens, &client.parse().unwrap()).unwrap();
    }

    fn url(&self) -> String {
        format!("http://{}/mcp", self.address)
    }

    fn client(&self, token: &str) -> Client {
        Client {
            http: reqwest::Client::new(),
            url: self.url(),
            token: token.into(),
            version: "2026-07-28",
        }
    }

    fn fake(&self) -> &Fake {
        self.manager.backend()
    }
}

impl Drop for Setup {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
    }
}

/// Speaks MCP without a library, to see exactly what goes over the wire.
struct Client {
    http: reqwest::Client,
    url: String,
    token: String,
    version: &'static str,
}

impl Client {
    fn request(&self, method: &str, params: Value) -> reqwest::RequestBuilder {
        let mut params = params;
        if self.version >= "2026-07-28" {
            let meta = json!({
                "io.modelcontextprotocol/protocolVersion": self.version,
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {},
            });
            let mut meta = meta.as_object().unwrap().clone();
            if let Some(Value::Object(own)) = params.get("_meta") {
                meta.extend(own.clone());
            }
            params["_meta"] = Value::Object(meta);
        }
        let mut request = self
            .http
            .post(&self.url)
            .header(header::ACCEPT, "application/json, text/event-stream")
            .header("MCP-Protocol-Version", self.version)
            .header("Mcp-Method", method)
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params }));
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        if method == "tools/call" {
            request = request.header("Mcp-Name", params["name"].as_str().unwrap());
        }
        request
    }

    /// Sends a request and returns its result, after any notifications.
    async fn send(&self, method: &str, params: Value) -> Value {
        let response = self.request(method, params).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let messages = messages(&response.text().await.unwrap());
        let last = messages.last().unwrap().clone();
        assert!(last.get("error").is_none(), "{last}");
        last["result"].clone()
    }

    async fn call(&self, tool: &str, arguments: Value) -> Value {
        let result = self
            .send(
                "tools/call",
                json!({ "name": tool, "arguments": arguments }),
            )
            .await;
        if result["isError"] == true {
            return json!({ "error": result["content"][0]["text"] });
        }
        assert_eq!(
            serde_json::from_str::<Value>(result["content"][0]["text"].as_str().unwrap()).unwrap(),
            result["structuredContent"],
        );
        result["structuredContent"].clone()
    }

    async fn create(&self) -> String {
        let created = self.call("create_shell", json!({})).await;
        created["shell_id"].as_str().unwrap().into()
    }

    async fn run(&self, shell: &str, command: &str) -> Value {
        self.call("shell", json!({ "shell_id": shell, "command": command }))
            .await
    }
}

/// Reads a body that is either JSON or server-sent events.
fn messages(body: &str) -> Vec<Value> {
    if let Ok(message) = serde_json::from_str(body) {
        return vec![message];
    }
    body.lines()
        .filter_map(|line| line.strip_prefix("data:"))
        .filter(|data| !data.trim().is_empty())
        .map(|data| serde_json::from_str(data).unwrap())
        .collect()
}

#[track_caller]
fn assert_error(result: &Value, code: &str) {
    let text = result["error"].as_str().unwrap_or_default();
    assert!(text.starts_with(&format!("{code}: ")), "{result}");
}

/// Sends raw bytes and returns what came back, up to the end of the headers.
async fn raw(address: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    let mut buffer = [0; 4096];
    while !response.windows(4).any(|window| window == b"\r\n\r\n") {
        let read = stream.read(&mut buffer).await.unwrap();
        if read == 0 {
            break;
        }
        response.extend_from_slice(&buffer[..read]);
    }
    String::from_utf8_lossy(&response).into_owned()
}

#[tokio::test]
async fn requests_need_a_valid_token() {
    let setup = Setup::new("").await;
    let token = setup.token("laptop");
    let other = setup.token("desktop");
    let list = |client: Client| async move {
        let response = client
            .request("tools/list", json!({}))
            .send()
            .await
            .unwrap();
        let status = response.status();
        let challenge = response.headers().get(header::WWW_AUTHENTICATE).cloned();
        (status, challenge)
    };

    let (status, _) = list(setup.client(&token)).await;
    assert_eq!(status, StatusCode::OK);
    for wrong in [
        String::new(),
        "elytra_".into(),
        token[..token.len() - 1].into(),
        format!("{token}0"),
        token.to_uppercase(),
        format!("{token},{other}"),
    ] {
        let (status, challenge) = list(setup.client(&wrong)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{wrong}");
        assert_eq!(challenge.unwrap(), "Bearer");
    }

    // Tokens are accepted only in the header, and only once.
    let client = setup.client("");
    let query = client
        .http
        .post(format!("{}?access_token={token}", setup.url()));
    assert_eq!(
        query.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let twice = client
        .request("tools/list", json!({}))
        .bearer_auth(&token)
        .bearer_auth(&token);
    assert_eq!(
        twice.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    let basic = client
        .request("tools/list", json!({}))
        .basic_auth(&token, Some(""));
    assert_eq!(
        basic.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // Every path needs a token, and only one has anything.
    for path in ["/", "/.well-known/oauth-protected-resource", "/mcp/x"] {
        let url = format!("http://{}{path}", setup.address);
        let anonymous = client.http.get(&url).send().await.unwrap();
        assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED, "{path}");
        let known = client
            .http
            .get(&url)
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(known.status(), StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn unauthenticated_bodies_are_not_read() {
    let setup = Setup::new("").await;
    // The body never comes, so only the headers can have been looked at.
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\n\
         Content-Length: 1000000\r\n\r\n",
        setup.address
    );
    let response = raw(setup.address, &request).await;
    assert!(response.starts_with("HTTP/1.1 401"), "{response}");
    assert!(
        response.to_lowercase().contains("connection: close"),
        "{response}"
    );
}

#[tokio::test]
async fn foreign_hosts_and_origins_are_refused() {
    let setup = Setup::new(
        "[http]\nallowed_hosts = [\"mcp.example\"]\nallowed_origins = [\"https://app.example\"]",
    )
    .await;
    let token = setup.token("laptop");
    let client = setup.client(&token);
    let send = |host: Option<&str>, origin: Option<&str>| {
        let mut request = client.request("tools/list", json!({}));
        if let Some(host) = host {
            request = request.header(header::HOST, host);
        }
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        async move { request.send().await.unwrap().status() }
    };

    for host in [
        "localhost",
        "localhost:1",
        "127.0.0.1:7357",
        "[::1]:7357",
        "mcp.example",
    ] {
        assert_eq!(send(Some(host), None).await, StatusCode::OK, "{host}");
    }
    for host in [
        "attacker.example",
        "localhost.attacker.example",
        "127.0.0.2",
        "mcp.example.",
    ] {
        assert_eq!(
            send(Some(host), None).await,
            StatusCode::FORBIDDEN,
            "{host}"
        );
    }
    assert_eq!(
        send(None, Some("https://app.example")).await,
        StatusCode::OK
    );
    for origin in [
        "https://attacker.example",
        "https://app.example:8443",
        "http://app.example",
        "null",
        "http://localhost",
    ] {
        assert_eq!(
            send(None, Some(origin)).await,
            StatusCode::FORBIDDEN,
            "{origin}"
        );
    }

    // Without a token, the answer doesn't depend on these.
    let anonymous = setup.client("");
    let request = anonymous
        .request("tools/list", json!({}))
        .header(header::ORIGIN, "https://attacker.example");
    assert_eq!(
        request.send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // No CORS headers, whatever the origin.
    let preflight = client
        .http
        .request(reqwest::Method::OPTIONS, setup.url())
        .header(header::ORIGIN, "https://app.example")
        .header("Access-Control-Request-Method", "POST")
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert!(
        !preflight
            .headers()
            .keys()
            .any(|name| name.as_str().starts_with("access-control")),
        "{preflight:?}"
    );
}

#[tokio::test]
async fn an_empty_origin_list_refuses_every_origin() {
    let setup = Setup::new("").await;
    let client = setup.client(&setup.token("laptop"));
    for origin in ["http://localhost", "http://127.0.0.1:7357", "null"] {
        let request = client
            .request("tools/list", json!({}))
            .header(header::ORIGIN, origin);
        assert_eq!(
            request.send().await.unwrap().status(),
            StatusCode::FORBIDDEN
        );
    }
}

#[tokio::test]
async fn large_bodies_are_refused() {
    let setup = Setup::new("[http]\nmax_body = \"16KiB\"").await;
    let client = setup.client(&setup.token("laptop"));
    let send = |size: usize| {
        let arguments = json!({ "shell_id": "x", "command": "a".repeat(size) });
        let request = client.request(
            "tools/call",
            json!({ "name": "shell", "arguments": arguments }),
        );
        async move { request.send().await.unwrap().status() }
    };
    assert_eq!(send(1000).await, StatusCode::OK);
    assert_eq!(send(20_000).await, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn slow_clients_are_cut_off() {
    let limits = ServerLimits {
        header_timeout: Duration::from_millis(500),
        body_timeout: Duration::from_millis(500),
        ..ServerLimits::default()
    };
    let setup = Setup::with_limits("", limits).await;
    let token = setup.token("laptop");

    // A connection without a request, and one whose headers never end.
    for request in [
        String::new(),
        format!("POST /mcp HTTP/1.1\r\nHost: {}\r\n", setup.address),
    ] {
        let started = Instant::now();
        let mut stream = TcpStream::connect(setup.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut rest = Vec::new();
        let _ = stream.read_to_end(&mut rest).await;
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(3), "{elapsed:?}");
    }

    // A body that never ends.
    let request = format!(
        "POST /mcp HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\n\
         Accept: application/json, text/event-stream\r\nContent-Type: application/json\r\n\
         MCP-Protocol-Version: 2025-11-25\r\nContent-Length: 100\r\n\r\n{{",
        setup.address
    );
    let started = Instant::now();
    let response = raw(setup.address, &request).await;
    assert!(started.elapsed() < Duration::from_secs(3));
    assert!(response.starts_with("HTTP/1.1 4"), "{response}");
}

#[tokio::test]
async fn tools_work_with_both_protocol_revisions() {
    let setup = Setup::new("[limits]\nenforcement = \"none\"").await;
    let token = setup.token("laptop");
    for version in ["2025-11-25", "2026-07-28"] {
        let mut client = setup.client(&token);
        client.version = version;

        let tools = client.send("tools/list", json!({})).await;
        let names: Vec<_> = tools["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            ["create_shell", "shell", "destroy_shell"],
            "{version}"
        );

        let created = client
            .call("create_shell", json!({ "packages": ["jq"] }))
            .await;
        let shell = created["shell_id"].as_str().unwrap();
        assert_eq!(created["workdir"], "/workspace");
        assert_eq!(created["network"], "none");
        assert_eq!(created["limits"]["enforced"], false);
        assert_eq!(created["idle_timeout"], "4h");
        let packages = created["packages"].as_array().unwrap();
        assert!(packages.contains(&json!("jq")) && packages.contains(&json!("bash")));

        let result = client.run(shell, "echo hello").await;
        assert_eq!(result["exit_code"], 0, "{version}");
        assert_eq!(result["stdout"], "echo hello\n");
        assert_eq!(result["timed_out"], false);
        assert_eq!(result["cwd"], "/workspace");

        let destroyed = client
            .call("destroy_shell", json!({ "shell_id": shell }))
            .await;
        assert_eq!(destroyed, json!({ "destroyed": true }));
        assert_error(&client.run(shell, "true").await, "shell_not_found");
    }
}

#[tokio::test]
async fn mistakes_get_tool_errors() {
    let setup = Setup::new("[sandbox]\nmax_sandboxes_per_client = 1").await;
    let client = setup.client(&setup.token("laptop"));
    let shell = client.create().await;
    for (tool, arguments, code) in [
        ("shell", json!({ "shell_id": shell }), "invalid_argument"),
        (
            "shell",
            json!({ "shell_id": shell, "command": "a", "timeout_seconds": 0 }),
            "invalid_argument",
        ),
        (
            "shell",
            json!({ "shell_id": shell, "command": "a", "cwd": "/" }),
            "invalid_argument",
        ),
        (
            "shell",
            json!({ "shell_id": "0".repeat(32), "command": "a" }),
            "shell_not_found",
        ),
        (
            "create_shell",
            json!({ "packages": ["a b"] }),
            "invalid_argument",
        ),
        (
            "create_shell",
            json!({ "packages": ["missing"] }),
            "limit_reached",
        ),
    ] {
        assert_error(&client.call(tool, arguments).await, code);
    }
    // Some clients add arguments of their own to every call.
    let result = client
        .call(
            "shell",
            json!({ "shell_id": shell, "command": "true", "conversation_id": "a" }),
        )
        .await;
    assert_eq!(result["exit_code"], 0, "{result}");
    client
        .call("destroy_shell", json!({ "shell_id": shell }))
        .await;
    let missing = client
        .call("create_shell", json!({ "packages": ["missing"] }))
        .await;
    assert_error(&missing, "unknown_package");

    // An unknown tool is a protocol error.
    let response = client
        .request("tools/call", json!({ "name": "rm", "arguments": {} }))
        .send()
        .await
        .unwrap();
    let message = messages(&response.text().await.unwrap()).pop().unwrap();
    assert!(message["error"]["code"].is_i64(), "{message}");
}

#[tokio::test]
async fn mounts_are_chosen_by_name() {
    let setup = Setup::new(
        "[mounts.docs]\nsource = \"/srv/docs\"\ntarget = \"/docs\"\n\
         [mounts.out]\nsource = \"/srv/out\"\ntarget = \"/workspace/out\"\nwritable = true",
    )
    .await;
    let client = setup.client(&setup.token("laptop"));

    // Clients see the names, targets and access, but never the host's paths.
    let tools = client.send("tools/list", json!({})).await;
    let create = &tools["tools"][0];
    assert_eq!(create["name"], "create_shell");
    let input = &create["inputSchema"]["properties"]["mounts"];
    assert_eq!(input["items"]["enum"], json!(["docs", "out"]));
    let description = input["description"].as_str().unwrap();
    assert!(
        description.contains("`out` at /workspace/out (writable)"),
        "{description}"
    );
    assert!(!tools.to_string().contains("/srv"), "{tools}");

    let created = client
        .call("create_shell", json!({ "mounts": ["out", "docs"] }))
        .await;
    assert_eq!(
        created["mounts"],
        json!([
            { "name": "docs", "path": "/docs", "writable": false },
            { "name": "out", "path": "/workspace/out", "writable": true },
        ])
    );
    assert!(!created.to_string().contains("/srv"), "{created}");
    let started = setup.fake().mounts.lock().unwrap().clone();
    let targets: Vec<_> = started[0]
        .iter()
        .map(|mount| mount.target.clone())
        .collect();
    assert_eq!(
        targets,
        [PathBuf::from("/docs"), PathBuf::from("/workspace/out")]
    );

    // None unless asked for, and only by name.
    client.create().await;
    assert_eq!(setup.fake().mounts.lock().unwrap()[1], []);
    for mounts in [json!(["/srv/docs"]), json!(["nonesuch"])] {
        let result = client
            .call("create_shell", json!({ "mounts": mounts }))
            .await;
        assert_error(&result, "unknown_mount");
        assert!(!result.to_string().contains("/srv/out"), "{result}");
    }
    assert_eq!(setup.fake().mounts.lock().unwrap().len(), 2);

    // Without mounts, clients aren't told about them.
    let setup = Setup::new("").await;
    let client = setup.client(&setup.token("laptop"));
    let tools = client.send("tools/list", json!({})).await;
    assert!(
        tools["tools"][0]["inputSchema"]["properties"]
            .get("mounts")
            .is_none()
    );
    let result = client
        .call("create_shell", json!({ "mounts": ["docs"] }))
        .await;
    assert_error(&result, "unknown_mount");
}

#[tokio::test]
async fn shells_belong_to_their_client() {
    let setup = Setup::new("").await;
    let laptop = setup.client(&setup.token("laptop"));
    let desktop = setup.client(&setup.token("desktop"));
    let shell = laptop.create().await;

    let theirs = desktop.run(&shell, "true").await;
    let unknown = desktop.run(&"0".repeat(32), "true").await;
    assert_error(&theirs, "shell_not_found");
    assert_eq!(theirs, unknown);
    desktop
        .call("destroy_shell", json!({ "shell_id": shell }))
        .await;
    assert_eq!(laptop.run(&shell, "echo still").await["exit_code"], 0);
}

#[tokio::test]
async fn shells_outlive_connections() {
    let setup = Setup::new("").await;
    let token = setup.token("laptop");
    let shell = setup.client(&token).create().await;
    // A new connection pool is a new connection.
    let result = setup.client(&token).run(&shell, "echo again").await;
    assert_eq!(result["exit_code"], 0);
}

#[tokio::test]
async fn revoking_a_token_ends_access_and_shells() {
    let setup = Setup::new("").await;
    let token = setup.token("laptop");
    let other = setup.client(&setup.token("desktop"));
    let client = setup.client(&token);
    let shell = client.create().await;
    let kept = other.create().await;
    let running = {
        let request = client.request(
            "tools/call",
            json!({ "name": "shell", "arguments": { "shell_id": shell, "command": "sleep 60" } }),
        );
        tokio::spawn(async move { request.send().await.unwrap().text().await.unwrap() })
    };
    while setup.fake().running.lock().unwrap().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    setup.revoke("laptop");
    let response = client
        .request("tools/list", json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let result = messages(&running.await.unwrap()).pop().unwrap();
    assert!(
        result["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("revoked"),
        "{result}"
    );
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(setup.fake().sandboxes.lock().unwrap().len(), 1);

    // The name can get a new token, but not the old shells.
    let renewed = setup.client(&setup.token("laptop"));
    assert_error(&renewed.run(&shell, "true").await, "shell_not_found");
    assert_eq!(other.run(&kept, "true").await["exit_code"], 0);
}

#[tokio::test]
async fn closing_the_stream_cancels_the_command() {
    let setup = Setup::new("").await;
    let token = setup.token("laptop");
    for (version, command) in [("2025-11-25", "sleep 61"), ("2026-07-28", "sleep 62")] {
        let mut client = setup.client(&token);
        client.version = version;
        let shell = client.create().await;
        let request = client.request(
            "tools/call",
            json!({ "name": "shell", "arguments": { "shell_id": shell, "command": command } }),
        );
        let call = tokio::spawn(async move {
            let response = request.send().await.unwrap();
            let _ = response.bytes().await;
        });
        while setup.fake().running.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        call.abort();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !setup
            .fake()
            .cancelled
            .lock()
            .unwrap()
            .contains(&command.to_owned())
        {
            assert!(
                Instant::now() < deadline,
                "{version}: the command wasn't cancelled"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        // The shell is still there.
        assert_eq!(client.run(&shell, "echo next").await["exit_code"], 0);
    }
}

#[tokio::test]
async fn long_requests_keep_the_connection_busy() {
    let limits = ServerLimits {
        body_timeout: Duration::from_millis(100),
        keep_alive: Duration::from_millis(300),
        ..ServerLimits::default()
    };
    let setup = Setup::with_limits("", limits).await;
    let client = setup.client(&setup.token("laptop"));
    let shell = client.create().await;
    let response = client
        .request(
            "tools/call",
            json!({ "name": "shell", "arguments": { "shell_id": shell, "command": "sleep 2" } }),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/event-stream"
    );
    let body = response.text().await.unwrap();
    assert!(body.matches(": keep-alive").count() >= 3, "{body}");
    let result = messages(&body).pop().unwrap();
    assert_eq!(
        result["result"]["structuredContent"]["exit_code"], 0,
        "{body}"
    );
}

#[tokio::test]
async fn progress_is_reported_when_asked_for() {
    let setup = Setup::new("").await;
    let client = setup.client(&setup.token("laptop"));
    let mut params = json!({ "name": "create_shell", "arguments": { "packages": ["slow"] } });
    let request = client.request("tools/call", params.clone());
    let body = request.send().await.unwrap().text().await.unwrap();
    assert_eq!(messages(&body).len(), 1, "{body}");

    params["_meta"] = json!({ "progressToken": "p" });
    let request = client.request("tools/call", params);
    let body = request.send().await.unwrap().text().await.unwrap();
    let messages = messages(&body);
    assert_eq!(messages[0]["method"], "notifications/progress", "{body}");
    assert_eq!(messages[0]["params"]["progressToken"], "p");
    assert!(messages.last().unwrap()["result"]["structuredContent"]["shell_id"].is_string());
}

#[tokio::test]
async fn tokens_are_never_logged() {
    let setup = Setup::new("").await;
    let token = setup.token("laptop");
    let client = setup.client(&token);
    let shell = client.create().await;
    client.run(&shell, "echo hi").await;
    let wrong = format!("{token}x");
    let _ = setup
        .client(&wrong)
        .request("tools/list", json!({}))
        .send()
        .await;

    let log = String::from_utf8(LOG.lock().unwrap().clone()).unwrap();
    assert!(log.contains("created a shell"), "{log}");
    assert!(log.contains("TRACE"), "{log}");
    for token in TOKENS.lock().unwrap().iter() {
        let secret = &token["elytra_".len()..];
        assert!(!log.contains(secret), "{log}");
    }
}

/// Everything that every test logs, at every level.
static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

/// Every token that a test created.
static TOKENS: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct LogWriter;

impl std::io::Write for LogWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Has to come before anything logs, because `tracing` remembers who listens.
fn capture_logs() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(|| LogWriter)
            .init();
    });
}

#[tokio::test]
async fn too_many_connections_wait() {
    let limits = ServerLimits {
        connections: 2,
        header_timeout: Duration::from_millis(500),
        ..ServerLimits::default()
    };
    let setup = Setup::with_limits("", limits).await;
    let client = setup.client(&setup.token("laptop"));
    let _idle = idle_connections(setup.address).await;
    // These connections hold both slots until their header timeout ends.
    let started = Instant::now();
    let tools = client.send("tools/list", json!({})).await;
    assert!(tools["tools"].is_array());
    assert!(started.elapsed() >= Duration::from_millis(300));
}

async fn idle_connections(address: SocketAddr) -> Vec<TcpStream> {
    let mut streams = Vec::new();
    for _ in 0..2 {
        streams.push(TcpStream::connect(address).await.unwrap());
    }
    // Let the server accept them.
    tokio::time::sleep(Duration::from_millis(50)).await;
    streams
}
