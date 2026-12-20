//! Uses the real program through MCP, as clients do. Needs a Nix store, a
//! binary cache and unprivileged user namespaces.

#![allow(
    clippy::arithmetic_side_effects,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::string_slice,
    clippy::unwrap_used,
    reason = "a panic is how a test fails"
)]

mod common;

use std::{
    env, fs,
    net::{TcpListener, TcpStream},
    path::PathBuf,
    time::{Duration, Instant},
};

use rmcp::{
    ClientLifecycleMode, ClientServiceExt, RoleClient,
    model::{
        CallToolRequestParams, ClientCapabilities, ClientConfig, Implementation, ProtocolVersion,
    },
    service::RunningService,
    transport::{
        StreamableHttpClientTransport, streamable_http_client::StreamableHttpClientTransportConfig,
    },
};
use serde_json::{Value, json};

use common::daemon::Setup;

type Client = RunningService<RoleClient, ClientConfig>;

/// Connects the way an rmcp client does, with one of the two protocol revisions.
async fn connect(url: &str, token: &str, version: &ProtocolVersion) -> Client {
    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header(token),
    );
    let lifecycle = if *version >= ProtocolVersion::V_2026_07_28 {
        ClientLifecycleMode::Discover {
            preferred_versions: vec![version.clone()],
        }
    } else {
        ClientLifecycleMode::Initialize
    };
    let config = ClientConfig::new(
        ClientCapabilities::default(),
        Implementation::new("elytra-test", "1"),
    )
    .with_protocol_version(version.clone());
    config
        .serve_with_lifecycle(transport, lifecycle)
        .await
        .unwrap()
}

async fn call(client: &Client, tool: &'static str, arguments: Value) -> Value {
    let params =
        CallToolRequestParams::new(tool).with_arguments(arguments.as_object().unwrap().clone());
    let result = client.call_tool(params).await.unwrap();
    assert_ne!(result.is_error, Some(true), "{result:?}");
    result.structured_content.unwrap()
}

async fn run(client: &Client, shell: &str, command: &str) -> Value {
    call(
        client,
        "shell",
        json!({ "shell_id": shell, "command": command }),
    )
    .await
}

#[tokio::test]
async fn a_client_can_come_back_to_its_shell() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let token = setup.token("laptop");
    let daemon = setup.spawn_with_env(&[("RUST_LOG", "trace")]);

    for version in [ProtocolVersion::V_2025_11_25, ProtocolVersion::V_2026_07_28] {
        let client = connect(&daemon.url, &token, &version).await;
        let negotiated = client.peer_info().unwrap().protocol_version.clone();
        assert_eq!(negotiated, version);
        let created = call(&client, "create_shell", json!({ "packages": ["jq"] })).await;
        let shell = created["shell_id"].as_str().unwrap().to_owned();
        let setup_state = "mkdir dir && cd dir && echo kept > file && export KEPT=1 && \
                           (sleep 1000 > /dev/null 2>&1 &)";
        assert_eq!(run(&client, &shell, setup_state).await["exit_code"], 0);
        client.cancel().await.unwrap();

        // Another connection, as after a restart of the client.
        let client = connect(&daemon.url, &token, &version).await;
        let result = run(
            &client,
            &shell,
            "cat file; echo $KEPT; pgrep -cfx 'sleep 1000'; jq -n 1",
        )
        .await;
        assert_eq!(result["stdout"], "kept\n1\n1\n1\n", "{result}");
        assert_eq!(result["cwd"], "/workspace/dir");

        call(&client, "destroy_shell", json!({ "shell_id": shell })).await;
        let params = CallToolRequestParams::new("shell").with_arguments(
            json!({ "shell_id": shell, "command": "true" })
                .as_object()
                .unwrap()
                .clone(),
        );
        let gone = client.call_tool(params).await.unwrap();
        assert_eq!(gone.is_error, Some(true));
        client.cancel().await.unwrap();
    }
    setup.assert_no_sandboxes();

    let log = daemon.log.lock().unwrap().clone();
    assert!(log.contains("TRACE"), "{log}");
    assert!(!log.contains(&token["elytra_".len()..]), "{log}");
}

/// Finds `systemd-socket-activate`, which isn't there in the Nix build sandbox.
fn socket_activate() -> Option<PathBuf> {
    let path = env::var_os("PATH")?;
    env::split_paths(&path)
        .map(|directory| directory.join("systemd-socket-activate"))
        .find(|program| program.is_file())
}

/// The processes of this user that hold a socket, by its `socket:[inode]` name.
fn holders(socket: &str) -> Vec<u32> {
    let mut holders = Vec::new();
    for process in fs::read_dir("/proc").unwrap().map_while(Result::ok) {
        let Ok(pid) = process.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        // Processes can end, and others' can't be read.
        let Ok(descriptors) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        let holds = descriptors
            .map_while(Result::ok)
            .any(|fd| fs::read_link(fd.path()).is_ok_and(|target| target.as_os_str() == socket));
        if holds {
            holders.push(pid);
        }
    }
    holders
}

#[tokio::test]
async fn uses_the_socket_from_systemd_and_keeps_it_from_sandboxes() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let Some(activate) = socket_activate() else {
        eprintln!("systemd-socket-activate isn't on PATH");
        return;
    };
    let token = setup.token("laptop");
    // The configuration says port 0: it must use the socket it is given instead.
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let address = format!("127.0.0.1:{port}");
    // It starts the program only when someone connects.
    let first = std::thread::spawn({
        let address = address.clone();
        move || loop {
            if let Ok(connection) = TcpStream::connect(&address) {
                return connection;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    });
    let daemon = setup.spawn_through(&activate, &["--listen", &address]);
    drop(first.join().unwrap());
    assert_eq!(daemon.url, format!("http://{address}/mcp"));

    let socket = fs::read_link(format!("/proc/{}/fd/3", daemon.child.id())).unwrap();
    let socket = socket.to_string_lossy().into_owned();
    assert!(socket.starts_with("socket:["), "{socket}");
    // Sandboxes and Nix must never get it, even if they kept what they inherit.
    let info = fs::read_to_string(format!("/proc/{}/fdinfo/3", daemon.child.id())).unwrap();
    let flags = info
        .lines()
        .find_map(|line| line.strip_prefix("flags:"))
        .unwrap();
    let flags = u32::from_str_radix(flags.trim(), 8).unwrap();
    assert_ne!(flags & 0o2_000_000, 0, "not close-on-exec: {info}");

    let client = connect(&daemon.url, &token, &ProtocolVersion::V_2026_07_28).await;
    let created = call(&client, "create_shell", json!({})).await;
    let shell = created["shell_id"].as_str().unwrap().to_owned();
    let started = run(
        &client,
        &shell,
        "(sleep 1000 > /dev/null 2>&1 &); echo started",
    )
    .await;
    assert_eq!(started["stdout"], "started\n");
    assert_eq!(holders(&socket), [daemon.child.id()]);

    call(&client, "destroy_shell", json!({ "shell_id": shell })).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn sandboxes_reach_neither_the_daemon_nor_its_environment() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let token = setup.token("laptop");
    let secret = "elytra-test-secret-value";
    let daemon = setup.spawn_with_env(&[("ELYTRA_TEST_SECRET", secret)]);
    let port = daemon
        .url
        .split(':')
        .nth(2)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let client = connect(&daemon.url, &token, &ProtocolVersion::V_2026_07_28).await;
    let created = call(&client, "create_shell", json!({})).await;
    let shell = created["shell_id"].as_str().unwrap().to_owned();

    // The daemon's own port, on every loopback name.
    for host in ["127.0.0.1", "localhost", "::1"] {
        let result = run(
            &client,
            &shell,
            &format!("timeout 5 bash -c 'echo > /dev/tcp/{host}/{port}' 2>&1"),
        )
        .await;
        assert_ne!(result["exit_code"], 0, "{host}: {result}");
    }

    // Neither the shell nor any process in the sandbox has the daemon's
    // variables, and no file the sandbox can read mentions them.
    let result = run(
        &client,
        &shell,
        "env; cat /proc/*/environ | tr '\\0' '\\n'; \
         grep -rs ELYTRA_TEST_SECRET /etc /run /tmp /root /workspace; true",
    )
    .await;
    let output = result["stdout"].as_str().unwrap();
    assert!(output.contains("PATH="), "{result}");
    assert!(!output.contains("ELYTRA_TEST_SECRET"), "{output}");
    assert!(!output.contains(secret), "{output}");

    call(&client, "destroy_shell", json!({ "shell_id": shell })).await;
    client.cancel().await.unwrap();
}

#[tokio::test]
async fn the_proxy_reaches_only_allowed_hosts() {
    let Some(setup) = Setup::new(
        "[network]\nmode = \"proxy\"\nallow_hosts = [\"localhost\", \"example.com\", \"*.example.org\"]",
    ) else {
        return;
    };
    let token = setup.token("laptop");
    let daemon = setup.spawn();
    let port = daemon
        .url
        .split(':')
        .nth(2)
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let client = connect(&daemon.url, &token, &ProtocolVersion::V_2026_07_28).await;
    let created = call(&client, "create_shell", json!({ "packages": ["curl"] })).await;
    assert_eq!(created["network"], "proxy");
    assert_eq!(
        created["allowed_hosts"],
        json!(["localhost", "example.com", "*.example.org"])
    );
    let shell = created["shell_id"].as_str().unwrap().to_owned();

    let result = run(&client, &shell, "echo $HTTPS_PROXY; ls /sys/class/net 2> /dev/null || tail -n +3 /proc/net/dev | cut -d: -f1").await;
    let stdout = result["stdout"].as_str().unwrap();
    assert!(stdout.starts_with("http://127.0.0.1:3128\n"), "{result}");
    assert_eq!(
        stdout.lines().skip(1).map(str::trim).collect::<Vec<_>>(),
        ["lo"],
        "{result}"
    );

    // What the proxy refuses, and why.
    for (url, refusal) in [
        // Allowed, but a loopback address.
        ("https://localhost/".to_owned(), "403"),
        ("https://other.example.net/".to_owned(), "403"),
        // Wildcards don't cover the name itself.
        ("https://example.org/".to_owned(), "403"),
        ("https://example.com:8443/".to_owned(), "403"),
        (format!("https://127.0.0.1:{port}/"), "403"),
        ("https://[::1]/".to_owned(), "403"),
    ] {
        let result = run(
            &client,
            &shell,
            &format!("curl -sS --noproxy '' --max-time 20 -o /dev/null {url}"),
        )
        .await;
        assert_ne!(result["exit_code"], 0, "{url}: {result}");
        let stderr = result["stderr"].as_str().unwrap();
        assert!(
            stderr.contains(&format!("response {refusal}")),
            "{url}: {result}"
        );
    }
    let plain = "curl -sS --max-time 20 -o /dev/null -w '%{http_code}' http://example.com/";
    assert_eq!(run(&client, &shell, plain).await["stdout"], "405");

    // Nothing gets past the proxy, including to the daemon.
    for script in [
        format!("echo > /dev/tcp/127.0.0.1/{port}"),
        "curl -sS --noproxy '*' --max-time 10 https://example.com/".to_owned(),
    ] {
        let result = run(&client, &shell, &format!("timeout 15 bash -c {script:?}")).await;
        assert_ne!(result["exit_code"], 0, "{script}: {result}");
    }

    if std::env::var_os("ELYTRA_TEST_INTERNET").is_some() {
        let result = run(
            &client,
            &shell,
            "curl -sS --max-time 30 https://example.com/",
        )
        .await;
        assert!(
            result["stdout"]
                .as_str()
                .unwrap()
                .contains("Example Domain"),
            "{result}"
        );
    } else {
        eprintln!("set ELYTRA_TEST_INTERNET to also reach an allowed host on the internet");
    }

    call(&client, "destroy_shell", json!({ "shell_id": shell })).await;
    client.cancel().await.unwrap();
    setup.assert_no_sandboxes();
    let log = daemon.log.lock().unwrap().clone();
    assert!(log.contains("refused a proxy request"), "{log}");
}

#[tokio::test]
async fn disconnecting_cancels_the_command() {
    let Some(setup) = Setup::new("") else {
        return;
    };
    let token = setup.token("laptop");
    let daemon = setup.spawn();
    let client = connect(&daemon.url, &token, &ProtocolVersion::V_2026_07_28).await;
    let created = call(&client, "create_shell", json!({})).await;
    let shell = created["shell_id"].as_str().unwrap().to_owned();

    let http = reqwest::Client::new();
    for version in ["2025-11-25", "2026-07-28"] {
        let mut params = json!({
            "name": "shell",
            "arguments": {
                "shell_id": shell,
                "command": "trap 'echo interrupted > /tmp/ended' TERM; \
                            while :; do date +%s%N > /tmp/tick; sleep 0.05; done",
            },
        });
        if version >= "2026-07-28" {
            params["_meta"] = json!({
                "io.modelcontextprotocol/protocolVersion": version,
                "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "1" },
                "io.modelcontextprotocol/clientCapabilities": {},
            });
        }
        let request = http
            .post(&daemon.url)
            .bearer_auth(&token)
            .header("Accept", "application/json, text/event-stream")
            .header("MCP-Protocol-Version", version)
            .header("Mcp-Method", "tools/call")
            .header("Mcp-Name", "shell")
            .json(&json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params }));
        let call = tokio::spawn(async move {
            let response = request.send().await.unwrap();
            let _ = response.bytes().await;
        });
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!call.is_finished());
        call.abort();

        // The command gets the chance to clean up, and then stops.
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let result = run(&client, &shell, "cat /tmp/ended 2> /dev/null").await;
            if result["stdout"] == "interrupted\n" {
                break;
            }
            assert!(Instant::now() < deadline, "{version}: {result}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        let ticks = "a=$(cat /tmp/tick); sleep 0.3; b=$(cat /tmp/tick); [ $a = $b ]";
        assert_eq!(
            run(&client, &shell, ticks).await["exit_code"],
            0,
            "{version}"
        );
        run(&client, &shell, "rm /tmp/ended").await;
    }
    call(&client, "destroy_shell", json!({ "shell_id": shell })).await;
}
