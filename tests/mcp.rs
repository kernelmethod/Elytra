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

use std::time::{Duration, Instant};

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
