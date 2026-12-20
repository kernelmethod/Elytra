//! The HTTP listener and everything that happens to a request before MCP.
//!
//! Anyone on the machine can connect, and so can web pages in a local browser.
//! Until a request has proven who sent it, it gets as little as possible: a
//! connection that is closed again soon, and no look at its body.

use std::{
    convert::Infallible,
    env,
    net::SocketAddr,
    os::fd::{FromRawFd, OwnedFd, RawFd},
    process,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, bail};

use axum::{
    Router,
    body::{Body, Bytes, HttpBody, to_bytes},
    extract::{Request, State},
    http::{
        HeaderValue, StatusCode,
        header::{AUTHORIZATION, CACHE_CONTROL, CONNECTION, CONTENT_TYPE, WWW_AUTHENTICATE},
    },
    middleware::{Next, from_fn, from_fn_with_state},
    response::{IntoResponse, Response},
};
use futures_util::{
    StreamExt,
    future::{Either, select},
    stream::{self, BoxStream},
};
use hyper::server::conn::http1;
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use rmcp::transport::streamable_http_server::{
    StreamableHttpServerConfig, StreamableHttpService, session::never::NeverSessionManager,
};
use rustix::{
    io::{FdFlags, fcntl_setfd},
    net::{SocketType, sockopt},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::{Instant, interval_at, sleep, timeout},
};
use tokio_util::sync::CancellationToken;

use crate::{
    auth::Authenticator,
    config::{Config, Http},
    manager::{Backend, Manager},
    mcp::Handler,
};

/// Where MCP is served.
pub const PATH: &str = "/mcp";

/// Accepted `Host` values, with any port.
const LOOPBACK_NAMES: [&str; 3] = ["localhost", "127.0.0.1", "::1"];

const EVENT_STREAM: &str = "text/event-stream";

/// Bounds on what clients can tie up.
#[derive(Debug, Clone)]
pub struct ServerLimits {
    /// Further connections wait until another one ends.
    pub connections: usize,
    /// How long a client may take to send a request's headers. It also limits
    /// how long a connection can be open without a request.
    pub header_timeout: Duration,
    /// How long a client may take to send a request's body.
    pub body_timeout: Duration,
    /// How often something is sent while a request is being worked on.
    pub keep_alive: Duration,
    /// How long requests may take to finish when the server stops.
    pub shutdown_grace: Duration,
}

impl Default for ServerLimits {
    fn default() -> Self {
        Self {
            connections: 256,
            header_timeout: Duration::from_secs(10),
            body_timeout: Duration::from_secs(20),
            keep_alive: Duration::from_secs(15),
            shutdown_grace: Duration::from_secs(5),
        }
    }
}

/// Serves MCP to clients that the authenticator recognises.
pub struct Server {
    router: Router,
    limits: ServerLimits,
    /// Ends the responses that are still being sent.
    stop: CancellationToken,
}

impl Server {
    pub fn new<B: Backend>(
        manager: Manager<B>,
        authenticator: Arc<impl Authenticator>,
        config: &Config,
        limits: ServerLimits,
    ) -> Self {
        let stop = CancellationToken::new();
        let handler = Handler::new(manager, config);
        let service = StreamableHttpService::new(
            move || Ok(handler.clone()),
            Arc::new(NeverSessionManager::default()),
            mcp_config(&config.http, &limits, &stop),
        );
        let router = Router::new()
            .route_service(PATH, service)
            .layer(from_fn_with_state(limits.clone(), keep_alive))
            .layer(from_fn_with_state(limits.clone(), limit_body_time))
            // This comes first.
            .layer(from_fn(move |request, next| {
                authenticate(Arc::clone(&authenticator), request, next)
            }));
        Self {
            router,
            limits,
            stop,
        }
    }

    /// Accepts connections until `stopped` completes. `clean_up` then has to make
    /// running requests end soon.
    pub async fn serve(
        self,
        listener: TcpListener,
        stopped: impl Future<Output = ()>,
        clean_up: impl Future<Output = ()>,
    ) {
        let slots = Arc::new(Semaphore::new(self.limits.connections));
        let stopping = CancellationToken::new();
        let mut connections = JoinSet::new();
        let accept = async {
            loop {
                let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
                    return;
                };
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        // Most likely, there are too many open files.
                        tracing::warn!(%error, "couldn't accept a connection");
                        sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let connection = serve_connection(
                    stream,
                    self.router.clone(),
                    self.limits.clone(),
                    stopping.clone(),
                );
                connections.spawn(async move {
                    connection.await;
                    drop(slot);
                });
                // Forget the ones that ended.
                while connections.try_join_next().is_some() {}
            }
        };
        tokio::select! {
            () = accept => {}
            () = stopped => {}
        }
        drop(listener);
        stopping.cancel();
        clean_up.await;
        let finished = async { while connections.join_next().await.is_some() {} };
        if timeout(self.limits.shutdown_grace, finished).await.is_err() {
            tracing::warn!("some requests didn't finish in time");
        }
        self.stop.cancel();
    }
}

fn mcp_config(
    http: &Http,
    limits: &ServerLimits,
    stop: &CancellationToken,
) -> StreamableHttpServerConfig {
    let hosts = LOOPBACK_NAMES.map(String::from).into_iter();
    let hosts = hosts
        .chain([http.listen.ip().to_string()])
        .chain(http.allowed_hosts.iter().cloned());
    StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_allowed_hosts(hosts)
        .with_allowed_origins(http.allowed_origins.iter().map(|origin| with_port(origin)))
        // Without this, an empty list would allow every origin.
        .enforce_origin_validation()
        .with_max_request_body_bytes(http.max_body.bytes().try_into().unwrap_or(usize::MAX))
        .with_sse_keep_alive(Some(limits.keep_alive))
        // This invites clients to resume a stream, which isn't possible.
        .with_sse_retry(None)
        .with_cancellation_token(stop.clone())
}

/// Adds the port that an origin implies, because `rmcp` would accept any.
fn with_port(origin: &str) -> String {
    let has_port = origin
        .rsplit_once(':')
        .is_some_and(|(_, port)| !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()));
    let port = match origin.split_once("://") {
        Some(("https", _)) if !has_port => ":443",
        Some(("http", _)) if !has_port => ":80",
        _ => "",
    };
    format!("{origin}{port}")
}

async fn serve_connection(
    stream: TcpStream,
    router: Router,
    limits: ServerLimits,
    stopping: CancellationToken,
) {
    // Progress and results are small and shouldn't wait for more data.
    let _ = stream.set_nodelay(true);
    let connection = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_timeout)
        .serve_connection(TokioIo::new(stream), TowerToHyperService::new(router));
    let mut connection = std::pin::pin!(connection);
    let result = tokio::select! {
        result = &mut connection => result,
        () = stopping.cancelled() => {
            connection.as_mut().graceful_shutdown();
            connection.await
        }
    };
    if let Err(error) = result {
        tracing::debug!(%error, "a connection ended early");
    }
}

/// Lets only known clients through, and tells the rest of the program who they
/// are.
async fn authenticate(
    authenticator: Arc<impl Authenticator>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(client) = authenticator.authenticate(request.headers()).await else {
        let headers = [
            (WWW_AUTHENTICATE, "Bearer"),
            // Don't read the body, and don't let the connection take up space.
            (CONNECTION, "close"),
        ];
        return (StatusCode::UNAUTHORIZED, headers).into_response();
    };
    // Nothing after this needs the token, so nothing can leak it.
    request.headers_mut().remove(AUTHORIZATION);
    request.extensions_mut().insert(client);
    next.run(request).await
}

/// Cuts off a body that takes too long. What was received until then is most
/// likely not valid.
async fn limit_body_time(
    State(limits): State<ServerLimits>,
    request: Request,
    next: Next,
) -> Response {
    let deadline = sleep(limits.body_timeout);
    let request = request.map(|body| {
        if body.is_end_stream() {
            return body;
        }
        Body::from_stream(body.into_data_stream().take_until(deadline))
    });
    next.run(request).await
}

/// Starts to respond if a request takes long, so that nothing between here and
/// the client gives up on the connection.
///
/// `rmcp` sends keep-alives itself, but for recent protocol versions only after
/// the first message. A command doesn't send any before its result.
async fn keep_alive(State(limits): State<ServerLimits>, request: Request, next: Next) -> Response {
    // The body has to arrive within its own time limit. Errors that have a status
    // of their own come right after that.
    let delay = limits.body_timeout.saturating_add(limits.keep_alive);
    let response = Box::pin(next.run(request));
    let response = match select(response, Box::pin(sleep(delay))).await {
        Either::Left((response, _)) => return response,
        Either::Right(((), response)) => response,
    };

    let first = Instant::now();
    let timer = interval_at(first, limits.keep_alive);
    let comments = stream::unfold(timer, |mut timer| async {
        timer.tick().await;
        Some((Bytes::from_static(b": keep-alive\n\n"), timer))
    });
    let (sender, receiver) = tokio::sync::oneshot::channel::<()>();
    let comments = comments.take_until(receiver);
    let events = stream::once(async move {
        let events = into_events(response.await).await;
        // Whatever comes now has keep-alives of its own.
        drop(sender);
        events
    })
    .flatten();
    let body = stream::select(events, comments).map(Ok::<_, Infallible>);
    let headers = [
        (CONTENT_TYPE, HeaderValue::from_static(EVENT_STREAM)),
        (CACHE_CONTROL, HeaderValue::from_static("no-cache")),
    ];
    (headers, Body::from_stream(body)).into_response()
}

/// Turns a response into server-sent events, if it isn't already.
async fn into_events(response: Response) -> BoxStream<'static, Bytes> {
    let kind = response.headers().get(CONTENT_TYPE).cloned();
    let is = |expected: &str| {
        let kind = kind.as_ref().map(HeaderValue::as_bytes);
        kind.is_some_and(|kind| kind.starts_with(expected.as_bytes()))
    };
    let (is_events, is_json) = (is(EVENT_STREAM), is("application/json"));
    if is_events {
        let body = response.into_body().into_data_stream();
        return body.filter_map(async |chunk| chunk.ok()).boxed();
    }
    if !is_json {
        tracing::warn!(status = %response.status(), "a request failed after its response began");
        return stream::empty().boxed();
    }
    match to_bytes(response.into_body(), usize::MAX).await {
        // JSON without line breaks, which would end the event.
        Ok(json) => {
            let event = [b"data: ", &*json, b"\n\n"].concat();
            stream::iter([Bytes::from(event)]).boxed()
        }
        Err(error) => {
            tracing::warn!(%error, "couldn't read a response");
            stream::empty().boxed()
        }
    }
}

/// Opens the configured port, unless systemd passed one.
pub async fn listen(address: SocketAddr) -> anyhow::Result<TcpListener> {
    let listener = match inherited()? {
        Some(listener) => TcpListener::from_std(listener)?,
        None => TcpListener::bind(address)
            .await
            .with_context(|| format!("couldn't listen on {address}"))?,
    };
    // The configuration can't make it listen elsewhere, and neither can systemd.
    let local = listener.local_addr()?;
    if !local.ip().is_loopback() {
        bail!("the socket from systemd listens on {local}, which isn't a loopback address");
    }
    Ok(listener)
}

/// Takes the socket that systemd passed, as with `ListenStream=`.
#[expect(unsafe_code)]
fn inherited() -> anyhow::Result<Option<std::net::TcpListener>> {
    /// The first file descriptor that systemd passes.
    const FIRST: RawFd = 3;

    let for_this_process = env::var("LISTEN_PID").is_ok_and(|pid| pid == process::id().to_string());
    if !for_this_process {
        return Ok(None);
    }
    let count = env::var("LISTEN_FDS").unwrap_or_default();
    if count != "1" {
        bail!("systemd passed {count:?} sockets instead of one");
    }
    // SAFETY: systemd passed this descriptor, and this is the only place that
    // takes it. Nothing else can have it, because it was open all along.
    let socket = unsafe { OwnedFd::from_raw_fd(FIRST) };
    // Sandboxes must never inherit it: they could accept connections.
    fcntl_setfd(&socket, FdFlags::CLOEXEC)?;
    let is_listening = sockopt::socket_type(&socket).is_ok_and(|kind| kind == SocketType::STREAM)
        && sockopt::socket_acceptconn(&socket).unwrap_or(false);
    if !is_listening {
        bail!("what systemd passed isn't a listening stream socket");
    }
    let listener = std::net::TcpListener::from(socket);
    listener.set_nonblocking(true)?;
    Ok(Some(listener))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins_get_the_port_they_imply() {
        for (origin, expected) in [
            ("https://a.example", "https://a.example:443"),
            ("http://a.example", "http://a.example:80"),
            ("http://a.example:8080", "http://a.example:8080"),
            ("http://[::1]", "http://[::1]:80"),
            ("http://[::1]:1", "http://[::1]:1"),
        ] {
            assert_eq!(with_port(origin), expected);
        }
    }
}
