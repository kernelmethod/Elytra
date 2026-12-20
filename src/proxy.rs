//! The egress proxy, for sandboxes that have no network of their own.
//!
//! Each sandbox gets a Unix socket, which a forwarder in the sandbox relays
//! `127.0.0.1:3128` to. The proxy accepts only `CONNECT` to port 443 of
//! allowlisted host names, or of any name if the allowlist is `*`. It resolves each name once, refuses it if any of its
//! addresses is a special-use one, and connects to an address it checked, so DNS
//! rebinding can't send it anywhere else. It never looks inside a tunnel, so it
//! can't be made to follow a redirect.

use std::{
    collections::BTreeSet,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpStream, UnixListener, lookup_host},
    sync::Semaphore,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

/// Where the forwarder in a sandbox listens.
pub const ADDRESS: &str = "127.0.0.1:3128";

/// The only port that tunnels may go to.
const HTTPS_PORT: u16 = 443;

/// The most a request's line and headers may take up.
const MAX_HEAD: usize = 8 * 1024;

const HEAD_TIMEOUT: Duration = Duration::from_secs(10);
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// The most tunnels one sandbox may have open at once.
const MAX_TUNNELS: usize = 32;

type Resolution = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

/// Finds the addresses of port 443 of a host name.
type Resolver = dyn Fn(&str) -> Resolution + Send + Sync;

/// Proxies HTTPS for any number of sandboxes.
#[derive(Clone)]
pub struct Proxy(Arc<Inner>);

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Proxy").field(&self.0.allowlist).finish()
    }
}

struct Inner {
    allowlist: Allowlist,
    resolver: Box<Resolver>,
    /// Whether the proxy may connect to an address.
    usable: fn(IpAddr) -> bool,
}

/// The host names that tunnels may go to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Allowlist {
    /// From `*`: every name, as long as its addresses are public.
    any: bool,
    exact: BTreeSet<String>,
    /// Suffixes such as `.example.com`, from `*.example.com`.
    subdomains: BTreeSet<String>,
}

impl Allowlist {
    /// Takes names such as `example.com`, `*.example.com` for every name
    /// under it, or `*` for every name. The configuration has checked them
    /// already.
    pub fn new(entries: &[String]) -> Self {
        let mut any = false;
        let mut exact = BTreeSet::new();
        let mut subdomains = BTreeSet::new();
        for entry in entries {
            let entry = normalise(entry);
            if entry == ANY_HOST {
                any = true;
                continue;
            }
            match entry.strip_prefix('*') {
                Some(suffix) => subdomains.insert(suffix.to_owned()),
                None => exact.insert(entry),
            };
        }
        Self {
            any,
            exact,
            subdomains,
        }
    }

    /// Takes a name that [`normalise`] returned.
    fn allows(&self, host: &str) -> bool {
        self.any
            || self.exact.contains(host)
            || self
                .subdomains
                .iter()
                .any(|suffix| host.len() > suffix.len() && host.ends_with(suffix.as_str()))
    }
}

/// The allowlist entry for every host name.
pub const ANY_HOST: &str = "*";

/// Lower case, without the dot that can end a fully qualified name.
fn normalise(host: &str) -> String {
    host.trim_end_matches('.').to_ascii_lowercase()
}

/// Whether text is a DNS host name, which may start with `*.` if `wildcard`.
pub fn is_host_name(text: &str, wildcard: bool) -> bool {
    let name = match text.strip_prefix("*.") {
        Some(rest) if wildcard => rest,
        _ => text,
    };
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        // A name that looks like an IPv4 address, as a resolver might read it.
        && !name.split('.').next_back().is_some_and(|last| last.bytes().all(|b| b.is_ascii_digit()))
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// Whether an address is on the public internet. Anything special-use, such as
/// a loopback, private, shared, link-local, documentation or multicast address,
/// isn't.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => match address.to_ipv4_mapped() {
            Some(mapped) => is_public_v4(mapped),
            None => is_public_v6(address),
        },
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    const SPECIAL: [(u32, u32); 15] = [
        (0x0000_0000, 8),  // "this network"
        (0x0a00_0000, 8),  // private
        (0x6440_0000, 10), // shared, as used by carrier-grade NAT and VPNs
        (0x7f00_0000, 8),  // loopback
        (0xa9fe_0000, 16), // link-local
        (0xac10_0000, 12), // private
        (0xc000_0000, 24), // IETF protocol assignments
        (0xc000_0200, 24), // documentation
        (0xc058_6300, 24), // 6to4 relays
        (0xc0a8_0000, 16), // private
        (0xc612_0000, 15), // benchmarking
        (0xc633_6400, 24), // documentation
        (0xcb00_7100, 24), // documentation
        (0xe000_0000, 4),  // multicast
        (0xf000_0000, 4),  // reserved, and broadcast
    ];
    let bits = u32::from(address);
    !SPECIAL.iter().any(|&(network, length)| {
        bits.checked_shr(32_u32.saturating_sub(length))
            == network.checked_shr(32_u32.saturating_sub(length))
    })
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    const SPECIAL: [(u128, u32); 5] = [
        (0x2001_0000 << 96, 23), // IETF protocol assignments, such as Teredo
        (0x2001_0db8 << 96, 32), // documentation
        (0x2002 << 112, 16),     // 6to4, which embeds an IPv4 address
        (0x3fff << 112, 20),     // documentation
        (0x2001_0002 << 96, 48), // benchmarking
    ];
    let bits = u128::from(address);
    let in_network = |network: u128, length: u32| {
        bits.checked_shr(128_u32.saturating_sub(length))
            == network.checked_shr(128_u32.saturating_sub(length))
    };
    // Only global unicast addresses are public at all.
    in_network(0x2 << 124, 3)
        && !SPECIAL
            .iter()
            .any(|&(network, length)| in_network(network, length))
}

/// Why a request is refused, as the client is told.
#[derive(Debug, PartialEq, Eq)]
struct Refusal {
    status: &'static str,
    message: String,
}

impl Refusal {
    fn new(status: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

impl Proxy {
    /// A proxy for the allowlisted names, which resolves them with the host's
    /// resolver.
    pub fn new(allow_hosts: &[String]) -> Self {
        Self::with(Allowlist::new(allow_hosts), Box::new(resolve), is_public)
    }

    fn with(allowlist: Allowlist, resolver: Box<Resolver>, usable: fn(IpAddr) -> bool) -> Self {
        Self(Arc::new(Inner {
            allowlist,
            resolver,
            usable,
        }))
    }

    /// Serves a sandbox's socket until the task is aborted, which also closes
    /// its tunnels.
    pub fn serve(&self, listener: UnixListener, sandbox: String) -> JoinHandle<()> {
        let proxy = self.clone();
        tokio::spawn(async move {
            let limit = Arc::new(Semaphore::new(MAX_TUNNELS));
            // Dropped with this task, which aborts every tunnel.
            let mut tunnels = JoinSet::new();
            loop {
                let Ok(permit) = Arc::clone(&limit).acquire_owned().await else {
                    break;
                };
                // Reap tunnels that have finished.
                while tunnels.try_join_next().is_some() {}
                let stream = match listener.accept().await {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        tracing::warn!(%sandbox, %error, "the proxy couldn't accept a connection");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let proxy = proxy.clone();
                let sandbox = sandbox.clone();
                tunnels.spawn(async move {
                    proxy.handle(stream, &sandbox).await;
                    drop(permit);
                });
            }
        })
    }

    /// Serves one connection from a sandbox.
    async fn handle(&self, mut client: impl AsyncRead + AsyncWrite + Unpin, sandbox: &str) {
        let (mut upstream, early, host) = match self.open(&mut client).await {
            Ok(opened) => opened,
            Err(refusal) => {
                tracing::info!(%sandbox, status = refusal.status, reason = %refusal.message, "refused a proxy request");
                let body = format!("{}\n", refusal.message);
                let response = format!(
                    "HTTP/1.1 {}\r\nContent-Type: text/plain; charset=utf-8\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    refusal.status,
                    body.len(),
                );
                let _ = client.write_all(response.as_bytes()).await;
                let _ = client.shutdown().await;
                return;
            }
        };
        tracing::info!(%sandbox, %host, "opened a tunnel");
        let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
        if client.write_all(established).await.is_err() || upstream.write_all(&early).await.is_err()
        {
            return;
        }
        let _ = copy_bidirectional(&mut client, &mut upstream).await;
    }

    /// Reads a request and connects to where it asks for. Returns the
    /// connection, what the client sent after the request, and the host.
    async fn open(
        &self,
        client: &mut (impl AsyncRead + Unpin),
    ) -> Result<(TcpStream, Vec<u8>, String), Refusal> {
        let (head, early) = timeout(HEAD_TIMEOUT, read_head(client))
            .await
            .map_err(|_| Refusal::new("408 Request Timeout", "the request took too long"))??;
        let host = self.check_request(&head)?;
        let addresses = self.resolve(&host).await?;
        for address in addresses {
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(address)).await {
                Ok(Ok(upstream)) => return Ok((upstream, early, host)),
                Ok(Err(error)) => tracing::debug!(%host, %address, %error, "couldn't connect"),
                Err(_) => tracing::debug!(%host, %address, "connecting took too long"),
            }
        }
        Err(Refusal::new(
            "502 Bad Gateway",
            format!("couldn't connect to {host}"),
        ))
    }

    /// Returns the host that a request may connect to.
    fn check_request(&self, head: &str) -> Result<String, Refusal> {
        let line = head.lines().next().unwrap_or_default();
        let mut parts = line.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refusal::new("400 Bad Request", "malformed request"));
        };
        if !version.starts_with("HTTP/1.") {
            return Err(Refusal::new("400 Bad Request", "malformed request"));
        }
        if method != "CONNECT" {
            return Err(Refusal::new(
                "405 Method Not Allowed",
                "this proxy only makes HTTPS tunnels, with CONNECT; plain HTTP isn't allowed",
            ));
        }
        let Some((host, port)) = target.rsplit_once(':') else {
            return Err(Refusal::new("400 Bad Request", "the target needs a port"));
        };
        if port.parse::<u16>().ok() != Some(HTTPS_PORT) {
            return Err(Refusal::new("403 Forbidden", "only port 443 is allowed"));
        }
        if !is_host_name(host, false) {
            return Err(Refusal::new(
                "403 Forbidden",
                "only host names are allowed, not addresses",
            ));
        }
        let host = normalise(host);
        if !self.0.allowlist.allows(&host) {
            return Err(Refusal::new(
                "403 Forbidden",
                format!("{host} isn't one of the hosts the operator allows"),
            ));
        }
        Ok(host)
    }

    /// Resolves a host once, and only if all of its addresses are usable.
    async fn resolve(&self, host: &str) -> Result<Vec<SocketAddr>, Refusal> {
        let failed = || Refusal::new("502 Bad Gateway", format!("couldn't resolve {host}"));
        let addresses = timeout(RESOLVE_TIMEOUT, (self.0.resolver)(host))
            .await
            .map_err(|_| failed())?
            .map_err(|_| failed())?;
        if addresses.is_empty() {
            return Err(failed());
        }
        // One bad address is enough: a name that has one is under someone's
        // control who wants to reach a local service.
        if addresses
            .iter()
            .any(|address| !(self.0.usable)(address.ip()))
        {
            return Err(Refusal::new(
                "403 Forbidden",
                format!("{host} has a special-use address, such as a private or loopback one"),
            ));
        }
        Ok(addresses)
    }
}

fn resolve(host: &str) -> Resolution {
    let host = host.to_owned();
    Box::pin(async move { Ok(lookup_host((host, HTTPS_PORT)).await?.collect()) })
}

/// Reads up to the blank line that ends a request's headers. Returns them, and
/// whatever came after.
async fn read_head(client: &mut (impl AsyncRead + Unpin)) -> Result<(String, Vec<u8>), Refusal> {
    let mut buffer = Vec::new();
    let mut chunk = [0; 1024];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let early = buffer.split_off(end.saturating_add(4));
            let head = String::from_utf8(buffer)
                .map_err(|_| Refusal::new("400 Bad Request", "malformed request"))?;
            return Ok((head, early));
        }
        if buffer.len() > MAX_HEAD {
            return Err(Refusal::new(
                "431 Request Header Fields Too Large",
                "the request is too large",
            ));
        }
        let read = client
            .read(&mut chunk)
            .await
            .map_err(|_| Refusal::new("400 Bad Request", "the request was cut off"))?;
        let Some(read) = chunk.get(..read).filter(|read| !read.is_empty()) else {
            return Err(Refusal::new("400 Bad Request", "the request was cut off"));
        };
        buffer.extend_from_slice(read);
    }
}

#[cfg(test)]
mod tests;
