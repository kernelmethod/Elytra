use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};

use tokio::{
    io::{DuplexStream, duplex},
    net::TcpListener,
};

use super::*;

fn allowlist(entries: &[&str]) -> Allowlist {
    let entries: Vec<String> = entries.iter().map(|&entry| entry.into()).collect();
    Allowlist::new(&entries)
}

#[test]
fn special_use_addresses_are_not_public() {
    for address in [
        "0.0.0.0",
        "0.1.2.3",
        "10.1.2.3",
        "100.64.0.1",
        "100.127.255.254",
        "127.0.0.1",
        "127.255.255.255",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.255",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::127.0.0.1",
        "64:ff9b::7f00:1",
        "100::1",
        "fc00::1",
        "fd12:3456::1",
        "fe80::1",
        "ff02::1",
        "2001::1",
        "2001:db8::1",
        "2001:2::1",
        "2002:7f00:1::1",
        "3fff::1",
    ] {
        assert!(!is_public(address.parse().unwrap()), "{address}");
    }
    for address in [
        "1.1.1.1",
        "8.8.8.8",
        "93.184.215.14",
        "100.63.255.255",
        "100.128.0.1",
        "172.15.255.255",
        "172.32.0.1",
        "198.17.255.255",
        "223.255.255.255",
        "::ffff:1.1.1.1",
        "2001:4860:4860::8888",
        "2606:4700::1111",
        "2a00:1450::1",
    ] {
        assert!(is_public(address.parse().unwrap()), "{address}");
    }
}

#[test]
fn allowlists_match_names_and_subdomains() {
    let list = allowlist(&["Example.com", "*.pypi.org", "github.com."]);
    for allowed in [
        "example.com",
        "files.pypi.org",
        "a.b.pypi.org",
        "github.com",
    ] {
        assert!(list.allows(allowed), "{allowed}");
    }
    for refused in [
        "www.example.com",
        "pypi.org",
        "evilpypi.org",
        "example.com.evil",
        "xexample.com",
        "api.github.com",
    ] {
        assert!(!list.allows(refused), "{refused}");
    }
}

#[test]
fn a_star_allows_every_name() {
    let list = allowlist(&["*"]);
    for name in ["example.com", "files.pypi.org", "localhost", "a"] {
        assert!(list.allows(name), "{name}");
    }
    assert!(!allowlist(&["example.com"]).allows("other.example"));
}

#[test]
fn host_names_are_checked() {
    for name in [
        "example.com",
        "a-b.example",
        "localhost",
        "x.",
        "xn--bcher-kva.example",
    ] {
        assert!(is_host_name(name, false), "{name}");
    }
    assert!(is_host_name("*.example.com", true));
    for name in [
        "",
        "*.example.com",
        "1.2.3.4",
        "2130706433",
        "0x7f.1",
        "::1",
        "[::1]",
        "-a.example",
        "a-.example",
        "a..b",
        "a b",
        "a_b.example",
        "example.com:443",
        "http://example.com",
    ] {
        assert!(!is_host_name(name, false), "{name}");
    }
    assert!(!is_host_name("*.*.example", true));
    assert!(!is_host_name(&"a".repeat(64), false));
}

/// Answers with fixed addresses, and counts the lookups.
struct Resolutions {
    answers: Mutex<Vec<Vec<SocketAddr>>>,
    lookups: AtomicUsize,
    names: Mutex<Vec<String>>,
}

/// A proxy whose resolver gives each answer in turn, and which treats only
/// `127.0.0.1` as usable, so that tests can connect to a local listener.
fn proxy(allowed: &[&str], answers: Vec<Vec<SocketAddr>>) -> (Proxy, Arc<Resolutions>) {
    let resolutions = Arc::new(Resolutions {
        answers: Mutex::new(answers),
        lookups: AtomicUsize::new(0),
        names: Mutex::new(Vec::new()),
    });
    let resolver = {
        let resolutions = Arc::clone(&resolutions);
        move |host: &str| -> Resolution {
            resolutions.lookups.fetch_add(1, Ordering::SeqCst);
            resolutions.names.lock().unwrap().push(host.into());
            let mut answers = resolutions.answers.lock().unwrap();
            let answer = if answers.is_empty() {
                Vec::new()
            } else {
                answers.remove(0)
            };
            Box::pin(async move { Ok(answer) })
        }
    };
    let usable = |address: IpAddr| address == IpAddr::V4(Ipv4Addr::LOCALHOST);
    let proxy = Proxy::with(allowlist(allowed), Box::new(resolver), usable);
    (proxy, resolutions)
}

/// Sends a request through the proxy, and returns the client's end.
async fn request(proxy: &Proxy, request: &[u8]) -> DuplexStream {
    let (mut client, server) = duplex(64 * 1024);
    let proxy = proxy.clone();
    tokio::spawn(async move { proxy.handle(server, "test").await });
    client.write_all(request).await.unwrap();
    client
}

/// Reads until the end of a response's headers.
async fn response_head(client: &mut DuplexStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await.unwrap() == 0 {
            break;
        }
        head.push(byte[0]);
    }
    String::from_utf8(head).unwrap()
}

async fn refused(proxy: &Proxy, text: &str) -> String {
    let mut client = request(proxy, text.as_bytes()).await;
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    response
}

fn local(port: u16) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, port))
}

#[tokio::test]
async fn only_tunnels_to_allowed_names_on_port_443() {
    let (proxy, resolutions) = proxy(&["allowed.test"], Vec::new());
    for (text, status) in [
        (
            "GET http://allowed.test/ HTTP/1.1\r\nHost: allowed.test\r\n\r\n",
            "405",
        ),
        ("CONNECT allowed.test:80 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT allowed.test:8443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT other.test:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT sub.allowed.test:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT 2130706433:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT allowed.test HTTP/1.1\r\n\r\n", "400"),
        ("CONNECT allowed.test:443 SPDY/3\r\n\r\n", "400"),
        ("CONNECT  allowed.test:443 HTTP/1.1\r\n\r\n", "400"),
    ] {
        let response = refused(&proxy, text).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{text:?}: {response}"
        );
        assert!(response.contains("Connection: close"), "{response}");
    }
    // Nothing was looked up for any of these.
    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 0);

    let huge = format!(
        "CONNECT allowed.test:443 HTTP/1.1\r\nX: {}\r\n\r\n",
        "a".repeat(10_000)
    );
    assert!(refused(&proxy, &huge).await.starts_with("HTTP/1.1 431 "));
}

#[tokio::test]
async fn names_with_special_use_addresses_are_refused() {
    let public = SocketAddr::from(([1, 1, 1, 1], 443));
    let private = SocketAddr::from(([10, 0, 0, 1], 443));
    let (proxy, resolutions) = proxy(
        &["allowed.test"],
        vec![vec![private], vec![public, private], Vec::new()],
    );
    let connect = "CONNECT allowed.test:443 HTTP/1.1\r\n\r\n";
    for status in ["403", "403", "502"] {
        let response = refused(&proxy, connect).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{response}"
        );
    }
    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 3);
}

/// `*` lets every name through to the address checks, but not past them, and
/// not to other ports or to addresses.
#[tokio::test]
async fn a_star_still_refuses_special_use_addresses_and_other_ports() {
    let private = SocketAddr::from(([10, 0, 0, 1], 443));
    let shared = SocketAddr::from(([100, 100, 100, 100], 443));
    let (proxy, resolutions) = proxy(&["*"], vec![vec![private], vec![shared]]);
    for (text, status) in [
        ("CONNECT anything.test:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT localhost:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT anything.test:80 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT 127.0.0.1:443 HTTP/1.1\r\n\r\n", "403"),
        ("CONNECT [::1]:443 HTTP/1.1\r\n\r\n", "403"),
    ] {
        let response = refused(&proxy, text).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status} ")),
            "{text:?}: {response}"
        );
    }
    // Only the two names on port 443 were looked up, and both were refused.
    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn names_are_resolved_once_and_the_checked_address_is_used() {
    let upstream = TcpListener::bind(local(0)).await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    // A rebinding resolver: the second answer would be unusable.
    let (proxy, resolutions) = proxy(
        &["*.allowed.test"],
        vec![
            vec![local(port)],
            vec![SocketAddr::from(([10, 0, 0, 1], 443))],
        ],
    );

    // What the client sends right after the request reaches the host too.
    let mut client = request(
        &proxy,
        b"CONNECT A.Allowed.Test.:443 HTTP/1.1\r\nHost: x\r\n\r\nearly",
    )
    .await;
    let (mut accepted, _) = upstream.accept().await.unwrap();
    assert_eq!(
        response_head(&mut client).await,
        "HTTP/1.1 200 Connection established\r\n\r\n"
    );
    let mut early = [0; 5];
    accepted.read_exact(&mut early).await.unwrap();
    assert_eq!(&early, b"early");

    // The tunnel carries anything, both ways, and the proxy doesn't look at it.
    client.write_all(b"\x16\x03\x01 hello").await.unwrap();
    let mut received = [0; 9];
    accepted.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"\x16\x03\x01 hello");
    accepted.write_all(b"reply").await.unwrap();
    let mut reply = [0; 5];
    client.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"reply");

    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 1);
    assert_eq!(*resolutions.names.lock().unwrap(), ["a.allowed.test"]);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let upstream = TcpListener::bind(local(0)).await.unwrap();
    let port = upstream.local_addr().unwrap().port();
    let (proxy, resolutions) = proxy(&["allowed.test"], vec![vec![local(port)]]);

    let mut client = request(&proxy, b"CONNECT allowed.test:443 HTTP/1.1\r\n\r\n").await;
    let (mut accepted, _) = upstream.accept().await.unwrap();
    response_head(&mut client).await;
    let redirect = b"HTTP/1.1 302 Found\r\nLocation: https://elsewhere.test/\r\n\r\n";
    accepted.write_all(redirect).await.unwrap();
    drop(accepted);
    // The client gets the redirect as it was sent, and nothing else happens.
    let mut forwarded = Vec::new();
    client.read_to_end(&mut forwarded).await.unwrap();
    assert_eq!(forwarded, redirect);
    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 1);

    // Following it takes a request of its own, which is checked like any other.
    let response = refused(&proxy, "CONNECT elsewhere.test:443 HTTP/1.1\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 403 "), "{response}");
    assert_eq!(resolutions.lookups.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn slow_requests_are_cut_off() {
    let (proxy, _) = proxy(&["allowed.test"], Vec::new());
    let mut client = request(&proxy, b"CONNECT allowed.test:443 HTTP/1.1\r\n").await;
    let mut response = String::new();
    client.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 408 "), "{response}");
}

#[tokio::test]
async fn a_sandbox_socket_is_served_until_the_task_ends() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("socket");
    let (proxy, _) = proxy(&["allowed.test"], Vec::new());
    let task = proxy.serve(UnixListener::bind(&path).unwrap(), "test".into());

    let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert!(response.starts_with("HTTP/1.1 405 "), "{response}");

    task.abort();
    let _ = task.await;
    assert!(tokio::net::UnixStream::connect(&path).await.is_err());
}
