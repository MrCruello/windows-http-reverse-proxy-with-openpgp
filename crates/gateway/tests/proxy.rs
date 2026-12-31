//! The reverse proxy in front of a real upstream application.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

use common::*;
use pgp_gateway::{proxy, web};
use reqwest::blocking::{Client, Response};
use reqwest::redirect::Policy;

const APP: &str = "https://wiki.example.test";
const APP_HOST: &str = "wiki.example.test";

/// An application: `/stream` never ends, `/ws` echoes bytes after upgrading,
/// anything else returns the request it received.
fn upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            std::thread::spawn(move || answer(stream.unwrap()));
        }
    });
    address
}

fn read_head(reader: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    while !head.ends_with("\r\n\r\n") {
        if reader.read_line(&mut head).unwrap_or(0) == 0 {
            break;
        }
    }
    head
}

fn answer(mut stream: TcpStream) {
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let head = read_head(&mut reader);
    if head.starts_with("GET /stream") {
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n");
        while stream.write_all(b"4\r\ntick\r\n").is_ok() {
            std::thread::sleep(Duration::from_millis(100));
        }
    } else if head.starts_with("GET /ws") {
        let _ = stream.write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: upgrade\r\n\r\n",
        );
        let mut buffer = [0; 64];
        while let Ok(n @ 1..) = reader.read(&mut buffer) {
            if stream.write_all(&buffer[..n]).is_err() {
                break;
            }
        }
    } else {
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\ncache-control: public, max-age=600\r\n\
             set-cookie: theme=dark\r\nset-cookie: __Host-pgpgw_app=planted\r\n\
             connection: close\r\n\r\n{head}",
            head.len()
        );
        let _ = stream.write_all(response.as_bytes());
    }
}

struct World {
    server: Server,
    app: SocketAddr,
    home: std::path::PathBuf,
}

/// A gateway with one enrolled user and one application they may use.
fn world(upstream: SocketAddr) -> World {
    let server = start();
    let home = server.dir.path().join("alice");
    server.enroll("alice", &home);
    let store = server.store();
    let any = "127.0.0.1:0".parse().unwrap();
    store.add_app("wiki", APP, any, upstream).unwrap();
    store.grant("alice", "wiki").unwrap();
    let app = store.apps().unwrap().remove(0);

    let auth = server.auth.clone();
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let listener = web::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            send.send(listener.local_addr().unwrap()).unwrap();
            proxy::serve(auth, app, listener).await.unwrap();
        });
    });
    World {
        server,
        app: receive.recv().unwrap(),
        home,
    }
}

fn http() -> Client {
    Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .build()
        .unwrap()
}

fn header<'a>(response: &'a Response, name: &str) -> &'a str {
    response.headers()[name].to_str().unwrap()
}

/// The `name=value` part of the first cookie with this name.
fn set_cookie(response: &Response, name: &str) -> String {
    response
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok()?.split(';').next())
        .find(|pair| pair.starts_with(&format!("{name}=")))
        .unwrap_or_else(|| panic!("no {name} cookie"))
        .to_string()
}

impl World {
    fn get(&self, path: &str, cookies: &str) -> Response {
        http()
            .get(format!("http://{}{path}", self.app))
            .header("host", APP_HOST)
            .header("accept", "text/html")
            .header("cookie", cookies)
            .send()
            .unwrap()
    }

    fn sign_in_cookie(&self) -> String {
        let url = self
            .server
            .gateway()
            .login(&self.home, &password())
            .unwrap();
        let code = url.split_once('#').unwrap().1;
        set_cookie(&self.server.redeem(code, ORIGIN), "__Host-pgpgw")
    }

    /// Asks the sign-in site for a code, following the application's redirect.
    fn authorize(&self, visit: &Response, sign_in: &str) -> Response {
        let location = header(visit, "location").strip_prefix(ORIGIN).unwrap();
        self.server
            .request("GET", location)
            .header("cookie", sign_in)
            .send()
            .unwrap()
    }

    /// The whole hand-off. Returns the application session cookie.
    fn open_app(&self, sign_in: &str) -> String {
        let visit = self.get("/page?q=1", "");
        assert_eq!(visit.status(), 302);
        let state = set_cookie(&visit, "__Host-pgpgw_state");
        let granted = self.authorize(&visit, sign_in);
        assert_eq!(granted.status(), 302);
        let callback = header(&granted, "location").strip_prefix(APP).unwrap();

        // The code alone is useless in another browser.
        let stolen = http()
            .get(format!("http://{}{callback}", self.app))
            .header("host", APP_HOST)
            .header("cookie", format!("__Host-pgpgw_state={}", "0".repeat(64)))
            .send()
            .unwrap();
        assert_eq!(stolen.status(), 403);
        // That attempt used the code up, so start over.
        assert_eq!(self.get(callback, &state).status(), 403);
        let granted = self.authorize(&visit, sign_in);
        let callback = header(&granted, "location").strip_prefix(APP).unwrap();

        let done = self.get(callback, &state);
        assert_eq!(done.status(), 302);
        assert_eq!(header(&done, "location"), "/page?q=1");
        set_cookie(&done, "__Host-pgpgw_app")
    }

    fn upgrade(&self, cookie: &str, origin: &str) -> (BufReader<TcpStream>, String) {
        let mut stream = TcpStream::connect(self.app).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        write!(
            stream,
            "GET /ws HTTP/1.1\r\nhost: {APP_HOST}\r\norigin: {origin}\r\ncookie: {cookie}\r\n\
             connection: Upgrade\r\nupgrade: websocket\r\n\r\n"
        )
        .unwrap();
        let mut reader = BufReader::new(stream);
        let head = read_head(&mut reader);
        (reader, head)
    }
}

/// Reads until the other side closes, and says how long that took.
fn time_to_close(mut reader: impl Read) -> Duration {
    let started = Instant::now();
    let mut buffer = [0; 64];
    while matches!(reader.read(&mut buffer), Ok(1..)) {
        assert!(started.elapsed() < Duration::from_secs(10), "still open");
    }
    started.elapsed()
}

#[test]
fn visitors_without_a_session_never_reach_the_application() {
    let w = world(upstream());
    let visit = w.get("/secret", "__Host-pgpgw_app=made-up");
    assert_eq!(visit.status(), 302);
    assert!(header(&visit, "location").starts_with(&format!("{ORIGIN}/.pgp-gateway/authorize?")));
    // Not signed in at the sign-in site either.
    assert_eq!(w.authorize(&visit, "").status(), 401);

    let api = http()
        .post(format!("http://{}/api", w.app))
        .header("host", APP_HOST)
        .send()
        .unwrap();
    assert_eq!(api.status(), 401);
    let other = http()
        .get(format!("http://{}/", w.app))
        .header("host", "other.example.test")
        .send()
        .unwrap();
    assert_eq!(other.status(), 421);
}

#[test]
fn the_application_learns_the_user_and_nothing_forged() {
    let w = world(upstream());
    let sign_in = w.sign_in_cookie();
    let app = w.open_app(&sign_in);

    let response = http()
        .get(format!("http://{}/echo", w.app))
        .header("host", APP_HOST)
        .header("cookie", format!("{app}; {sign_in}; mine=1"))
        .header("x-gateway-user", "admin")
        .header("x_gateway_user_id", "1")
        .header("x-forwarded-for", "6.6.6.6")
        .header("forwarded", "for=6.6.6.6")
        .header("cf-connecting-ip", "203.0.113.9")
        .header("connection", "x-secret")
        .header("x-secret", "1")
        .send()
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(header(&response, "cache-control"), "no-store");
    let cookies: Vec<_> = response.headers().get_all("set-cookie").iter().collect();
    assert_eq!(cookies, ["theme=dark"]);

    let seen = response.text().unwrap().to_ascii_lowercase();
    for expected in [
        "x-gateway-user: alice",
        "x-forwarded-for: 203.0.113.9",
        "x-forwarded-proto: https",
        "x-forwarded-host: wiki.example.test",
        "host: wiki.example.test",
        "cookie: mine=1\r\n",
    ] {
        assert!(seen.contains(expected), "missing {expected} in {seen}");
    }
    for forbidden in ["admin", "x_gateway", "6.6.6.6", "pgpgw", "x-secret"] {
        assert!(
            !seen.contains(forbidden),
            "{forbidden} reached the app: {seen}"
        );
    }
}

#[test]
fn access_is_per_application_and_paths_stay_local() {
    let w = world(upstream());
    let sign_in = w.sign_in_cookie();
    let visit = w.get("/", "");
    let location = header(&visit, "location").strip_prefix(ORIGIN).unwrap();
    let (start, _) = location.split_once("&path=").unwrap();
    for path in ["//evil.example", "/\\evil.example", "https://evil.example"] {
        let hex = sequoia_openpgp::fmt::hex::encode(path);
        let refused = w
            .server
            .request("GET", &format!("{start}&path={hex}"))
            .header("cookie", &sign_in)
            .send()
            .unwrap();
        assert_eq!(refused.status(), 403, "{path}");
    }
    assert!(w.server.store().revoke("alice", "wiki").unwrap());
    assert_eq!(w.authorize(&visit, &sign_in).status(), 403);
}

#[test]
fn revoking_access_closes_open_streams_and_websockets() {
    let w = world(upstream());
    let sign_in = w.sign_in_cookie();
    let app = w.open_app(&sign_in);

    let (_, refused) = w.upgrade(&app, "https://neighbour.example.test");
    assert!(refused.starts_with("HTTP/1.1 403"), "{refused}");
    let (mut socket, accepted) = w.upgrade(&app, APP);
    assert!(accepted.starts_with("HTTP/1.1 101"), "{accepted}");
    socket.get_mut().write_all(b"ping").unwrap();
    let mut echoed = [0; 4];
    socket.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"ping");

    let mut stream = w.get("/stream", &app);
    let mut first = [0; 4];
    stream.read_exact(&mut first).unwrap();

    assert!(w.server.store().revoke("alice", "wiki").unwrap());
    assert!(time_to_close(socket) < Duration::from_secs(5));
    assert!(time_to_close(stream) < Duration::from_secs(5));
    assert_eq!(w.get("/", &app).status(), 302);
}

#[test]
fn signing_out_ends_application_sessions() {
    let w = world(upstream());
    let sign_in = w.sign_in_cookie();
    let app = w.open_app(&sign_in);
    assert_eq!(w.get("/", &app).status(), 200);
    let out = w
        .server
        .request("POST", "/.pgp-gateway/api/logout")
        .header("origin", ORIGIN)
        .header("cookie", &sign_in)
        .send()
        .unwrap();
    assert_eq!(out.status(), 200);
    assert_eq!(w.get("/", &app).status(), 302);
}

#[test]
fn an_application_that_is_down_gives_bad_gateway() {
    let gone = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let w = world(gone);
    let app = w.open_app(&w.sign_in_cookie());
    assert_eq!(w.get("/", &app).status(), 502);
}

#[test]
fn another_site_cannot_make_the_browser_change_things() {
    let w = world(upstream());
    let cookie = w.open_app(&w.sign_in_cookie());
    let post = |headers: &[(&str, &str)]| {
        let mut request = http()
            .post(format!("http://{}/delete", w.app))
            .header("host", APP_HOST)
            .header("cookie", &cookie);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        request.send().unwrap().status().as_u16()
    };
    // Applications on neighbouring names are "same site", so cookies go along.
    assert_eq!(post(&[("origin", "https://other.example.test")]), 403);
    assert_eq!(post(&[("origin", "null")]), 403);

    assert_eq!(post(&[("origin", APP)]), 200);
    assert_eq!(post(&[]), 200, "not sent by a browser");
    let own = [("origin", "null"), ("sec-fetch-site", "same-origin")];
    assert_eq!(post(&own), 200, "a page that hides its referrer");
}
