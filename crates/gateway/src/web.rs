//! The sign-in port. It listens on loopback only; `cloudflared` is in front.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use crate::auth::Auth;

const PREFIX: &str = "/.pgp-gateway";
/// `__Host-` makes browsers insist on Secure, Path=/ and no Domain.
const COOKIE: &str = "__Host-pgpgw";
const MAX_BODY: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

type Reply = Response<Full<Bytes>>;

fn reply(status: StatusCode, content_type: &'static str, body: impl Into<Bytes>) -> Reply {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    let fixed = [
        (header::CONTENT_TYPE, content_type),
        (header::CACHE_CONTROL, "no-store"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; script-src 'self'; connect-src 'self'; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
    ];
    for (name, value) in fixed {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

fn text(status: StatusCode, body: impl Into<Bytes>) -> Reply {
    reply(status, "text/plain; charset=utf-8", body)
}

fn page(title: &str, script: &str) -> Reply {
    let body = format!(
        "<!doctype html><meta charset=utf-8><title>{title}</title>\
         <h1>{title}</h1><p id=status></p><button id=action hidden></button>\
         <script src=\"{PREFIX}/{script}\"></script>"
    );
    reply(StatusCode::OK, "text/html; charset=utf-8", body)
}

// The code is read from the URL fragment, which is never sent to a server.
const FINISH_JS: &str = r#"
const status = document.getElementById("status");
const button = document.getElementById("action");
const code = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const post = (path) => fetch(path, { method: "POST", body: code });
(async () => {
  const preview = await post("/.pgp-gateway/api/preview");
  if (!preview.ok) { status.textContent = "This link has expired. Run pgpgw login again."; return; }
  status.textContent = "Sign in as " + (await preview.text()) + "? Only continue if you just ran pgpgw login yourself.";
  button.textContent = "Sign in";
  button.hidden = false;
  button.onclick = async () => {
    button.hidden = true;
    const done = await post("/.pgp-gateway/api/redeem");
    if (done.ok) location.assign("/");
    else status.textContent = "Sign-in failed. Run pgpgw login again.";
  };
})();
"#;

const HOME_JS: &str = r#"
const status = document.getElementById("status");
const button = document.getElementById("action");
(async () => {
  const me = await fetch("/.pgp-gateway/api/me");
  if (!me.ok) { status.textContent = "Not signed in. Run: pgpgw login " + location.origin; return; }
  status.textContent = "Signed in as " + (await me.text());
  button.textContent = "Sign out";
  button.hidden = false;
  button.onclick = async () => {
    await fetch("/.pgp-gateway/api/logout", { method: "POST" });
    location.reload();
  };
})();
"#;

fn session_token(request: &Request<Incoming>) -> Option<String> {
    request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value.to_string())
}

fn with_cookie(mut response: Reply, value: &str, max_age: u64) -> Result<Reply> {
    let cookie =
        format!("{COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    response
        .headers_mut()
        .insert(header::SET_COOKIE, cookie.parse()?);
    Ok(response)
}

fn header_str<'a>(request: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    request.headers().get(name)?.to_str().ok()
}

async fn handle(auth: Arc<Auth>, peer: SocketAddr, request: Request<Incoming>) -> Result<Reply> {
    let host = auth.origin.trim_start_matches("https://");
    // Exactly one Host header: a second one could be read differently later.
    let hosts = request.headers().get_all(header::HOST).iter().count();
    if hosts != 1 || header_str(&request, "host") != Some(host) {
        return Ok(text(StatusCode::MISDIRECTED_REQUEST, "unknown host"));
    }
    let Some(path) = request.uri().path().strip_prefix(PREFIX) else {
        return Ok(match request.uri().path() {
            "/" => page("pgp-gateway", "home.js"),
            _ => text(StatusCode::NOT_FOUND, "not found"),
        });
    };
    let path = path.to_string();

    if request.method() == Method::GET {
        return Ok(match path.as_str() {
            "/finish" => page("Finish signing in", "finish.js"),
            "/finish.js" => reply(StatusCode::OK, "text/javascript", FINISH_JS),
            "/home.js" => reply(StatusCode::OK, "text/javascript", HOME_JS),
            "/api/gateway-key" => text(StatusCode::OK, auth.public_key.clone()),
            "/api/me" => match session_token(&request) {
                Some(token) => match auth.store.session(&token, SystemTime::now())? {
                    Some(name) => text(StatusCode::OK, name),
                    None => text(StatusCode::UNAUTHORIZED, "not signed in"),
                },
                None => text(StatusCode::UNAUTHORIZED, "not signed in"),
            },
            _ => text(StatusCode::NOT_FOUND, "not found"),
        });
    }
    if request.method() != Method::POST {
        return Ok(text(StatusCode::METHOD_NOT_ALLOWED, "method not allowed"));
    }

    // Browser actions must come from our own page. The CLI sends no Origin.
    let origin = header_str(&request, "origin");
    let browser_action = matches!(path.as_str(), "/api/redeem" | "/api/logout");
    if origin.is_some_and(|o| o != auth.origin) || (browser_action && origin.is_none()) {
        return Ok(text(StatusCode::FORBIDDEN, "wrong origin"));
    }
    // cloudflared sets CF-Connecting-IP; only local processes reach us directly.
    let client = header_str(&request, "cf-connecting-ip")
        .map_or_else(|| peer.ip().to_string(), str::to_string);
    if !auth.allow(&client) {
        return Ok(text(StatusCode::TOO_MANY_REQUESTS, "slow down"));
    }
    let token = session_token(&request);
    let body = Limited::new(request.into_body(), MAX_BODY);
    let body = match tokio::time::timeout(TIMEOUT, body.collect()).await {
        Ok(Ok(collected)) => collected.to_bytes(),
        _ => return Ok(text(StatusCode::BAD_REQUEST, "bad request body")),
    };

    // Public-key operations are slow; keep them off the async threads.
    tokio::task::spawn_blocking(move || post(&auth, &path, &body, token)).await?
}

fn post(auth: &Auth, path: &str, body: &[u8], session: Option<String>) -> Result<Reply> {
    let utf8 = || std::str::from_utf8(body).map(str::trim);
    let outcome = match path {
        "/api/challenge" => auth.start_login(utf8()?).map(|m| text(StatusCode::OK, m)),
        "/api/respond" => auth.finish_login(body).map(|c| text(StatusCode::OK, c)),
        "/api/enroll/start" => utf8()?
            .split_once('\n')
            .ok_or_else(|| anyhow::anyhow!("missing certificate"))
            .and_then(|(token, cert)| auth.start_enrollment(token, cert.as_bytes()))
            .map(|m| text(StatusCode::OK, m)),
        "/api/enroll/finish" => auth
            .finish_enrollment(body)
            .map(|n| text(StatusCode::OK, n)),
        "/api/preview" => match auth.peek_code(utf8()?) {
            Some(name) => Ok(text(StatusCode::OK, name)),
            None => Ok(text(StatusCode::NOT_FOUND, "unknown code")),
        },
        "/api/redeem" => auth.redeem_code(utf8()?).and_then(|token| {
            let max_age = crate::store::SESSION_MAX.as_secs();
            with_cookie(text(StatusCode::OK, "signed in"), &token, max_age)
        }),
        "/api/logout" => {
            if let Some(token) = session {
                auth.store.end_session(&token)?;
            }
            with_cookie(text(StatusCode::OK, "signed out"), "", 0)
        }
        _ => return Ok(text(StatusCode::NOT_FOUND, "not found")),
    };
    // One message for every failure, so nothing is learned from it.
    Ok(outcome.unwrap_or_else(|e| {
        eprintln!("{path} refused: {e}");
        text(StatusCode::FORBIDDEN, "refused")
    }))
}

/// Binds a loopback address; anything else would bypass the tunnel.
pub async fn bind(address: SocketAddr) -> Result<TcpListener> {
    if !address.ip().is_loopback() {
        bail!("the gateway only listens on loopback addresses");
    }
    Ok(TcpListener::bind(address).await?)
}

pub async fn serve(auth: Arc<Auth>, listener: TcpListener) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let auth = auth.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let auth = auth.clone();
                async move {
                    let response = handle(auth, peer, request).await.unwrap_or_else(|e| {
                        eprintln!("request failed: {e}");
                        text(StatusCode::INTERNAL_SERVER_ERROR, "error")
                    });
                    Ok::<_, Infallible>(response)
                }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(TIMEOUT)
                .serve_connection(TokioIo::new(stream), service);
            if let Err(e) = connection.await {
                eprintln!("connection error: {e}");
            }
        });
    }
}
