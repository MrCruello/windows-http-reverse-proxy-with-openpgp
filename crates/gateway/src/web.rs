//! The sign-in port. It listens on loopback only; `cloudflared` is in front.

use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body, Bytes, Incoming};
use hyper::header::{self, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use sequoia_openpgp as openpgp;
use tokio::net::TcpListener;

use crate::auth::Auth;
use crate::{admin, log};

pub(crate) const PREFIX: &str = "/.pgp-gateway";
/// `__Host-` makes browsers insist on Secure, Path=/ and no Domain.
const COOKIE: &str = "__Host-pgpgw";
const MAX_BODY: usize = 64 * 1024;
pub(crate) const TIMEOUT: Duration = Duration::from_secs(10);

pub(crate) type Reply = Response<Full<Bytes>>;

pub(crate) fn reply(
    status: StatusCode,
    content_type: &'static str,
    body: impl Into<Bytes>,
) -> Reply {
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

pub(crate) fn text(status: StatusCode, body: impl Into<Bytes>) -> Reply {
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

pub(crate) fn cookie(request: &Request<Incoming>, wanted: &str) -> Option<String> {
    request
        .headers()
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| *name == wanted)
        .map(|(_, value)| value.to_string())
}

pub(crate) fn with_cookie<B>(
    mut response: Response<B>,
    name: &str,
    value: &str,
    max_age: u64,
) -> Result<Response<B>> {
    let cookie =
        format!("{name}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}");
    response
        .headers_mut()
        .append(header::SET_COOKIE, cookie.parse()?);
    Ok(response)
}

pub(crate) fn header_str<'a>(request: &'a Request<Incoming>, name: &str) -> Option<&'a str> {
    request.headers().get(name)?.to_str().ok()
}

/// Sends a signed-in visitor back to an application with a one-time code.
fn authorize(auth: &Auth, request: &Request<Incoming>) -> Result<Reply> {
    let query = request.uri().query().unwrap_or("");
    let param = |name: &str| {
        query
            .split('&')
            .filter_map(|p| p.split_once('='))
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v)
    };
    let (Some(app), Some(state), Some(path)) = (param("app"), param("state"), param("path")) else {
        return Ok(text(StatusCode::BAD_REQUEST, "bad request"));
    };
    let path = String::from_utf8(openpgp::fmt::hex::decode(path)?)?;
    let token = cookie(request, COOKIE).unwrap_or_default();
    let Some((user, _)) = auth.store.session(&token, SystemTime::now())? else {
        let message = format!(
            "Not signed in. Run: pgpgw login {}\nThen open the application again.",
            auth.origin
        );
        return Ok(text(StatusCode::UNAUTHORIZED, message));
    };
    // The redirect target comes from the database, never from the request.
    let app = auth.store.apps()?.into_iter().find(|a| a.name == app);
    let Some(app) = app else {
        return Ok(text(StatusCode::NOT_FOUND, "no such application"));
    };
    if !auth.store.has_access(user, app.id)? || !is_token(state) || !is_local_path(&path) {
        return Ok(text(StatusCode::FORBIDDEN, "no access"));
    }
    let code = auth.app_code(app.id, user, &token, state, &path)?;
    redirect(&format!("{}{PREFIX}/callback?code={code}", app.origin))
}

pub(crate) fn redirect(location: &str) -> Result<Reply> {
    let mut response = text(StatusCode::FOUND, "");
    response
        .headers_mut()
        .insert(header::LOCATION, location.parse()?);
    Ok(response)
}

pub(crate) fn is_token(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A path on the same site: `//host` and backslashes would leave it.
pub(crate) fn is_local_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 2048
        && !path.chars().any(|c| c == '\\' || c.is_control())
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
            "/authorize" => authorize(&auth, &request)?,
            "/admin" => reply(StatusCode::OK, "text/html; charset=utf-8", admin::PAGE),
            "/admin.js" => reply(StatusCode::OK, "text/javascript", admin::SCRIPT),
            "/api/admin/state" => admin::state(&auth, cookie(&request, COOKIE).as_deref())?,
            "/api/gateway-key" => text(StatusCode::OK, auth.public_key.clone()),
            "/api/me" => match cookie(&request, COOKIE) {
                Some(token) => match auth.store.session(&token, SystemTime::now())? {
                    Some((_, name)) => text(StatusCode::OK, name),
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
    let browser_action =
        matches!(path.as_str(), "/api/redeem" | "/api/logout") || path.starts_with("/api/admin/");
    if origin.is_some_and(|o| o != auth.origin) || (browser_action && origin.is_none()) {
        return Ok(text(StatusCode::FORBIDDEN, "wrong origin"));
    }
    // cloudflared sets CF-Connecting-IP; only local processes reach us directly.
    let client = header_str(&request, "cf-connecting-ip")
        .map_or_else(|| peer.ip().to_string(), str::to_string);
    if !auth.allow(&client) {
        return Ok(text(StatusCode::TOO_MANY_REQUESTS, "slow down"));
    }
    let token = cookie(&request, COOKIE);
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
            with_cookie(text(StatusCode::OK, "signed in"), COOKIE, &token, max_age)
        }),
        "/api/logout" => {
            if let Some(token) = &session {
                auth.store.end_session(token)?;
            }
            with_cookie(text(StatusCode::OK, "signed out"), COOKIE, "", 0)
        }
        _ => match path.strip_prefix("/api/admin/") {
            Some(action) => return admin::change(auth, action, utf8()?, session.as_deref()),
            None => return Ok(text(StatusCode::NOT_FOUND, "not found")),
        },
    };
    // One message for every failure, so nothing is learned from it.
    Ok(outcome.unwrap_or_else(|e| {
        log!("{path} refused: {e}");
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
    accept(listener, move |peer, request| {
        let auth = auth.clone();
        async move {
            handle(auth, peer, request).await.unwrap_or_else(|e| {
                log!("request failed: {e}");
                text(StatusCode::INTERNAL_SERVER_ERROR, "error")
            })
        }
    })
    .await
}

pub(crate) async fn accept<H, F, B>(listener: TcpListener, handler: H) -> Result<()>
where
    H: Fn(SocketAddr, Request<Incoming>) -> F + Clone + Send + 'static,
    F: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    loop {
        // Failures such as running out of handles pass; the server must not end.
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                log!("accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let handler = handler.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request| {
                let response = handler(peer, request);
                async move { Ok::<_, Infallible>(response.await) }
            });
            let connection = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .with_upgrades();
            if let Err(e) = connection.await {
                log!("connection error: {e}");
            }
        });
    }
}
