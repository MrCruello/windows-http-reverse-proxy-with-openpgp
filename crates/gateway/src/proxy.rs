//! One loopback port per application. Every request is checked for a session,
//! the user, the application and their access before it is passed on.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use anyhow::{anyhow, Result};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::BodyExt;
use hyper::body::{Body, Bytes, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};

use crate::auth::{new_token, Auth, CODE_TTL};
use crate::log;
use crate::store::{App, SESSION_MAX};
use crate::web::{self, cookie, header_str, redirect, text, with_cookie, PREFIX, TIMEOUT};

const SESSION: &str = "__Host-pgpgw_app";
const STATE: &str = "__Host-pgpgw_state";
/// Covers the sign-in cookie too: cookie names starting with this are ours.
const OURS: &str = "__Host-pgpgw";
/// How often an open connection is checked for revoked access.
const RECHECK: Duration = Duration::from_secs(2);

type BoxError = Box<dyn std::error::Error + Send + Sync>;
type ProxyBody = UnsyncBoxBody<Bytes, BoxError>;
type Revoked = Pin<Box<dyn Future<Output = ()> + Send>>;

fn own(response: web::Reply) -> Response<ProxyBody> {
    response.map(|body| body.map_err(BoxError::from).boxed_unsync())
}

/// Completes once the session no longer allows this application.
fn revoked(auth: Arc<Auth>, token: String, app: i64) -> Revoked {
    Box::pin(async move {
        loop {
            tokio::time::sleep(RECHECK).await;
            let now = SystemTime::now();
            // An error counts as revoked.
            let Ok(Some(_)) = auth.store.app_session(&token, app, now, false) else {
                return;
            };
        }
    })
}

/// A response body that stops when access is revoked.
struct Guarded {
    inner: Incoming,
    revoked: Revoked,
}

impl Body for Guarded {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if self.revoked.as_mut().poll(context).is_ready() {
            return Poll::Ready(Some(Err("access was revoked".into())));
        }
        Pin::new(&mut self.inner)
            .poll_frame(context)
            .map_err(BoxError::from)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

/// Headers that belong to one connection and are not passed on.
fn strip_hop_headers(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| name.trim().parse().ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}

/// Removes what a client could use to pose as someone else, and our cookies, so
/// the application never sees a session token.
fn strip_client_headers(headers: &mut HeaderMap) {
    let spoofable: Vec<HeaderName> = headers
        .keys()
        .filter(|name| {
            // Some servers treat `_` and `-` alike.
            let name = name.as_str().replace('_', "-");
            name.starts_with("x-gateway-")
                || name.starts_with("x-forwarded-")
                || name == "x-real-ip"
                || name == "forwarded"
        })
        .cloned()
        .collect();
    for name in spoofable {
        headers.remove(name);
    }
    let kept: Vec<String> = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .map(str::trim)
        .filter(|pair| !pair.is_empty() && !pair.starts_with(OURS))
        .map(str::to_string)
        .collect();
    headers.remove(header::COOKIE);
    if let Ok(value) = HeaderValue::from_str(&kept.join("; ")) {
        if !kept.is_empty() {
            headers.insert(header::COOKIE, value);
        }
    }
}

/// An application must not set or clear the gateway's cookies, and nothing it
/// sends may be cached on the way.
fn protect_response(headers: &mut HeaderMap) {
    let kept: Vec<HeaderValue> = headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter(|v| !v.as_bytes().trim_ascii_start().starts_with(OURS.as_bytes()))
        .cloned()
        .collect();
    headers.remove(header::SET_COOKIE);
    for value in kept {
        headers.append(header::SET_COOKIE, value);
    }
    headers.remove("cdn-cache-control");
    headers.remove("cloudflare-cdn-cache-control");
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// Where to send a visitor who has no session for this application.
fn sign_in(auth: &Auth, app: &App, request: &Request<Incoming>) -> Result<web::Reply> {
    let navigation = request.method() == Method::GET
        && header_str(request, "accept").is_some_and(|a| a.contains("text/html"));
    if !navigation {
        return Ok(text(StatusCode::UNAUTHORIZED, "not signed in"));
    }
    // Reused if present, so that several tabs can sign in at once.
    let state = match cookie(request, STATE).filter(|s| web::is_token(s)) {
        Some(state) => state,
        None => new_token()?,
    };
    // An address too long to carry through sign-in lands on the front page.
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .filter(|p| web::is_local_path(p))
        .unwrap_or("/");
    let path = sequoia_openpgp::fmt::hex::encode(path);
    let location = format!(
        "{}{PREFIX}/authorize?app={}&state={state}&path={path}",
        auth.origin, app.name
    );
    with_cookie(redirect(&location)?, STATE, &state, CODE_TTL.as_secs() * 5)
}

fn callback(auth: &Auth, app: &App, request: &Request<Incoming>) -> Result<web::Reply> {
    let code = request.uri().query().and_then(|q| q.strip_prefix("code="));
    let state = cookie(request, STATE);
    let redeemed = match (code, state) {
        (Some(code), Some(state)) => auth.redeem_app_code(code, app.id, &state),
        _ => Err(anyhow!("missing code or state")),
    };
    let Ok((token, path)) = redeemed else {
        return Ok(text(StatusCode::FORBIDDEN, "refused; open the page again"));
    };
    let response = with_cookie(redirect(&path)?, SESSION, &token, SESSION_MAX.as_secs())?;
    with_cookie(response, STATE, "", 0)
}

fn is_websocket<B>(message: &Request<B>) -> bool {
    header_str_of(message.headers(), header::UPGRADE)
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

fn header_str_of(headers: &HeaderMap, name: HeaderName) -> Option<&str> {
    headers.get(name)?.to_str().ok()
}

async fn handle(
    auth: Arc<Auth>,
    app: Arc<App>,
    peer: SocketAddr,
    mut request: Request<Incoming>,
) -> Result<Response<ProxyBody>> {
    let host = app.origin.trim_start_matches("https://").to_string();
    let hosts = request.headers().get_all(header::HOST).iter().count();
    if hosts != 1 || header_str(&request, "host") != Some(&host) {
        return Ok(own(text(StatusCode::MISDIRECTED_REQUEST, "unknown host")));
    }
    // Only ordinary paths: no CONNECT, `*` or absolute addresses.
    if request.uri().authority().is_some() || !request.uri().path().starts_with('/') {
        return Ok(own(text(StatusCode::BAD_REQUEST, "bad request")));
    }
    if let Some(path) = request.uri().path().strip_prefix(PREFIX) {
        return Ok(own(match (request.method(), path) {
            (&Method::GET, "/callback") => callback(&auth, &app, &request)?,
            _ => text(StatusCode::NOT_FOUND, "not found"),
        }));
    }

    let token = cookie(&request, SESSION).unwrap_or_default();
    let now = SystemTime::now();
    let Some((user_id, user)) = auth.store.app_session(&token, app.id, now, true)? else {
        return Ok(own(sign_in(&auth, &app, &request)?));
    };

    // SameSite=Lax still sends the cookie from neighbouring names, such as
    // another protected application. Browsers send Origin with such requests.
    if ![Method::GET, Method::HEAD, Method::OPTIONS].contains(request.method())
        && header_str(&request, "origin").is_some_and(|o| o != app.origin)
        && header_str(&request, "sec-fetch-site") != Some("same-origin")
    {
        return Ok(own(text(StatusCode::FORBIDDEN, "wrong origin")));
    }

    let websocket = is_websocket(&request);
    // Browsers always send Origin on a WebSocket. Without this check a page on a
    // neighbouring domain could open one with the visitor's cookie.
    if websocket && header_str(&request, "origin") != Some(&app.origin) {
        return Ok(own(text(StatusCode::FORBIDDEN, "wrong origin")));
    }
    let browser_side = websocket.then(|| hyper::upgrade::on(&mut request));

    let client = header_str(&request, "cf-connecting-ip")
        .map_or_else(|| peer.ip().to_string(), str::to_string);
    let (mut parts, body) = request.into_parts();
    strip_hop_headers(&mut parts.headers);
    strip_client_headers(&mut parts.headers);
    parts.uri = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .parse()?;
    for (name, value) in [
        ("x-gateway-user", user),
        ("x-gateway-user-id", user_id.to_string()),
        ("x-forwarded-for", client.clone()),
        ("x-real-ip", client),
        ("x-forwarded-proto", "https".to_string()),
        ("x-forwarded-host", host),
    ] {
        parts.headers.insert(name, value.parse()?);
    }
    if websocket {
        let upgrade = HeaderValue::from_static("upgrade");
        parts.headers.insert(header::CONNECTION, upgrade);
        let protocol = HeaderValue::from_static("websocket");
        parts.headers.insert(header::UPGRADE, protocol);
    }

    let mut stop = revoked(auth.clone(), token.clone(), app.id);
    let forward = async {
        let stream = tokio::time::timeout(TIMEOUT, TcpStream::connect(app.upstream)).await??;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(stream)).await?;
        tokio::spawn(connection.with_upgrades());
        Ok::<_, anyhow::Error>(
            sender
                .send_request(Request::from_parts(parts, body))
                .await?,
        )
    };
    let mut response = tokio::select! {
        result = forward => match result {
            Ok(response) => response,
            Err(e) => {
                log!("{}: upstream failed: {e}", app.name);
                return Ok(own(text(StatusCode::BAD_GATEWAY, "application unavailable")));
            }
        },
        () = &mut stop => return Ok(own(text(StatusCode::UNAUTHORIZED, "access was revoked"))),
    };

    if response.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(browser_side) = browser_side else {
            return Ok(own(text(StatusCode::BAD_GATEWAY, "unexpected upgrade")));
        };
        let application_side = hyper::upgrade::on(&mut response);
        tokio::spawn(async move {
            let (Ok(browser), Ok(application)) = (browser_side.await, application_side.await)
            else {
                return;
            };
            let (mut browser, mut application) = (TokioIo::new(browser), TokioIo::new(application));
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut browser, &mut application) => {}
                () = stop => {}
            }
        });
        // Keeps Connection and Upgrade, which the browser needs.
        protect_response(response.headers_mut());
        return Ok(response.map(|body| body.map_err(BoxError::from).boxed_unsync()));
    }

    strip_hop_headers(response.headers_mut());
    protect_response(response.headers_mut());
    Ok(response.map(|inner| {
        Guarded {
            inner,
            revoked: stop,
        }
        .boxed_unsync()
    }))
}

pub async fn serve(auth: Arc<Auth>, app: App, listener: TcpListener) -> Result<()> {
    let app = Arc::new(app);
    web::accept(listener, move |peer, request| {
        let (auth, app) = (auth.clone(), app.clone());
        async move {
            handle(auth, app, peer, request).await.unwrap_or_else(|e| {
                log!("request failed: {e}");
                own(text(StatusCode::INTERNAL_SERVER_ERROR, "error"))
            })
        }
    })
    .await
}
