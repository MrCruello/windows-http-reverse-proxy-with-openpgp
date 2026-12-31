//! The admin page. Reading needs an administrator's session; changing anything
//! also needs that session to come from a signature in the last five minutes.

use std::time::{Duration, SystemTime};

use anyhow::{bail, Result};
use hyper::StatusCode;
use serde_json::json;

use crate::auth::{new_token, Auth};
use crate::web::{text, Reply};

const FRESH: Duration = Duration::from_secs(5 * 60);

pub const PAGE: &str = r#"<!doctype html><meta charset=utf-8><title>Administration</title>
<h1>Administration</h1><p id=status></p>
<h2>Invite a user</h2>
<form id=invite><input id=name required maxlength=64> <label><input type=checkbox id=admin> administrator</label> <button>Invite</button></form>
<pre id=token></pre>
<h2>Users and access</h2><table id=users></table>
<h2>Audit log</h2><table id=audit></table>
<script src="/.pgp-gateway/admin.js"></script>"#;

// Everything from the server is placed with textContent, never as HTML.
pub const SCRIPT: &str = r#"
const byId = (id) => document.getElementById(id);
const make = (tag, text) => { const e = document.createElement(tag); if (text !== undefined) e.textContent = text; return e; };
const row = (cells) => { const tr = make("tr"); for (const c of cells) { const td = make("td"); td.append(c); tr.append(td); } return tr; };
async function act(action, body) {
  const reply = await fetch("/.pgp-gateway/api/admin/" + action, { method: "POST", body });
  const answer = await reply.text();
  byId("status").textContent = reply.ok ? "Done." : "Refused: " + answer;
  await load();
  return reply.ok ? answer : null;
}
async function load() {
  const reply = await fetch("/.pgp-gateway/api/admin/state");
  if (!reply.ok) { byId("status").textContent = "Sign in as an administrator first: pgpgw login " + location.origin; return; }
  const state = await reply.json();
  const users = byId("users");
  users.replaceChildren(row(["user", "role", ...state.apps, ""]));
  for (const user of state.users) {
    const boxes = state.apps.map((app) => {
      const box = make("input"); box.type = "checkbox"; box.checked = user.apps.includes(app);
      box.setAttribute("aria-label", user.name + " " + app);
      box.onchange = () => act(box.checked ? "grant" : "revoke", user.name + "\n" + app);
      return box;
    });
    const remove = make("button", "Remove " + user.name);
    remove.onclick = () => { if (confirm("Remove " + user.name + "?")) act("remove", user.name); };
    users.append(row([user.name, user.admin ? "administrator" : "user", ...boxes, remove]));
  }
  byId("audit").replaceChildren(...state.audit.map((e) =>
    row([new Date(e.time * 1000).toISOString(), e.event, e.detail])));
}
byId("invite").onsubmit = async (event) => {
  event.preventDefault();
  byId("token").textContent = "";
  const token = await act("invite", byId("name").value + "\n" + byId("admin").checked);
  if (token) byId("token").textContent = "Invite (24 hours, works once): " + token;
};
load();
"#;

/// The administrator behind a session, and whether it is recent enough to
/// change things.
fn administrator(auth: &Auth, session: Option<&str>) -> Result<Option<(String, bool)>> {
    let Some(token) = session else {
        return Ok(None);
    };
    let now = SystemTime::now();
    let Some((user, name)) = auth.store.session(token, now)? else {
        return Ok(None);
    };
    if !auth.store.is_admin(user)? {
        return Ok(None);
    }
    Ok(Some((
        name,
        auth.store.signed_in_since(token, now - FRESH)?,
    )))
}

pub fn state(auth: &Auth, session: Option<&str>) -> Result<Reply> {
    if administrator(auth, session)?.is_none() {
        return Ok(text(StatusCode::FORBIDDEN, "not an administrator"));
    }
    let users: Vec<_> = auth
        .store
        .users()?
        .into_iter()
        .map(|u| json!({ "name": u.name, "admin": u.admin, "apps": u.apps }))
        .collect();
    let apps: Vec<_> = auth.store.apps()?.into_iter().map(|a| a.name).collect();
    let audit: Vec<_> = auth
        .store
        .recent_audit(100)?
        .into_iter()
        .map(|(time, event, detail)| json!({ "time": time, "event": event, "detail": detail }))
        .collect();
    let body = json!({ "users": users, "apps": apps, "audit": audit }).to_string();
    Ok(text(StatusCode::OK, body))
}

pub fn change(auth: &Auth, action: &str, body: &str, session: Option<&str>) -> Result<Reply> {
    let Some((admin, fresh)) = administrator(auth, session)? else {
        return Ok(text(StatusCode::FORBIDDEN, "not an administrator"));
    };
    if !fresh {
        let message = "sign in again (pgpgw login): changes need a recent signature";
        return Ok(text(StatusCode::FORBIDDEN, message));
    }
    // These messages are for an administrator, so they say what went wrong.
    Ok(apply(auth, &admin, action, body)
        .unwrap_or_else(|e| text(StatusCode::BAD_REQUEST, e.to_string())))
}

fn apply(auth: &Auth, admin: &str, action: &str, body: &str) -> Result<Reply> {
    let (first, second) = body.split_once('\n').unwrap_or((body, ""));
    let store = &auth.store;
    let mut answer = String::from("ok");
    match action {
        "invite" => {
            answer = new_token()?;
            store.add_invite(&answer, first, second == "true", SystemTime::now())?;
        }
        "remove" => {
            // Also keeps at least one administrator.
            if first == admin {
                bail!("you cannot remove yourself");
            }
            if !store.remove_user(first)? {
                bail!("no such user");
            }
        }
        "grant" => store.grant(first, second)?,
        "revoke" => {
            if !store.revoke(first, second)? {
                bail!("no such access");
            }
        }
        _ => return Ok(text(StatusCode::NOT_FOUND, "not found")),
    }
    let target = body.replace('\n', " ");
    store.audit(action, &format!("{target} (by {admin})"))?;
    Ok(text(StatusCode::OK, answer))
}
