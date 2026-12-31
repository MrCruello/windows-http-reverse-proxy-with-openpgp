//! Who may use the admin interface.

mod common;

use std::time::{Duration, SystemTime};

use common::*;

struct Admin {
    server: Server,
}

impl Admin {
    /// An administrator `root` and an ordinary user `alice`.
    fn new() -> Self {
        let server = start();
        let store = server.store();
        let now = SystemTime::now();
        for (name, admin) in [("root", true), ("alice", false)] {
            store.add_invite(name, name, admin, now).unwrap();
            store.redeem_invite(name, name, b"cert", now).unwrap();
        }
        let app = "127.0.0.1:1".parse().unwrap();
        store
            .add_app("wiki", "https://wiki.example.test", app, app)
            .unwrap();
        Admin { server }
    }

    /// A session cookie for a sign-in that happened `age` ago.
    fn session(&self, name: &str, age: Duration) -> String {
        let store = self.server.store();
        let user = store.user_named(name).unwrap().unwrap().id;
        let token = format!("{name}-{}", age.as_secs());
        store
            .add_session(&token, user, SystemTime::now() - age)
            .unwrap();
        format!("__Host-pgpgw={token}")
    }

    fn state(&self, cookie: &str) -> (u16, String) {
        let response = self
            .server
            .request("GET", "/.pgp-gateway/api/admin/state")
            .header("cookie", cookie)
            .send()
            .unwrap();
        (response.status().as_u16(), response.text().unwrap())
    }

    fn act(&self, action: &str, body: &str, cookie: &str, origin: Option<&str>) -> u16 {
        let path = format!("/.pgp-gateway/api/admin/{action}");
        let mut request = self
            .server
            .request("POST", &path)
            .header("cookie", cookie)
            .body(body.to_string());
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        request.send().unwrap().status().as_u16()
    }
}

const NOW: Duration = Duration::ZERO;

#[test]
fn only_an_administrator_gets_in() {
    let a = Admin::new();
    let alice = a.session("alice", NOW);
    for cookie in ["", "__Host-pgpgw=made-up", &alice] {
        assert_eq!(a.state(cookie).0, 403);
        assert_eq!(a.act("grant", "alice\nwiki", cookie, Some(ORIGIN)), 403);
    }
    assert!(a.server.store().users().unwrap()[0].apps.is_empty());
}

#[test]
fn changes_need_a_recent_signature_and_our_own_page() {
    let a = Admin::new();
    let old = a.session("root", Duration::from_secs(600));
    assert_eq!(a.state(&old).0, 200);
    assert_eq!(a.act("grant", "alice\nwiki", &old, Some(ORIGIN)), 403);

    let fresh = a.session("root", NOW);
    assert_eq!(a.act("grant", "alice\nwiki", &fresh, None), 403);
    let evil = Some("https://evil.example");
    assert_eq!(a.act("grant", "alice\nwiki", &fresh, evil), 403);
    assert!(a.server.store().users().unwrap()[0].apps.is_empty());
}

#[test]
fn an_administrator_manages_users_and_it_is_audited() {
    let a = Admin::new();
    let root = a.session("root", NOW);
    let ok = Some(ORIGIN);
    assert_eq!(a.act("invite", "bob\nfalse", &root, ok), 200);
    assert_eq!(a.act("grant", "alice\nwiki", &root, ok), 200);
    let (_, state) = a.state(&root);
    assert!(
        state.contains(r#""apps":["wiki"],"name":"alice""#),
        "{state}"
    );
    assert_eq!(a.act("revoke", "alice\nwiki", &root, ok), 200);
    assert_eq!(a.act("remove", "root", &root, ok), 400, "removing yourself");
    assert_eq!(a.act("remove", "alice", &root, ok), 200);
    assert_eq!(a.act("invite", "not a name\nfalse", &root, ok), 400);

    let (_, state) = a.state(&root);
    assert!(!state.contains("alice\",\"admin"), "{state}");
    assert!(state.contains("alice wiki (by root)"), "{state}");
}
