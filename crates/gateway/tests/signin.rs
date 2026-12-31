//! Enrollment and sign-in over real HTTP, using the CLI's client code.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use pgp_gateway::auth::Auth;
use pgp_gateway::store::Store;
use pgp_gateway::web;
use pgpgw::Gateway;
use reqwest::blocking::{Client, RequestBuilder};
use sequoia_openpgp::crypto::Password;
use sequoia_openpgp::parse::Parse;

const ORIGIN: &str = "https://auth.example.test";
const HOST: &str = "auth.example.test";

fn password() -> Password {
    Password::from("a test passphrase")
}

struct Server {
    address: SocketAddr,
    database: std::path::PathBuf,
    fingerprint: String,
    dir: tempfile::TempDir,
}

fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("gateway.db");
    let store = Store::open(&database).unwrap();
    let fingerprint = Auth::setup(&store, ORIGIN, &password()).unwrap();
    let auth = Arc::new(Auth::load(store, &password()).unwrap());

    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let listener = web::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            send.send(listener.local_addr().unwrap()).unwrap();
            web::serve(auth, listener).await.unwrap();
        });
    });
    Server {
        address: receive.recv().unwrap(),
        database,
        fingerprint,
        dir,
    }
}

impl Server {
    fn gateway(&self) -> Gateway {
        Gateway::new(ORIGIN, Some(&self.address.to_string())).unwrap()
    }

    fn store(&self) -> Store {
        Store::open(&self.database).unwrap()
    }

    fn enroll(&self, name: &str, home: &Path) {
        let token = format!("invite-for-{name}");
        self.store()
            .add_invite(&token, name, false, SystemTime::now())
            .unwrap();
        let gateway = self.gateway();
        let pinned = gateway.key().unwrap();
        assert_eq!(pinned.fingerprint().to_hex(), self.fingerprint);
        let enrolled = gateway.enroll(home, &token, &password(), &pinned).unwrap();
        assert_eq!(enrolled, name);
    }

    fn request(&self, method: &str, path: &str) -> RequestBuilder {
        let url = format!("http://{}{path}", self.address);
        Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .request(method.parse().unwrap(), url)
            .header("host", HOST)
    }

    fn redeem(&self, code: &str, origin: &str) -> reqwest::blocking::Response {
        self.request("POST", "/.pgp-gateway/api/redeem")
            .header("origin", origin)
            .body(code.to_string())
            .send()
            .unwrap()
    }

    fn me(&self, cookie: &str) -> u16 {
        self.request("GET", "/.pgp-gateway/api/me")
            .header("cookie", cookie)
            .send()
            .unwrap()
            .status()
            .as_u16()
    }
}

#[test]
fn enroll_sign_in_and_remove() {
    let server = start();
    let home = server.dir.path().join("alice");
    server.enroll("alice", &home);

    let url = server.gateway().login(&home, &password()).unwrap();
    let code = url
        .strip_prefix(&format!("{ORIGIN}/.pgp-gateway/finish#"))
        .unwrap();

    // Another site cannot spend the code; our own page can, once.
    assert_eq!(server.redeem(code, "https://evil.example").status(), 403);
    let signed_in = server.redeem(code, ORIGIN);
    assert_eq!(signed_in.status(), 200);
    let set_cookie = signed_in.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .to_string();
    for flag in ["__Host-pgpgw=", "Secure", "HttpOnly", "SameSite=Lax"] {
        assert!(set_cookie.contains(flag), "{set_cookie}");
    }
    assert_eq!(server.redeem(code, ORIGIN).status(), 403);

    let cookie = set_cookie.split(';').next().unwrap();
    assert_eq!(server.me(cookie), 200);
    assert!(server.store().remove_user("alice").unwrap());
    assert_eq!(server.me(cookie), 401);
    assert!(server.gateway().login(&home, &password()).is_err());
}

#[test]
fn strangers_and_wrong_requests_are_refused() {
    let server = start();
    let home = server.dir.path().join("bob");
    server.enroll("bob", &home);

    // The invite was used up.
    let gateway = server.gateway();
    let pinned = gateway.key().unwrap();
    let again = server.dir.path().join("again");
    assert!(gateway
        .enroll(&again, "invite-for-bob", &password(), &pinned)
        .is_err());

    // An unknown fingerprint gets a challenge of the same size as a real one.
    let challenge = |fingerprint: String| {
        let response = server
            .request("POST", "/.pgp-gateway/api/challenge")
            .body(fingerprint)
            .send()
            .unwrap();
        assert_eq!(response.status(), 200);
        response.bytes().unwrap().len()
    };
    let known = std::fs::read(home.join("auth.example.test/key.pgp")).unwrap();
    let known = sequoia_openpgp::Cert::from_bytes(&known)
        .unwrap()
        .fingerprint()
        .to_hex();
    let real = challenge(known);
    let decoy = challenge("00".repeat(32));
    assert!(real.abs_diff(decoy) < 100, "{real} and {decoy}");

    let url = format!("http://{}/", server.address);
    let http = Client::builder().no_proxy().build().unwrap();
    let wrong_host = http.get(url).header("host", "other.example").send();
    assert_eq!(wrong_host.unwrap().status(), 421);
    let two_hosts = server
        .request("GET", "/")
        .header("host", "other.example")
        .send();
    assert_eq!(two_hosts.unwrap().status(), 421);
    assert!(Gateway::new(ORIGIN, Some("192.0.2.1:80")).is_err());
    assert!(Gateway::new("http://auth.example.test", None).is_err());
}

#[test]
fn unauthenticated_requests_are_rate_limited() {
    let server = start();
    let limited = (0..40).any(|_| {
        let request = server.request("POST", "/.pgp-gateway/api/preview");
        request.body("x").send().unwrap().status() == 429
    });
    assert!(limited);
}
