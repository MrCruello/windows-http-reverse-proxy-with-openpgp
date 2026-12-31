//! A running gateway for the tests to talk to.
#![allow(dead_code)]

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

pub const ORIGIN: &str = "https://auth.example.test";
pub const HOST: &str = "auth.example.test";

pub fn password() -> Password {
    Password::from("a test passphrase")
}

pub struct Server {
    pub address: SocketAddr,
    pub auth: Arc<Auth>,
    pub database: std::path::PathBuf,
    pub fingerprint: String,
    pub dir: tempfile::TempDir,
}

pub fn start() -> Server {
    let dir = tempfile::tempdir().unwrap();
    let database = dir.path().join("gateway.db");
    let store = Store::open(&database).unwrap();
    let fingerprint = Auth::setup(&store, ORIGIN, &password()).unwrap();
    let auth = Arc::new(Auth::load(store, &password()).unwrap());

    let (send, receive) = std::sync::mpsc::channel();
    let served = auth.clone();
    std::thread::spawn(move || {
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let listener = web::bind("127.0.0.1:0".parse().unwrap()).await.unwrap();
            send.send(listener.local_addr().unwrap()).unwrap();
            web::serve(served, listener).await.unwrap();
        });
    });
    Server {
        address: receive.recv().unwrap(),
        database,
        fingerprint,
        dir,
        auth,
    }
}

impl Server {
    pub fn gateway(&self) -> Gateway {
        Gateway::new(ORIGIN, Some(&self.address.to_string())).unwrap()
    }

    pub fn store(&self) -> Store {
        Store::open(&self.database).unwrap()
    }

    pub fn enroll(&self, name: &str, home: &Path) {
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

    pub fn request(&self, method: &str, path: &str) -> RequestBuilder {
        let url = format!("http://{}{path}", self.address);
        Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap()
            .request(method.parse().unwrap(), url)
            .header("host", HOST)
    }

    pub fn redeem(&self, code: &str, origin: &str) -> reqwest::blocking::Response {
        self.request("POST", "/.pgp-gateway/api/redeem")
            .header("origin", origin)
            .body(code.to_string())
            .send()
            .unwrap()
    }

    pub fn me(&self, cookie: &str) -> u16 {
        self.request("GET", "/.pgp-gateway/api/me")
            .header("cookie", cookie)
            .send()
            .unwrap()
            .status()
            .as_u16()
    }
}
