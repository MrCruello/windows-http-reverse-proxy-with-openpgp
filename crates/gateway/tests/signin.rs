//! Enrollment and sign-in over real HTTP, using the CLI's client code.

mod common;

use common::*;
use pgpgw::Gateway;
use reqwest::blocking::Client;
use sequoia_openpgp::parse::Parse;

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
