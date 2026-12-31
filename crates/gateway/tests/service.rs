//! Enrolls and signs in against an installed, running gateway. CI runs this
//! against the Windows service; it is skipped otherwise.

use std::time::Duration;

use pgpgw::Gateway;
use sequoia_openpgp::crypto::Password;

#[test]
#[ignore = "needs a running gateway"]
fn sign_in_to_the_installed_gateway() {
    let variable = |name: &str| std::env::var(name).unwrap_or_else(|_| panic!("set {name}"));
    let gateway = Gateway::new("https://auth.example.test", Some("127.0.0.1:7000")).unwrap();
    let mut pinned = gateway.key();
    for _ in 0..60 {
        if pinned.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(500));
        pinned = gateway.key();
    }
    let pinned = pinned.expect("the gateway did not answer");
    assert_eq!(pinned.fingerprint().to_hex(), variable("PGPGW_FINGERPRINT"));

    let home = tempfile::tempdir().unwrap();
    let password = Password::from("a test passphrase");
    let token = variable("PGPGW_TOKEN");
    gateway
        .enroll(home.path(), &token, &password, &pinned)
        .unwrap();
    let url = gateway.login(home.path(), &password).unwrap();
    assert!(url.starts_with("https://auth.example.test/.pgp-gateway/finish#"));
}
