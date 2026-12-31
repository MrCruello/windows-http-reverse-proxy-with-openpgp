//! One visitor must not be able to stop everyone else from signing in.

mod common;

use common::*;

#[test]
fn addresses_in_one_ipv6_network_share_a_limit() {
    let server = start();
    let allowed = (0..100)
        .filter(|i| server.auth.allow(&format!("2001:db8:1:2::{i:x}")))
        .count();
    assert_eq!(allowed, 30);
    assert!(server.auth.allow("2001:db8:1:3::1"), "another network");
}

#[test]
fn a_full_client_table_does_not_refuse_newcomers() {
    let server = start();
    for i in 0..10_000u32 {
        server.auth.allow(&std::net::Ipv4Addr::from(i).to_string());
    }
    assert!(server.auth.allow("192.0.2.1"));
}

#[test]
fn a_flood_of_unanswered_challenges_does_not_block_sign_in() {
    let server = start();
    let unknown = "00".repeat(32);
    for _ in 0..1000 {
        server.auth.start_login(&unknown).unwrap();
    }
    server.auth.start_login(&unknown).unwrap();
}
