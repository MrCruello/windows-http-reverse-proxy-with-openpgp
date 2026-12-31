//! Shared protocol code for the gateway and the CLI: the algorithm policy,
//! key generation, and the sign-in challenge and response.

mod keys;
mod login;
mod policy;

pub use keys::{check_public_cert, generate_key};
pub use login::{
    check_origin, issue_challenge, open_challenge, respond, Challenge, GatewayKey, Pending,
    Response, CHALLENGE_TTL,
};
pub use policy::GatewayPolicy;
