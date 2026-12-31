//! The gateway: sign-in, and a reverse proxy in front of each application.

pub mod admin;
pub mod auth;
pub mod logging;
pub mod proxy;
pub mod server;
pub mod store;
pub mod web;
#[cfg(windows)]
pub mod winsvc;
