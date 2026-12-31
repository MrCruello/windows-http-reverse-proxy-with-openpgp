//! Runs the sign-in port and every application until told to stop.

use std::fs;
use std::future::Future;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result};
use sequoia_openpgp::crypto::Password;

use crate::auth::Auth;
use crate::store::Store;
use crate::{log, proxy, web};

// The passphrase sits beside the database, so the folder's permissions are what
// protects the key.
pub const PASSPHRASE: &str = "gateway.pass";
pub const DATABASE: &str = "gateway.db";

pub async fn run(data: &Path, listen: SocketAddr, stop: impl Future) -> Result<()> {
    let store = Store::open(&data.join(DATABASE))?;
    let passphrase =
        fs::read_to_string(data.join(PASSPHRASE)).context("cannot read the key passphrase")?;
    let auth = Arc::new(Auth::load(store, &Password::from(passphrase))?);
    let listener = web::bind(listen).await?;
    log!("sign-in for {} on {listen}", auth.origin);
    // Bind every port before serving, so a clash is reported at once.
    for app in auth.store.apps()? {
        let listener = web::bind(app.listen).await?;
        log!("{} on {} to {}", app.origin, app.listen, app.upstream);
        tokio::spawn(proxy::serve(auth.clone(), app, listener));
    }
    tokio::select! {
        result = web::serve(auth, listener) => result,
        _ = stop => Ok(()),
    }
}
