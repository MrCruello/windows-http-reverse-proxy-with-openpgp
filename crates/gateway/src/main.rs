use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use pgp_gateway::auth::{new_token, Auth};
use pgp_gateway::store::Store;
use pgp_gateway::web;
use sequoia_openpgp::crypto::Password;

#[derive(Parser)]
#[command(version, about = "Reverse proxy with OpenPGP sign-in")]
struct Args {
    /// Folder holding the database and key passphrase.
    #[arg(long, default_value = "pgp-gateway-data")]
    data: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create the gateway key.
    Setup {
        /// Public address of the sign-in page, such as https://auth.example.com
        #[arg(long)]
        origin: String,
    },
    /// Print a one-time enrollment token.
    Invite {
        name: String,
        #[arg(long)]
        admin: bool,
    },
    /// Delete a user and end their sessions.
    Remove { name: String },
    /// Serve the sign-in port.
    Run {
        #[arg(long, default_value = "127.0.0.1:7000")]
        listen: SocketAddr,
    },
}

// The passphrase sits beside the database, so the folder's permissions are what
// protects the key. The Windows service installer will restrict them.
fn passphrase_file(data: &Path) -> PathBuf {
    data.join("gateway.pass")
}

fn create_passphrase(data: &Path) -> Result<Password> {
    let token = new_token()?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(passphrase_file(data))?
        .write_all(token.as_bytes())?;
    Ok(Password::from(token))
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let database = args.data.join("gateway.db");
    if let Command::Setup { origin } = &args.command {
        fs::create_dir_all(&args.data)?;
        #[cfg(unix)]
        fs::set_permissions(
            &args.data,
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let store = Store::open(&database)?;
        if store.setting("key")?.is_some() {
            bail!("already set up");
        }
        let password = create_passphrase(&args.data)?;
        let fingerprint = Auth::setup(&store, origin.trim_end_matches('/'), &password)?;
        println!("Gateway key fingerprint (users confirm this when they enroll):");
        println!("{fingerprint}");
        return Ok(());
    }
    if !database.exists() {
        bail!("no database in {}; run setup first", args.data.display());
    }
    let store = Store::open(&database)?;
    match args.command {
        Command::Setup { .. } => unreachable!("handled above"),
        Command::Invite { name, admin } => {
            let token = new_token()?;
            store.add_invite(&token, &name, admin, SystemTime::now())?;
            store.audit("invited", &name)?;
            println!("Invite for {name}, valid for 24 hours, works once:\n{token}");
        }
        Command::Remove { name } => {
            if !store.remove_user(&name)? {
                bail!("no user named {name}");
            }
            store.audit("removed", &name)?;
        }
        Command::Run { listen } => {
            let passphrase = fs::read_to_string(passphrase_file(&args.data))
                .context("cannot read the key passphrase")?;
            let auth = Arc::new(Auth::load(store, &Password::from(passphrase))?);
            let listener = web::bind(listen).await?;
            println!("sign-in for {} on {listen}", auth.origin);
            tokio::select! {
                result = web::serve(auth, listener) => result?,
                _ = tokio::signal::ctrl_c() => {}
            }
        }
    }
    Ok(())
}
