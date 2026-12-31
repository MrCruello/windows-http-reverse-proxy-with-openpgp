use std::fs;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{bail, Result};
use clap::{Parser, Subcommand};
use pgp_gateway::auth::{new_token, Auth};
#[cfg(windows)]
use pgp_gateway::logging;
use pgp_gateway::server::{self, DATABASE, PASSPHRASE};
use pgp_gateway::store::Store;
use pgp_gateway_protocol::check_origin;
use sequoia_openpgp::crypto::Password;

#[derive(Parser)]
#[command(version, about = "Reverse proxy with OpenPGP sign-in")]
struct Args {
    /// Folder holding the database and key passphrase. Default on Windows:
    /// %ProgramData%\PgpGateway
    #[arg(long)]
    data: Option<PathBuf>,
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
    /// Replace an administrator's account with a new invite.
    RecoverAdmin { name: String },
    /// Delete a user and end their sessions.
    Remove { name: String },
    /// Protect an application. Restart `run` afterwards.
    AddApp {
        name: String,
        /// Public address, such as https://wiki.example.com
        #[arg(long)]
        origin: String,
        /// Loopback address for cloudflared to reach, such as 127.0.0.1:7001
        #[arg(long)]
        listen: SocketAddr,
        /// Where the application listens, such as 127.0.0.1:3000
        #[arg(long)]
        upstream: SocketAddr,
    },
    /// Stop protecting an application. Restart `run` afterwards.
    RemoveApp { name: String },
    /// Let a user into an application.
    Grant { user: String, app: String },
    /// Take access away, closing open connections.
    Revoke { user: String, app: String },
    /// Serve the sign-in port and every application.
    Run {
        #[arg(long, default_value = "127.0.0.1:7000")]
        listen: SocketAddr,
    },
    /// Install the Windows service (elevated prompt, after setup).
    #[cfg(windows)]
    Install {
        #[arg(long, default_value = "127.0.0.1:7000")]
        listen: SocketAddr,
    },
    /// Remove the Windows service. The data is kept.
    #[cfg(windows)]
    Uninstall,
    /// Start the Windows service.
    #[cfg(windows)]
    Start,
    /// Stop the Windows service.
    #[cfg(windows)]
    Stop,
    /// What the service manager runs.
    #[cfg(windows)]
    #[command(hide = true)]
    Service {
        #[arg(long)]
        listen: SocketAddr,
    },
    /// Print the version.
    Version,
}

fn create_passphrase(data: &Path) -> Result<Password> {
    let token = new_token()?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(data.join(PASSPHRASE))?
        .write_all(token.as_bytes())?;
    Ok(Password::from(token))
}

fn default_data() -> PathBuf {
    #[cfg(windows)]
    return pgp_gateway::winsvc::default_data();
    #[cfg(not(windows))]
    return PathBuf::from("pgp-gateway-data");
}

/// The data folder, private before anything is written to it.
fn create_data_folder(data: &Path) -> Result<()> {
    #[cfg(windows)]
    pgp_gateway::winsvc::secure_new_folder(data)?;
    #[cfg(unix)]
    {
        fs::create_dir_all(data)?;
        fs::set_permissions(data, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    }
    Ok(())
}

fn setup(data: &Path, origin: &str) -> Result<()> {
    let origin = origin.trim_end_matches('/');
    check_origin(origin)?;
    let database = data.join(DATABASE);
    if database.exists() {
        bail!("already set up");
    }
    create_data_folder(data)?;
    let store = Store::open(&database)?;
    let password = create_passphrase(data)?;
    let fingerprint = Auth::setup(&store, origin, &password)?;
    println!("Gateway key fingerprint (users confirm this when they enroll):");
    println!("{fingerprint}");
    Ok(())
}

fn invite(store: &Store, name: &str, admin: bool) -> Result<()> {
    let token = new_token()?;
    store.add_invite(&token, name, admin, SystemTime::now())?;
    store.audit("invited", name)?;
    println!("Invite for {name}, valid for 24 hours, works once:\n{token}");
    Ok(())
}

#[cfg(windows)]
fn run_as_service(data: PathBuf, listen: SocketAddr) -> Result<()> {
    logging::to_file(data.join("gateway.log"))?;
    pgp_gateway::winsvc::dispatch(Box::new(move |stopped| {
        let runtime = tokio::runtime::Runtime::new()?;
        runtime.block_on(server::run(&data, listen, stopped))
    }))
}

fn main() -> Result<()> {
    let args = Args::parse();
    let data = args.data.unwrap_or_else(default_data);
    match args.command {
        Command::Setup { origin } => return setup(&data, &origin),
        Command::Version => {
            println!("pgp-gateway {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        #[cfg(windows)]
        Command::Install { listen } => {
            pgp_gateway::winsvc::install(&data, &listen.to_string())?;
            println!("Installed. Start it with: pgp-gateway start");
            return Ok(());
        }
        #[cfg(windows)]
        Command::Uninstall => return pgp_gateway::winsvc::uninstall(),
        #[cfg(windows)]
        Command::Start => return pgp_gateway::winsvc::start(),
        #[cfg(windows)]
        Command::Stop => return pgp_gateway::winsvc::stop(),
        #[cfg(windows)]
        Command::Service { listen } => return run_as_service(data, listen),
        _ => {}
    }

    let database = data.join(DATABASE);
    if !database.exists() {
        bail!("no database in {}; run setup first", data.display());
    }
    if let Command::Run { listen } = args.command {
        let runtime = tokio::runtime::Runtime::new()?;
        return runtime.block_on(server::run(&data, listen, tokio::signal::ctrl_c()));
    }
    let store = Store::open(&database)?;
    match args.command {
        Command::Invite { name, admin } => invite(&store, &name, admin)?,
        // For when no administrator can sign in any more.
        Command::RecoverAdmin { name } => {
            store.remove_user(&name)?;
            store.audit("admin-recovery", &name)?;
            invite(&store, &name, true)?;
        }
        Command::Remove { name } => {
            if !store.remove_user(&name)? {
                bail!("no user named {name}");
            }
            store.audit("removed", &name)?;
        }
        Command::AddApp {
            name,
            origin,
            listen,
            upstream,
        } => {
            let origin = origin.trim_end_matches('/');
            check_origin(origin)?;
            store.add_app(&name, origin, listen, upstream)?;
            store.audit("app-added", &name)?;
        }
        Command::RemoveApp { name } => {
            if !store.remove_app(&name)? {
                bail!("no application named {name}");
            }
            store.audit("app-removed", &name)?;
        }
        Command::Grant { user, app } => {
            store.grant(&user, &app)?;
            store.audit("granted", &format!("{user} {app}"))?;
        }
        Command::Revoke { user, app } => {
            if !store.revoke(&user, &app)? {
                bail!("{user} has no access to {app}");
            }
            store.audit("revoked", &format!("{user} {app}"))?;
        }
        _ => unreachable!("handled above"),
    }
    Ok(())
}
