use std::path::PathBuf;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use pgpgw::Gateway;
use sequoia_openpgp::crypto::Password;

#[derive(Parser)]
#[command(version, about = "Sign in to a pgp-gateway with an OpenPGP key")]
struct Args {
    /// Where keys are kept. Default: the user's application data folder.
    #[arg(long)]
    home: Option<PathBuf>,
    /// Reach a gateway running on this computer, e.g. 127.0.0.1:7000
    #[arg(long)]
    connect: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a key and register it using an invite.
    Enroll {
        address: String,
        /// The gateway fingerprint your administrator gave you.
        #[arg(long)]
        fingerprint: String,
    },
    /// Sign in and open the browser.
    Login {
        address: String,
        /// Print the sign-in address instead of opening it.
        #[arg(long)]
        no_browser: bool,
    },
}

fn default_home() -> Result<PathBuf> {
    if let Some(appdata) = std::env::var_os("APPDATA") {
        return Ok(PathBuf::from(appdata).join("pgpgw"));
    }
    let home = std::env::var_os("HOME").context("set --home")?;
    Ok(PathBuf::from(home).join(".config/pgpgw"))
}

fn ask(prompt: &str) -> Result<String> {
    Ok(rpassword::prompt_password(prompt)?)
}

fn main() -> Result<()> {
    let args = Args::parse();
    let home = match args.home {
        Some(home) => home,
        None => default_home()?,
    };
    match args.command {
        Command::Enroll {
            address,
            fingerprint,
        } => {
            let gateway = Gateway::new(&address, args.connect.as_deref())?;
            let key = gateway.key()?;
            let expected: String = fingerprint.split_whitespace().collect();
            if !key.fingerprint().to_hex().eq_ignore_ascii_case(&expected) {
                bail!(
                    "gateway fingerprint does not match: it sent {}",
                    key.fingerprint().to_hex()
                );
            }
            // Not on the command line, where other programs could read it.
            let token = ask("Invite token: ")?;
            let password = ask("New passphrase for your key: ")?;
            if password.chars().count() < 12 {
                bail!("use at least 12 characters");
            }
            if ask("Repeat passphrase: ")? != password {
                bail!("the passphrases differ");
            }
            let name = gateway.enroll(&home, &token, &Password::from(password), &key)?;
            println!("Enrolled as {name}.");
        }
        Command::Login {
            address,
            no_browser,
        } => {
            let gateway = Gateway::new(&address, args.connect.as_deref())?;
            let password = Password::from(ask("Passphrase: ")?);
            let url = gateway.login(&home, &password)?;
            if no_browser || opener::open_browser(&url).is_err() {
                println!("Open this within 60 seconds:\n{url}");
            }
        }
    }
    Ok(())
}
