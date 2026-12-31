//! Windows: the locked-down data folder and the service itself. The service
//! runs as its own virtual account, which can reach the data folder and
//! nothing else special.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceSidType, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

const NAME: &str = "PgpGateway";
const ACCOUNT: &str = r"NT SERVICE\PgpGateway";
// Well-known SIDs, which do not depend on the display language.
const ADMINISTRATORS: &str = "*S-1-5-32-544";
const SYSTEM: &str = "*S-1-5-18";

fn folder_from(variable: &str) -> Result<PathBuf> {
    let value = std::env::var_os(variable).with_context(|| format!("{variable} is not set"))?;
    Ok(PathBuf::from(value))
}

pub fn default_data() -> PathBuf {
    folder_from("ProgramData")
        .unwrap_or_else(|_| PathBuf::from(r"C:\ProgramData"))
        .join(NAME)
}

/// Runs a Windows tool by its full path, so nothing else can be picked up.
fn system(tool: &str) -> Result<Command> {
    Ok(Command::new(
        folder_from("SystemRoot")?.join("System32").join(tool),
    ))
}

fn icacls(path: &Path, arguments: &[&str]) -> Result<()> {
    let output = system("icacls.exe")?.arg(path).args(arguments).output()?;
    if !output.status.success() {
        bail!(
            "icacls {arguments:?} failed (is this an elevated prompt?): {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(())
}

fn is_empty(folder: &Path) -> Result<bool> {
    Ok(std::fs::read_dir(folder)?.next().is_none())
}

/// Creates the data folder for administrators and SYSTEM only, before any
/// secret is written into it. Ordinary users can create folders under
/// ProgramData, so one that already has content is not trusted.
pub fn secure_new_folder(folder: &Path) -> Result<()> {
    if let Ok(found) = std::fs::symlink_metadata(folder) {
        // Junctions count as links here.
        if found.file_type().is_symlink() || !found.is_dir() || !is_empty(folder)? {
            bail!(
                "{} already exists. If it is not from this program, delete it and run setup again",
                folder.display()
            );
        }
    }
    std::fs::create_dir_all(folder)?;
    icacls(folder, &["/setowner", ADMINISTRATORS])?;
    // Drop anything set explicitly, then inheritance, then grant.
    icacls(folder, &["/reset"])?;
    let admins = format!("{ADMINISTRATORS}:(OI)(CI)F");
    let system = format!("{SYSTEM}:(OI)(CI)F");
    icacls(
        folder,
        &["/inheritance:r", "/grant:r", &admins, "/grant:r", &system],
    )?;
    if !is_empty(folder)? {
        bail!("{} changed while being secured", folder.display());
    }
    Ok(())
}

/// Refuses a data folder that an ordinary user controls.
fn check_owner(folder: &Path) -> Result<()> {
    let output = system(r"WindowsPowerShell\v1.0\powershell.exe")?
        .args(["-NoProfile", "-NonInteractive", "-Command"])
        .arg(
            "(Get-Acl -LiteralPath $env:PGPGW_FOLDER)\
             .GetOwner([System.Security.Principal.SecurityIdentifier]).Value",
        )
        // Passed in the environment so the path is never read as script.
        .env("PGPGW_FOLDER", folder)
        .env_remove("PSModulePath")
        .output()?;
    let owner = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !["S-1-5-32-544", "S-1-5-18"].contains(&owner.as_str()) {
        bail!(
            "{} is not owned by Administrators (owner: {owner}); run setup on a new folder",
            folder.display()
        );
    }
    Ok(())
}

pub fn install(data: &Path, listen: &str) -> Result<()> {
    check_owner(data)?;
    if !data.join("gateway.db").exists() {
        bail!("run setup first");
    }
    // A copy under Program Files: a service must not run a file that ordinary
    // users can replace.
    let program = folder_from("ProgramFiles")?.join(NAME);
    std::fs::create_dir_all(&program)?;
    let executable = program.join("pgp-gateway.exe");
    let current = std::env::current_exe()?;
    if current != executable {
        std::fs::copy(&current, &executable).context("cannot copy the program")?;
    }

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("cannot manage services (is this an elevated prompt?)")?;
    let info = ServiceInfo {
        name: NAME.into(),
        display_name: "PGP Gateway".into(),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: executable,
        launch_arguments: vec![
            "--data".into(),
            std::path::absolute(data)?.into(),
            "service".into(),
            "--listen".into(),
            listen.into(),
        ],
        dependencies: vec![],
        account_name: Some(ACCOUNT.into()),
        account_password: None,
    };
    let service = manager.create_service(&info, ServiceAccess::CHANGE_CONFIG)?;
    service.set_description("Reverse proxy with OpenPGP sign-in")?;
    service.set_config_service_sid_info(ServiceSidType::Unrestricted)?;
    // The account exists only once the service does.
    let grant = format!("{ACCOUNT}:(OI)(CI)M");
    icacls(data, &["/grant", &grant])?;
    Ok(())
}

fn open(access: ServiceAccess) -> Result<windows_service::service::Service> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    manager
        .open_service(NAME, access)
        .context("cannot open the service (installed? elevated prompt?)")
}

pub fn start() -> Result<()> {
    open(ServiceAccess::START)?.start::<&str>(&[])?;
    Ok(())
}

pub fn stop() -> Result<()> {
    let service = open(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)?;
    if service.query_status()?.current_state != ServiceState::Stopped {
        service.stop()?;
    }
    for _ in 0..100 {
        if service.query_status()?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("the service did not stop")
}

/// Removes the service and keeps the data.
pub fn uninstall() -> Result<()> {
    stop()?;
    open(ServiceAccess::DELETE)?.delete()?;
    Ok(())
}

/// What the service does: serve until the channel says to stop.
type Body = Box<dyn Fn(tokio::sync::oneshot::Receiver<()>) -> Result<()> + Send + Sync>;
static BODY: OnceLock<Body> = OnceLock::new();

define_windows_service!(service_entry, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service() {
        crate::log!("service failed: {e:#}");
    }
}

fn run_service() -> Result<()> {
    let (stop, stopped) = tokio::sync::oneshot::channel();
    let stop = std::sync::Mutex::new(Some(stop));
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            if let Some(stop) = stop.lock().ok().and_then(|mut s| s.take()) {
                let _ = stop.send(());
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })?;
    let status = |state: ServiceState, code: u32| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    handle.set_service_status(status(ServiceState::Running, 0))?;
    let result = BODY.get().context("no service body")?(stopped);
    handle.set_service_status(status(ServiceState::Stopped, u32::from(result.is_err())))?;
    result
}

/// Hands the process to the service manager. Only it can call this usefully.
pub fn dispatch(body: Body) -> Result<()> {
    if BODY.set(body).is_err() {
        bail!("already running");
    }
    service_dispatcher::start(NAME, service_entry)?;
    Ok(())
}
