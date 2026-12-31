//! Messages go to the terminal, or to a file when running as a service.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

/// Anyone who can reach the gateway can cause a line, so the file is capped.
const MAX_LOG: u64 = 10 * 1024 * 1024;

static LOG: OnceLock<(PathBuf, Mutex<File>)> = OnceLock::new();

fn append(path: &PathBuf) -> std::io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

pub fn to_file(path: PathBuf) -> std::io::Result<()> {
    let file = append(&path)?;
    let _ = LOG.set((path, Mutex::new(file)));
    Ok(())
}

pub fn line(message: std::fmt::Arguments) {
    let Some((path, file)) = LOG.get() else {
        eprintln!("{message}");
        return;
    };
    let Ok(mut file) = file.lock() else { return };
    if file.metadata().is_ok_and(|m| m.len() > MAX_LOG) {
        // Keep one older file.
        let _ = fs::rename(path, path.with_extension("log.old"));
        if let Ok(new) = append(path) {
            *file = new;
        }
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let _ = writeln!(file, "{} {message}", now.map_or(0, |d| d.as_secs()));
}

#[macro_export]
macro_rules! log {
    ($($argument:tt)*) => { $crate::logging::line(format_args!($($argument)*)) };
}
