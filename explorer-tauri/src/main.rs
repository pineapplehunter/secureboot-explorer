#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(target_os = "linux")]
use std::{ffi::OsString, process::Command};

#[cfg(target_os = "linux")]
const ENV_KEEP: &[&str] = &[
    // "DISPLAY",
    "WAYLAND_DISPLAY",
    // "XAUTHORITY",
    // "DBUS_SESSION_BUS_ADDRESS",
    // "XDG_RUNTIME_DIR",
    // "HOME",
    // "PATH",
    // "LANG",
    // "LC_ALL",
    // "LC_CTYPE",
    // "TERM",
    // "COLORTERM",
    // "SSH_AUTH_SOCK",
    "XDG_RUNTIME_DIR",
];

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
fn relaunch_as_root() -> Result<(), String> {
    if is_root() {
        return Ok(());
    }

    let exe = std::env::current_exe().map_err(|e| format!("locate executable: {e}"))?;
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();

    let mut command = Command::new("pkexec");
    command.arg("env");

    for key in ENV_KEEP {
        if let Some(value) = std::env::var_os(key) {
            let mut pair = OsString::from(key);
            pair.push("=");
            pair.push(value);
            command.arg(pair);
        }
    }

    command.arg(exe);
    command.args(args);

    let status = command
        .status()
        .map_err(|e| format!("failed to execute pkexec: {e}"))?;

    std::process::exit(status.code().unwrap_or(1));
}

fn run_cross_reference_mode() -> Result<(), String> {
    let result = secureboot_toolbox_lib::cross_reference_modules_blocking()?;
    println!(
        "{}",
        serde_json::to_string(&result)
            .map_err(|e| format!("serialize cross-reference result: {e}"))?
    );
    Ok(())
}

fn main() {
    if std::env::var_os("SECUREBOOT_TOOLBOX_XREF").is_some() {
        if let Err(err) = run_cross_reference_mode() {
            eprintln!("cross_reference_modules failed: {err}");
            std::process::exit(1);
        }
        return;
    }

    #[cfg(target_os = "linux")]
    {
        relaunch_as_root().expect("failed to re-exec via pkexec");
    }

    secureboot_toolbox_lib::run();
}
