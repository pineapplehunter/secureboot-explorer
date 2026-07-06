#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use color_eyre::eyre::Context;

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
    // "XDG_CACHE_HOME",
    "XDG_RUNTIME_DIR",
];

#[cfg(target_os = "linux")]
fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

#[cfg(target_os = "linux")]
fn relaunch_as_root() -> color_eyre::Result<()> {
    if is_root() {
        return Ok(());
    }

    let exe = std::env::current_exe().wrap_err("locate executable")?;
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

    let status = command.status().wrap_err("failed to execute pkexec")?;

    std::process::exit(status.code().unwrap_or(1));
}

fn run_cross_reference_mode() -> color_eyre::Result<()> {
    let result = secureboot_toolbox_lib::cross_reference_modules_blocking()?;
    println!(
        "{}",
        serde_json::to_string(&result).wrap_err("serialize cross-reference result")?
    );
    Ok(())
}

fn main() {
    color_eyre::install().expect("setup color-eyre for error reporting");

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

    if let Err(err) = secureboot_toolbox_lib::run() {
        eprintln!("{err:?}");
        std::process::exit(1);
    }
}
