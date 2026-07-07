#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use color_eyre::eyre::Context;

extern crate secureboot_explorer as app;

fn run_cross_reference_mode() -> color_eyre::Result<()> {
    let result = app::cross_reference_modules_blocking()?;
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

    if let Err(err) = app::run() {
        eprintln!("{err:?}");
        std::process::exit(1);
    }
}
