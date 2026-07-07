use color_eyre::{Result, eyre::Context};
use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;
use secureboot_explorer_daemon as daemon;
mod commands;

pub use commands::*;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub label: String,
    pub detail: String,
    pub digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleXref {
    pub loaded_module_count: usize,
    pub checked_loaded_count: usize,
    pub skipped_loaded_count: usize,
    pub measurement_count: usize,
    pub measurement_annotations: Vec<ModuleMeasurementAnnotation>,
    pub measured_and_loaded: Vec<String>,
    pub loaded_not_measured: Vec<String>,
    pub measured_not_loaded: Vec<String>,
    pub hash_verified: Vec<HashResult>,
    pub loaded_not_in_ima_log: Vec<ModuleHashCandidates>,
    pub hash_skipped: Vec<HashSkipped>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashResult {
    pub module: String,
    pub algo: String,
    pub expected_digest: String,
    pub computed_digest: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HashSkipped {
    pub module: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHashCandidates {
    pub module: String,
    pub algo: String,
    pub computed_digests: Vec<String>,
    pub computed_candidates: Vec<ModuleHashCandidate>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHashCandidate {
    pub digest: String,
    pub source: String,
    pub path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleMeasurementAnnotation {
    pub digest: String,
    pub event_name: String,
    pub module: String,
    pub path: String,
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() -> Result<()> {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_thread_names(true)
        .init();

    let run_result = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::load_uefi_log,
            commands::load_ima_log,
            commands::cross_reference_modules,
            commands::read_tpm_pcrs,
            commands::save_ak,
            commands::create_tpm_quote,
            commands::verify_tpm_quote,
            commands::read_ek_cert,
        ])
        .run(tauri::generate_context!());

    let stop_result = daemon::stop_daemon();
    if let Err(err) = stop_result {
        tracing::warn!(error = ?err, "failed to stop daemon on app exit");
    }

    run_result.wrap_err("error while running tauri application")?;

    Ok(())
}
