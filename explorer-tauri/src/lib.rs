use serde::{Deserialize, Serialize};
use tracing_subscriber::EnvFilter;

mod commands;

pub use commands::*;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleXref {
    pub loaded_module_count: usize,
    pub checked_loaded_count: usize,
    pub skipped_loaded_count: usize,
    pub measurement_count: usize,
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let env_filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_thread_names(true)
        .try_init();

    tauri::Builder::default()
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
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
