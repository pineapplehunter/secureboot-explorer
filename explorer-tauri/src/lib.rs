use serde::{Deserialize, Serialize};

mod commands;

pub use commands::*;

#[derive(Debug, Clone, Serialize)]
pub struct Entry {
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleXref {
    pub measured_and_loaded: Vec<String>,
    pub loaded_not_measured: Vec<String>,
    pub measured_not_loaded: Vec<String>,
    pub hash_verified: Vec<HashResult>,
    pub hash_mismatched: Vec<HashResult>,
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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            commands::load_uefi_log,
            commands::load_ima_log,
            commands::cross_reference_modules,
            commands::read_tpm_pcrs,
            commands::save_ak,
            commands::create_tpm_quote,
            commands::read_ek_cert,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
