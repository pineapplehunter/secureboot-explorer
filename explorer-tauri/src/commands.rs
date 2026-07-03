use std::path::Path;

use bios_parser::parse_boot_log;
use ima_parser::{decode_template_data, parse_all_entries, skip_kexec_header};
use tss_esapi::abstraction::nv;
use tss_esapi::attributes::SessionAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::handles::NvIndexTpmHandle;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, RsaSchemeAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth};
use tss_esapi::structures::{
    Data, HashScheme, PcrSelectionListBuilder, PcrSlot, Public, RsaExponent, RsaScheme,
    SignatureScheme, SymmetricDefinition,
};
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::{
    create_unrestricted_signing_ecc_public, create_unrestricted_signing_rsa_public,
};

use crate::{Entry, HashResult, HashSkipped, ModuleXref};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn data_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let mut dir = std::path::PathBuf::from(home);
    dir.push(".local/share/secureboot-toolbox");
    dir
}

fn read_measurement_file(path: &str) -> Result<Vec<u8>, String> {
    match std::fs::read(path) {
        Ok(data) => return Ok(data),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::PermissionDenied {
                return Err(format!("read error: {e}"));
            }
        }
    }
    let output = std::process::Command::new("sudo")
        .arg("cat")
        .arg(path)
        .output()
        .map_err(|e| format!("sudo failed: {e}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("sudo cat failed: {stderr}"))
    }
}

#[tauri::command]
pub fn load_uefi_log() -> Result<Vec<Entry>, String> {
    let path = "/sys/kernel/security/tpm0/binary_bios_measurements";
    let data = read_measurement_file(path)?;
    let (_remaining, parsed) = parse_boot_log(&data).map_err(|e| format!("BIOS parse: {e}"))?;
    let entries: Vec<Entry> = parsed
        .iter()
        .map(|e| {
            let detail = format!("{e}").replace('\0', " ");
            let raw = detail.lines().next().unwrap_or("");
            let label = if let Some((pcr_part, rest)) = raw.split_once("  ") {
                let typ = rest
                    .split_once("(")
                    .and_then(|(t, _)| t.strip_prefix("type="))
                    .unwrap_or(rest);
                let s = format!("{pcr_part} {typ}");
                s.chars().take(60).collect()
            } else {
                raw.chars().take(60).collect()
            };
            Entry { label, detail }
        })
        .collect();
    Ok(entries)
}

fn detect_ima_hash_algorithm() -> ima_parser::HashAlgorithm {
    use std::str::FromStr;
    let ascii_path = "/sys/kernel/security/integrity/ima/ascii_runtime_measurements";
    let content = match std::fs::read_to_string(ascii_path) {
        Ok(c) => c,
        Err(_) => return ima_parser::HashAlgorithm::Sha256,
    };
    let first_line = content.lines().next().unwrap_or("");
    if first_line.is_empty() {
        return ima_parser::HashAlgorithm::Sha256;
    }
    // ascii format: <pcr> <digest_hex> <template_name> <algo>:<digest> <event_name>
    let fields: Vec<&str> = first_line.splitn(5, ' ').collect();
    if fields.len() < 4 {
        return ima_parser::HashAlgorithm::Sha256;
    }
    let algo_from_field = fields[3].split(':').next().unwrap_or("sha256");
    let algo = match std::str::FromStr::from_str(algo_from_field) {
        Ok(a) => a,
        Err(_) => {
            // ima-ngv2 uses format "ima-ng:<algo>:..."
            let algo_name = algo_from_field
                .split_once(':')
                .and_then(|(_, rest)| rest.split(':').next())
                .unwrap_or("sha256");
            std::str::FromStr::from_str(algo_name).unwrap_or(ima_parser::HashAlgorithm::Sha256)
        }
    };
    algo
}

#[tauri::command]
pub fn load_ima_log() -> Result<Vec<Entry>, String> {
    let path = "/sys/kernel/security/ima/binary_runtime_measurements";
    let data = read_measurement_file(path)?;
    let algo = detect_ima_hash_algorithm();
    let (rest, _header_info) =
        skip_kexec_header(&data).map_err(|e| format!("kexec header: {e}"))?;
    let (_remaining, parsed) =
        parse_all_entries(rest, algo).map_err(|e| format!("IMA parse: {e}"))?;
    let entries: Vec<Entry> = parsed
        .iter()
        .map(|e| {
            let label = format!("PCR={} {}", e.pcr, e.template_name);
            let fields = decode_template_data(&e.template_data, &e.template_name)
                .ok()
                .map(|f| {
                    f.iter()
                        .map(|tf| format!("    {}\n", tf.parsed))
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            let detail = format!(
                "PCR={:2}  template={:<8}  digest={}\n{}",
                e.pcr,
                e.template_name,
                hex(&e.digest),
                fields,
            );
            Entry { label, detail }
        })
        .collect();
    Ok(entries)
}

fn make_context() -> Result<tss_esapi::Context, String> {
    use std::str::FromStr;
    let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
        DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
    ));
    let mut context = tss_esapi::Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

    let session = context
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_256_CFB,
            HashingAlgorithm::Sha256,
        )
        .map_err(|e| format!("start auth session: {e}"))?
        .ok_or("start_auth_session returned None")?;

    let (sess_attrs, sess_mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    context
        .tr_sess_set_attributes(session, sess_attrs, sess_mask)
        .map_err(|e| format!("set session attrs: {e}"))?;

    context.set_sessions((Some(session), None, None));
    Ok(context)
}

fn build_ak_public(key_type: &str) -> Result<Public, String> {
    match key_type {
        "rsa2048" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .map_err(|e| format!("create RSA scheme: {e}"))?,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .map_err(|e| format!("create key template: {e}")),
        "rsa3072" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .map_err(|e| format!("create RSA scheme: {e}"))?,
            RsaKeyBits::Rsa3072,
            RsaExponent::default(),
        )
        .map_err(|e| format!("create key template: {e}")),
        "rsa4096" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .map_err(|e| format!("create RSA scheme: {e}"))?,
            RsaKeyBits::Rsa4096,
            RsaExponent::default(),
        )
        .map_err(|e| format!("create key template: {e}")),
        "ecc256" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .map_err(|e| format!("create key template: {e}")),
        "ecc384" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha384)),
            EccCurve::NistP384,
        )
        .map_err(|e| format!("create key template: {e}")),
        "ecc521" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha512)),
            EccCurve::NistP521,
        )
        .map_err(|e| format!("create key template: {e}")),
        other => Err(format!("unsupported key type: {other}")),
    }
}

fn parse_algo(s: &str) -> Result<HashingAlgorithm, String> {
    match s.to_lowercase().as_str() {
        "sha1" => Ok(HashingAlgorithm::Sha1),
        "sha256" => Ok(HashingAlgorithm::Sha256),
        "sha384" => Ok(HashingAlgorithm::Sha384),
        "sha512" => Ok(HashingAlgorithm::Sha512),
        "sm3_256" => Ok(HashingAlgorithm::Sm3_256),
        other => Err(format!("unsupported algorithm: {other}")),
    }
}

#[tauri::command]
pub fn read_tpm_pcrs() -> Result<Vec<Entry>, String> {
    use std::str::FromStr;
    let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
        DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
    ));
    let mut context = tss_esapi::Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

    let mut entries = Vec::new();
    for chunk in (0..24).collect::<Vec<_>>().chunks(8) {
        let slots: Vec<PcrSlot> = chunk
            .iter()
            .map(|&i| PcrSlot::try_from(1u32 << i).unwrap())
            .collect();

        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .map_err(|e| format!("PCR selection: {e}"))?;

        let (_counter, read_sel, digest_list) = context
            .pcr_read(selection)
            .map_err(|e| format!("PCR read: {e}"))?;

        let actual_pcrs: Vec<u32> = read_sel
            .get_selections()
            .first()
            .map(|sel| {
                sel.selected()
                    .iter()
                    .map(|slot| u32::from(*slot).trailing_zeros())
                    .collect()
            })
            .unwrap_or_default();

        for (i, digest) in digest_list.value().iter().enumerate() {
            let pcr_index = actual_pcrs.get(i).copied().unwrap_or(chunk[i] as u32);
            let hex_val = hex(digest.as_ref());
            entries.push(Entry {
                label: format!("PCR {pcr_index}"),
                detail: format!("PCR {pcr_index}: {hex_val}"),
            });
        }
    }
    entries.sort_by_key(|e| {
        e.label
            .strip_prefix("PCR ")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(0)
    });
    Ok(entries)
}

#[tauri::command]
pub fn save_ak(key_type: String) -> Result<String, String> {
    let mut context = make_context()?;
    let key_public = build_ak_public(&key_type)?;

    let result = context
        .create_primary(Hierarchy::Owner, key_public, None, None, None, None)
        .map_err(|e| format!("create primary: {e}"))?;

    let bytes = result
        .out_public
        .marshall()
        .map_err(|e| format!("marshall public: {e}"))?;

    let dir = data_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("create dir: {e}"))?;
    let path = dir.join("ak.bin");
    std::fs::write(&path, &bytes).map_err(|e| format!("write AK file: {e}"))?;

    Ok(format!("AK saved to {}", path.display()))
}

#[tauri::command]
pub fn create_tpm_quote(nonce: String, alg: String, key_type: String) -> Result<String, String> {
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    let mut context = make_context()?;
    let algo = parse_algo(&alg)?;

    let ak_path = data_dir().join("ak.bin");
    let key_public = if ak_path.exists() {
        let data = std::fs::read(&ak_path).map_err(|e| format!("read AK file: {e}"))?;
        Public::unmarshall(&data).map_err(|e| format!("unmarshall AK public: {e}"))?
    } else {
        let pub_key = build_ak_public(&key_type)?;
        std::fs::create_dir_all(ak_path.parent().unwrap())
            .map_err(|e| format!("create dir: {e}"))?;
        let result = context
            .create_primary(Hierarchy::Owner, pub_key, None, None, None, None)
            .map_err(|e| format!("create primary: {e}"))?;
        let bytes = result
            .out_public
            .marshall()
            .map_err(|e| format!("marshall public: {e}"))?;
        std::fs::write(&ak_path, &bytes).map_err(|e| format!("write AK file: {e}"))?;
        result.out_public
    };

    let key_result = context
        .create_primary(Hierarchy::Owner, key_public, None, None, None, None)
        .map_err(|e| format!("create primary: {e}"))?;

    let slots: Vec<PcrSlot> = (0..24)
        .map(|i| PcrSlot::try_from(1u32 << i).unwrap())
        .collect();

    let selection = PcrSelectionListBuilder::new()
        .with_selection(algo, &slots)
        .build()
        .map_err(|e| format!("PCR selection: {e}"))?;

    let nonce_default = vec![0xFF; 16];
    let qualifying_data = if nonce.is_empty() {
        nonce_default.clone()
    } else {
        let hex_str = nonce.replace(' ', "");
        if !hex_str.len().is_multiple_of(2) {
            return Err("nonce hex must have even length".into());
        }
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("invalid nonce hex: {e}"))?
    };
    let data =
        Data::try_from(qualifying_data.clone()).map_err(|e| format!("qualifying data: {e}"))?;

    let (attest, signature) = context
        .quote(
            key_result.key_handle,
            data,
            SignatureScheme::Null,
            selection,
        )
        .map_err(|e| format!("quote: {e}"))?;

    let attest_bytes = attest
        .marshall()
        .map_err(|e| format!("marshall attest: {e}"))?;
    let sig_bytes = signature
        .marshall()
        .map_err(|e| format!("marshall sig: {e}"))?;

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let out_dir = data_dir();
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("create dir: {e}"))?;
    let quote_path = out_dir.join(format!("quote-{timestamp}.txt"));

    let mut file =
        std::fs::File::create(&quote_path).map_err(|e| format!("create quote file: {e}"))?;
    writeln!(file, "qualifying_data: {}", hex(&qualifying_data))
        .map_err(|e| format!("write qualifying data: {e}"))?;
    writeln!(file, "attestation: {}", hex(&attest_bytes))
        .map_err(|e| format!("write attestation: {e}"))?;
    writeln!(file, "signature: {}", hex(&sig_bytes))
        .map_err(|e| format!("write signature: {e}"))?;

    let display = format!(
        "Nonce: {}\n\nAttestation ({} bytes): {}\nSignature ({} bytes): {}",
        hex(&qualifying_data),
        attest_bytes.len(),
        hex(&attest_bytes),
        sig_bytes.len(),
        hex(&sig_bytes),
    );
    Ok(format!("{display}\n\nSaved to: {}", quote_path.display()))
}

#[tauri::command]
pub fn read_ek_cert() -> Result<String, String> {
    use std::str::FromStr;
    let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
        DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
    ));
    let mut context = tss_esapi::Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

    let nv_index =
        NvIndexTpmHandle::new(0x01C00002).map_err(|e| format!("NvIndexTpmHandle: {e}"))?;

    let data = nv::read_full(&mut context, NvAuth::Owner, nv_index)
        .map_err(|e| format!("NV read EK cert: {e}"))?;

    Ok(hex(&data))
}

struct ModuleMeasurement {
    name: String,
    algo: String,
    digest: Vec<u8>,
}

fn extract_ima_module_measurements(data: &[u8]) -> Result<Vec<ModuleMeasurement>, String> {
    let algo = detect_ima_hash_algorithm();
    let (rest, _header_info) = skip_kexec_header(data).map_err(|e| format!("kexec header: {e}"))?;
    let (_remaining, entries) =
        parse_all_entries(rest, algo).map_err(|e| format!("IMA parse: {e}"))?;

    let mut results = Vec::new();
    for entry in &entries {
        if entry.template_name != "ima-buf" {
            continue;
        }
        let fields = decode_template_data(&entry.template_data, &entry.template_name)
            .map_err(|e| format!("decode template data: {e}"))?;
        if fields.len() < 2 {
            continue;
        }
        let event_name = match &fields[1].parsed {
            ima_parser::ParsedField::EventName(n) => n.clone(),
            _ => continue,
        };
        let (algo_name, digest_bytes) = match &fields[0].parsed {
            ima_parser::ParsedField::DigestWithAlgo { algo, digest } => {
                (algo.clone(), digest.clone())
            }
            _ => ("unknown".into(), Vec::new()),
        };
        if results
            .iter()
            .any(|m: &ModuleMeasurement| m.name == event_name)
        {
            continue;
        }
        results.push(ModuleMeasurement {
            name: event_name,
            algo: algo_name,
            digest: digest_bytes,
        });
    }
    Ok(results)
}

fn find_module_file(modname: &str) -> Result<std::path::PathBuf, String> {
    let uname_output = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .map_err(|e| format!("uname -r: {e}"))?;
    let release = String::from_utf8_lossy(&uname_output.stdout)
        .trim()
        .to_string();

    let search_dirs = vec![
        format!("/lib/modules/{release}"),
        format!("/run/current-system/kernel-modules/lib/modules/{release}"),
    ];

    for dir in &search_dirs {
        let base = Path::new(dir);
        if !base.is_dir() {
            continue;
        }
        if let Ok(found) = find_file_recursive(base, modname) {
            return Ok(found);
        }
    }
    Err(format!("{modname}.ko not found in module tree"))
}

fn find_file_recursive(dir: &Path, modname: &str) -> Result<std::path::PathBuf, ()> {
    let entries = std::fs::read_dir(dir).map_err(|_| ())?;
    for entry in entries {
        let entry = entry.map_err(|_| ())?;
        let path = entry.path();
        if path.is_dir() {
            if let Ok(found) = find_file_recursive(&path, modname) {
                return Ok(found);
            }
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            let dot_ko = format!("{modname}.ko");
            let dot_ko_dot = format!("{modname}.ko.");
            if name == dot_ko || name.starts_with(&dot_ko_dot) {
                return Ok(path);
            }
        }
    }
    Err(())
}

fn read_decompressed(path: &Path) -> Result<Vec<u8>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {:?}: {e}", path))?;
    let name = path.to_string_lossy();
    if name.ends_with(".xz") {
        let child = std::process::Command::new("xz")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("xz -d -c: {e}"))?;
        if !child.status.success() {
            let msg = String::from_utf8_lossy(&child.stderr);
            return Err(format!("xz decompress failed: {msg}"));
        }
        Ok(child.stdout)
    } else if name.ends_with(".zst") {
        let child = std::process::Command::new("zstd")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("zstd -d -c: {e}"))?;
        if !child.status.success() {
            let msg = String::from_utf8_lossy(&child.stderr);
            return Err(format!("zstd decompress failed: {msg}"));
        }
        Ok(child.stdout)
    } else if name.ends_with(".gz") {
        let child = std::process::Command::new("gzip")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("gzip -d -c: {e}"))?;
        if !child.status.success() {
            let msg = String::from_utf8_lossy(&child.stderr);
            return Err(format!("gzip decompress failed: {msg}"));
        }
        Ok(child.stdout)
    } else {
        Ok(raw)
    }
}

fn compute_hash(data: &[u8], algo_name: &str) -> Result<Vec<u8>, String> {
    match algo_name {
        "sha1" => {
            use sha1::Digest;
            let mut h = sha1::Sha1::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha256" => {
            use sha2::Digest;
            let mut h = sha2::Sha256::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha384" => {
            use sha2::Digest;
            let mut h = sha2::Sha384::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha512" => {
            use sha2::Digest;
            let mut h = sha2::Sha512::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha224" => {
            use sha2::Digest;
            let mut h = sha2::Sha224::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha3-256" => {
            use sha3::Digest;
            let mut h = sha3::Sha3_256::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha3-384" => {
            use sha3::Digest;
            let mut h = sha3::Sha3_384::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        "sha3-512" => {
            use sha3::Digest;
            let mut h = sha3::Sha3_512::new();
            h.update(data);
            Ok(h.finalize().to_vec())
        }
        _ => Err(format!(
            "hash algorithm {algo_name} not supported for verification"
        )),
    }
}

fn verify_module_hash(m: &ModuleMeasurement) -> Result<bool, String> {
    let path = find_module_file(&m.name)?;
    let data = read_decompressed(&path)?;
    let computed = compute_hash(&data, &m.algo)?;
    Ok(computed == m.digest)
}

#[tauri::command]
pub fn cross_reference_modules() -> Result<ModuleXref, String> {
    let proc_modules =
        std::fs::read_to_string("/proc/modules").map_err(|e| format!("read /proc/modules: {e}"))?;
    let loaded: Vec<String> = proc_modules
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|s| s.to_string())
        .collect();

    let ima_data = std::fs::read("/sys/kernel/security/ima/binary_runtime_measurements")
        .map_err(|e| format!("read IMA log: {e}"))?;
    let measurements = extract_ima_module_measurements(&ima_data)?;

    let measured: Vec<String> = measurements.iter().map(|m| m.name.clone()).collect();

    let mut measured_and_loaded = Vec::new();
    let mut loaded_not_measured = Vec::new();
    let mut measured_not_loaded = Vec::new();
    let mut hash_verified = Vec::new();
    let mut hash_mismatched = Vec::new();
    let mut hash_skipped = Vec::new();

    for m in &measurements {
        if loaded.contains(&m.name) {
            measured_and_loaded.push(m.name.clone());
            match verify_module_hash(m) {
                Ok(true) => hash_verified.push(HashResult {
                    module: m.name.clone(),
                    algo: m.algo.clone(),
                    expected_digest: hex(&m.digest),
                    computed_digest: hex(&m.digest),
                }),
                Ok(false) => {
                    let path = find_module_file(&m.name).ok();
                    let computed = path.as_ref().and_then(|p| {
                        read_decompressed(p)
                            .ok()
                            .and_then(|d| compute_hash(&d, &m.algo).ok())
                    });
                    hash_mismatched.push(HashResult {
                        module: m.name.clone(),
                        algo: m.algo.clone(),
                        expected_digest: hex(&m.digest),
                        computed_digest: computed.map(|d| hex(&d)).unwrap_or_else(|| "N/A".into()),
                    });
                }
                Err(reason) => hash_skipped.push(HashSkipped {
                    module: m.name.clone(),
                    reason,
                }),
            }
        } else {
            measured_not_loaded.push(m.name.clone());
        }
    }
    for l in &loaded {
        if !measured.contains(l) {
            loaded_not_measured.push(l.clone());
        }
    }

    measured_and_loaded.sort();
    loaded_not_measured.sort();
    measured_not_loaded.sort();
    hash_verified.sort_by(|a, b| a.module.cmp(&b.module));
    hash_mismatched.sort_by(|a, b| a.module.cmp(&b.module));
    hash_skipped.sort_by(|a, b| a.module.cmp(&b.module));

    Ok(ModuleXref {
        measured_and_loaded,
        loaded_not_measured,
        measured_not_loaded,
        hash_verified,
        hash_mismatched,
        hash_skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_ima_module_measurements_real_file() {
        let path = std::path::Path::new("/sys/kernel/security/ima/binary_runtime_measurements");
        if !path.exists() {
            eprintln!("skipping: IMA log not found");
            return;
        }
        let data = std::fs::read(path).unwrap();
        let measurements = extract_ima_module_measurements(&data).unwrap();
        assert!(
            !measurements.is_empty(),
            "expected at least one module measurement in IMA log"
        );
        for m in &measurements {
            assert!(!m.name.is_empty(), "module name should not be empty");
            assert!(
                !m.digest.is_empty(),
                "digest should not be empty for {}",
                m.name
            );
        }
    }

    #[test]
    fn test_hash_verification_real() {
        if !std::path::Path::new("/proc/modules").exists() {
            eprintln!("skipping: /proc/modules not found");
            return;
        }
        if !std::path::Path::new("/sys/kernel/security/ima/binary_runtime_measurements").exists() {
            eprintln!("skipping: IMA log not found");
            return;
        }
        let result = cross_reference_modules().unwrap();
        // At least some modules should have verified hashes (precomputed from .ko files)
        assert!(
            !result.hash_verified.is_empty(),
            "expected at least one module hash verified, got: verified={:?}, mismatched={:?}, skipped={:?}",
            result.hash_verified.iter().map(|h| &h.module).collect::<Vec<_>>(),
            result.hash_mismatched.iter().map(|h| &h.module).collect::<Vec<_>>(),
            result.hash_skipped.iter().map(|s| &s.module).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn test_cross_reference_modules_real() {
        if !std::path::Path::new("/proc/modules").exists() {
            eprintln!("skipping: /proc/modules not found");
            return;
        }
        if !std::path::Path::new("/sys/kernel/security/ima/binary_runtime_measurements").exists() {
            eprintln!("skipping: IMA log not found");
            return;
        }
        let result = cross_reference_modules().unwrap();
        assert!(
            !result.measured_and_loaded.is_empty(),
            "expected at least one module in measured_and_loaded, got: loaded_not_measured={:?}, measured_and_loaded={:?}",
            result.loaded_not_measured,
            result.measured_and_loaded,
        );
    }
}
