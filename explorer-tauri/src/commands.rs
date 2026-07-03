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

use crate::{Entry, ModuleXref};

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

#[tauri::command]
pub fn load_ima_log() -> Result<Vec<Entry>, String> {
    let path = "/sys/kernel/security/ima/binary_runtime_measurements";
    let data = read_measurement_file(path)?;
    let algo = ima_parser::HashAlgorithm::Sha1;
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

fn extract_ima_module_names(data: &[u8]) -> Result<Vec<String>, String> {
    let algo = ima_parser::HashAlgorithm::Sha1;
    let (rest, _header_info) = skip_kexec_header(data).map_err(|e| format!("kexec header: {e}"))?;
    let (_remaining, entries) =
        parse_all_entries(rest, algo).map_err(|e| format!("IMA parse: {e}"))?;

    let mut names = Vec::new();
    for entry in &entries {
        if entry.template_name != "ima-buf" {
            continue;
        }
        let fields = decode_template_data(&entry.template_data, &entry.template_name)
            .map_err(|e| format!("decode template data: {e}"))?;
        if fields.len() < 3 {
            continue;
        }
        let event_name = match &fields[1].parsed {
            ima_parser::ParsedField::EventName(n) => n.clone(),
            _ => continue,
        };
        if event_name != "init_module" {
            continue;
        }
        let buf = match &fields[2].parsed {
            ima_parser::ParsedField::RawHex(d) => d.clone(),
            _ => continue,
        };
        let name = extract_mod_name(&buf);
        if let Some(n) = name {
            if !names.contains(&n) {
                names.push(n);
            }
        }
    }
    Ok(names)
}

fn extract_mod_name(buf: &[u8]) -> Option<String> {
    let needle = b"name=";
    for (i, win) in buf.windows(needle.len()).enumerate() {
        if win == needle {
            let start = i + needle.len();
            let end = buf[start..]
                .iter()
                .position(|&b| b == 0 || b == b'\n' || !b.is_ascii_graphic())
                .map(|p| start + p)
                .unwrap_or(buf.len());
            if start < end {
                let name = String::from_utf8_lossy(&buf[start..end]).to_string();
                if !name.is_empty() {
                    return Some(name);
                }
            }
        }
    }
    None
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
    let measured = extract_ima_module_names(&ima_data)?;

    let mut measured_and_loaded = Vec::new();
    let mut loaded_not_measured = Vec::new();
    let mut measured_not_loaded = Vec::new();

    for m in &measured {
        if loaded.contains(m) {
            measured_and_loaded.push(m.clone());
        } else {
            measured_not_loaded.push(m.clone());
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

    Ok(ModuleXref {
        measured_and_loaded,
        loaded_not_measured,
        measured_not_loaded,
    })
}
