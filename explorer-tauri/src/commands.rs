use std::{
    path::Path,
    sync::{Mutex, OnceLock},
};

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
    Attest, AttestInfo, Data, Digest, HashScheme, PcrSelectionListBuilder, PcrSlot, Public,
    RsaExponent, RsaScheme, Signature, SignatureScheme, SymmetricDefinition,
};
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::{
    create_unrestricted_signing_ecc_public, create_unrestricted_signing_rsa_public,
};

use crate::{Entry, HashResult, HashSkipped, ModuleHashCandidate, ModuleHashCandidates, ModuleXref};

#[derive(Clone)]
struct ModuleHashCandidateBytes {
    digest: Vec<u8>,
    source: String,
    path: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Result<Vec<u8>, String> {
    let hex_str = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>();
    if !hex_str.len().is_multiple_of(2) {
        return Err("hex input must have even length".into());
    }
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid hex: {e}"))
}

fn hash_for_tpm_alg(data: &[u8], algo: HashingAlgorithm) -> Result<Vec<u8>, String> {
    match algo {
        HashingAlgorithm::Sha1 => compute_hash(data, "sha1"),
        HashingAlgorithm::Sha256 => compute_hash(data, "sha256"),
        HashingAlgorithm::Sha384 => compute_hash(data, "sha384"),
        HashingAlgorithm::Sha512 => compute_hash(data, "sha512"),
        other => Err(format!("unsupported quote signature hash algorithm: {other:?}")),
    }
}

#[derive(Clone)]
struct ModuleXrefCacheEntry {
    fingerprint: String,
    result: ModuleXref,
}

static MODULE_XREF_CACHE: OnceLock<Mutex<Option<ModuleXrefCacheEntry>>> = OnceLock::new();

fn module_xref_cache() -> &'static Mutex<Option<ModuleXrefCacheEntry>> {
    MODULE_XREF_CACHE.get_or_init(|| Mutex::new(None))
}

fn xref_fingerprint(proc_modules: &str, ima_data: &[u8]) -> String {
    use sha2::Digest;

    let mut h = sha2::Sha256::new();
    h.update(proc_modules.as_bytes());
    h.update([0]);
    h.update(ima_data);
    hex(&h.finalize())
}

fn data_dir() -> std::path::PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let mut dir = std::path::PathBuf::from(home);
    dir.push(".local/share/secureboot-toolbox");
    dir
}

fn read_measurement_file(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("read error: {e}"))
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
    for path in [
        "/sys/kernel/security/integrity/ima/binary_runtime_measurements",
        "/sys/kernel/security/integrity/ima/ascii_runtime_measurements",
        "/sys/kernel/security/ima/binary_runtime_measurements",
        "/sys/kernel/security/ima/ascii_runtime_measurements",
    ] {
        if let Ok(target) = std::fs::read_link(path) {
            if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                if let Some(algo_name) = name.rsplit('_').next() {
                    if let Ok(algo) = FromStr::from_str(algo_name) {
                        tracing::info!(path, target = %target.display(), algo = %algo, "detected IMA hash algorithm from symlink");
                        return algo;
                    }
                }
            }
        }
    }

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
    let algo = match FromStr::from_str(algo_from_field) {
        Ok(a) => a,
        Err(_) => {
            // ima-ngv2 uses format "ima-ng:<algo>:..."
            let algo_name = algo_from_field
                .split_once(':')
                .and_then(|(_, rest)| rest.split(':').next())
                .unwrap_or("sha256");
            FromStr::from_str(algo_name).unwrap_or(ima_parser::HashAlgorithm::Sha256)
        }
    };
    algo
}

fn parse_ima_entries(
    data: &[u8],
) -> Result<(ima_parser::HashAlgorithm, Vec<ima_parser::MeasurementEntry>), String> {
    let (rest, _header_info) = skip_kexec_header(data).map_err(|e| format!("kexec header: {e}"))?;

    let mut candidates = Vec::new();
    let detected = detect_ima_hash_algorithm();
    candidates.push(detected);
    for &name in ima_parser::HashAlgorithm::ALL {
        if let Ok(algo) = name.parse::<ima_parser::HashAlgorithm>() {
            if !candidates.contains(&algo) {
                candidates.push(algo);
            }
        }
    }

    let mut last_err = None;
    for algo in candidates {
        match parse_all_entries(rest, algo) {
            Ok((remaining, entries)) if !entries.is_empty() => {
                tracing::info!(%algo, count = entries.len(), remaining = remaining.len(), "parsed IMA entries");
                return Ok((algo, entries));
            }
            Ok((remaining, entries)) => {
                last_err = Some(format!(
                    "algo {algo} produced {} entries with {} bytes remaining",
                    entries.len(),
                    remaining.len()
                ));
            }
            Err(e) => {
                last_err = Some(format!("algo {algo} parse error: {e}"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| "no IMA algorithms produced entries".to_string()))
}

#[cfg(test)]
const IMA_BINARY_MEASUREMENT_PATH: &str =
    "/sys/kernel/security/integrity/ima/binary_runtime_measurements";
const IMA_BINARY_MEASUREMENT_PATHS: &[&str] = &[
    "/sys/kernel/security/integrity/ima/binary_runtime_measurements",
    "/sys/kernel/security/ima/binary_runtime_measurements",
];

fn read_ima_measurement_data() -> Result<(String, Vec<u8>), String> {
    let mut errors = Vec::new();
    for path in IMA_BINARY_MEASUREMENT_PATHS {
        match std::fs::read(path) {
            Ok(data) => return Ok(((*path).to_string(), data)),
            Err(e) => errors.push(format!("{path}: {e}")),
        }
    }
    Err(format!("read IMA log failed: {}", errors.join("; ")))
}

#[tracing::instrument(skip_all)]
#[tauri::command]
pub fn load_ima_log() -> Result<Vec<Entry>, String> {
    let (path, data) = read_ima_measurement_data()?;
    tracing::info!(path, bytes = data.len(), "read IMA log");
    let (algo, parsed) = parse_ima_entries(&data)?;
    tracing::info!(%algo, count = parsed.len(), "using IMA hash algorithm");
    let entries: Vec<Entry> = parsed
        .iter()
        .map(|e| {
            let decoded_fields = decode_template_data(&e.template_data, &e.template_name).ok();
            let event_name = decoded_fields.as_ref().and_then(|fields| {
                fields.iter().find_map(|field| match &field.parsed {
                    ima_parser::ParsedField::EventName(name) => Some(name.as_str()),
                    _ => None,
                })
            });
            let module_name = event_name
                .filter(|name| is_module_file(Path::new(name)))
                .and_then(|name| module_name_from_path(Path::new(name)));
            let label = match (&module_name, event_name) {
                (Some(module), Some(path)) => {
                    format!("PCR={} {} module={} file={}", e.pcr, e.template_name, module, path)
                }
                (None, Some("init_module")) => {
                    format!("PCR={} {} module-load buffer", e.pcr, e.template_name)
                }
                _ => format!("PCR={} {}", e.pcr, e.template_name),
            };
            let mut fields = decoded_fields
                .as_ref()
                .map(|f| {
                    f.iter()
                        .map(|tf| format!("    {}\n", tf.parsed))
                        .collect::<Vec<_>>()
                        .join("")
                })
                .unwrap_or_default();
            if let Some(module) = module_name {
                fields.push_str(&format!("    related module: {module}\n"));
            }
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
    tracing::info!(count = entries.len(), "parsed IMA entries");
    if entries.is_empty() {
        tracing::warn!(path, "IMA log parsed to zero entries");
    }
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

fn quote_field<'a>(quote_text: &'a str, name: &str) -> Option<&'a str> {
    quote_text.lines().find_map(|line| {
        let (key, value) = line.split_once(':')?;
        if key.trim().eq_ignore_ascii_case(name) {
            Some(value.trim())
        } else {
            None
        }
    })
}

fn signature_hash_algorithm(signature: &Signature) -> Result<HashingAlgorithm, String> {
    match signature {
        Signature::RsaSsa(sig) | Signature::RsaPss(sig) => Ok(sig.hashing_algorithm()),
        Signature::EcDsa(sig)
        | Signature::EcDaa(sig)
        | Signature::Sm2(sig)
        | Signature::EcSchnorr(sig) => Ok(sig.hashing_algorithm()),
        Signature::Hmac(_) => Err("HMAC quote signatures are not supported".into()),
        Signature::Null => Err("quote has null signature".into()),
    }
}

#[tauri::command]
pub fn verify_tpm_quote(quote_text: String, expected_nonce: String) -> Result<String, String> {
    let qualifying_data = quote_field(&quote_text, "qualifying_data")
        .ok_or_else(|| "quote text is missing qualifying_data".to_string())
        .and_then(decode_hex)?;
    let attestation_bytes = quote_field(&quote_text, "attestation")
        .ok_or_else(|| "quote text is missing attestation".to_string())
        .and_then(decode_hex)?;
    let signature_bytes = quote_field(&quote_text, "signature")
        .ok_or_else(|| "quote text is missing signature".to_string())
        .and_then(decode_hex)?;

    if !expected_nonce.trim().is_empty() {
        let expected = decode_hex(&expected_nonce)?;
        if expected != qualifying_data {
            return Err(format!(
                "nonce mismatch: expected {}, quote has {}",
                hex(&expected),
                hex(&qualifying_data)
            ));
        }
    }

    let attest = Attest::unmarshall(&attestation_bytes).map_err(|e| format!("unmarshall attest: {e}"))?;
    if attest.extra_data().value() != &qualifying_data[..] {
        return Err(format!(
            "attestation extraData mismatch: qualifying_data={}, extraData={}",
            hex(&qualifying_data),
            hex(attest.extra_data().value())
        ));
    }

    let quote_info = match attest.attested() {
        AttestInfo::Quote { info } => info,
        other => return Err(format!("attestation is not a quote: {other:?}")),
    };

    let signature = Signature::unmarshall(&signature_bytes).map_err(|e| format!("unmarshall signature: {e}"))?;
    let sig_hash_alg = signature_hash_algorithm(&signature)?;
    let digest = Digest::try_from(hash_for_tpm_alg(&attestation_bytes, sig_hash_alg)?)
        .map_err(|e| format!("build attestation digest: {e}"))?;

    let ak_path = data_dir().join("ak.bin");
    let ak_data = std::fs::read(&ak_path).map_err(|e| format!("read AK public {}: {e}", ak_path.display()))?;
    let ak_public = Public::unmarshall(&ak_data).map_err(|e| format!("unmarshall AK public: {e}"))?;
    let mut context = make_context()?;
    let key_handle = context
        .load_external_public(ak_public, Hierarchy::Owner)
        .map_err(|e| format!("load AK public: {e}"))?;
    context
        .verify_signature(key_handle, digest, signature)
        .map_err(|e| format!("verify signature: {e}"))?;

    Ok(format!(
        "Quote verified\nNonce: {}\nSignature hash: {:?}\nPCR digest: {}\nPCR selection: {:?}",
        hex(&qualifying_data),
        sig_hash_alg,
        hex(quote_info.pcr_digest().value()),
        quote_info.pcr_selection()
    ))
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
    event_name: String,
    algo: String,
    digest: Vec<u8>,
}

fn extract_ima_module_measurements(data: &[u8]) -> Result<Vec<ModuleMeasurement>, String> {
    let (_algo, entries) = parse_ima_entries(data)?;

    let mut results = Vec::new();
    for entry in &entries {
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
            ima_parser::ParsedField::DigestWithTypeAndAlgo { algo, digest, .. } => {
                (algo.clone(), digest.clone())
            }
            _ => ("unknown".into(), Vec::new()),
        };
        if digest_bytes.is_empty() {
            continue;
        }

        let module_hash = if entry.template_name == "ima-buf" && event_name == "init_module" {
            if fields.len() < 3 {
                continue;
            }
            match &fields[2].parsed {
                ima_parser::ParsedField::RawHex(data) => data.clone(),
                _ => continue,
            }
        } else if is_module_file(Path::new(&event_name)) {
            digest_bytes
        } else {
            continue;
        };

        if module_hash.is_empty() {
            continue;
        }
        if results
            .iter()
            .any(|m: &ModuleMeasurement| m.algo == algo_name && m.digest == module_hash)
        {
            continue;
        }
        results.push(ModuleMeasurement {
            event_name,
            algo: algo_name,
            digest: module_hash,
        });
    }
    Ok(results)
}

fn module_name_from_path(path: &Path) -> Option<String> {
    let file_name = path.file_name()?.to_str()?;
    let stem = file_name
        .strip_suffix(".xz")
        .or_else(|| file_name.strip_suffix(".zst"))
        .or_else(|| file_name.strip_suffix(".gz"))
        .unwrap_or(file_name);
    let stem = stem.strip_suffix(".ko")?;
    Some(stem.replace('-', "_"))
}

fn is_module_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.contains(".ko"))
}

fn insert_module_hashes(
    module_hashes: &mut std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>, String>>,
    module_name: String,
    candidates: Result<Vec<ModuleHashCandidateBytes>, String>,
) {
    match candidates {
        Ok(candidates) => match module_hashes.get_mut(&module_name) {
            Some(Ok(existing)) => {
                for candidate in candidates {
                    if !existing.iter().any(|existing| {
                        existing.digest == candidate.digest
                            && existing.source == candidate.source
                            && existing.path == candidate.path
                    }) {
                        existing.push(candidate);
                    }
                }
            }
            Some(Err(_)) | None => {
                module_hashes.insert(module_name, Ok(candidates));
            }
        },
        Err(err) => {
            module_hashes.entry(module_name).or_insert(Err(err));
        }
    }
}

fn collect_module_hashes_from_dir(
    dir: &Path,
    algo_name: &str,
    module_hashes: &mut std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>, String>>,
) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("read_dir {:?}: {e}", dir))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("read_dir entry {:?}: {e}", dir))?;
        let path = entry.path();
        if path.is_dir() {
            collect_module_hashes_from_dir(&path, algo_name, module_hashes)?;
            continue;
        }
        if !is_module_file(&path) {
            continue;
        }

        let Some(module_name) = module_name_from_path(&path) else {
            continue;
        };

        let candidates = read_module_hash_candidates(&path, algo_name)
            .map_err(|e| format!("{}: {e}", path.display()));
        insert_module_hashes(module_hashes, module_name, candidates);
    }
    Ok(())
}

fn collect_module_hashes(
    algo_name: &str,
) -> Result<std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>, String>>, String> {
    let uname_output = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .map_err(|e| format!("uname -r: {e}"))?;
    let release = String::from_utf8_lossy(&uname_output.stdout)
        .trim()
        .to_string();

    let search_dirs = [
        format!("/lib/modules/{release}"),
        format!("/run/current-system/kernel-modules/lib/modules/{release}"),
        format!("/run/booted-system/kernel-modules/lib/modules/{release}"),
        format!("/nix/var/nix/profiles/system/kernel-modules/lib/modules/{release}"),
    ];

    let mut module_hashes = std::collections::HashMap::new();
    for dir in &search_dirs {
        let base = Path::new(dir);
        if !base.is_dir() {
            continue;
        }
        collect_module_hashes_from_dir(base, algo_name, &mut module_hashes)?;
    }

    Ok(module_hashes)
}

fn read_module_hash_candidates(
    path: &Path,
    algo_name: &str,
) -> Result<Vec<ModuleHashCandidateBytes>, String> {
    let raw = std::fs::read(path).map_err(|e| format!("read {:?}: {e}", path))?;
    let name = path.to_string_lossy();
    let mut candidates = vec![ModuleHashCandidateBytes {
        digest: compute_hash(&raw, algo_name)?,
        source: "file".into(),
        path: path.display().to_string(),
    }];

    let decompressed = if name.ends_with(".xz") {
        let child = std::process::Command::new("xz")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("xz -d -c: {e}"))?;
        if !child.status.success() {
            None
        } else {
            Some(child.stdout)
        }
    } else if name.ends_with(".zst") {
        let child = std::process::Command::new("zstd")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("zstd -d -c: {e}"))?;
        if !child.status.success() {
            None
        } else {
            Some(child.stdout)
        }
    } else if name.ends_with(".gz") {
        let child = std::process::Command::new("gzip")
            .args(["-d", "-c"])
            .arg(path)
            .output()
            .map_err(|e| format!("gzip -d -c: {e}"))?;
        if !child.status.success() {
            None
        } else {
            Some(child.stdout)
        }
    } else {
        None
    };

    if let Some(bytes) = decompressed {
        let decompressed_hash = compute_hash(&bytes, algo_name)?;
        if decompressed_hash != candidates[0].digest {
            candidates.push(ModuleHashCandidateBytes {
                digest: decompressed_hash,
                source: "decompressed".into(),
                path: path.display().to_string(),
            });
        }
    }

    Ok(candidates)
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

fn reconcile_module_cross_reference(
    loaded: &[String],
    module_hashes: &std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>, String>>,
    measurements: &[ModuleMeasurement],
    algo: &str,
) -> ModuleXref {
    let measurement_digests: std::collections::HashSet<Vec<u8>> =
        measurements.iter().map(|m| m.digest.clone()).collect();
    let mut digest_modules: std::collections::HashMap<Vec<u8>, Vec<String>> =
        std::collections::HashMap::new();
    for (module, hashes) in module_hashes {
        if let Ok(hashes) = hashes {
            for candidate in hashes {
                let modules = digest_modules.entry(candidate.digest.clone()).or_default();
                if !modules.contains(module) {
                    modules.push(module.clone());
                }
            }
        }
    }
    let mut matched_digests: std::collections::HashSet<Vec<u8>> = std::collections::HashSet::new();

    let mut measured_and_loaded = Vec::new();
    let mut loaded_not_measured = Vec::new();
    let mut measured_not_loaded = Vec::new();
    let mut hash_verified = Vec::new();
    let mut loaded_not_in_ima_log = Vec::new();
    let mut hash_skipped = Vec::new();

    for module_name in loaded {
        match module_hashes.get(module_name) {
            Some(Ok(computed_candidates)) => {
                if let Some(computed) = computed_candidates
                    .iter()
                    .find(|candidate| measurement_digests.contains(&candidate.digest))
                {
                    measured_and_loaded.push(module_name.clone());
                    matched_digests.insert(computed.digest.clone());
                    hash_verified.push(HashResult {
                        module: module_name.clone(),
                        algo: algo.to_string(),
                        expected_digest: hex(&computed.digest),
                        computed_digest: hex(&computed.digest),
                    });
                } else {
                    loaded_not_measured.push(module_name.clone());
                    loaded_not_in_ima_log.push(ModuleHashCandidates {
                        module: module_name.clone(),
                        algo: algo.to_string(),
                        computed_digests: computed_candidates
                            .iter()
                            .map(|candidate| hex(&candidate.digest))
                            .collect(),
                        computed_candidates: computed_candidates
                            .iter()
                            .map(|candidate| ModuleHashCandidate {
                                digest: hex(&candidate.digest),
                                source: candidate.source.clone(),
                                path: candidate.path.clone(),
                            })
                            .collect(),
                    });
                }
            }
            Some(Err(reason)) => hash_skipped.push(HashSkipped {
                module: module_name.clone(),
                reason: reason.clone(),
            }),
            None => hash_skipped.push(HashSkipped {
                module: module_name.clone(),
                reason: "module not found in scanned module tree".into(),
            }),
        }
    }

    for m in measurements {
        if !matched_digests.contains(&m.digest) {
            let digest = hex(&m.digest);
            if let Some(modules) = digest_modules.get(&m.digest) {
                for module in modules {
                    measured_not_loaded.push(format!("{module} ({}:{digest})", m.event_name));
                }
            } else {
                measured_not_loaded.push(format!("{}:{digest}", m.event_name));
            }
        }
    }

    measured_and_loaded.sort();
    loaded_not_measured.sort();
    measured_not_loaded.sort();
    hash_verified.sort_by(|a, b| a.module.cmp(&b.module));
    loaded_not_in_ima_log.sort_by(|a, b| a.module.cmp(&b.module));
    hash_skipped.sort_by(|a, b| a.module.cmp(&b.module));

    ModuleXref {
        loaded_module_count: loaded.len(),
        checked_loaded_count: measured_and_loaded.len() + loaded_not_measured.len(),
        skipped_loaded_count: hash_skipped.len(),
        measurement_count: measurements.len(),
        measured_and_loaded,
        loaded_not_measured,
        measured_not_loaded,
        hash_verified,
        loaded_not_in_ima_log,
        hash_skipped,
    }
}

#[tracing::instrument(skip_all)]
pub fn cross_reference_modules_blocking() -> Result<ModuleXref, String> {
    let (_path, ima_data) = read_ima_measurement_data()?;
    cross_reference_modules_from_data(&ima_data)
}

pub fn cross_reference_modules_from_path(ima_path: &str) -> Result<ModuleXref, String> {
    let ima_data = std::fs::read(ima_path).map_err(|e| format!("read IMA log: {e}"))?;
    cross_reference_modules_from_data(&ima_data)
}

fn cross_reference_modules_from_data(ima_data: &[u8]) -> Result<ModuleXref, String> {
    let proc_modules =
        std::fs::read_to_string("/proc/modules").map_err(|e| format!("read /proc/modules: {e}"))?;

    let fingerprint = xref_fingerprint(&proc_modules, ima_data);
    if let Some(cached) = module_xref_cache()
        .lock()
        .map_err(|e| format!("module xref cache lock: {e}"))?
        .as_ref()
        .filter(|entry| entry.fingerprint == fingerprint)
        .cloned()
    {
        tracing::info!("using cached cross-reference result");
        return Ok(cached.result);
    }

    let loaded: Vec<String> = proc_modules
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .map(|s| s.to_string())
        .collect();

    let measurements = extract_ima_module_measurements(ima_data)?;

    let algo = measurements
        .first()
        .map(|m| m.algo.clone())
        .unwrap_or_else(|| detect_ima_hash_algorithm().to_string());
    let module_hashes = collect_module_hashes(&algo)?;

    let result = reconcile_module_cross_reference(&loaded, &module_hashes, &measurements, &algo);

    *module_xref_cache()
        .lock()
        .map_err(|e| format!("module xref cache lock: {e}"))? = Some(ModuleXrefCacheEntry {
        fingerprint,
        result: result.clone(),
    });

    Ok(result)
}

#[tracing::instrument(skip_all)]
#[tauri::command]
pub async fn cross_reference_modules() -> Result<ModuleXref, String> {
    tauri::async_runtime::spawn_blocking(cross_reference_modules_blocking)
        .await
        .map_err(|e| format!("cross-reference task failed: {e}"))?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_ima_buf_entry(outer_digest: &[u8], digest_field: &[u8], buf_field: &[u8]) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(outer_digest);
        buf.extend_from_slice(&7u32.to_le_bytes());
        buf.extend_from_slice(b"ima-buf");

        let dng_content = b"sha256:\0";
        let nng_content = b"init_module\0";
        let mut tdata = Vec::new();
        tdata.extend_from_slice(&((dng_content.len() + digest_field.len()) as u32).to_le_bytes());
        tdata.extend_from_slice(dng_content);
        tdata.extend_from_slice(digest_field);
        tdata.extend_from_slice(&(nng_content.len() as u32).to_le_bytes());
        tdata.extend_from_slice(nng_content);
        tdata.extend_from_slice(&(buf_field.len() as u32).to_le_bytes());
        tdata.extend_from_slice(buf_field);

        buf.extend_from_slice(&(tdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&tdata);
        buf
    }

    fn build_ima_ng_entry(outer_digest: &[u8], digest_field: &[u8], event_name: &str) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&10u32.to_le_bytes());
        buf.extend_from_slice(outer_digest);
        buf.extend_from_slice(&6u32.to_le_bytes());
        buf.extend_from_slice(b"ima-ng");

        let dng_content = b"sha256:\0";
        let mut nng_content = event_name.as_bytes().to_vec();
        nng_content.push(0);
        let mut tdata = Vec::new();
        tdata.extend_from_slice(&((dng_content.len() + digest_field.len()) as u32).to_le_bytes());
        tdata.extend_from_slice(dng_content);
        tdata.extend_from_slice(digest_field);
        tdata.extend_from_slice(&(nng_content.len() as u32).to_le_bytes());
        tdata.extend_from_slice(&nng_content);

        buf.extend_from_slice(&(tdata.len() as u32).to_le_bytes());
        buf.extend_from_slice(&tdata);
        buf
    }

    #[test]
    fn test_extract_ima_module_measurements_real_file() {
        let path = std::path::Path::new(IMA_BINARY_MEASUREMENT_PATH);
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
            assert_eq!(
                m.event_name, "init_module",
                "expected module init measurement event"
            );
            assert!(
                !m.digest.is_empty(),
                "digest should not be empty for {}",
                m.event_name
            );
        }
    }

    #[test]
    fn test_extract_ima_module_measurements_uses_inner_digest() {
        let outer_digest = [0x22u8; 32];
        let dng_digest = [0x11u8; 32];
        let buf_digest = [0x33u8; 32];
        let entry = build_ima_buf_entry(&outer_digest, &dng_digest, &buf_digest);

        let parsed = parse_all_entries(&entry, ima_parser::HashAlgorithm::Sha256)
            .expect("parse synthetic entry")
            .1;
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].digest, outer_digest);

        let measurements = extract_ima_module_measurements(&entry).unwrap();
        assert_eq!(measurements.len(), 1);
        assert_eq!(measurements[0].event_name, "init_module");
        assert_eq!(measurements[0].digest, buf_digest);
        assert_ne!(measurements[0].digest, parsed[0].digest);
    }

    #[test]
    fn test_extract_ima_module_measurements_includes_ima_ng_module_path() {
        let outer_digest = [0x22u8; 32];
        let module_digest = [0x44u8; 32];
        let path = "/nix/store/hash-linux-modules/lib/modules/7.1.2/kernel/crypto/aead.ko.xz";
        let entry = build_ima_ng_entry(&outer_digest, &module_digest, path);

        let measurements = extract_ima_module_measurements(&entry).unwrap();
        assert_eq!(measurements.len(), 1);
        assert_eq!(measurements[0].event_name, path);
        assert_eq!(measurements[0].algo, "sha256");
        assert_eq!(measurements[0].digest, module_digest);
    }

    #[test]
    fn test_reconcile_module_cross_reference_matches_measurement_digest() {
        let measurements = vec![ModuleMeasurement {
            event_name: "init_module".into(),
            algo: "sha256".into(),
            digest: vec![0x11u8; 32],
        }];
        let mut module_hashes = std::collections::HashMap::new();
        module_hashes.insert(
            "ext4".to_string(),
            Ok(vec![ModuleHashCandidateBytes {
                digest: vec![0x11u8; 32],
                source: "file".into(),
                path: "/modules/ext4.ko".into(),
            }]),
        );

        let result = reconcile_module_cross_reference(
            &["ext4".to_string()],
            &module_hashes,
            &measurements,
            "sha256",
        );

        assert_eq!(result.measured_and_loaded, vec!["ext4"]);
        assert!(result.loaded_not_measured.is_empty());
        assert!(result.measured_not_loaded.is_empty());
        assert_eq!(result.hash_verified.len(), 1);
        assert_eq!(result.loaded_module_count, 1);
        assert_eq!(result.checked_loaded_count, 1);
        assert_eq!(result.skipped_loaded_count, 0);
        assert_eq!(result.measurement_count, 1);
    }

    #[test]
    fn test_reconcile_module_cross_reference_counts_all_loaded_modules() {
        let measurements = vec![ModuleMeasurement {
            event_name: "init_module".into(),
            algo: "sha256".into(),
            digest: vec![0x11u8; 32],
        }];
        let mut module_hashes = std::collections::HashMap::new();
        module_hashes.insert(
            "measured".to_string(),
            Ok(vec![ModuleHashCandidateBytes {
                digest: vec![0x11u8; 32],
                source: "file".into(),
                path: "/modules/measured.ko".into(),
            }]),
        );
        module_hashes.insert(
            "unmeasured".to_string(),
            Ok(vec![ModuleHashCandidateBytes {
                digest: vec![0x22u8; 32],
                source: "file".into(),
                path: "/modules/unmeasured.ko".into(),
            }]),
        );

        let result = reconcile_module_cross_reference(
            &[
                "measured".to_string(),
                "unmeasured".to_string(),
                "missing".to_string(),
            ],
            &module_hashes,
            &measurements,
            "sha256",
        );

        assert_eq!(result.loaded_module_count, 3);
        assert_eq!(result.checked_loaded_count, 2);
        assert_eq!(result.skipped_loaded_count, 1);
        assert_eq!(result.measurement_count, 1);
        assert_eq!(
            result.checked_loaded_count + result.skipped_loaded_count,
            result.loaded_module_count
        );
    }

    #[test]
    fn test_reconcile_module_cross_reference_names_unloaded_measurements() {
        let measurements = vec![ModuleMeasurement {
            event_name: "init_module".into(),
            algo: "sha256".into(),
            digest: vec![0x22u8; 32],
        }];
        let mut module_hashes = std::collections::HashMap::new();
        module_hashes.insert(
            "old_module".to_string(),
            Ok(vec![ModuleHashCandidateBytes {
                digest: vec![0x22u8; 32],
                source: "decompressed".into(),
                path: "/modules/old-module.ko.xz".into(),
            }]),
        );

        let result = reconcile_module_cross_reference(&[], &module_hashes, &measurements, "sha256");

        assert_eq!(
            result.measured_not_loaded,
            vec![format!("old_module (init_module:{})", "22".repeat(32))]
        );
    }

    #[test]
    fn test_hash_verification_real() {
        if !std::path::Path::new("/proc/modules").exists() {
            eprintln!("skipping: /proc/modules not found");
            return;
        }
        if !std::path::Path::new(IMA_BINARY_MEASUREMENT_PATH).exists() {
            eprintln!("skipping: IMA log not found");
            return;
        }
        let result = cross_reference_modules_blocking().unwrap();
        // At least some modules should have verified hashes (precomputed from .ko files)
        assert!(
            !result.hash_verified.is_empty(),
            "expected at least one module hash verified, got: verified={:?}, loaded_not_in_ima_log={:?}, skipped={:?}",
            result.hash_verified.iter().map(|h| &h.module).collect::<Vec<_>>(),
            result.loaded_not_in_ima_log.iter().map(|h| &h.module).collect::<Vec<_>>(),
            result.hash_skipped.iter().map(|s| &s.module).collect::<Vec<_>>(),
        );
    }

    #[test]
    fn test_cross_reference_modules_real() {
        if !std::path::Path::new("/proc/modules").exists() {
            eprintln!("skipping: /proc/modules not found");
            return;
        }
        if !std::path::Path::new(IMA_BINARY_MEASUREMENT_PATH).exists() {
            eprintln!("skipping: IMA log not found");
            return;
        }
        let result = cross_reference_modules_blocking().unwrap();
        assert!(
            !result.measured_and_loaded.is_empty(),
            "expected at least one module in measured_and_loaded, got: loaded_not_measured={:?}, measured_and_loaded={:?}",
            result.loaded_not_measured,
            result.measured_and_loaded,
        );
    }
}
