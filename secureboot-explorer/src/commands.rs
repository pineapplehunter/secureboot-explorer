use std::{
    fs::File,
    io::{self, BufReader, Read, Write},
    path::{Path, PathBuf},
    sync::{LazyLock, Mutex, OnceLock},
    time::{SystemTime, UNIX_EPOCH},
};

use bios_parser::parse_boot_log;
use directories::ProjectDirs;
use ima_parser::{decode_template_data, parse_all_entries, skip_kexec_header};
use sqlx::{Row, SqlitePool};
use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous};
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

use crate::{
    Entry, HashResult, HashSkipped, ModuleHashCandidate, ModuleHashCandidates,
    ModuleMeasurementAnnotation, ModuleXref,
};
use color_eyre::{
    Result,
    eyre::{Context, ContextCompat, eyre},
};
use secureboot_explorer_daemon as daemon;

use sha2::digest::Digest as DigestTrait;
use flate2::read::GzDecoder;
use xz2::read::XzDecoder;
use zstd::stream::read::Decoder as ZstdDecoder;

static PROJECT_DIRS: LazyLock<ProjectDirs> = LazyLock::new(|| {
    ProjectDirs::from("io.github", "pineapplehunter", "Secureboot Explorer").unwrap()
});

#[derive(Clone)]
struct ModuleHashCandidateBytes {
    digest: Vec<u8>,
    source: String,
    path: String,
}

struct ModuleHashCache {
    pool: SqlitePool,
}

struct ModuleHashMatching {
    release: String,
    algo_name: String,
    cache: ModuleHashCache,
}

struct CompressedFileReader {
    inner: Box<dyn Read>,
}

impl Read for CompressedFileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

trait CompressionBackend {
    fn wrap(&self, reader: Box<dyn Read>) -> Result<CompressedFileReader>;
}

struct GzipCompression;
struct XzCompression;
struct ZstdCompression;

impl CompressionBackend for GzipCompression {
    fn wrap(&self, reader: Box<dyn Read>) -> Result<CompressedFileReader> {
        Ok(CompressedFileReader {
            inner: Box::new(GzDecoder::new(reader)),
        })
    }
}

impl CompressionBackend for XzCompression {
    fn wrap(&self, reader: Box<dyn Read>) -> Result<CompressedFileReader> {
        Ok(CompressedFileReader {
            inner: Box::new(XzDecoder::new(reader)),
        })
    }
}

impl CompressionBackend for ZstdCompression {
    fn wrap(&self, reader: Box<dyn Read>) -> Result<CompressedFileReader> {
        let decoder = ZstdDecoder::new(reader).wrap_err("create zstd decoder")?;
        Ok(CompressedFileReader {
            inner: Box::new(decoder),
        })
    }
}

fn compression_backend_for_path(path: &Path) -> Option<Box<dyn CompressionBackend>> {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if name.ends_with(".xz") {
        Some(Box::new(XzCompression))
    } else if name.ends_with(".zst") {
        Some(Box::new(ZstdCompression))
    } else if name.ends_with(".gz") {
        Some(Box::new(GzipCompression))
    } else {
        None
    }
}

struct DigestSink<D> {
    digest: D,
}

impl<D: DigestTrait> Write for DigestSink<D> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.digest.update(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hash_reader<D: DigestTrait, R: Read>(mut reader: R, digest: D) -> Result<Vec<u8>> {
    let mut sink = DigestSink { digest };
    io::copy(&mut reader, &mut sink).wrap_err("copy bytes into hash")?;
    Ok(sink.digest.finalize().to_vec())
}

fn open_buffered_reader(path: &Path) -> Result<Box<dyn Read>> {
    let file = File::open(path).wrap_err_with(|| format!("open {path:?}"))?;
    Ok(Box::new(BufReader::new(file)))
}

fn hash_file(path: &Path, algo_name: &str) -> Result<Vec<u8>> {
    let reader = open_buffered_reader(path)?;
    match algo_name {
        "sha1" => hash_reader(reader, sha1::Sha1::new()),
        "sha256" => hash_reader(reader, sha2::Sha256::new()),
        "sha384" => hash_reader(reader, sha2::Sha384::new()),
        "sha512" => hash_reader(reader, sha2::Sha512::new()),
        "sha224" => hash_reader(reader, sha2::Sha224::new()),
        "sha3-256" => hash_reader(reader, sha3::Sha3_256::new()),
        "sha3-384" => hash_reader(reader, sha3::Sha3_384::new()),
        "sha3-512" => hash_reader(reader, sha3::Sha3_512::new()),
        _ => Err(eyre!("hash algorithm {algo_name} not supported for verification")),
    }
}

fn hash_compressed_file(path: &Path, algo_name: &str) -> Result<Option<Vec<u8>>> {
    let Some(backend) = compression_backend_for_path(path) else {
        return Ok(None);
    };

    let reader = backend.wrap(open_buffered_reader(path)?)?;
    Ok(Some(match algo_name {
        "sha1" => hash_reader(reader, sha1::Sha1::new())?,
        "sha256" => hash_reader(reader, sha2::Sha256::new())?,
        "sha384" => hash_reader(reader, sha2::Sha384::new())?,
        "sha512" => hash_reader(reader, sha2::Sha512::new())?,
        "sha224" => hash_reader(reader, sha2::Sha224::new())?,
        "sha3-256" => hash_reader(reader, sha3::Sha3_256::new())?,
        "sha3-384" => hash_reader(reader, sha3::Sha3_384::new())?,
        "sha3-512" => hash_reader(reader, sha3::Sha3_512::new())?,
        _ => return Err(eyre!("hash algorithm {algo_name} not supported for verification")),
    }))
}

impl ModuleHashCache {
    async fn open(db_path: Option<&Path>) -> Result<Self> {
        Ok(Self {
            pool: open_module_hash_cache_pool(db_path).await?,
        })
    }

    async fn lookup_by_digest(
        &self,
        release: &str,
        algo: &str,
        path: &str,
        compressed_digest: &[u8],
    ) -> Result<Option<Vec<ModuleHashCandidateBytes>>> {
        module_hash_cache_lookup(&self.pool, release, algo, path, compressed_digest).await
    }

    async fn lookup_by_path(
        &self,
        release: &str,
        algo: &str,
        path: &str,
    ) -> Result<Option<Vec<ModuleHashCandidateBytes>>> {
        module_hash_cache_lookup_by_path(&self.pool, release, algo, path).await
    }

    async fn store(
        &self,
        release: &str,
        algo: &str,
        path: &str,
        compressed_digest: &[u8],
        decompressed_digest: Option<&[u8]>,
    ) -> Result<()> {
        module_hash_cache_store(&self.pool, release, algo, path, compressed_digest, decompressed_digest)
            .await
    }
}

impl ModuleHashMatching {
    async fn open(
        release: impl Into<String>,
        algo_name: impl Into<String>,
        db_path: Option<&Path>,
    ) -> Result<Self> {
        Ok(Self {
            release: release.into(),
            algo_name: algo_name.into(),
            cache: ModuleHashCache::open(db_path).await?,
        })
    }

    async fn candidates_for_path(
        &self,
        path: &Path,
    ) -> Result<Option<Vec<ModuleHashCandidateBytes>>> {
        let path_string = path.display().to_string();

        if let Some(cached) = self
            .cache
            .lookup_by_path(&self.release, &self.algo_name, &path_string)
            .await?
        {
            return Ok(Some(cached));
        }

        let raw_digest = hash_file(path, &self.algo_name)?;

        if let Some(cached) = self
            .cache
            .lookup_by_digest(&self.release, &self.algo_name, &path_string, &raw_digest)
            .await?
        {
            return Ok(Some(cached));
        }

        let mut candidates = vec![ModuleHashCandidateBytes {
            digest: raw_digest.clone(),
            source: "file".into(),
            path: path_string.clone(),
        }];

        if let Some(decompressed_hash) = hash_compressed_file(path, &self.algo_name)?
            && decompressed_hash != candidates[0].digest
        {
            candidates.push(ModuleHashCandidateBytes {
                digest: decompressed_hash,
                source: "decompressed".into(),
                path: path_string.clone(),
            });
        }

        let decompressed_digest = candidates
            .iter()
            .find(|candidate| candidate.source == "decompressed")
            .map(|candidate| candidate.digest.as_slice());

        self.cache
            .store(
                &self.release,
                &self.algo_name,
                &path_string,
                &candidates[0].digest,
                decompressed_digest,
            )
            .await?;

        Ok(Some(candidates))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn decode_hex(s: &str) -> Result<Vec<u8>> {
    let hex_str = s
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect::<String>();
    if !hex_str.len().is_multiple_of(2) {
        return Err(eyre!("hex input must have even length"));
    }
    (0..hex_str.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .wrap_err("invalid hex")
}

fn hash_for_tpm_alg(data: &[u8], algo: HashingAlgorithm) -> Result<Vec<u8>> {
    match algo {
        HashingAlgorithm::Sha1 => compute_hash(data, "sha1"),
        HashingAlgorithm::Sha256 => compute_hash(data, "sha256"),
        HashingAlgorithm::Sha384 => compute_hash(data, "sha384"),
        HashingAlgorithm::Sha512 => compute_hash(data, "sha512"),
        other => Err(eyre!(
            "unsupported quote signature hash algorithm: {other:?}"
        )),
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

fn log_tauri_command_error(command: &str, err: &str) {
    tracing::error!(command, error = %err, "tauri command failed");
}

fn log_tauri_command_report(command: &str, err: &color_eyre::Report) {
    tracing::error!(command, error = ?err, "tauri command failed");
}

fn xref_fingerprint(proc_modules: &str, ima_data: &[u8]) -> String {
    use sha2::Digest;

    let mut h = sha2::Sha256::new();
    h.update(proc_modules.as_bytes());
    h.update([0]);
    h.update(ima_data);
    hex(&h.finalize())
}

async fn open_module_hash_cache_pool(db_path: Option<&Path>) -> Result<SqlitePool> {
    let options = SqliteConnectOptions::new()
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal);

    let options = match db_path {
        Some(path) => {
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .wrap_err_with(|| format!("create cache dir {parent:?}"))?;
            }
            options.filename(path)
        }
        None => options.in_memory(true),
    };

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await
        .wrap_err("Failed to connect to db")?;

    let migrator = sqlx::migrate!();
    migrator.run(&pool).await.wrap_err("Failed to migrate db")?;

    Ok(pool)
}

async fn module_hash_cache_lookup(
    pool: &SqlitePool,
    release: &str,
    algo: &str,
    path: &str,
    compressed_digest: &[u8],
) -> Result<Option<Vec<ModuleHashCandidateBytes>>> {
    let row = sqlx::query(
        r#"
        SELECT decompressed_digest
        FROM module_hash_cache
        WHERE release = ?1 AND algo = ?2 AND path = ?3 AND compressed_digest = ?4
        "#,
    )
    .bind(release)
    .bind(algo)
    .bind(path)
    .bind(compressed_digest)
    .fetch_optional(pool)
    .await
    .wrap_err("query module hash cache")?;

    let Some(row) = row else {
        return Ok(None);
    };

    let mut candidates = vec![ModuleHashCandidateBytes {
        digest: compressed_digest.to_vec(),
        source: "file".into(),
        path: path.into(),
    }];

    if let Some(decompressed_digest) = row
        .try_get::<Option<Vec<u8>>, _>("decompressed_digest")
        .wrap_err("read module hash cache row")?
        .filter(|digest| digest.as_slice() != compressed_digest)
    {
        candidates.push(ModuleHashCandidateBytes {
            digest: decompressed_digest,
            source: "cache".into(),
            path: path.into(),
        });
    }

    Ok(Some(candidates))
}

async fn module_hash_cache_lookup_by_path(
    pool: &SqlitePool,
    release: &str,
    algo: &str,
    path: &str,
) -> Result<Option<Vec<ModuleHashCandidateBytes>>> {
    let row = sqlx::query(
        r#"
        SELECT compressed_digest, decompressed_digest
        FROM module_hash_cache
        WHERE release = ?1 AND algo = ?2 AND path = ?3
        ORDER BY updated_at DESC
        LIMIT 1
        "#,
    )
    .bind(release)
    .bind(algo)
    .bind(path)
    .fetch_optional(pool)
    .await
    .wrap_err("query module hash cache by path")?;

    let Some(row) = row else {
        return Ok(None);
    };

    let compressed_digest: Vec<u8> = row
        .try_get("compressed_digest")
        .wrap_err("read module hash cache compressed digest")?;
    let mut candidates = vec![ModuleHashCandidateBytes {
        digest: compressed_digest.clone(),
        source: "file".into(),
        path: path.into(),
    }];

    if let Some(decompressed_digest) = row
        .try_get::<Option<Vec<u8>>, _>("decompressed_digest")
        .wrap_err("read module hash cache decompressed digest")?
        .filter(|digest| digest.as_slice() != compressed_digest)
    {
        candidates.push(ModuleHashCandidateBytes {
            digest: decompressed_digest,
            source: "cache".into(),
            path: path.into(),
        });
    }

    Ok(Some(candidates))
}

async fn module_hash_cache_store(
    pool: &SqlitePool,
    release: &str,
    algo: &str,
    path: &str,
    compressed_digest: &[u8],
    decompressed_digest: Option<&[u8]>,
) -> Result<()> {
    let updated_at = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .wrap_err("module hash cache clock error")?
        .as_secs() as i64;

    let decompressed_digest = decompressed_digest.map(|digest| digest.to_vec());

    sqlx::query(
        r#"
        INSERT INTO module_hash_cache (
            release, algo, path, compressed_digest, decompressed_digest, updated_at
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
        ON CONFLICT(release, algo, path, compressed_digest)
        DO UPDATE SET
            decompressed_digest = excluded.decompressed_digest,
            updated_at = excluded.updated_at
        "#,
    )
    .bind(release)
    .bind(algo)
    .bind(path)
    .bind(compressed_digest)
    .bind(decompressed_digest)
    .bind(updated_at)
    .execute(pool)
    .await
    .wrap_err("store module hash cache")?;

    Ok(())
}

#[tauri::command]
pub fn load_uefi_log() -> std::result::Result<Vec<Entry>, String> {
    let result: std::result::Result<Vec<Entry>, String> = (|| {
        let data = daemon::read_bios_event_log_bytes().map_err(|e| format!("BIOS log: {e}"))?;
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
                Entry {
                    label,
                    detail,
                    digest: String::new(),
                }
            })
            .collect();
        Ok::<Vec<Entry>, String>(entries)
    })();

    if let Err(ref err) = result {
        log_tauri_command_error("load_uefi_log", err);
    }
    result
}

fn detect_ima_hash_algorithm() -> ima_parser::HashAlgorithm {
    use std::str::FromStr;
    for path in [
        "/sys/kernel/security/integrity/ima/binary_runtime_measurements",
        "/sys/kernel/security/integrity/ima/ascii_runtime_measurements",
        "/sys/kernel/security/ima/binary_runtime_measurements",
        "/sys/kernel/security/ima/ascii_runtime_measurements",
    ] {
        if let Ok(target) = std::fs::read_link(path)
            && let Some(name) = target.file_name().and_then(|n| n.to_str())
            && let Some(algo_name) = name.rsplit('_').next()
            && let Ok(algo) = FromStr::from_str(algo_name)
        {
            tracing::info!(path, target = %target.display(), algo = %algo, "detected IMA hash algorithm from symlink");
            return algo;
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
    match FromStr::from_str(algo_from_field) {
        Ok(a) => a,
        Err(_) => {
            // ima-ngv2 uses format "ima-ng:<algo>:..."
            let algo_name = algo_from_field
                .split_once(':')
                .and_then(|(_, rest)| rest.split(':').next())
                .unwrap_or("sha256");
            FromStr::from_str(algo_name).unwrap_or(ima_parser::HashAlgorithm::Sha256)
        }
    }
}

fn parse_ima_entries(
    data: &[u8],
    algo_hint: Option<&str>,
) -> Result<(ima_parser::HashAlgorithm, Vec<ima_parser::MeasurementEntry>)> {
    let (rest, _header_info) = skip_kexec_header(data).unwrap();

    let mut candidates = Vec::new();
    if let Some(algo_hint) = algo_hint
        && let Ok(algo) = algo_hint.parse::<ima_parser::HashAlgorithm>()
    {
        candidates.push(algo);
    }
    let detected = detect_ima_hash_algorithm();
    if !candidates.contains(&detected) {
        candidates.push(detected);
    }
    for &name in ima_parser::HashAlgorithm::ALL {
        if let Ok(algo) = name.parse::<ima_parser::HashAlgorithm>()
            && !candidates.contains(&algo)
        {
            candidates.push(algo);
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
                last_err = Some(eyre!(
                    "algo {algo} produced {} entries with {} bytes remaining",
                    entries.len(),
                    remaining.len()
                ));
            }
            Err(e) => {
                last_err = Some(eyre!("algo {algo} parse error: {e}"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| eyre!("no IMA algorithms produced entries")))
}

fn read_ima_measurement_data() -> Result<(Vec<u8>, String)> {
    daemon::read_ima_event_log_bytes()
}

#[tracing::instrument(skip_all)]
#[tauri::command]
pub fn load_ima_log() -> Vec<Entry> {
    let (data, algo_name) = read_ima_measurement_data().unwrap();
    tracing::info!(bytes = data.len(), algo = %algo_name, "read IMA log");
    let (algo, parsed) = parse_ima_entries(&data, Some(&algo_name)).unwrap();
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
                    format!(
                        "PCR={} {} module={} file={}",
                        e.pcr, e.template_name, module, path
                    )
                }
                (None, Some("init_module")) => {
                    format!("PCR={} {} module-load buffer", e.pcr, e.template_name)
                }
                _ => format!("PCR={} {}", e.pcr, e.template_name),
            };
            let fields = decoded_fields
                .as_ref()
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
            Entry {
                label,
                detail,
                digest: hex(&e.digest),
            }
        })
        .collect();
    tracing::info!(count = entries.len(), "parsed IMA entries");
    if entries.is_empty() {
        tracing::warn!("IMA log parsed to zero entries");
    }
    entries
}

#[cfg(test)]
const IMA_BINARY_MEASUREMENT_PATH: &str =
    "/sys/kernel/security/integrity/ima/binary_runtime_measurements";

fn make_context() -> std::result::Result<tss_esapi::Context, String> {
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

fn build_ak_public(key_type: &str) -> std::result::Result<Public, String> {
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

fn parse_algo(s: &str) -> std::result::Result<HashingAlgorithm, String> {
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
pub fn read_tpm_pcrs() -> std::result::Result<Vec<Entry>, String> {
    let result: std::result::Result<Vec<Entry>, String> = (|| {
        let pcrs = daemon::read_tpm_pcr_values().map_err(|e| format!("TPM PCRs: {e}"))?;
        let entries = pcrs
            .into_iter()
            .map(|(pcr_index, digest)| Entry {
                label: format!("PCR {pcr_index}"),
                detail: format!("PCR {pcr_index}: {}", hex(&digest)),
                digest: String::new(),
            })
            .collect();
        Ok::<Vec<Entry>, String>(entries)
    })();

    if let Err(ref err) = result {
        log_tauri_command_error("read_tpm_pcrs", err);
    }
    result
}

#[tauri::command]
pub fn save_ak(key_type: String) -> std::result::Result<String, String> {
    let result = (|| {
        let mut context = make_context()?;
        let key_public = build_ak_public(&key_type)?;

        let result = context
            .create_primary(Hierarchy::Owner, key_public, None, None, None, None)
            .map_err(|e| format!("create primary: {e}"))?;

        let bytes = result
            .out_public
            .marshall()
            .map_err(|e| format!("marshall public: {e}"))?;

        let dir = PROJECT_DIRS.data_dir();
        std::fs::create_dir_all(dir).map_err(|e| format!("create dir: {e}"))?;
        let path = dir.join("ak.bin");
        std::fs::write(&path, &bytes).map_err(|e| format!("write AK file: {e}"))?;

        Ok::<String, String>(format!("AK saved to {}", path.display()))
    })();

    if let Err(ref err) = result {
        log_tauri_command_error("save_ak", err);
    }
    result
}

#[tauri::command]
pub fn create_tpm_quote(
    nonce: String,
    alg: String,
    key_type: String,
) -> std::result::Result<String, String> {
    let result = (|| {
        use std::io::Write;
        use std::time::{SystemTime, UNIX_EPOCH};

        let mut context = make_context()?;
        let algo = parse_algo(&alg)?;

        let ak_path = PROJECT_DIRS.data_dir().join("ak.bin");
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
        let out_dir = PROJECT_DIRS.data_dir();
        std::fs::create_dir_all(out_dir).map_err(|e| format!("create dir: {e}"))?;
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
        Ok::<String, String>(format!("{display}\n\nSaved to: {}", quote_path.display()))
    })();

    if let Err(ref err) = result {
        log_tauri_command_error("create_tpm_quote", err);
    }
    result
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

fn signature_hash_algorithm(signature: &Signature) -> Result<HashingAlgorithm> {
    match signature {
        Signature::RsaSsa(sig) | Signature::RsaPss(sig) => Ok(sig.hashing_algorithm()),
        Signature::EcDsa(sig)
        | Signature::EcDaa(sig)
        | Signature::Sm2(sig)
        | Signature::EcSchnorr(sig) => Ok(sig.hashing_algorithm()),
        Signature::Hmac(_) => Err(eyre!("HMAC quote signatures are not supported")),
        Signature::Null => Err(eyre!("quote has null signature")),
    }
}

#[tauri::command]
pub fn verify_tpm_quote(
    quote_text: String,
    expected_nonce: String,
) -> std::result::Result<String, String> {
    match verify_tpm_quote_impl(quote_text, expected_nonce) {
        Ok(result) => Ok(result),
        Err(err) => {
            log_tauri_command_report("verify_tpm_quote", &err);
            Err(err.to_string())
        }
    }
}
pub fn verify_tpm_quote_impl(quote_text: String, expected_nonce: String) -> Result<String> {
    let qualifying_data = quote_field(&quote_text, "qualifying_data")
        .wrap_err("quote text is missing qualifying_data")
        .and_then(decode_hex)?;
    let attestation_bytes = quote_field(&quote_text, "attestation")
        .wrap_err("quote text is missing attestation")
        .and_then(decode_hex)?;
    let signature_bytes = quote_field(&quote_text, "signature")
        .wrap_err("quote text is missing signature")
        .and_then(decode_hex)?;

    if !expected_nonce.trim().is_empty() {
        let expected = decode_hex(&expected_nonce)?;
        if expected != qualifying_data {
            return Err(eyre!(
                "nonce mismatch: expected {}, quote has {}",
                hex(&expected),
                hex(&qualifying_data)
            ));
        }
    }

    let attest = Attest::unmarshall(&attestation_bytes).wrap_err("unmarshall attest")?;
    if attest.extra_data().value() != &qualifying_data[..] {
        return Err(eyre!(
            "attestation extraData mismatch: qualifying_data={}, extraData={}",
            hex(&qualifying_data),
            hex(attest.extra_data().value())
        ));
    }

    let quote_info = match attest.attested() {
        AttestInfo::Quote { info } => info,
        other => return Err(eyre!("attestation is not a quote: {other:?}")),
    };

    let signature = Signature::unmarshall(&signature_bytes).wrap_err("unmarshall signature")?;
    let sig_hash_alg = signature_hash_algorithm(&signature)?;
    let digest = Digest::try_from(hash_for_tpm_alg(&attestation_bytes, sig_hash_alg)?)
        .wrap_err("build attestation digest")?;

    let ak_path = PROJECT_DIRS.data_dir().join("ak.bin");
    let ak_data = std::fs::read(&ak_path)
        .wrap_err_with(|| format!("read AK public {}", ak_path.display()))?;
    let ak_public = Public::unmarshall(&ak_data).wrap_err("unmarshall AK public")?;
    let mut context = make_context().map_err(|e| eyre!("{e}"))?;
    let key_handle = context
        .load_external_public(ak_public, Hierarchy::Owner)
        .wrap_err("load AK public")?;
    context
        .verify_signature(key_handle, digest, signature)
        .wrap_err("verify signature")?;

    Ok(format!(
        "Quote verified\nNonce: {}\nSignature hash: {:?}\nPCR digest: {}\nPCR selection: {:?}",
        hex(&qualifying_data),
        sig_hash_alg,
        hex(quote_info.pcr_digest().value()),
        quote_info.pcr_selection()
    ))
}

#[tauri::command]
pub fn read_ek_cert() -> std::result::Result<String, String> {
    let result = (|| {
        use std::str::FromStr;
        let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
            DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
        ));
        let mut context = tss_esapi::Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

        let nv_index =
            NvIndexTpmHandle::new(0x01C00002).map_err(|e| format!("NvIndexTpmHandle: {e}"))?;

        let data = nv::read_full(&mut context, NvAuth::Owner, nv_index)
            .map_err(|e| format!("NV read EK cert: {e}"))?;

        Ok::<String, String>(hex(&data))
    })();

    if let Err(ref err) = result {
        log_tauri_command_error("read_ek_cert", err);
    }
    result
}

struct ModuleMeasurement {
    event_name: String,
    algo: String,
    digest: Vec<u8>,
}

fn extract_ima_module_measurements(data: &[u8]) -> Result<Vec<ModuleMeasurement>> {
    let (_algo, entries) = parse_ima_entries(data, None)?;

    let mut results = Vec::new();
    for entry in &entries {
        let fields = decode_template_data(&entry.template_data, &entry.template_name)
            .map_err(|e| eyre!("decode template data for {}: {e}", entry.template_name))?;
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
    module_hashes: &mut std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>>>,
    module_name: String,
    candidates: Vec<ModuleHashCandidateBytes>,
) {
    match module_hashes.get_mut(&module_name) {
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
    }
}

fn collect_module_paths_from_dir(dir: &Path, module_paths: &mut Vec<PathBuf>) -> Result<()> {
    let entries = std::fs::read_dir(dir).wrap_err_with(|| format!("read_dir {dir:?}"))?;
    for entry in entries {
        let entry = entry.wrap_err_with(|| format!("read_dir entry {dir:?}"))?;
        let path = entry.path();
        if path.is_dir() {
            collect_module_paths_from_dir(&path, module_paths)?;
            continue;
        }
        if !is_module_file(&path) {
            continue;
        }

        module_paths.push(path);
    }
    Ok(())
}

fn collect_module_hashes(
    algo_name: &str,
    release: &str,
) -> Result<std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>>>> {
    let search_dirs = [
        format!("/lib/modules/{release}"),
        format!("/run/current-system/kernel-modules/lib/modules/{release}"),
        format!("/run/booted-system/kernel-modules/lib/modules/{release}"),
        format!("/nix/var/nix/profiles/system/kernel-modules/lib/modules/{release}"),
    ];

    let db_path = PROJECT_DIRS.cache_dir().join("module-hashes.sqlite3");
    let matching = tauri::async_runtime::block_on(ModuleHashMatching::open(
        release,
        algo_name,
        Some(&db_path),
    ))
    .wrap_err("setting up database")?;

    let mut module_paths = Vec::new();
    for dir in &search_dirs {
        let base = Path::new(dir);
        if !base.is_dir() {
            continue;
        }
        collect_module_paths_from_dir(base, &mut module_paths)?;
    }

    let mut module_hashes = std::collections::HashMap::new();
    for path in module_paths {
        let Some(module_name) = module_name_from_path(&path) else {
            continue;
        };

        let candidates = tauri::async_runtime::block_on(matching.candidates_for_path(&path))?
            .ok_or_else(|| eyre!("module hash matcher returned no candidates for {}", path.display()))
            .wrap_err_with(|| format!("{}", path.display()))?;
        insert_module_hashes(&mut module_hashes, module_name, candidates);
    }

    Ok(module_hashes)
}

fn compute_hash(data: &[u8], algo_name: &str) -> Result<Vec<u8>> {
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
        _ => Err(eyre!(
            "hash algorithm {algo_name} not supported for verification"
        )),
    }
}

fn reconcile_module_cross_reference(
    loaded: &[String],
    module_hashes: &std::collections::HashMap<String, Result<Vec<ModuleHashCandidateBytes>>>,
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
    let mut measurement_annotations = Vec::new();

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
                reason: reason.to_string(),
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

        if let Some(modules) = digest_modules.get(&m.digest) {
            for module in modules {
                let path = module_hashes
                    .get(module)
                    .and_then(|res| res.as_ref().ok())
                    .and_then(|candidates| candidates.first())
                    .map(|candidate| candidate.path.clone())
                    .unwrap_or_else(|| m.event_name.clone());
                measurement_annotations.push(ModuleMeasurementAnnotation {
                    digest: hex(&m.digest),
                    event_name: m.event_name.clone(),
                    module: module.clone(),
                    path,
                });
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
        measurement_annotations,
        measured_and_loaded,
        loaded_not_measured,
        measured_not_loaded,
        hash_verified,
        loaded_not_in_ima_log,
        hash_skipped,
    }
}

#[tracing::instrument(skip_all)]
pub fn cross_reference_modules_blocking() -> Result<ModuleXref> {
    let (ima_data, algo_name) = read_ima_measurement_data()?;
    cross_reference_modules_from_data(&ima_data, Some(&algo_name))
}

pub fn cross_reference_modules_from_path(ima_path: &str) -> Result<ModuleXref> {
    let ima_data = std::fs::read(ima_path).wrap_err("read IMA log")?;
    cross_reference_modules_from_data(&ima_data, None)
}

fn cross_reference_modules_from_data(
    ima_data: &[u8],
    algo_hint: Option<&str>,
) -> Result<ModuleXref> {
    let proc_modules = std::fs::read_to_string("/proc/modules").wrap_err("read /proc/modules")?;

    let fingerprint = xref_fingerprint(&proc_modules, ima_data);
    if let Some(cached) = module_xref_cache()
        .lock()
        .map_err(|e| eyre!("module xref cache lock: {e}"))?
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
        .unwrap_or_else(|| {
            algo_hint
                .map(std::string::ToString::to_string)
                .unwrap_or_else(|| detect_ima_hash_algorithm().to_string())
        });
    let release = std::process::Command::new("uname")
        .arg("-r")
        .output()
        .wrap_err("uname -r")?
        .stdout;
    let release = String::from_utf8_lossy(&release).trim().to_string();
    let module_hashes = collect_module_hashes(&algo, &release)?;

    let result = reconcile_module_cross_reference(&loaded, &module_hashes, &measurements, &algo);

    *module_xref_cache()
        .lock()
        .map_err(|e| eyre!("module xref cache lock: {e}"))? = Some(ModuleXrefCacheEntry {
        fingerprint,
        result: result.clone(),
    });

    Ok(result)
}

#[tracing::instrument(skip_all)]
#[tauri::command]
pub async fn cross_reference_modules() -> std::result::Result<ModuleXref, String> {
    match tauri::async_runtime::spawn_blocking(cross_reference_modules_blocking).await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(err)) => {
            log_tauri_command_report("cross_reference_modules", &err);
            Err(err.to_string())
        }
        Err(err) => {
            let message = format!("cross-reference task failed: {err}");
            log_tauri_command_error("cross_reference_modules", &message);
            Err(message)
        }
    }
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
    fn test_module_hash_cache_round_trip() {
        let cache_home =
            std::env::temp_dir().join(format!("secureboot-toolbox-cache-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&cache_home);
        std::fs::create_dir_all(&cache_home).unwrap();

        let path = cache_home.join("module.ko.xz");
        std::fs::write(&path, b"compressed-bytes").unwrap();

        let release = "test-release";
        let algo = "sha256";
        let raw_digest = compute_hash(b"compressed-bytes", algo).unwrap();
        let decompressed_digest = vec![0x7au8; 32];

        let matching = tauri::async_runtime::block_on(ModuleHashMatching::open(
            release,
            algo,
            None,
        ))
        .unwrap();

        tauri::async_runtime::block_on(matching.cache.store(
            release,
            algo,
            &path.display().to_string(),
            &raw_digest,
            Some(&decompressed_digest),
        ))
        .unwrap();

        let candidates = tauri::async_runtime::block_on(matching.candidates_for_path(&path))
            .unwrap()
            .unwrap();
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0].source, "file");
        assert_eq!(candidates[1].source, "cache");
        assert_eq!(candidates[1].digest, decompressed_digest);

        let _ = std::fs::remove_dir_all(&cache_home);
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
            result
                .hash_verified
                .iter()
                .map(|h| &h.module)
                .collect::<Vec<_>>(),
            result
                .loaded_not_in_ima_log
                .iter()
                .map(|h| &h.module)
                .collect::<Vec<_>>(),
            result
                .hash_skipped
                .iter()
                .map(|s| &s.module)
                .collect::<Vec<_>>(),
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
