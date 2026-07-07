use std::{
    collections::HashSet,
    future::pending,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    str::FromStr,
    sync::{Mutex, OnceLock},
    thread::sleep,
    time::Duration,
};

use color_eyre::{Result, eyre::Context as _, eyre::eyre};
use tracing::{error, info};
use tss_esapi::attributes::SessionAttributesBuilder;
use tss_esapi::constants::SessionType;
use tss_esapi::interface_types::algorithm::{HashingAlgorithm, RsaSchemeAlgorithm};
use tss_esapi::interface_types::ecc::EccCurve;
use tss_esapi::interface_types::key_bits::RsaKeyBits;
use tss_esapi::interface_types::resource_handles::{Hierarchy, NvAuth};
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::traits::{Marshall, UnMarshall};
use tss_esapi::utils::{
    create_unrestricted_signing_ecc_public, create_unrestricted_signing_rsa_public,
};
use tss_esapi::{
    Context as TpmContext,
    structures::{
        Data, HashScheme, PcrSelectionListBuilder, PcrSlot, Public, RsaExponent, RsaScheme,
        SignatureScheme, SymmetricDefinition,
    },
};
use zbus::{connection, fdo, interface};

pub const OBJECT_PATH: &str = "/io/github/pineapplehunter/SecurebootExplorer";
pub const DAEMON_PATH_ENV: &str = "SECUREBOOT_EXPLORER_DAEMON_PATH";
pub const SOCKET_PATH_ENV: &str = "SECUREBOOT_EXPLORER_SOCKET_PATH";
pub const ALLOWED_GID_ENV: &str = "SECUREBOOT_EXPLORER_ALLOWED_GID";
pub const PARENT_PID_ENV: &str = "SECUREBOOT_EXPLORER_PARENT_PID";
pub const SOCKET_DIR: &str = "/run/secureboot-explorer";
pub const SOCKET_PATH: &str = "/run/secureboot-explorer/daemon.sock";

type QuoteBytes = (Vec<u8>, Vec<u8>, Vec<u8>);

static DAEMON_STARTED: OnceLock<()> = OnceLock::new();
static DAEMON_CHILD: OnceLock<Mutex<Option<Child>>> = OnceLock::new();
static CLIENT_CONNECTION: OnceLock<zbus::blocking::Connection> = OnceLock::new();

fn daemon_child() -> &'static Mutex<Option<Child>> {
    DAEMON_CHILD.get_or_init(|| Mutex::new(None))
}

fn resolve_binary(name: &str) -> Option<PathBuf> {
    let paths = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&paths) {
        let candidate = dir.join(name);
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn daemon_binary() -> Result<PathBuf> {
    std::env::var(DAEMON_PATH_ENV)
        .map(PathBuf::from)
        .ok()
        .or_else(|| resolve_binary("secureboot-explorer-daemon"))
        .ok_or_else(|| eyre!("secureboot-explorer-daemon not found in PATH"))
}

fn current_gid() -> u32 {
    unsafe { libc::getgid() }
}

fn socket_path() -> String {
    std::env::var(SOCKET_PATH_ENV).unwrap_or_else(|_| SOCKET_PATH.to_string())
}

fn allowed_gid() -> u32 {
    std::env::var(ALLOWED_GID_ENV)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(current_gid)
}

fn client_connection_new() -> Result<zbus::blocking::Connection> {
    let socket_path = socket_path();
    let stream = std::os::unix::net::UnixStream::connect(&socket_path)
        .wrap_err("connect to daemon socket")?;
    zbus::blocking::connection::Builder::unix_stream(stream)
        .p2p()
        .build()
        .wrap_err("build peer-to-peer connection")
}

fn client_connection() -> Result<&'static zbus::blocking::Connection> {
    if let Some(connection) = CLIENT_CONNECTION.get() {
        return Ok(connection);
    }

    let mut last_err = None;
    for _ in 0..50 {
        match client_connection_new() {
            Ok(connection) => {
                let _ = CLIENT_CONNECTION.set(connection);
                return Ok(CLIENT_CONNECTION.get().expect("client connection set"));
            }
            Err(err) => {
                last_err = Some(err);
                sleep(Duration::from_millis(100));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| eyre!("connect to daemon socket")))
}

fn spawn_root_daemon() -> Result<()> {
    let daemon_path = daemon_binary()?;
    let socket_path = socket_path();
    let child = Command::new("pkexec")
        .arg(daemon_path)
        .arg("--socket-path")
        .arg(&socket_path)
        .arg("--allowed-gid")
        .arg(current_gid().to_string())
        .arg("--parent-pid")
        .arg(std::process::id().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .wrap_err("start SecureBoot Explorer daemon")?;

    *daemon_child()
        .lock()
        .map_err(|e| eyre!("daemon child lock: {e}"))? = Some(child);
    Ok(())
}

pub fn stop_daemon() -> Result<()> {
    let mut child = daemon_child()
        .lock()
        .map_err(|e| eyre!("daemon child lock: {e}"))?;
    if let Some(mut child) = child.take() {
        let _ = child.kill();
        for _ in 0..20 {
            if child.try_wait().wrap_err("wait for daemon shutdown")?.is_some() {
                return Ok(());
            }
            sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}

pub fn ensure_daemon_running() -> Result<()> {
    if client_connection().is_ok() {
        return Ok(());
    }

    if DAEMON_STARTED.get().is_none() {
        spawn_root_daemon()?;
        let _ = DAEMON_STARTED.set(());
    }

    for _ in 0..50 {
        if client_connection().is_ok() {
            return Ok(());
        }
        sleep(Duration::from_millis(100));
    }

    Err(eyre!("daemon socket not available in time"))
}

fn parent_pid() -> Option<u32> {
    std::env::var(PARENT_PID_ENV).ok().and_then(|value| value.parse().ok())
}

struct SecurebootExplorerDaemon {
    allowed_gid: u32,
    authorized_uids: Mutex<HashSet<u32>>,
}

impl SecurebootExplorerDaemon {
    fn new(allowed_gid: u32) -> Self {
        Self {
            allowed_gid,
            authorized_uids: Mutex::new(HashSet::new()),
        }
    }

    fn insert_authorized_uid(&self, uid: u32) -> fdo::Result<()> {
        self.authorized_uids
            .lock()
            .map_err(|e| fdo::Error::Failed(format!("authorization lock: {e}")))?
            .insert(uid);
        Ok(())
    }

    fn is_authorized(&self, uid: u32) -> fdo::Result<bool> {
        Ok(self
            .authorized_uids
            .lock()
            .map_err(|e| fdo::Error::Failed(format!("authorization lock: {e}")))?
            .contains(&uid))
    }
}

fn fdo_failed(msg: impl Into<String>) -> fdo::Error {
    fdo::Error::Failed(msg.into())
}

async fn peer_uid(connection: &zbus::Connection) -> fdo::Result<u32> {
    let creds = connection
        .peer_creds()
        .await
        .map_err(|e| fdo_failed(format!("peer credentials: {e}")))?;
    creds
        .unix_user_id()
        .ok_or_else(|| fdo_failed("missing peer unix uid"))
}

async fn peer_has_allowed_gid(connection: &zbus::Connection, allowed_gid: u32) -> fdo::Result<()> {
    let creds = connection
        .peer_creds()
        .await
        .map_err(|e| fdo_failed(format!("peer credentials: {e}")))?;
    let groups = creds
        .unix_group_ids()
        .ok_or_else(|| fdo_failed("missing peer unix gids"))?;
    if groups.contains(&allowed_gid) {
        Ok(())
    } else {
        Err(fdo::Error::AccessDenied("peer not in allowed group".into()))
    }
}

async fn require_authorized(
    daemon: &SecurebootExplorerDaemon,
    connection: &zbus::Connection,
) -> fdo::Result<u32> {
    let uid = peer_uid(connection).await?;
    if daemon.is_authorized(uid)? {
        Ok(uid)
    } else {
        Err(fdo::Error::AccessDenied("call Authorize first".into()))
    }
}

fn read_first_existing_bytes(paths: &[&str]) -> std::result::Result<(String, Vec<u8>), String> {
    let mut errors = Vec::new();
    for path in paths {
        match std::fs::read(path) {
            Ok(content) => return Ok(((*path).to_string(), content)),
            Err(e) => errors.push(format!("{path}: {e}")),
        }
    }
    Err(format!("read error: {}", errors.join("; ")))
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
    let fields: Vec<&str> = first_line.splitn(5, ' ').collect();
    if fields.len() < 4 {
        return ima_parser::HashAlgorithm::Sha256;
    }
    let algo_from_field = fields[3].split(':').next().unwrap_or("sha256");
    match FromStr::from_str(algo_from_field) {
        Ok(a) => a,
        Err(_) => {
            let algo_name = algo_from_field
                .split_once(':')
                .and_then(|(_, rest)| rest.split(':').next())
                .unwrap_or("sha256");
            FromStr::from_str(algo_name).unwrap_or(ima_parser::HashAlgorithm::Sha256)
        }
    }
}

fn read_bios_event_log_raw() -> std::result::Result<Vec<u8>, String> {
    let (_, content) = read_first_existing_bytes(&[
        "/etc/secureboot-explorer/binary_bios_measurements",
        "/sys/kernel/security/tpm0/binary_bios_measurements",
        "/sys/kernel/security/tpmrm0/binary_bios_measurements",
    ])?;
    Ok(content)
}

fn read_ima_event_log_raw() -> std::result::Result<(Vec<u8>, String), String> {
    let (_, content) = read_first_existing_bytes(&[
        "/sys/kernel/security/integrity/ima/binary_runtime_measurements",
        "/sys/kernel/security/ima/binary_runtime_measurements",
    ])?;
    Ok((content, detect_ima_hash_algorithm().to_string()))
}

fn read_tpm_pcrs_raw() -> Result<Vec<(u32, Vec<u8>)>> {
    let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
        DeviceConfig::from_str("/dev/tpmrm0").wrap_err("device config")?,
    ));
    let mut context = tss_esapi::Context::new(conf).wrap_err("TPM init")?;

    let mut entries = Vec::new();
    for chunk in (0..24).collect::<Vec<_>>().chunks(8) {
        let slots: Vec<PcrSlot> = chunk
            .iter()
            .map(|&i| PcrSlot::try_from(1u32 << i).unwrap())
            .collect();

        let selection = PcrSelectionListBuilder::new()
            .with_selection(HashingAlgorithm::Sha256, &slots)
            .build()
            .wrap_err("PCR selection")?;

        let (_counter, read_sel, digest_list) = context.pcr_read(selection).wrap_err("PCR read")?;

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
            let digest_bytes = digest.value().to_vec();
            entries.push((pcr_index, digest_bytes));
        }
    }

    entries.sort_by_key(|(index, _)| *index);
    Ok(entries)
}

fn make_context() -> Result<TpmContext> {
    let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
        DeviceConfig::from_str("/dev/tpmrm0").wrap_err("device config")?,
    ));
    let mut context = TpmContext::new(conf).wrap_err("TPM init")?;

    let session = context
        .start_auth_session(
            None,
            None,
            None,
            SessionType::Hmac,
            SymmetricDefinition::AES_256_CFB,
            HashingAlgorithm::Sha256,
        )
        .wrap_err("start auth session")?
        .ok_or_else(|| eyre!("start_auth_session returned None"))?;

    let (sess_attrs, sess_mask) = SessionAttributesBuilder::new()
        .with_decrypt(true)
        .with_encrypt(true)
        .build();
    context
        .tr_sess_set_attributes(session, sess_attrs, sess_mask)
        .wrap_err("set session attrs")?;

    context.set_sessions((Some(session), None, None));
    Ok(context)
}

fn build_ak_public(key_type: &str) -> Result<Public> {
    match key_type {
        "rsa2048" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .wrap_err("create RSA scheme")?,
            RsaKeyBits::Rsa2048,
            RsaExponent::default(),
        )
        .wrap_err("create key template"),
        "rsa3072" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .wrap_err("create RSA scheme")?,
            RsaKeyBits::Rsa3072,
            RsaExponent::default(),
        )
        .wrap_err("create key template"),
        "rsa4096" => create_unrestricted_signing_rsa_public(
            RsaScheme::create(RsaSchemeAlgorithm::RsaSsa, Some(HashingAlgorithm::Sha256))
                .wrap_err("create RSA scheme")?,
            RsaKeyBits::Rsa4096,
            RsaExponent::default(),
        )
        .wrap_err("create key template"),
        "ecc256" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha256)),
            EccCurve::NistP256,
        )
        .wrap_err("create key template"),
        "ecc384" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha384)),
            EccCurve::NistP384,
        )
        .wrap_err("create key template"),
        "ecc521" => create_unrestricted_signing_ecc_public(
            tss_esapi::structures::EccScheme::EcDsa(HashScheme::new(HashingAlgorithm::Sha512)),
            EccCurve::NistP521,
        )
        .wrap_err("create key template"),
        other => Err(eyre!("unsupported key type: {other}")),
    }
}

fn parse_algo(s: &str) -> Result<HashingAlgorithm> {
    match s.to_lowercase().as_str() {
        "sha1" => Ok(HashingAlgorithm::Sha1),
        "sha256" => Ok(HashingAlgorithm::Sha256),
        "sha384" => Ok(HashingAlgorithm::Sha384),
        "sha512" => Ok(HashingAlgorithm::Sha512),
        "sm3_256" => Ok(HashingAlgorithm::Sm3_256),
        other => Err(eyre!("unsupported algorithm: {other}")),
    }
}

fn read_ek_certs_raw() -> Result<Vec<(u32, Vec<u8>)>> {
    let mut context = make_context()?;
    let mut certs = Vec::new();
    let mut nv_indices = tss_esapi::abstraction::nv::list(&mut context)
        .wrap_err("list NV indices")?
        .into_iter()
        .map(|(public, _)| public.nv_index().into())
        .filter(|index| (0x01C00000..=0x01C000FF).contains(index))
        .collect::<Vec<_>>();
    nv_indices.sort_unstable();

    for index in nv_indices {
        let nv_index = tss_esapi::handles::NvIndexTpmHandle::new(index)
            .wrap_err_with(|| format!("NvIndexTpmHandle 0x{index:08x}"))?;
        match tss_esapi::abstraction::nv::read_full(&mut context, NvAuth::Owner, nv_index) {
            Ok(data) => {
                info!(index = format!("0x{index:08x}"), bytes = data.len(), "read EK cert from NV");
                certs.push((index, data));
            }
            Err(err) => {
                tracing::warn!(index = format!("0x{index:08x}"), error = %err, "skip unreadable EK cert NV index");
            }
        }
    }

    if certs.is_empty() {
        Err(eyre!("no EK cert NV indices found in 0x01C00000..=0x01C000FF"))
    } else {
        Ok(certs)
    }
}

fn create_tpm_quote_raw(key_public: Vec<u8>, nonce: String, alg: String) -> Result<QuoteBytes> {
    let mut context = make_context()?;
    let algo = parse_algo(&alg)?;

    let key_public = Public::unmarshall(&key_public).wrap_err("unmarshall AK public")?;
    let key_result = context
        .create_primary(Hierarchy::Owner, key_public, None, None, None, None)
        .wrap_err("create primary")?;

    let slots: Vec<PcrSlot> = (0..24)
        .map(|i| PcrSlot::try_from(1u32 << i).unwrap())
        .collect();

    let selection = PcrSelectionListBuilder::new()
        .with_selection(algo, &slots)
        .build()
        .wrap_err("PCR selection")?;

    let nonce_default = vec![0xFF; 16];
    let qualifying_data = if nonce.is_empty() {
        nonce_default.clone()
    } else {
        let hex_str = nonce.replace(' ', "");
        if !hex_str.len().is_multiple_of(2) {
            return Err(eyre!("nonce hex must have even length"));
        }
        (0..hex_str.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16))
            .collect::<std::result::Result<Vec<_>, _>>()
            .wrap_err("invalid nonce hex")?
    };
    let data = Data::try_from(qualifying_data.clone()).wrap_err("qualifying data")?;

    let (attest, signature) = context
        .quote(
            key_result.key_handle,
            data,
            SignatureScheme::Null,
            selection,
        )
        .wrap_err("quote")?;

    let attest_bytes = attest.marshall().wrap_err("marshall attest")?;
    let sig_bytes = signature.marshall().wrap_err("marshall sig")?;
    Ok((qualifying_data, attest_bytes, sig_bytes))
}

pub fn authorize_client() -> Result<()> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    Ok(())
}

fn call_authorize(connection: &zbus::blocking::Connection) -> Result<()> {
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "Authorize",
            &(),
        )
        .wrap_err("authorize daemon")?;
    let _: () = reply
        .body()
        .deserialize()
        .wrap_err("authorize daemon reply")?;
    Ok(())
}

pub fn read_bios_event_log_bytes() -> Result<Vec<u8>> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "ReadBiosEventLog",
            &(),
        )
        .wrap_err("read BIOS event log")?;
    reply.body().deserialize().wrap_err("decode BIOS event log")
}

pub fn read_ima_event_log_bytes() -> Result<(Vec<u8>, String)> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "ReadImaEventLog",
            &(),
        )
        .wrap_err("read IMA event log")?;
    reply.body().deserialize().wrap_err("decode IMA event log")
}

pub fn read_tpm_pcr_values() -> Result<Vec<(u32, Vec<u8>)>> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "ReadTpmPcrs",
            &(),
        )
        .wrap_err("read TPM PCRs")?;
    reply.body().deserialize().wrap_err("decode TPM PCRs")
}

pub fn save_ak(key_type: String) -> Result<Vec<u8>> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "SaveAk",
            &key_type,
        )
        .wrap_err("save AK public")?;
    reply.body().deserialize().wrap_err("decode AK public")
}

pub fn create_tpm_quote(key_public: Vec<u8>, nonce: String, alg: String) -> Result<QuoteBytes> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "CreateTpmQuote",
            &(key_public, nonce, alg),
        )
        .wrap_err("create TPM quote")?;
    reply.body().deserialize().wrap_err("decode TPM quote")
}

pub fn read_ek_cert() -> Result<Vec<(u32, Vec<u8>)>> {
    ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(
            None::<()>,
            OBJECT_PATH,
            Some("io.github.pineapplehunter.SecurebootExplorer1"),
            "ReadEkCert",
            &(),
        )
        .wrap_err("read EK cert")?;
    reply.body().deserialize().wrap_err("decode EK cert")
}

#[interface(name = "io.github.pineapplehunter.SecurebootExplorer1")]
impl SecurebootExplorerDaemon {
    #[zbus(name = "Authorize")]
    async fn authorize(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<()> {
        info!("authorize: start");
        peer_has_allowed_gid(connection, self.allowed_gid).await?;
        let uid = peer_uid(connection).await?;
        self.insert_authorized_uid(uid)?;
        info!(uid, "authorize: ok");
        Ok(())
    }

    #[zbus(name = "ReadBiosEventLog")]
    async fn read_bios_event_log(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<u8>> {
        info!("read_bios_event_log: start");
        let _ = require_authorized(self, connection).await?;
        let result = read_bios_event_log_raw().map_err(fdo_failed)?;
        info!(bytes = result.len(), "read_bios_event_log: ok");
        Ok(result)
    }

    #[zbus(name = "ReadImaEventLog")]
    async fn read_ima_event_log(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<(Vec<u8>, String)> {
        info!("read_ima_event_log: start");
        let _ = require_authorized(self, connection).await?;
        let result = read_ima_event_log_raw().map_err(fdo_failed)?;
        info!(bytes = result.0.len(), algo = %result.1, "read_ima_event_log: ok");
        Ok(result)
    }

    #[zbus(name = "ReadTpmPcrs")]
    async fn read_tpm_pcrs(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<(u32, Vec<u8>)>> {
        info!("read_tpm_pcrs: start");
        let _ = require_authorized(self, connection).await?;
        let result = read_tpm_pcrs_raw().map_err(|err| fdo_failed(err.to_string()))?;
        info!(entries = result.len(), "read_tpm_pcrs: ok");
        Ok(result)
    }

    #[zbus(name = "SaveAk")]
    async fn save_ak(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        key_type: String,
    ) -> fdo::Result<Vec<u8>> {
        info!(%key_type, "save_ak: start");
        let _ = require_authorized(self, connection).await?;
        let result = build_ak_public(&key_type)
            .and_then(|pub_key| pub_key.marshall().wrap_err("marshall public"));
        match result {
            Ok(bytes) => {
                info!(bytes = bytes.len(), "save_ak: ok");
                Ok(bytes)
            }
            Err(err) => Err(fdo_failed(err.to_string())),
        }
    }

    #[zbus(name = "CreateTpmQuote")]
    async fn create_tpm_quote(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
        key_public: Vec<u8>,
        nonce: String,
        alg: String,
    ) -> fdo::Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
        info!(bytes = key_public.len(), %alg, "create_tpm_quote: start");
        let _ = require_authorized(self, connection).await?;
        match create_tpm_quote_raw(key_public, nonce, alg) {
            Ok(result) => {
                info!(
                    attest = result.1.len(),
                    sig = result.2.len(),
                    "create_tpm_quote: ok"
                );
                Ok(result)
            }
            Err(err) => Err(fdo_failed(err.to_string())),
        }
    }

    #[zbus(name = "ReadEkCert")]
    async fn read_ek_cert(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<(u32, Vec<u8>)>> {
        info!("read_ek_cert: start");
        let _ = require_authorized(self, connection).await?;
        match read_ek_certs_raw() {
            Ok(certs) => {
                info!(count = certs.len(), "read_ek_cert: ok");
                Ok(certs)
            }
            Err(err) => Err(fdo_failed(err.to_string())),
        }
    }
}

pub async fn run_daemon() -> Result<()> {
    std::fs::create_dir_all(SOCKET_DIR).wrap_err("create daemon socket dir")?;
    let socket_path = socket_path().to_string();
    let _ = std::fs::remove_file(&socket_path);
    let listener = tokio::net::UnixListener::bind(&socket_path).wrap_err("bind daemon socket")?;
    let c_socket_path =
        std::ffi::CString::new(socket_path.clone()).wrap_err("socket path cstring")?;
    let chown_result =
        unsafe { libc::chown(c_socket_path.as_ptr(), 0, allowed_gid() as libc::gid_t) };
    if chown_result != 0 {
        return Err(eyre!(
            "chown daemon socket: {}",
            std::io::Error::last_os_error()
        ));
    }
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
        .wrap_err("set daemon socket permissions")?;

    let mut parent_watch = if let Some(parent_pid) = parent_pid() {
        tokio::spawn(async move {
            loop {
                if !process_exists(parent_pid) {
                    info!(parent_pid, "parent process exited; stopping daemon");
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    } else {
        tokio::spawn(async { pending::<()>().await })
    };

    loop {
        tokio::select! {
            _ = &mut parent_watch => {
                break;
            }
            accept = listener.accept() => {
                let (stream, _) = accept.wrap_err("accept daemon peer")?;
                tokio::spawn(serve_peer(stream, allowed_gid()));
            }
        }
    }

    let _ = std::fs::remove_file(&socket_path);
    Ok(())
}

fn process_exists(pid: u32) -> bool {
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if result == 0 {
        true
    } else {
        matches!(std::io::Error::last_os_error().raw_os_error(), Some(code) if code == libc::EPERM)
    }
}

async fn serve_peer(stream: tokio::net::UnixStream, allowed_gid: u32) {
    let stream = match stream.into_std() {
        Ok(stream) => stream,
        Err(err) => {
            error!(error = %err, "convert daemon peer stream");
            return;
        }
    };

    let guid = zbus::Guid::generate();
    let _connection = match connection::Builder::unix_stream(stream)
        .server(guid)
        .and_then(|builder| {
            builder
                .p2p()
                .serve_at(OBJECT_PATH, SecurebootExplorerDaemon::new(allowed_gid))
        }) {
        Ok(builder) => match builder.build().await {
            Ok(connection) => connection,
            Err(err) => {
                error!(error = %err, "build peer connection");
                return;
            }
        },
        Err(err) => {
            error!(error = %err, "configure peer server");
            return;
        }
    };

    pending::<()>().await;
}
