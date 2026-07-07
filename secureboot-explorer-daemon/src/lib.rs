use std::{
    collections::HashSet,
    future::pending,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Stdio},
    str::FromStr,
    sync::{Mutex, OnceLock},
    thread::sleep,
    time::Duration,
};

use color_eyre::{eyre::eyre, eyre::Context, Result};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::{structures::PcrSelectionListBuilder, structures::PcrSlot};
use tracing::{error, info};
use zbus::{connection, fdo, interface};

pub const OBJECT_PATH: &str = "/io/github/pineapplehunter/SecurebootExplorer";
pub const DAEMON_PATH_ENV: &str = "SECUREBOOT_EXPLORER_DAEMON_PATH";
pub const SOCKET_PATH_ENV: &str = "SECUREBOOT_EXPLORER_SOCKET_PATH";
pub const ALLOWED_GID_ENV: &str = "SECUREBOOT_EXPLORER_ALLOWED_GID";
pub const SOCKET_DIR: &str = "/run/secureboot-explorer";
pub const SOCKET_PATH: &str = "/run/secureboot-explorer/daemon.sock";

static DAEMON_STARTED: OnceLock<()> = OnceLock::new();
static CLIENT_CONNECTION: OnceLock<zbus::blocking::Connection> = OnceLock::new();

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
    Command::new("pkexec")
        .arg(daemon_path)
        .arg("--socket-path")
        .arg(&socket_path)
        .arg("--allowed-gid")
        .arg(current_gid().to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .wrap_err("start SecureBoot Explorer daemon")?;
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

async fn require_authorized(daemon: &SecurebootExplorerDaemon, connection: &zbus::Connection) -> fdo::Result<u32> {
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
        if let Ok(target) = std::fs::read_link(path) {
            if let Some(name) = target.file_name().and_then(|n| n.to_str()) {
                if let Some(algo_name) = name.rsplit('_').next() {
                    if let Ok(algo) = FromStr::from_str(algo_name) {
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
    let fields: Vec<&str> = first_line.splitn(5, ' ').collect();
    if fields.len() < 4 {
        return ima_parser::HashAlgorithm::Sha256;
    }
    let algo_from_field = fields[3].split(':').next().unwrap_or("sha256");
    let algo = match FromStr::from_str(algo_from_field) {
        Ok(a) => a,
        Err(_) => {
            let algo_name = algo_from_field
                .split_once(':')
                .and_then(|(_, rest)| rest.split(':').next())
                .unwrap_or("sha256");
            FromStr::from_str(algo_name).unwrap_or(ima_parser::HashAlgorithm::Sha256)
        }
    };
    algo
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

fn read_tpm_pcrs_raw() -> std::result::Result<Vec<(u32, Vec<u8>)>, String> {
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
            let digest_bytes = digest.value().to_vec();
            entries.push((pcr_index, digest_bytes));
        }
    }

    entries.sort_by_key(|(index, _)| *index);
    Ok(entries)
}

pub fn authorize_client() -> Result<()> {
    let _ = ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    Ok(())
}

fn call_authorize(connection: &zbus::blocking::Connection) -> Result<()> {
    let reply = connection
        .call_method(None::<()>, OBJECT_PATH, Some("io.github.pineapplehunter.SecurebootExplorer1"), "Authorize", &())
        .wrap_err("authorize daemon")?;
    let _: () = reply.body().deserialize().wrap_err("authorize daemon reply")?;
    Ok(())
}

pub fn read_bios_event_log_bytes() -> Result<Vec<u8>> {
    let _ = ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(None::<()>, OBJECT_PATH, Some("io.github.pineapplehunter.SecurebootExplorer1"), "ReadBiosEventLog", &())
        .wrap_err("read BIOS event log")?;
    reply.body().deserialize().wrap_err("decode BIOS event log")
}

pub fn read_ima_event_log_bytes() -> Result<(Vec<u8>, String)> {
    let _ = ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(None::<()>, OBJECT_PATH, Some("io.github.pineapplehunter.SecurebootExplorer1"), "ReadImaEventLog", &())
        .wrap_err("read IMA event log")?;
    reply.body().deserialize().wrap_err("decode IMA event log")
}

pub fn read_tpm_pcr_values() -> Result<Vec<(u32, Vec<u8>)>> {
    let _ = ensure_daemon_running()?;
    let connection = client_connection()?;
    call_authorize(connection)?;
    let reply = connection
        .call_method(None::<()>, OBJECT_PATH, Some("io.github.pineapplehunter.SecurebootExplorer1"), "ReadTpmPcrs", &())
        .wrap_err("read TPM PCRs")?;
    reply.body().deserialize().wrap_err("decode TPM PCRs")
}

#[interface(name = "io.github.pineapplehunter.SecurebootExplorer1")]
impl SecurebootExplorerDaemon {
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

    async fn read_tpm_pcrs(
        &self,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<(u32, Vec<u8>)>> {
        info!("read_tpm_pcrs: start");
        let _ = require_authorized(self, connection).await?;
        let result = read_tpm_pcrs_raw().map_err(fdo_failed)?;
        info!(entries = result.len(), "read_tpm_pcrs: ok");
        Ok(result)
    }
}

pub async fn run_daemon() -> Result<()> {
    std::fs::create_dir_all(SOCKET_DIR).wrap_err("create daemon socket dir")?;
    let socket_path = socket_path().to_string();
    let _ = std::fs::remove_file(&socket_path);
    let listener = tokio::net::UnixListener::bind(&socket_path).wrap_err("bind daemon socket")?;
    let c_socket_path = std::ffi::CString::new(socket_path.clone()).wrap_err("socket path cstring")?;
    let chown_result = unsafe { libc::chown(c_socket_path.as_ptr(), 0, allowed_gid() as libc::gid_t) };
    if chown_result != 0 {
        return Err(eyre!("chown daemon socket: {}", std::io::Error::last_os_error()));
    }
    std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660))
        .wrap_err("set daemon socket permissions")?;

    loop {
        let (stream, _) = listener.accept().await.wrap_err("accept daemon peer")?;
        tokio::spawn(serve_peer(stream, allowed_gid()));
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
        })
    {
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
