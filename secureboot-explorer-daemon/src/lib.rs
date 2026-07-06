use std::{collections::HashSet, future::pending, str::FromStr, sync::Mutex};

use color_eyre::{Result, eyre::Context};
use tss_esapi::interface_types::algorithm::HashingAlgorithm;
use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
use tss_esapi::{structures::PcrSelectionListBuilder, structures::PcrSlot};
use zbus::{connection, fdo, interface, message::Header};

pub const BUS_NAME: &str = "io.github.pineapplehunter.SecurebootExplorer";
pub const OBJECT_PATH: &str = "/io/github/pineapplehunter/SecurebootExplorer";

struct SecurebootExplorerDaemon {
    authorized_uids: Mutex<HashSet<u32>>,
}

impl Default for SecurebootExplorerDaemon {
    fn default() -> Self {
        Self {
            authorized_uids: Mutex::new(HashSet::new()),
        }
    }
}

impl SecurebootExplorerDaemon {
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

async fn sender_uid(connection: &zbus::Connection, header: &Header<'_>) -> fdo::Result<u32> {
    let sender = header
        .sender()
        .ok_or_else(|| fdo_failed("missing D-Bus sender"))?;
    let sender = zbus::names::BusName::try_from(sender.as_str())
        .map_err(|e| fdo_failed(format!("invalid sender name: {e}")))?;
    let proxy = fdo::DBusProxy::new(connection)
        .await
        .map_err(|e| fdo_failed(format!("create D-Bus proxy: {e}")))?;
    proxy
        .get_connection_unix_user(sender)
        .await
        .map_err(|e| fdo_failed(format!("resolve sender uid: {e}")))
}

async fn require_authorized(
    daemon: &SecurebootExplorerDaemon,
    connection: &zbus::Connection,
    header: &Header<'_>,
) -> fdo::Result<u32> {
    let uid = sender_uid(connection, header).await?;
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
    let connection = zbus::blocking::Connection::system().wrap_err("connect to system bus")?;
    let proxy = zbus::blocking::Proxy::new(
        &connection,
        BUS_NAME,
        OBJECT_PATH,
        "io.github.pineapplehunter.SecurebootExplorer1",
    )
    .wrap_err("create D-Bus proxy")?;
    let _: () = proxy.call("Authorize", &()).wrap_err("authorize daemon")?;
    Ok(())
}

pub fn read_bios_event_log_bytes() -> Result<Vec<u8>> {
    let connection = zbus::blocking::Connection::system().wrap_err("connect to system bus")?;
    let proxy = zbus::blocking::Proxy::new(
        &connection,
        BUS_NAME,
        OBJECT_PATH,
        "io.github.pineapplehunter.SecurebootExplorer1",
    )
    .wrap_err("create D-Bus proxy")?;
    let _: () = proxy.call("Authorize", &()).wrap_err("authorize daemon")?;
    proxy
        .call("ReadBiosEventLog", &())
        .wrap_err("read BIOS event log")
}

pub fn read_ima_event_log_bytes() -> Result<(Vec<u8>, String)> {
    let connection = zbus::blocking::Connection::system().wrap_err("connect to system bus")?;
    let proxy = zbus::blocking::Proxy::new(
        &connection,
        BUS_NAME,
        OBJECT_PATH,
        "io.github.pineapplehunter.SecurebootExplorer1",
    )
    .wrap_err("create D-Bus proxy")?;
    let _: () = proxy.call("Authorize", &()).wrap_err("authorize daemon")?;
    proxy
        .call("ReadImaEventLog", &())
        .wrap_err("read IMA event log")
}

pub fn read_tpm_pcr_values() -> Result<Vec<(u32, Vec<u8>)>> {
    let connection = zbus::blocking::Connection::system().wrap_err("connect to system bus")?;
    let proxy = zbus::blocking::Proxy::new(
        &connection,
        BUS_NAME,
        OBJECT_PATH,
        "io.github.pineapplehunter.SecurebootExplorer1",
    )
    .wrap_err("create D-Bus proxy")?;
    let _: () = proxy.call("Authorize", &()).wrap_err("authorize daemon")?;
    proxy.call("ReadTpmPcrs", &()).wrap_err("read TPM PCRs")
}

#[interface(name = "io.github.pineapplehunter.SecurebootExplorer1")]
impl SecurebootExplorerDaemon {
    async fn authorize(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<()> {
        eprintln!("authorize: start");
        let uid = sender_uid(connection, &header).await?;
        self.insert_authorized_uid(uid)?;
        eprintln!("authorize: ok uid={uid}");
        Ok(())
    }

    async fn read_bios_event_log(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<u8>> {
        eprintln!("read_bios_event_log: start");
        let _ = require_authorized(self, connection, &header).await?;
        let result = read_bios_event_log_raw().map_err(fdo_failed)?;
        eprintln!("read_bios_event_log: ok {} bytes", result.len());
        Ok(result)
    }

    async fn read_ima_event_log(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<(Vec<u8>, String)> {
        eprintln!("read_ima_event_log: start");
        let _ = require_authorized(self, connection, &header).await?;
        let result = read_ima_event_log_raw().map_err(fdo_failed)?;
        eprintln!("read_ima_event_log: ok {} bytes {}", result.0.len(), result.1);
        Ok(result)
    }

    async fn read_tpm_pcrs(
        &self,
        #[zbus(header)] header: Header<'_>,
        #[zbus(connection)] connection: &zbus::Connection,
    ) -> fdo::Result<Vec<(u32, Vec<u8>)>> {
        eprintln!("read_tpm_pcrs: start");
        let _ = require_authorized(self, connection, &header).await?;
        let result = read_tpm_pcrs_raw().map_err(fdo_failed)?;
        eprintln!("read_tpm_pcrs: ok {} entries", result.len());
        Ok(result)
    }
}

pub async fn run_daemon() -> Result<()> {
    let daemon = SecurebootExplorerDaemon::default();
    let _connection = connection::Builder::system()
        .wrap_err("connect to system bus")?
        .name(BUS_NAME)
        .wrap_err("request bus name")?
        .serve_at(OBJECT_PATH, daemon)
        .wrap_err("export daemon object")?
        .build()
        .await
        .wrap_err("build system bus connection")?;

    pending::<()>().await;
    Ok(())
}
