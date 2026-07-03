use std::cell::RefCell;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::rc::Rc;

use bios_parser::parse_boot_log;
use gtk4::gio;
use gtk4::gio::IOErrorEnum;
use gtk4::prelude::*;
use ima_parser::{decode_template_data, parse_all_entries, skip_kexec_header, HashAlgorithm};
use libadwaita::prelude::*;

const DEFAULT_UEFI: &str = "/sys/kernel/security/tpm0/binary_bios_measurements";
const DEFAULT_IMA: &str = "/sys/kernel/security/ima/binary_runtime_measurements";

fn read_measurement_file(path: &str) -> Result<Vec<u8>, String> {
    match fs::read(path) {
        Ok(data) => return Ok(data),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::PermissionDenied {
                return Err(format!("read error: {e}"));
            }
        }
    }
    let output = Command::new("sudo")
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

enum FileType {
    Ima,
    Bios,
}

struct Entry {
    label: String,
    detail: String,
}

struct ParsedData {
    #[allow(dead_code)]
    file_type: FileType,
    entries: Vec<Entry>,
    _raw: Vec<u8>,
}

fn detect_file_type(data: &[u8]) -> Option<FileType> {
    if data.len() < 16 {
        return None;
    }
    if data.len() > 28 {
        let event_size_offset = 4 + 4 + 20;
        if event_size_offset + 4 <= data.len() {
            let event_size = u32::from_le_bytes(
                data[event_size_offset..event_size_offset + 4]
                    .try_into()
                    .unwrap(),
            ) as usize;
            if event_size_offset + 4 + event_size <= data.len() {
                let event_data = &data[event_size_offset + 4..event_size_offset + 4 + event_size];
                let sig = b"Spec ID Event03\0";
                if event_data.len() >= 16 && &event_data[..16] == sig {
                    return Some(FileType::Bios);
                }
            }
        }
    }
    Some(FileType::Ima)
}

fn load_file(path: &str) -> Result<ParsedData, String> {
    let data = read_measurement_file(path)?;
    let file_type = detect_file_type(&data).ok_or("unrecognized file format")?;

    let entries = match file_type {
        FileType::Ima => {
            let (rest, _header_info) =
                skip_kexec_header(&data).map_err(|e| format!("kexec header: {e}"))?;
            let (_remaining, parsed) = parse_all_entries(rest, HashAlgorithm::Sha1)
                .map_err(|e| format!("IMA parse: {e}"))?;
            parsed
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
                .collect()
        }
        FileType::Bios => {
            let (_remaining, parsed) =
                parse_boot_log(&data).map_err(|e| format!("BIOS parse: {e}"))?;
            parsed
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
                .collect()
        }
    };

    Ok(ParsedData {
        file_type,
        entries,
        _raw: data,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn data_dir() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let mut dir = PathBuf::from(home);
    dir.push(".local/share/secureboot-toolbox");
    dir
}

fn entry_pcr(entry: &Entry) -> Option<u32> {
    entry.label.find("PCR=").and_then(|pos| {
        entry.label[pos + 4..]
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect::<String>()
            .parse()
            .ok()
    })
}

fn populate_list(
    list_box: &gtk4::ListBox,
    parsed: &ParsedData,
    _path: &str,
    filter: &str,
) {
    while let Some(child) = list_box.first_child() {
        list_box.remove(&child);
    }

    list_box.set_css_classes(&["boxed-list"]);

    let filter_pcr: Option<u32> = filter.parse().ok();

    for (i, entry) in parsed.entries.iter().enumerate() {
        if let Some(pcr) = filter_pcr
            && entry_pcr(entry) != Some(pcr)
        {
            continue;
        }
        let row = libadwaita::ActionRow::new();
        row.set_title(&format!("{} - {}", i, entry.label));
        row.set_subtitle(entry.detail.lines().next().unwrap_or(""));
        list_box.append(&row);
    }
}

fn load_into(
    data: &TabData,
    list_box: &gtk4::ListBox,
    loaded_path: &TabPath,
    filter_entry: &gtk4::SearchEntry,
    path: &str,
) {
    while let Some(child) = list_box.first_child() {
        list_box.remove(&child);
    }

    match load_file(path) {
        Ok(parsed) => {
            filter_entry.set_text("");
            data.replace(Some(parsed));
            loaded_path.replace(path.to_string());
            let p = data.borrow();
            let parsed = p.as_ref().unwrap();
            populate_list(list_box, parsed, path, "");
        }
        Err(e) => {
            data.replace(None);
            loaded_path.replace(String::new());
            let err_label = gtk4::Label::new(Some(&format!("Error: {e}")));
            err_label.set_margin_top(12);
            err_label.set_margin_bottom(12);
            err_label.set_halign(gtk4::Align::Center);
            let row = gtk4::ListBoxRow::new();
            row.set_child(Some(&err_label));
            row.set_selectable(false);
            list_box.append(&row);
        }
    }
}

mod tpm_reader {
    use std::io::Write;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

    use crate::hex;

    use tss_esapi::attributes::SessionAttributesBuilder;
    use tss_esapi::constants::SessionType;
    use tss_esapi::interface_types::algorithm::{HashingAlgorithm, RsaSchemeAlgorithm};
    use tss_esapi::interface_types::ecc::EccCurve;
    use tss_esapi::interface_types::key_bits::RsaKeyBits;
    use tss_esapi::interface_types::resource_handles::Hierarchy;
    use tss_esapi::structures::{
        Data, HashScheme, PcrSelectionListBuilder, PcrSlot, Public, RsaExponent, RsaScheme,
        SignatureScheme, SymmetricDefinition,
    };
    use tss_esapi::tcti_ldr::{DeviceConfig, TctiNameConf};
    use tss_esapi::traits::{Marshall, UnMarshall};
    use tss_esapi::utils::{
        create_unrestricted_signing_ecc_public, create_unrestricted_signing_rsa_public,
    };
    use tss_esapi::Context;

    fn make_context() -> Result<Context, String> {
        use std::str::FromStr;
        let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
            DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
        ));
        let mut context = Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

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

    pub fn save_ak(path: &str, key_type: &str) -> Result<String, String> {
        let mut context = make_context()?;
        let key_public = build_ak_public(key_type)?;

        let result = context
            .create_primary(Hierarchy::Owner, key_public, None, None, None, None)
            .map_err(|e| format!("create primary: {e}"))?;

        let bytes = result
            .out_public
            .marshall()
            .map_err(|e| format!("marshall public: {e}"))?;
        std::fs::write(path, &bytes).map_err(|e| format!("write AK file: {e}"))?;

        Ok(format!("AK saved to {path}"))
    }

    pub fn create_quote(
        ak_path: &str,
        output_dir: &str,
        nonce_hex: &str,
        alg: &str,
        key_type: &str,
    ) -> Result<(String, String), String> {
        let mut context = make_context()?;

        let algo = parse_algo(alg)?;

        let key_public = if Path::new(ak_path).exists() {
            let data = std::fs::read(ak_path).map_err(|e| format!("read AK file: {e}"))?;
            Public::unmarshall(&data).map_err(|e| format!("unmarshall AK public: {e}"))?
        } else {
            let pub_key = build_ak_public(key_type)?;
            let dir = Path::new(ak_path);
            if let Some(parent) = dir.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create dir: {e}"))?;
            }
            let result = context
                .create_primary(Hierarchy::Owner, pub_key, None, None, None, None)
                .map_err(|e| format!("create primary: {e}"))?;
            let bytes = result
                .out_public
                .marshall()
                .map_err(|e| format!("marshall public: {e}"))?;
            std::fs::write(ak_path, &bytes).map_err(|e| format!("write AK file: {e}"))?;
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
        let qualifying_data = if nonce_hex.is_empty() {
            nonce_default.clone()
        } else {
            let hex = nonce_hex.replace(' ', "");
            if !hex.len().is_multiple_of(2) {
                return Err("nonce hex must have even length".into());
            }
            (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("invalid nonce hex: {e}"))?
        };
        let data = Data::try_from(qualifying_data.clone())
            .map_err(|e| format!("qualifying data: {e}"))?;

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
        let quote_path = format!("{output_dir}/quote-{timestamp}.txt");

        std::fs::create_dir_all(output_dir).map_err(|e| format!("create dir: {e}"))?;
        let mut file = std::fs::File::create(&quote_path)
            .map_err(|e| format!("create quote file: {e}"))?;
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
        Ok((display, quote_path))
    }

    pub fn read_pcrs() -> Result<Vec<crate::Entry>, String> {
        use std::str::FromStr;
        let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
            DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
        ));
        let mut context = Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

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

            let (_counter, read_sel, digest_list) =
                context.pcr_read(selection).map_err(|e| format!("PCR read: {e}"))?;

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
                entries.push(crate::Entry {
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

    pub fn read_ek_cert() -> Result<Vec<u8>, String> {
        use std::str::FromStr;
        let conf = TctiNameConf::from_environment_variable().unwrap_or(TctiNameConf::Device(
            DeviceConfig::from_str("/dev/tpmrm0").unwrap(),
        ));
        let mut context = Context::new(conf).map_err(|e| format!("TPM init: {e}"))?;

        let nv_index = tss_esapi::handles::NvIndexTpmHandle::new(0x01C00002)
            .map_err(|e| format!("NvIndexTpmHandle: {e}"))?;

        let data = tss_esapi::abstraction::nv::read_full(
            &mut context,
            tss_esapi::interface_types::resource_handles::NvAuth::Owner,
            nv_index,
        )
        .map_err(|e| format!("NV read EK cert: {e}"))?;

        Ok(data)
    }
}

fn load_tpm(data: &TabData, list_box: &gtk4::ListBox, filter_entry: &gtk4::SearchEntry) {
    while let Some(child) = list_box.first_child() {
        list_box.remove(&child);
    }

    match tpm_reader::read_pcrs() {
        Ok(entries) => {
            filter_entry.set_text("");
            data.replace(Some(ParsedData {
                file_type: FileType::Ima,
                entries,
                _raw: vec![],
            }));
            let p = data.borrow();
            let parsed = p.as_ref().unwrap();
            populate_list(list_box, parsed, "", "");
        }
        Err(e) => {
            data.replace(None);
            let err_label = gtk4::Label::new(Some(&format!("TPM error: {e}")));
            err_label.set_margin_top(12);
            err_label.set_margin_bottom(12);
            err_label.set_halign(gtk4::Align::Center);
            let row = gtk4::ListBoxRow::new();
            row.set_child(Some(&err_label));
            row.set_selectable(false);
            list_box.append(&row);
        }
    }
}

type TabData = Rc<RefCell<Option<ParsedData>>>;
type TabPath = Rc<RefCell<String>>;

struct TabWidgets {
    list: gtk4::ListBox,
    data: TabData,
    path: TabPath,
    widget: gtk4::Box,
}

fn make_tab() -> TabWidgets {
    let list_box = gtk4::ListBox::new();
    list_box.set_selection_mode(gtk4::SelectionMode::None);
    list_box.set_css_classes(&["boxed-list"]);

    let filter = gtk4::SearchEntry::builder()
        .placeholder_text("Filter by PCR...")
        .build();

    let scroll = gtk4::ScrolledWindow::builder()
        .child(&list_box)
        .vexpand(true)
        .build();

    let box_ = gtk4::Box::new(gtk4::Orientation::Vertical, 0);
    box_.append(&filter);
    box_.append(&scroll);

    TabWidgets {
        list: list_box,
        data: Rc::new(RefCell::new(None)),
        path: Rc::new(RefCell::new(String::new())),
        widget: box_,
    }
}

fn build_ui(app: &libadwaita::Application) {
    let window = libadwaita::ApplicationWindow::new(app);
    window.set_title(Some("SecureBoot Toolbox"));
    window.set_default_size(1000, 650);

    let toolbar = libadwaita::ToolbarView::new();
    let header = libadwaita::HeaderBar::new();

    let view_switcher = libadwaita::ViewSwitcher::new();
    header.set_title_widget(Some(&view_switcher));

    let stack = libadwaita::ViewStack::new();
    toolbar.set_content(Some(&stack));
    toolbar.add_top_bar(&header);
    window.set_content(Some(&toolbar));

    let uefi = make_tab();
    stack.add_titled(&uefi.widget, Some("uefi"), "UEFI Event Log");

    let ima = make_tab();
    stack.add_titled(&ima.widget, Some("ima"), "Linux IMA Log");

    let tpm = make_tab();
    stack.add_titled(&tpm.widget, Some("tpm"), "TPM");

    let nonce_entry = gtk4::Entry::builder()
        .placeholder_text("Nonce (hex, 16 bytes)")
        .margin_top(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    tpm.widget.append(&nonce_entry);

    let alg_model = gtk4::StringList::new(&["sha256", "sha1", "sha384", "sha512", "sm3_256"]);
    let alg_dropdown = gtk4::DropDown::builder()
        .model(&alg_model)
        .selected(0u32)
        .margin_top(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    tpm.widget.append(&alg_dropdown);

    let key_type_model = gtk4::StringList::new(&["rsa2048", "rsa3072", "rsa4096", "ecc256", "ecc384", "ecc521"]);
    let key_type_dropdown = gtk4::DropDown::builder()
        .model(&key_type_model)
        .selected(0u32)
        .margin_top(6)
        .margin_start(6)
        .margin_end(6)
        .build();
    tpm.widget.append(&key_type_dropdown);

    let quote_btn = gtk4::Button::with_label("Create TPM Quote");
    quote_btn.set_margin_top(6);
    quote_btn.set_margin_bottom(6);
    quote_btn.set_halign(gtk4::Align::Center);
    tpm.widget.append(&quote_btn);

    let quote_window = window.downgrade();
    let quote_btn_weak = quote_btn.downgrade();
    let nonce_weak = nonce_entry.downgrade();
    let alg_drop_weak = alg_dropdown.downgrade();
    let key_type_weak = key_type_dropdown.downgrade();
    quote_btn.connect_clicked(move |_| {
        let window = match quote_window.upgrade() {
            Some(w) => w,
            None => return,
        };
        let btn = match quote_btn_weak.upgrade() {
            Some(b) => b,
            None => return,
        };
        let nonce = match nonce_weak.upgrade() {
            Some(e) => e.text().to_string(),
            None => String::new(),
        };
        let alg = match alg_drop_weak.upgrade() {
            Some(d) => {
                let idx = d.selected();
                let model = d.model().and_then(|m| m.downcast::<gtk4::StringList>().ok());
                match model {
                    Some(ref m) => m.string(idx).unwrap_or("sha256".into()).to_string(),
                    None => "sha256".to_string(),
                }
            }
            None => "sha256".to_string(),
        };
        let key_type = match key_type_weak.upgrade() {
            Some(d) => {
                let idx = d.selected();
                let model = d.model().and_then(|m| m.downcast::<gtk4::StringList>().ok());
                match model {
                    Some(ref m) => m.string(idx).unwrap_or("rsa2048".into()).to_string(),
                    None => "rsa2048".to_string(),
                }
            }
            None => "rsa2048".to_string(),
        };
        let btn_for_idle = btn.downgrade();
        let window_for_idle = window.downgrade();
        let ak_path = data_dir().join("ak.bin").to_string_lossy().to_string();
        let out_dir = data_dir().to_string_lossy().to_string();
        glib::idle_add_local(move || {
            let btn = match btn_for_idle.upgrade() {
                Some(b) => b,
                None => return glib::ControlFlow::Break,
            };
            let window = match window_for_idle.upgrade() {
                Some(w) => w,
                None => return glib::ControlFlow::Break,
            };
            btn.set_sensitive(false);
            let result = tpm_reader::create_quote(&ak_path, &out_dir, &nonce, &alg, &key_type);
            match result {
                Ok((msg, path)) => {
                    let full = format!("{msg}\n\nSaved to: {path}");
                    let dialog = libadwaita::AlertDialog::new(Some("TPM Quote"), Some(&full));
                    dialog.present(Some(&window));
                }
                Err(e) => {
                    let dialog = libadwaita::AlertDialog::new(Some("TPM Error"), Some(&e));
                    dialog.present(Some(&window));
                }
            }
            btn.set_sensitive(true);
            glib::ControlFlow::Break
        });
    });

    let save_ak_btn = gtk4::Button::with_label("Save Attestation Key (AK)");
    save_ak_btn.set_margin_top(6);
    save_ak_btn.set_margin_bottom(6);
    save_ak_btn.set_halign(gtk4::Align::Center);
    tpm.widget.append(&save_ak_btn);

    let ak_window = window.downgrade();
    let ak_key_type_weak = key_type_dropdown.downgrade();
    save_ak_btn.connect_clicked(move |_| {
        let window = match ak_window.upgrade() {
            Some(w) => w,
            None => return,
        };
        let key_type = match ak_key_type_weak.upgrade() {
            Some(d) => {
                let idx = d.selected();
                let model = d.model().and_then(|m| m.downcast::<gtk4::StringList>().ok());
                match model {
                    Some(ref m) => m.string(idx).unwrap_or("rsa2048".into()).to_string(),
                    None => "rsa2048".to_string(),
                }
            }
            None => "rsa2048".to_string(),
        };
        let ak_path = data_dir().join("ak.bin").to_string_lossy().to_string();
        let out_dir = data_dir().to_string_lossy().to_string();
        glib::idle_add_local(move || {
            std::fs::create_dir_all(&out_dir).ok();
            match tpm_reader::save_ak(&ak_path, &key_type) {
                Ok(msg) => {
                    let dialog = libadwaita::AlertDialog::new(Some("Attestation Key"), Some(&msg));
                    dialog.present(Some(&window));
                }
                Err(e) => {
                    let dialog = libadwaita::AlertDialog::new(Some("TPM Error"), Some(&e));
                    dialog.present(Some(&window));
                }
            }
            glib::ControlFlow::Break
        });
    });

    view_switcher.set_stack(Some(&stack));

    // ---- filter connections ----
    for tab in [&uefi, &ima, &tpm] {
        let f_data = tab.data.clone();
        let f_list = tab.list.clone();
        let f_path = tab.path.clone();
        let filter = tab.widget.first_child().and_then(|c| c.downcast::<gtk4::SearchEntry>().ok()).unwrap();
        filter.connect_changed(move |entry| {
            if let Some(ref parsed) = *f_data.borrow() {
                populate_list(&f_list, parsed, &f_path.borrow(), &entry.text());
            }
        });
    }

    // ---- open button ----
    let open_btn = gtk4::Button::with_label("Open");
    header.pack_start(&open_btn);

    let pane_uefi = uefi.widget.clone().upcast::<gtk4::Widget>();
    let pane_ima = ima.widget.clone().upcast::<gtk4::Widget>();
    let pane_tpm = tpm.widget.clone().upcast::<gtk4::Widget>();

    let open_window = window.downgrade();
    let tabs = vec![
        (pane_uefi, uefi.data.clone(), uefi.list.clone(), uefi.path.clone(), uefi.widget.clone()),
        (pane_ima, ima.data.clone(), ima.list.clone(), ima.path.clone(), ima.widget.clone()),
        (pane_tpm, tpm.data.clone(), tpm.list.clone(), tpm.path.clone(), tpm.widget.clone()),
    ];

    open_btn.connect_clicked(move |_| {
        let window = match open_window.upgrade() {
            Some(w) => w,
            None => return,
        };

        let visible = stack.visible_child();
        let mut target: Option<(TabData, gtk4::ListBox, TabPath, gtk4::Widget)> = None;

        for (pane, data, list, path, widget) in &tabs {
            if visible == Some(pane.clone()) {
                target = Some((data.clone(), list.clone(), path.clone(), widget.clone().upcast::<gtk4::Widget>()));
                break;
            }
        }

        let (data, list_box, loaded_path, tab_widget) = match target {
            Some(t) => t,
            None => return,
        };

        let filter_entry = tab_widget.first_child()
            .and_then(|c| c.downcast::<gtk4::SearchEntry>().ok())
            .unwrap();

        let dialog = gtk4::FileDialog::new();
        dialog.set_title("Open measurement file");
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some("Measurement files"));
        filter.add_pattern("*");
        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);
        dialog.set_filters(Some(&filters));

        let d_data = data.clone();
        let d_list = list_box.clone();
        let d_path = loaded_path.clone();
        let d_filter = filter_entry.clone();
        let d_window = window.clone();

        dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
            match result {
                Ok(file) => {
                    if let Some(path) = file.path() {
                        let path_s = path.to_string_lossy().to_string();
                        load_into(&d_data, &d_list, &d_path, &d_filter, &path_s);
                    }
                }
                Err(e) => {
                    if !e.matches(IOErrorEnum::Cancelled) {
                        let err_dialog = libadwaita::AlertDialog::new(
                            Some("Error"),
                            Some(&format!("Failed to open file: {e}")),
                        );
                        err_dialog.present(Some(&d_window));
                    }
                }
            }
        });
    });

    // ---- load defaults on idle (single sudo prompt) ----
    let paths = [DEFAULT_UEFI, DEFAULT_IMA];
    let mut need_sudo = false;
    for &p in &paths {
        if let Err(e) = fs::read(p)
            && e.kind() == std::io::ErrorKind::PermissionDenied
        {
            need_sudo = true;
            break;
        }
    }
    if need_sudo {
        let _ = Command::new("sudo").arg("-v").output();
    }

    let uefi_filter = uefi.widget.first_child().and_then(|c| c.downcast::<gtk4::SearchEntry>().ok()).unwrap();
    let ima_filter = ima.widget.first_child().and_then(|c| c.downcast::<gtk4::SearchEntry>().ok()).unwrap();
    let tpm_filter = tpm.widget.first_child().and_then(|c| c.downcast::<gtk4::SearchEntry>().ok()).unwrap();

    let idle1 = (uefi.data.clone(), uefi.list.clone(), uefi.path.clone(), uefi_filter);
    let idle2 = (ima.data.clone(), ima.list.clone(), ima.path.clone(), ima_filter);
    let idle3 = (tpm.data.clone(), tpm.list.clone(), tpm_filter);

    glib::idle_add_local(move || {
        load_into(&idle1.0, &idle1.1, &idle1.2, &idle1.3, DEFAULT_UEFI);
        load_into(&idle2.0, &idle2.1, &idle2.2, &idle2.3, DEFAULT_IMA);
        load_tpm(&idle3.0, &idle3.1, &idle3.2);
        glib::ControlFlow::Break
    });

    window.present();
}

fn main() {
    libadwaita::init().expect("failed to init libadwaita");
    let app = libadwaita::Application::builder()
        .application_id("com.secureboot.toolbox")
        .build();
    app.connect_activate(build_ui);
    app.run();
}
