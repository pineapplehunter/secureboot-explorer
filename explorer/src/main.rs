use std::cell::RefCell;
use std::ffi::OsStr;
use std::fs;
use std::process::Command;
use std::rc::Rc;

use bios_parser::parse_boot_log;
use gtk4::gio;
use gtk4::gio::IOErrorEnum;
use gtk4::prelude::*;
use ima_parser::{decode_template_data, parse_all_entries, skip_kexec_header, HashAlgorithm};
use libadwaita::prelude::*;

fn read_file_with_pkexec(path: &str) -> Result<Vec<u8>, String> {
    let output = Command::new("pkexec")
        .arg("cat")
        .arg(path)
        .output()
        .map_err(|e| format!("pkexec failed: {e}"))?;
    if output.status.success() {
        Ok(output.stdout)
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("pkexec cat failed: {stderr}"))
    }
}

fn read_file_with_sudo(path: &str) -> Result<Vec<u8>, String> {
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

fn read_measurement_file(path: &str) -> Result<Vec<u8>, String> {
    match fs::read(path) {
        Ok(data) => return Ok(data),
        Err(e) => {
            if e.kind() != std::io::ErrorKind::PermissionDenied {
                return Err(format!("read error: {e}"));
            }
        }
    }

    read_file_with_pkexec(path).or_else(|_| read_file_with_sudo(path))
}

enum FileType {
    Ima,
    Bios,
}

struct ParsedData {
    file_type: FileType,
    entries: Vec<String>,
    raw: Vec<u8>,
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
    if data.len() > 8 {
        Some(FileType::Ima)
    } else {
        None
    }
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
                    let fields = decode_template_data(&e.template_data, &e.template_name)
                        .ok()
                        .map(|f| {
                            f.iter()
                                .map(|tf| format!("    {}\n", tf.parsed))
                                .collect::<Vec<_>>()
                                .join("")
                        })
                        .unwrap_or_default();
                    format!(
                        "PCR={:2}  template={:<8}  digest={}\n{}",
                        e.pcr,
                        e.template_name,
                        hex(&e.digest),
                        fields,
                    )
                })
                .collect()
        }
        FileType::Bios => {
            let (_remaining, parsed) =
                parse_boot_log(&data).map_err(|e| format!("BIOS parse: {e}"))?;
            parsed.iter().map(|e| format!("{e}")).collect()
        }
    };

    Ok(ParsedData {
        file_type,
        entries,
        raw: data,
    })
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn build_ui(app: &libadwaita::Application) {
    let window = libadwaita::ApplicationWindow::new(app);
    window.set_title(Some("SecureBoot Explorer"));
    window.set_default_size(900, 600);

    let toolbar = libadwaita::ToolbarView::new();
    let header = libadwaita::HeaderBar::new();
    toolbar.add_top_bar(&header);

    let open_btn = gtk4::Button::with_label("Open");
    header.pack_start(&open_btn);

    let paned = gtk4::Paned::new(gtk4::Orientation::Horizontal);

    let list_box = gtk4::ListBox::new();
    list_box.set_selection_mode(gtk4::SelectionMode::Single);
    let scroll_left = gtk4::ScrolledWindow::builder()
        .child(&list_box)
        .min_content_width(200)
        .build();
    paned.set_start_child(Some(&scroll_left));

    let detail_buffer = gtk4::TextBuffer::new(None);
    let detail_view = gtk4::TextView::builder()
        .buffer(&detail_buffer)
        .editable(false)
        .monospace(true)
        .wrap_mode(gtk4::WrapMode::Word)
        .build();
    let scroll_right = gtk4::ScrolledWindow::builder()
        .child(&detail_view)
        .build();
    paned.set_end_child(Some(&scroll_right));
    paned.set_position(320);

    toolbar.set_content(Some(&paned));
    window.set_content(Some(&toolbar));

    let data: Rc<RefCell<Option<ParsedData>>> = Rc::new(RefCell::new(None));

    let open_btn_data = data.clone();
    let open_btn_window = window.downgrade();
    let open_btn_list_box = list_box.clone();
    let open_btn_detail = detail_buffer.clone();

    open_btn.connect_clicked(move |_| {
        let window = match open_btn_window.upgrade() {
            Some(w) => w,
            None => return,
        };

        let dialog = gtk4::FileDialog::new();
        dialog.set_title("Open measurement file");
        let filter = gtk4::FileFilter::new();
        filter.set_name(Some("Measurement files"));
        filter.add_pattern("*");
        let filters = gio::ListStore::new::<gtk4::FileFilter>();
        filters.append(&filter);
        dialog.set_filters(Some(&filters));

        let dialog_window = window.clone();
        let dialog_data = open_btn_data.clone();
        let dialog_list_box = open_btn_list_box.clone();
        let dialog_detail = open_btn_detail.clone();

        dialog.open(Some(&window), gio::Cancellable::NONE, move |result| {
            match result {
                Ok(file) => {
                    if let Some(path) = file.path() {
                        match load_file(path.to_str().unwrap_or_default()) {
                            Ok(parsed) => {
                                dialog_data.replace(Some(parsed));
                                populate_list(
                                    &dialog_list_box,
                                    dialog_data.borrow().as_ref().unwrap(),
                                );
                                dialog_detail.set_text("");
                                dialog_window.set_title(Some(&format!(
                                    "SecureBoot Explorer - {}",
                                    path.file_name()
                                        .and_then(OsStr::to_str)
                                        .unwrap_or(""),
                                )));
                            }
                            Err(e) => {
                                let err_dialog = libadwaita::AlertDialog::new(
                                    Some("Error"),
                                    Some(&e),
                                );
                                err_dialog.add_response("ok", "OK");
                                err_dialog.present(Some(&dialog_window));
                            }
                        }
                    }
                }
                Err(e) => {
                    if !e.matches(IOErrorEnum::Cancelled) {
                        let err_dialog = libadwaita::AlertDialog::new(
                            Some("Error"),
                            Some(&format!("Failed to open file: {e}")),
                        );
                        err_dialog.add_response("ok", "OK");
                        err_dialog.present(Some(&dialog_window));
                    }
                }
            }
        });
    });

    let select_data = data.clone();
    let select_detail = detail_buffer.clone();

    list_box.connect_row_selected(move |_list, row| {
        if let Some(row) = row {
            let idx = row.index();
            if idx >= 1 {
                let entry_idx = (idx - 1) as usize;
                if let Some(ref parsed) = *select_data.borrow()
                    && entry_idx < parsed.entries.len()
                {
                    select_detail.set_text(&parsed.entries[entry_idx]);
                }
            }
        }
    });

    window.present();
}

fn populate_list(list_box: &gtk4::ListBox, parsed: &ParsedData) {
    while let Some(child) = list_box.first_child() {
        list_box.remove(&child);
    }

    let label = match parsed.file_type {
        FileType::Ima => "IMA",
        FileType::Bios => "BIOS",
    };

    let header = gtk4::Label::new(Some(&format!(
        "{} - {} entries",
        label,
        parsed.entries.len()
    )));
    header.set_margin_top(6);
    header.set_margin_bottom(6);
    header.set_halign(gtk4::Align::Center);
    header.set_css_classes(&["heading"]);

    let header_row = gtk4::ListBoxRow::new();
    header_row.set_child(Some(&header));
    header_row.set_selectable(false);
    list_box.append(&header_row);
    header_row.set_css_classes(&["header"]);

    for (i, _) in parsed.entries.iter().enumerate() {
        let row_label = gtk4::Label::new(Some(&format!("Entry {}", i)));
        row_label.set_xalign(0.0);
        row_label.set_margin_start(12);
        row_label.set_margin_top(4);
        row_label.set_margin_bottom(4);
        let row = gtk4::ListBoxRow::new();
        row.set_child(Some(&row_label));
        list_box.append(&row);
    }
}

fn main() {
    libadwaita::init().expect("failed to init libadwaita");
    let app = libadwaita::Application::builder()
        .application_id("com.secureboot.explorer")
        .build();
    app.connect_activate(build_ui);
    app.run();
}
