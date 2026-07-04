fn main() {
    let result = match std::env::args().nth(1) {
        Some(path) => secureboot_toolbox_lib::cross_reference_modules_from_path(&path),
        None => secureboot_toolbox_lib::cross_reference_modules_blocking(),
    };

    match result {
        Ok(result) => {
            println!(
                "{}",
                serde_json::to_string(&result).expect("serialize cross-reference result")
            );
        }
        Err(err) => {
            eprintln!("cross_reference_modules failed: {err}");
            std::process::exit(1);
        }
    }
}
