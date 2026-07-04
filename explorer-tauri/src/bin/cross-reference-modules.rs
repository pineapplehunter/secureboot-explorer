fn main() {
    match secureboot_toolbox_lib::cross_reference_modules_blocking() {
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
