extern crate secureboot_explorer as app;

fn main() -> color_eyre::Result<()> {
    let result = match std::env::args().nth(1) {
        Some(path) => app::cross_reference_modules_from_path(&path),
        None => app::cross_reference_modules_blocking(),
    };

    match result {
        Ok(result) => {
            println!("{}", serde_json::to_string(&result)?);
        }
        Err(err) => {
            return Err(err);
        }
    }

    Ok(())
}
