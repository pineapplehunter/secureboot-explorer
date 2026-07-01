use std::fs;
use std::process;

use clap::Parser;

use bios_parser::parse_boot_log;

#[derive(Parser)]
#[command(name = "bios-parser", about = "Parse UEFI TPM boot event log")]
struct Cli {
    /// Path to the binary_bios_measurements file
    path: String,
}

fn main() {
    let cli = Cli::parse();

    let data = match fs::read(&cli.path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading {}: {e}", cli.path);
            process::exit(1);
        }
    };

    let (remaining, events) = match parse_boot_log(&data) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Parse error: {e}");
            process::exit(1);
        }
    };

    for (i, event) in events.iter().enumerate() {
        println!("[{i}] {event}");
    }

    eprintln!("\nTotal events: {}", events.len());
    if !remaining.is_empty() {
        eprintln!("Warning: {} unparsed bytes remain", remaining.len());
    }
}
