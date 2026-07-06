use std::fs;
use std::process;

use clap::Parser;

use ima_parser::{HashAlgorithm, parse_all_entries, skip_kexec_header};

#[derive(Parser)]
#[command(
    name = "ima-parser",
    about = "Parse Linux IMA binary runtime measurements"
)]
struct Cli {
    /// Path to the binary_runtime_measurements file
    path: String,

    /// Hash algorithm for the template digest
    #[arg(long = "alg", value_parser = parse_algo, default_value = "sha1")]
    algo: HashAlgorithm,
}

fn parse_algo(s: &str) -> Result<HashAlgorithm, String> {
    s.parse()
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

    let (rest, header_info) = skip_kexec_header(&data).expect("skip header");
    if let Some((buf_size, count)) = header_info {
        eprintln!("Detected kexec header: buffer_size={buf_size}, count={count}");
    }

    let (remaining, entries) = match parse_all_entries(rest, cli.algo) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Parse error: {e}");
            process::exit(1);
        }
    };

    for (i, entry) in entries.iter().enumerate() {
        println!("[{i}] {entry}");
    }

    eprintln!("\nTotal entries: {}", entries.len());
    if !remaining.is_empty() {
        eprintln!("Warning: {} unparsed bytes remain", remaining.len());
    }
}
