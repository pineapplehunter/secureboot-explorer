fn parse_args() -> (Option<String>, Option<u32>) {
    let mut args = std::env::args().skip(1);
    let mut socket_path = None;
    let mut allowed_gid = None;
    while let Some(arg) = args.next() {
        if arg == "--socket-path" {
            socket_path = args.next();
        } else if arg == "--allowed-gid" {
            allowed_gid = args.next().and_then(|value| value.parse().ok());
        }
    }

    (socket_path, allowed_gid)
}

#[tokio::main]
async fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .with_thread_names(true)
        .init();

    let (socket_path, allowed_gid) = parse_args();
    if let Some(socket_path) = socket_path {
        unsafe {
            std::env::set_var(secureboot_explorer_daemon::SOCKET_PATH_ENV, socket_path);
        }
    }
    if let Some(allowed_gid) = allowed_gid {
        unsafe {
            std::env::set_var(secureboot_explorer_daemon::ALLOWED_GID_ENV, allowed_gid.to_string());
        }
    }
    secureboot_explorer_daemon::run_daemon().await
}
