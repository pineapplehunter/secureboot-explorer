#[tokio::main]
async fn main() -> color_eyre::Result<()> {
    color_eyre::install()?;
    secureboot_explorer_daemon::run_daemon().await
}
