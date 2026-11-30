#![cfg(windows)]

fn main() -> anyhow::Result<()> {
    mist_stream::host_runner::run_legacy_host_cli(std::env::args().collect())
}
