#![cfg(windows)]

fn main() -> anyhow::Result<()> {
    mist_stream::viewer_runner::run_legacy_viewer_cli()
}
