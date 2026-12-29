# Vendored crates

## ironrdp-connector 0.12.0

Copy of the crates.io release with two changes. In `src/connection_activation.rs`,
the client General Capability Set also advertises `LONG_CREDENTIALS_SUPPORTED`.

Without that flag Windows Server 2012 completes the logon but never sends a single
graphics update (permanent black screen). Newer Windows versions do not care.
Wired in through `[patch.crates-io]` in `src-tauri/Cargo.toml`; drop this copy once
upstream IronRDP handles both changes itself.

Auto-detect requests that arrive between licensing and the end of (re)activation are
answered instead of failing the connection. Windows can send them that early once the
client advertises multitransport support, which it requires before measuring the network.

## ironrdp-egfx 0.5.0

Copy of the crates.io release. The client selects and releases AVC decoder
contexts per surface, and reports failed AVC updates so MistRDP can fall back.
The reset API permits changing codec flags while retaining the negotiated
protocol version, including the alternate V10.6 wire value.
