//! MistStream core: DXGI/GDI capture + NVENC/OpenH264 encode + QUIC transport + D3D11/MF decode+render
//! + MistVDD + input/cursor/clipboard + Windows SYSTEM service & secure desktop (UAC/Lock Screen)
//! + v2 6-digit multi-room relay routing + dual auth (Home Password / Win32 Consent Popup) + Safe Auto-Unlock.

#[cfg(windows)]
pub mod avc444;
#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
pub mod d3d11_render;
#[cfg(windows)]
pub mod mf_dec;
#[cfg(windows)]
mod mf_enc;
#[cfg(all(test, windows))]
mod mf_intel_tests;
#[cfg(windows)]
mod video_processor;
pub mod detect;
pub mod host_config;
pub mod lan_discovery;
pub mod net;
pub mod relay_settings;
mod viewer_session;
#[cfg(windows)]
pub mod nvenc;
#[cfg(windows)]
#[allow(warnings)]
pub mod nvenc_sys;

#[cfg(target_os = "macos")]
pub mod mac_viewer;
#[cfg(any(target_os = "macos", test))]
mod mac_viewport;
#[cfg(target_os = "macos")]
pub mod vtdec;

pub mod clip;
pub mod cursor_proto;
pub mod keymap;

#[cfg(windows)]
pub mod headless_viewer;
#[cfg(windows)]
pub mod host_log;
#[cfg(windows)]
pub mod host_runner;
#[cfg(windows)]
pub mod vdd;
#[cfg(windows)]
pub mod viewer_decode;
#[cfg(windows)]
pub mod viewer_hud;
#[cfg(windows)]
pub mod viewer_runner;
#[cfg(windows)]
pub mod win_consent;
#[cfg(windows)]
pub mod win_session_bar;
#[cfg(windows)]
pub mod win_cursor;
#[cfg(windows)]
pub mod win_desktop;
#[cfg(windows)]
pub mod win_input;
#[cfg(windows)]
pub mod win_privacy;
#[cfg(windows)]
pub mod win_service;
#[cfg(windows)]
pub mod win_unlock;
