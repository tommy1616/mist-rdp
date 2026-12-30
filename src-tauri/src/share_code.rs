//! WebDAV share code: connection settings sealed with the vault's own password.
//! Layout: `mistrdp-dav1:` + base64url(salt[16] | nonce[12] | AES-256-GCM ciphertext).

use crate::profiles::profile_name;
use crate::sync::{sanitize_remote_filename, validate_webdav_url, SyncConfig};
use crate::vault::derive_key;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const PREFIX: &str = "mistrdp-dav1:";
const AAD: &[u8] = b"mistrdp-dav1";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const MAX_CODE_LEN: usize = 16 * 1024;
const INVALID_CODE: &str = "分享碼無效或保管庫密碼不正確";

/// Encrypted JSON body. Short keys keep the code easy to copy.
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct ShareBody {
    v: u8,
    name: String,
    url: String,
    user: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pass: Option<String>,
    file: String,
    insecure: bool,
}

/// Decoded settings sent to the WebView to fill the connection form.
#[derive(Serialize, Zeroize, ZeroizeOnDrop)]
pub struct WebDavSharePayload {
    pub name: String,
    pub webdav_url: String,
    pub webdav_username: String,
    pub webdav_password: Option<String>,
    pub webdav_file_name: String,
    pub webdav_allow_invalid_certs: bool,
}

pub fn encode(
    name: &str,
    cfg: &SyncConfig,
    webdav_password: Option<&str>,
    vault_password: &str,
) -> Result<String> {
    let body = ShareBody {
        v: VERSION,
        name: profile_name(name).map_err(|e| anyhow!(e))?.to_owned(),
        url: validate_webdav_url(&cfg.webdav_url)?,
        user: cfg.webdav_username.clone(),
        pass: webdav_password.map(str::to_owned),
        file: sanitize_remote_filename(&cfg.webdav_file_name)?,
        insecure: cfg.webdav_allow_invalid_certs,
    };
    let json = Zeroizing::new(serde_json::to_vec(&body).context("序列化分享碼失敗")?);
    seal(&json, vault_password)
}

pub fn decode(code: &str, vault_password: &str) -> Result<WebDavSharePayload> {
    let json = open(code, vault_password)?;
    let mut body: ShareBody = serde_json::from_slice(&json).map_err(|_| anyhow!(INVALID_CODE))?;
    if body.v != VERSION {
        return Err(anyhow!("不支援這個版本的分享碼，請更新 MistRDP"));
    }
    Ok(WebDavSharePayload {
        name: profile_name(&body.name).map_err(|e| anyhow!(e))?.to_owned(),
        webdav_url: validate_webdav_url(&body.url)?,
        webdav_username: std::mem::take(&mut body.user),
        webdav_password: body.pass.take().filter(|password| !password.is_empty()),
        webdav_file_name: sanitize_remote_filename(&body.file)?,
        webdav_allow_invalid_certs: body.insecure,
    })
}

fn seal(plaintext: &[u8], password: &str) -> Result<String> {
    let mut head = [0u8; SALT_LEN + NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut head);
    let (salt, nonce) = head.split_at(SALT_LEN);
    let ciphertext = cipher(password, salt)?
        .encrypt(Nonce::from_slice(nonce), Payload { msg: plaintext, aad: AAD })
        .map_err(|_| anyhow!("加密分享碼失敗"))?;
    let code = format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode([&head[..], &ciphertext].concat()));
    if code.len() > MAX_CODE_LEN {
        return Err(anyhow!("WebDAV 設定過長，無法產生分享碼"));
    }
    Ok(code)
}

fn open(code: &str, password: &str) -> Result<Zeroizing<Vec<u8>>> {
    if code.len() > MAX_CODE_LEN {
        return Err(anyhow!("分享碼過長（上限 16 KiB）"));
    }
    // Chat apps may wrap long lines.
    let compact: String = code.split_whitespace().collect();
    let encoded = compact
        .strip_prefix(PREFIX)
        .ok_or_else(|| anyhow!("分享碼格式不正確，開頭應為 {PREFIX}"))?;
    let bytes = URL_SAFE_NO_PAD.decode(encoded).map_err(|_| anyhow!(INVALID_CODE))?;
    if bytes.len() <= SALT_LEN + NONCE_LEN {
        return Err(anyhow!(INVALID_CODE));
    }
    let (salt, rest) = bytes.split_at(SALT_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    cipher(password, salt)?
        .decrypt(Nonce::from_slice(nonce), Payload { msg: ciphertext, aad: AAD })
        .map(Zeroizing::new)
        .map_err(|_| anyhow!(INVALID_CODE))
}

fn cipher(password: &str, salt: &[u8]) -> Result<Aes256Gcm> {
    let key = Zeroizing::new(derive_key(password, salt.try_into()?)?);
    Aes256Gcm::new_from_slice(&key[..]).map_err(|_| anyhow!("AES 初始化失敗"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::SyncMode;

    const PASSWORD: &str = "Vault#密碼 1234";

    fn config() -> SyncConfig {
        SyncConfig {
            mode: SyncMode::WebDav,
            webdav_url: "https://nas.example.com/dav/mistrdp".into(),
            webdav_username: "alice".into(),
            webdav_file_name: "team.json".into(),
            webdav_allow_invalid_certs: true,
            ..SyncConfig::default()
        }
    }

    fn error(code: &str, password: &str) -> String {
        decode(code, password).err().expect("share code must be rejected").to_string()
    }

    fn sealed(url: &str, file: &str, name: &str, v: u8) -> String {
        let body = serde_json::json!({ "v": v, "name": name, "url": url, "user": "", "file": file, "insecure": false });
        seal(&serde_json::to_vec(&body).unwrap(), PASSWORD).unwrap()
    }

    #[test]
    fn round_trip_restores_every_field() {
        let code = encode("團隊保管庫", &config(), Some("Dav\"密碼"), PASSWORD).unwrap();
        assert!(code.starts_with("mistrdp-dav1:"));
        let share = decode(&code, PASSWORD).unwrap();
        assert_eq!(share.name, "團隊保管庫");
        assert_eq!(share.webdav_url, "https://nas.example.com/dav/mistrdp");
        assert_eq!(share.webdav_username, "alice");
        assert_eq!(share.webdav_password.as_deref(), Some("Dav\"密碼"));
        assert_eq!(share.webdav_file_name, "team.json");
        assert!(share.webdav_allow_invalid_certs);
        assert_ne!(code, encode("團隊保管庫", &config(), Some("Dav\"密碼"), PASSWORD).unwrap());
    }

    #[test]
    fn webdav_password_is_left_out_when_not_shared() {
        let code = encode("Team", &config(), None, PASSWORD).unwrap();
        assert!(!String::from_utf8_lossy(&open(&code, PASSWORD).unwrap()).contains("pass"));
        assert!(decode(&code, PASSWORD).unwrap().webdav_password.is_none());
    }

    #[test]
    fn wrapped_and_padded_codes_still_decode() {
        let code = encode("Team", &config(), None, PASSWORD).unwrap();
        let (head, tail) = code.split_at(40);
        assert!(decode(&format!(" \r\n{head}\r\n  {tail}\n\t"), PASSWORD).is_ok());
    }

    #[test]
    fn wrong_password_and_tampering_are_rejected() {
        let code = encode("Team", &config(), Some("secret"), PASSWORD).unwrap();
        assert_eq!(error(&code, "wrong"), INVALID_CODE);
        assert_eq!(error(&code, ""), INVALID_CODE);

        let bytes = URL_SAFE_NO_PAD.decode(&code[PREFIX.len()..]).unwrap();
        for index in [0, SALT_LEN, SALT_LEN + NONCE_LEN, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[index] ^= 1;
            assert_eq!(error(&format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(changed)), PASSWORD), INVALID_CODE);
        }
        for len in [0, SALT_LEN + NONCE_LEN, SALT_LEN + NONCE_LEN + 5] {
            assert_eq!(error(&format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(&bytes[..len])), PASSWORD), INVALID_CODE);
        }
        assert_eq!(error(&format!("{PREFIX}***"), PASSWORD), INVALID_CODE);
        assert!(error(&code.replace("dav1", "dav2"), PASSWORD).contains("格式不正確"));
        assert!(error("", PASSWORD).contains("格式不正確"));
    }

    #[test]
    fn decrypted_settings_are_still_validated() {
        let url = "https://nas.example.com/dav";
        assert!(decode(&sealed(url, "team.json", "Team", 1), PASSWORD).is_ok());
        for bad in ["http://public.example.com/dav", "https://user:pw@nas.example.com/dav", "file:///etc/passwd", ""] {
            assert!(decode(&sealed(bad, "team.json", "Team", 1), PASSWORD).is_err(), "{bad}");
        }
        for bad in ["../evil.json", "a b.json", ".hidden"] {
            assert!(decode(&sealed(url, bad, "Team", 1), PASSWORD).is_err(), "{bad}");
        }
        for bad in ["  ".to_owned(), "名".repeat(61)] {
            assert!(decode(&sealed(url, "team.json", &bad, 1), PASSWORD).is_err(), "{bad}");
        }
        assert!(error(&sealed(url, "team.json", "Team", 2), PASSWORD).contains("不支援"));
    }

    #[test]
    fn oversized_codes_are_rejected_on_both_sides() {
        assert!(error(&format!("{PREFIX}{}", "A".repeat(MAX_CODE_LEN)), PASSWORD).contains("過長"));
        let cfg = SyncConfig { webdav_username: "u".repeat(MAX_CODE_LEN), ..config() };
        assert!(encode("Team", &cfg, None, PASSWORD).unwrap_err().to_string().contains("過長"));
    }
}
