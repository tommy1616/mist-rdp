//! Rich text (HTML + RTF + plain-text fallback) clipboard bundle and Windows CF_HTML framing.
//!
//! Wire format for `KIND_RICH_TEXT` (4):
//! `[plain_len u32 LE][plain UTF-8][html_len u32 LE][html UTF-8][rtf_len u32 LE][rtf bytes]`
//!
//! On Windows, HTML on the clipboard uses Microsoft's `HTML Format` (CF_HTML) framing with
//! byte offsets (`StartHTML`, `EndHTML`, `StartFragment`, `EndFragment`). Keeping raw HTML
//! on the wire makes it directly interoperable with macOS `public.html`.

use anyhow::{Result, bail};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RichTextBundle {
    pub plain: String,
    pub html: Option<String>,
    pub rtf: Option<Vec<u8>>,
}

pub fn encode_rich_text(b: &RichTextBundle) -> Vec<u8> {
    let pb = b.plain.as_bytes();
    let hb = b.html.as_deref().map(str::as_bytes).unwrap_or(&[]);
    let rb = b.rtf.as_deref().unwrap_or(&[]);
    let mut out = Vec::with_capacity(12 + pb.len() + hb.len() + rb.len());
    out.extend_from_slice(&(pb.len() as u32).to_le_bytes());
    out.extend_from_slice(pb);
    out.extend_from_slice(&(hb.len() as u32).to_le_bytes());
    out.extend_from_slice(hb);
    out.extend_from_slice(&(rb.len() as u32).to_le_bytes());
    out.extend_from_slice(rb);
    out
}

pub fn decode_rich_text(mut data: &[u8]) -> Result<RichTextBundle> {
    let take = |buf: &mut &[u8]| -> Result<Vec<u8>> {
        if buf.len() < 4 {
            bail!("rich text bundle truncated (len)");
        }
        let n = u32::from_le_bytes(buf[0..4].try_into().unwrap()) as usize;
        *buf = &buf[4..];
        if buf.len() < n {
            bail!("rich text bundle truncated (payload need {n}, have {})", buf.len());
        }
        let v = buf[..n].to_vec();
        *buf = &buf[n..];
        Ok(v)
    };
    let plain = String::from_utf8(take(&mut data)?)?;
    let hb = take(&mut data)?;
    let html = if hb.is_empty() { None } else { Some(String::from_utf8(hb)?) };
    let rb = take(&mut data)?;
    let rtf = if rb.is_empty() { None } else { Some(rb) };
    Ok(RichTextBundle { plain, html, rtf })
}

/// Wrap an HTML fragment in Windows `HTML Format` (CF_HTML 0.9) byte-offset headers.
pub fn wrap_cf_html(fragment: &str) -> Vec<u8> {
    let prefix = "<html><body>\r\n<!--StartFragment-->";
    let suffix = "<!--EndFragment-->\r\n</body></html>";
    let body_prefix = "Version:0.9\r\nStartHTML:0000000000\r\nEndHTML:0000000000\r\nStartFragment:0000000000\r\nEndFragment:0000000000\r\n";
    let start_html = body_prefix.len();
    let start_frag = start_html + prefix.len();
    let end_frag = start_frag + fragment.len();
    let end_html = end_frag + suffix.len();
    let header = format!(
        "Version:0.9\r\nStartHTML:{start_html:010}\r\nEndHTML:{end_html:010}\r\nStartFragment:{start_frag:010}\r\nEndFragment:{end_frag:010}\r\n"
    );
    debug_assert_eq!(header.len(), body_prefix.len());
    let mut out = Vec::with_capacity(end_html + 1);
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(fragment.as_bytes());
    out.extend_from_slice(suffix.as_bytes());
    out.push(0); // NUL terminator expected by CF_HTML consumers
    out
}

/// Extract the HTML fragment (or HTML payload) from a Windows `HTML Format` (CF_HTML) byte buffer.
pub fn unwrap_cf_html(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = std::str::from_utf8(&raw[..end]).ok()?;

    let parse_off = |key: &str| -> Option<usize> {
        for line in s.lines() {
            if let Some(rest) = line.strip_prefix(key) {
                return rest.trim().parse::<usize>().ok();
            }
        }
        None
    };

    if let (Some(sf), Some(ef)) = (parse_off("StartFragment:"), parse_off("EndFragment:")) {
        if sf <= ef && ef <= raw.len() {
            if let Ok(frag) = std::str::from_utf8(&raw[sf..ef]) {
                return Some(frag.to_string());
            }
        }
    }
    if let (Some(sh), Some(eh)) = (parse_off("StartHTML:"), parse_off("EndHTML:")) {
        if sh <= eh && eh <= raw.len() {
            if let Ok(doc) = std::str::from_utf8(&raw[sh..eh]) {
                return Some(doc.to_string());
            }
        }
    }
    if let (Some(a), Some(b)) = (s.find("<!--StartFragment-->"), s.find("<!--EndFragment-->")) {
        let start = a + "<!--StartFragment-->".len();
        if start <= b {
            return Some(s[start..b].to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cf_html_wrap_and_unwrap_preserves_utf8_fragment() {
        let frag = "<p><b>哥哥</b>早安 <span style=\"color:#39C5BB\">初音綠</span></p>";
        let cf = wrap_cf_html(frag);
        assert_eq!(cf.last(), Some(&0));
        let got = unwrap_cf_html(&cf).unwrap();
        assert_eq!(got, frag);
    }

    #[test]
    fn rich_text_bundle_roundtrip() {
        let b = RichTextBundle {
            plain: "Hello 哥哥".into(),
            html: Some("<b>Hello 哥哥</b>".into()),
            rtf: Some(b"{\\rtf1\\ansi Hello}".to_vec()),
        };
        let enc = encode_rich_text(&b);
        let dec = decode_rich_text(&enc).unwrap();
        assert_eq!(dec, b);
    }
}
