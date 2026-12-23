//! A VPN link that was just copied is offered on the VPN screen (Section 7.2).
//!
//! The clipboard is read here and not by the page: WebView2 asks the user for permission when a
//! page wants to see the clipboard, and nothing but a VPN link may reach the interface.

const LINK_SCHEMES: [&str; 9] = [
    "vless",
    "vmess",
    "trojan",
    "ss",
    "hysteria2",
    "hy2",
    "tuic",
    "wireguard",
    "happ",
];
const MAX_LINK_LEN: usize = 16 * 1024;

/// The text itself if it is one VPN link and nothing else.
fn vpn_link(text: &str) -> Option<String> {
    let text = text.trim();
    let (scheme, rest) = text.split_once("://")?;
    let known = LINK_SCHEMES.iter().any(|s| s.eq_ignore_ascii_case(scheme));
    let single_line = !text.contains(['\r', '\n']);
    (known && single_line && !rest.is_empty() && text.len() <= MAX_LINK_LEN)
        .then(|| text.to_string())
}

#[tauri::command]
pub async fn clipboard_vpn_link() -> Option<String> {
    vpn_link(&read_text()?)
}

#[cfg(windows)]
fn read_text() -> Option<String> {
    use windows_sys::Win32::System::DataExchange::{
        CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard,
    };
    use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;

    // SAFETY: the clipboard is closed on every path after it was opened; the data handle belongs
    // to the clipboard and is only read while the clipboard is open and the memory is locked;
    // the slice covers exactly the size Windows reports for that memory.
    unsafe {
        if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
            return None;
        }
        // Another program may be using the clipboard for a moment.
        let opened = (0..5).any(|attempt| {
            if attempt > 0 {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            OpenClipboard(std::ptr::null_mut()) != 0
        });
        if !opened {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        let mut text = None;
        if !handle.is_null() {
            let data = GlobalLock(handle).cast::<u16>();
            if !data.is_null() {
                // A link is short: there is no need to copy a whole document.
                let len = (GlobalSize(handle) / 2).min(MAX_LINK_LEN + 1);
                let chars = std::slice::from_raw_parts(data, len);
                let end = chars.iter().position(|&c| c == 0).unwrap_or(len);
                text = Some(String::from_utf16_lossy(&chars[..end]));
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        text
    }
}

#[cfg(not(windows))]
fn read_text() -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_single_vpn_link_is_taken_from_the_clipboard() {
        let link = "vless://00000000-0000-0000-0000-000000000000@192.0.2.10:443?security=tls#Test";
        assert_eq!(vpn_link(&format!("  {link}\r\n")).as_deref(), Some(link));
        assert_eq!(vpn_link("HY2://key@192.0.2.10:443").as_deref(), Some("HY2://key@192.0.2.10:443"));

        for other in [
            "",
            "my password",
            "https://example.com/page",
            "vless://",
            "see vless://key@192.0.2.10:443",
            "vless://key@192.0.2.10:443\nsecond line",
        ] {
            assert_eq!(vpn_link(other), None, "{other:?}");
        }
        assert_eq!(vpn_link(&format!("ss://{}", "a".repeat(MAX_LINK_LEN))), None);
    }
}
