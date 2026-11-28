use crate::scanner::{
    classify_probe, ProbeObservation, StrategyAttemptResult, MIN_VERIFICATION_BYTES,
};
use reopen_ipc::BlockClassification;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(8);
pub const DEFAULT_DOH_ENDPOINTS: &[&str] = &[
    "https://1.1.1.1/dns-query",
    "https://8.8.8.8/resolve",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeSettings {
    pub connect_timeout: Duration,
    pub probe_timeout: Duration,
    pub min_bytes: usize,
    pub isp_lookup_endpoint: String,
    pub foreign_control_url: String,
    pub ru_whitelist_url: String,
}

impl Default for ProbeSettings {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            min_bytes: MIN_VERIFICATION_BYTES,
            isp_lookup_endpoint: "https://ipwho.is/".to_string(),
            foreign_control_url: "https://speed.cloudflare.com/__down?bytes=131072".to_string(),
            ru_whitelist_url: "https://www.gosuslugi.ru/".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkIspInfo {
    pub country_code: Option<String>,
    pub isp: String,
    pub asn: Option<u32>,
    pub detected_online: bool,
}

impl Default for NetworkIspInfo {
    fn default() -> Self {
        Self {
            country_code: None,
            isp: "Your ISP".to_string(),
            asn: None,
            detected_online: false,
        }
    }
}

#[derive(Debug, Deserialize)]
struct DohAnswer {
    #[serde(rename = "type")]
    rr_type: u16,
    data: String,
}

#[derive(Debug, Deserialize)]
struct DohResponse {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohAnswer>,
}

/// Resolves A and AAAA records for `domain` via JSON DNS-over-HTTPS (Cloudflare / Google).
pub async fn resolve_doh(
    client: &reqwest::Client,
    domain: &str,
    endpoints: &[&str],
) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    for rr_type in ["A", "AAAA"] {
        for ep in endpoints {
            let url = format!("{ep}?name={domain}&type={rr_type}");
            let req = client
                .get(&url)
                .header("accept", "application/dns-json")
                .timeout(DEFAULT_CONNECT_TIMEOUT);
            if let Ok(resp) = req.send().await {
                if resp.status().is_success() {
                    if let Ok(body) = resp.json::<DohResponse>().await {
                        if body.status == 0 {
                            for ans in body.answer {
                                if ans.rr_type == 1 || ans.rr_type == 28 {
                                    if let Ok(ip) = ans.data.parse::<IpAddr>() {
                                        if !ips.contains(&ip) {
                                            ips.push(ip);
                                        }
                                    }
                                }
                            }
                            if !ips.is_empty() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    ips
}

/// Measures TCP connect latency to a target IP:port.
pub async fn probe_tcp(addr: SocketAddr, connect_timeout: Duration) -> Result<u32, String> {
    let started = Instant::now();
    match timeout(connect_timeout, TcpStream::connect(addr)).await {
        Ok(Ok(_stream)) => Ok(started.elapsed().as_millis() as u32),
        Ok(Err(e)) => Err(format!("tcp connect failed: {e}")),
        Err(_) => Err("tcp connect timed out".to_string()),
    }
}

/// Sends a minimal RFC 9000 QUIC v1 Initial UDP datagram (padded to 1200 bytes)
/// to test whether UDP/443 QUIC reaches the endpoint (Section 5.3 #6).
pub async fn probe_quic_initial(addr: SocketAddr, probe_timeout: Duration) -> bool {
    let bind_addr = if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let Ok(sock) = UdpSocket::bind(bind_addr).await else {
        return false;
    };
    if sock.connect(addr).await.is_err() {
        return false;
    }

    // Minimal long-header QUIC v1 Initial packet padded to 1200 bytes.
    let mut pkt = vec![0u8; 1200];
    pkt[0] = 0xC0; // Long header, Fixed bit, Initial (0x00)
    pkt[1..5].copy_from_slice(&0x0000_0001u32.to_be_bytes()); // QUIC v1
    pkt[5] = 8; // DCID len
    pkt[6..14].copy_from_slice(&[0x52, 0x65, 0x6f, 0x70, 0x65, 0x6e, 0x01, 0x02]);
    pkt[14] = 0; // SCID len
    pkt[15] = 0; // Token len

    if sock.send(&pkt).await.is_err() {
        return false;
    }
    let mut recv_buf = [0u8; 2048];
    matches!(timeout(probe_timeout, sock.recv(&mut recv_buf)).await, Ok(Ok(n)) if n > 0)
}

#[derive(Debug, Clone)]
pub struct HttpDownloadResult {
    pub status: Option<u16>,
    pub bytes_read: usize,
    pub stalled_after_initial_bytes: bool,
    pub geo_block_body_hint: bool,
    pub elapsed_ms: u32,
    pub throughput_kbps: Option<u32>,
}

const GEO_BLOCK_SNIPPETS: &[&str] = &[
    "not available in your country",
    "not available in your region",
    "unavailable in your location",
    "unsupported_country",
    "servicerestricted",
    "geographically restricted",
    "access denied from your country",
];

/// Performs a streaming HTTP(S) GET reading up to `min_bytes` (default 128 KB) with a strict timeout.
/// Catches 16 KB TSPU freezes (Section 5.3 #5) and geo-block status/body markers.
pub async fn probe_http_download(
    client: &reqwest::Client,
    url: &str,
    min_bytes: usize,
    probe_timeout: Duration,
) -> HttpDownloadResult {
    let started = Instant::now();
    let req_fut = client.get(url).send();
    let resp = match timeout(probe_timeout, req_fut).await {
        Ok(Ok(r)) => r,
        _ => {
            return HttpDownloadResult {
                status: None,
                bytes_read: 0,
                stalled_after_initial_bytes: false,
                geo_block_body_hint: false,
                elapsed_ms: started.elapsed().as_millis() as u32,
                throughput_kbps: None,
            };
        }
    };

    let status = resp.status().as_u16();
    let mut total_bytes = 0usize;
    let mut sample_prefix = Vec::with_capacity(4096);
    let mut stalled = false;
    let mut resp = resp;

    let deadline = Instant::now() + probe_timeout;
    while total_bytes < min_bytes {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            if total_bytes > 0 && total_bytes < min_bytes {
                stalled = true;
            }
            break;
        };
        match timeout(remaining, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                if sample_prefix.len() < 4096 {
                    let take = (4096 - sample_prefix.len()).min(chunk.len());
                    sample_prefix.extend_from_slice(&chunk[..take]);
                }
                total_bytes += chunk.len();
            }
            Ok(Ok(None)) => break, // Clean EOF before min_bytes (small response page)
            Ok(Err(_)) | Err(_) => {
                if total_bytes > 0 {
                    stalled = true;
                }
                break;
            }
        }
    }

    let body_lower = String::from_utf8_lossy(&sample_prefix).to_ascii_lowercase();
    let geo_hint = GEO_BLOCK_SNIPPETS.iter().any(|pat| body_lower.contains(pat));
    let elapsed_ms = started.elapsed().as_millis().max(1) as u32;
    let throughput_kbps = if total_bytes > 0 {
        let bits = (total_bytes as u64) * 8;
        Some(((bits * 1000) / ((elapsed_ms as u64) * 1000)).max(1) as u32)
    } else {
        None
    };

    HttpDownloadResult {
        status: Some(status),
        bytes_read: total_bytes,
        stalled_after_initial_bytes: stalled,
        geo_block_body_hint: geo_hint,
        elapsed_ms,
        throughput_kbps,
    }
}

/// Detects network country, ISP name, and ASN via a single configurable HTTPS GET (Section 5.2 & 6.5).
/// Never fails hard: falls back to `"Your ISP"` when offline or blocked.
pub async fn detect_network_isp(client: &reqwest::Client, endpoint: &str) -> NetworkIspInfo {
    let Ok(Ok(resp)) = timeout(DEFAULT_CONNECT_TIMEOUT, client.get(endpoint).send()).await else {
        return NetworkIspInfo::default();
    };
    if !resp.status().is_success() {
        return NetworkIspInfo::default();
    }
    let Ok(val) = resp.json::<serde_json::Value>().await else {
        return NetworkIspInfo::default();
    };

    let country_code = val
        .get("country_code")
        .or_else(|| val.get("countryCode"))
        .or_else(|| val.get("country"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| s.len() == 2);

    let isp = val
        .get("connection")
        .and_then(|c| c.get("isp").or_else(|| c.get("org")))
        .or_else(|| val.get("isp"))
        .or_else(|| val.get("org"))
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Your ISP".to_string());

    let asn = val
        .get("connection")
        .and_then(|c| c.get("asn"))
        .or_else(|| val.get("asn"))
        .and_then(|v| {
            v.as_u64().map(|n| n as u32).or_else(|| {
                v.as_str()
                    .and_then(|s| s.trim_start_matches("AS").parse::<u32>().ok())
            })
        });

    NetworkIspInfo {
        country_code,
        isp,
        asn,
        detected_online: true,
    }
}

/// Builds safe read-only probe arguments for bundled `curl` to verify both classical TLS 1.2/1.3
/// and Chrome-like post-quantum Kyber/ML-KEM TLS 1.3 ClientHello (Section 5.3 #7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsProbeProfile {
    Tls12Classical,
    Tls13Classical,
    Tls13KyberChrome,
}

pub fn build_tls_probe_args(url: &str, profile: TlsProbeProfile, max_time_secs: u64) -> Vec<String> {
    let mut args = vec![
        "-sS".to_string(),
        "-o".to_string(),
        "NUL".to_string(),
        "-w".to_string(),
        "%{http_code} %{size_download} %{speed_download}".to_string(),
        "--connect-timeout".to_string(),
        "4".to_string(),
        "--max-time".to_string(),
        max_time_secs.to_string(),
        "--range".to_string(),
        format!("0-{}", MIN_VERIFICATION_BYTES),
    ];
    match profile {
        TlsProbeProfile::Tls12Classical => {
            args.push("--tlsv1.2".to_string());
            args.push("--tls-max".to_string());
            args.push("1.2".to_string());
        }
        TlsProbeProfile::Tls13Classical => {
            args.push("--tlsv1.3".to_string());
            args.push("--curves".to_string());
            args.push("X25519:P-256".to_string());
        }
        TlsProbeProfile::Tls13KyberChrome => {
            args.push("--tlsv1.3".to_string());
            args.push("--curves".to_string());
            args.push("X25519MLKEM768:X25519".to_string());
        }
    }
    args.push(url.to_string());
    args
}

/// Evaluates an HTTP download result into a `StrategyAttemptResult` when running single-process probes.
pub fn attempt_from_downloads(
    tls12: &HttpDownloadResult,
    tls13: &HttpDownloadResult,
    kyber: &HttpDownloadResult,
) -> StrategyAttemptResult {
    let ok_status = |r: &HttpDownloadResult| {
        matches!(r.status, Some(code) if code < 400 || code == 404)
            && !r.stalled_after_initial_bytes
    };
    let min_bytes = tls12
        .bytes_read
        .min(tls13.bytes_read)
        .min(kyber.bytes_read);
    let avg_latency = (tls12.elapsed_ms + tls13.elapsed_ms + kyber.elapsed_ms) / 3;
    StrategyAttemptResult {
        tls12_ok: ok_status(tls12),
        tls13_ok: ok_status(tls13),
        tls13_kyber_ok: ok_status(kyber),
        bytes_read: min_bytes,
        latency_ms: avg_latency,
    }
}

/// Classifies a live HTTP download result combined with control-host context.
pub fn classify_http_probe(
    dl: &HttpDownloadResult,
    tcp_ok: bool,
    foreign_control_kbps: Option<u32>,
    throttle_threshold_kbps: u32,
) -> BlockClassification {
    let obs = ProbeObservation {
        internet_ok: true,
        ru_whitelist_reachable: true,
        foreign_control_reachable: true,
        foreign_control_kbps,
        tcp_connect_ok: tcp_ok,
        tls12_real_sni_ok: dl.status.is_some(),
        tls13_real_sni_ok: dl.status.is_some(),
        tls13_kyber_real_sni_ok: dl.status.is_some(),
        tls_neutral_sni_ok: tcp_ok,
        http_status: dl.status,
        geo_block_body_hint: dl.geo_block_body_hint,
        bytes_read: dl.bytes_read,
        stalled_after_initial_bytes: dl.stalled_after_initial_bytes,
        throughput_kbps: dl.throughput_kbps,
        ..Default::default()
    };
    classify_probe(&obs, throttle_threshold_kbps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mock_http_server(
        status_line: &'static str,
        body: Vec<u8>,
        stall_after_bytes: Option<usize>,
    ) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut req_buf = [0u8; 1024];
                let _ = sock.read(&mut req_buf).await;
                let header = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = sock.write_all(header.as_bytes()).await;
                if let Some(cut) = stall_after_bytes {
                    let _ = sock.write_all(&body[..cut.min(body.len())]).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else {
                    let _ = sock.write_all(&body).await;
                    let _ = sock.flush().await;
                }
            }
        });
        addr
    }

    #[tokio::test]
    async fn local_http_probe_detects_ok_geoblock_and_16kb_freeze() {
        let client = reqwest::Client::new();

        // 1. Healthy 140 KB response -> Ok
        let ok_addr = spawn_mock_http_server("200 OK", vec![b'A'; 140 * 1024], None).await;
        let ok_dl = probe_http_download(
            &client,
            &format!("http://{ok_addr}/test"),
            MIN_VERIFICATION_BYTES,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(ok_dl.status, Some(200));
        assert!(ok_dl.bytes_read >= MIN_VERIFICATION_BYTES);
        assert!(!ok_dl.stalled_after_initial_bytes);
        assert_eq!(
            classify_http_probe(&ok_dl, true, Some(50_000), 1000),
            BlockClassification::Ok
        );

        // 2. Geo-block 403 body hint -> GeoBlock
        let geo_body = b"Sorry, this service is not available in your country.".to_vec();
        let geo_addr = spawn_mock_http_server("403 Forbidden", geo_body, None).await;
        let geo_dl = probe_http_download(
            &client,
            &format!("http://{geo_addr}/"),
            MIN_VERIFICATION_BYTES,
            Duration::from_secs(3),
        )
        .await;
        assert_eq!(geo_dl.status, Some(403));
        assert!(geo_dl.geo_block_body_hint);
        assert_eq!(
            classify_http_probe(&geo_dl, true, Some(50_000), 1000),
            BlockClassification::GeoBlock
        );

        // 3. 16 KB TSPU freeze (server stalls after 16 KB) -> Freeze
        let freeze_addr =
            spawn_mock_http_server("200 OK", vec![b'X'; 150 * 1024], Some(16 * 1024)).await;
        let freeze_dl = probe_http_download(
            &client,
            &format!("http://{freeze_addr}/freeze"),
            MIN_VERIFICATION_BYTES,
            Duration::from_millis(350),
        )
        .await;
        assert!(freeze_dl.bytes_read >= 16 * 1024 && freeze_dl.bytes_read < MIN_VERIFICATION_BYTES);
        assert!(freeze_dl.stalled_after_initial_bytes);
        assert_eq!(
            classify_http_probe(&freeze_dl, true, Some(50_000), 1000),
            BlockClassification::Freeze
        );
    }

    #[tokio::test]
    async fn local_isp_detection_parses_asn_and_falls_back_gracefully() {
        let client = reqwest::Client::new();
        let json_body = br#"{"country_code":"vn","connection":{"isp":"VNPT","asn":45899}}"#.to_vec();
        let addr = spawn_mock_http_server("200 OK", json_body, None).await;
        let info = detect_network_isp(&client, &format!("http://{addr}/")).await;
        assert_eq!(info.country_code.as_deref(), Some("VN"));
        assert_eq!(info.isp, "VNPT");
        assert_eq!(info.asn, Some(45899));
        assert!(info.detected_online);

        // Unreachable endpoint falls back cleanly
        let fallback = detect_network_isp(&client, "http://127.0.0.1:1/").await;
        assert_eq!(fallback.isp, "Your ISP");
        assert!(!fallback.detected_online);
    }

    #[test]
    fn kyber_probe_args_include_mlkem_curve() {
        let args = build_tls_probe_args("https://store.steampowered.com/", TlsProbeProfile::Tls13KyberChrome, 8);
        assert!(args.iter().any(|a| a.contains("X25519MLKEM768")));
        assert!(args.iter().any(|a| a == "--tlsv1.3"));
    }
}
