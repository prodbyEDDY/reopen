//! Questions to the outside world that need no strategy: DNS over HTTPS and "whose network is it".

use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::time::Duration;
use tokio::time::timeout;

const LOOKUP_TIMEOUT: Duration = Duration::from_secs(4);

/// JSON DNS-over-HTTPS services, by address: they must work when ordinary DNS does not.
/// The first pair is asked at once, the rest only if neither of them answered.
pub const DOH_ENDPOINTS: [&[&str]; 2] = [
    &["https://1.1.1.1/dns-query", "https://8.8.8.8/resolve"],
    &["https://1.0.0.1/dns-query", "https://8.8.4.4/resolve", "https://9.9.9.9:5053/dns-query"],
];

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DohAnswerKind {
    Addresses(Vec<IpAddr>),
    /// The name does not exist or has no addresses of this kind.
    Nothing,
}

async fn ask_doh(client: reqwest::Client, url: String) -> Option<DohAnswerKind> {
    let request = client.get(&url).header("accept", "application/dns-json").timeout(LOOKUP_TIMEOUT);
    let body: DohResponse = request.send().await.ok()?.error_for_status().ok()?.json().await.ok()?;
    // 0 = answered, 3 = no such name. Anything else is a problem of the resolver.
    if body.status != 0 && body.status != 3 {
        return None;
    }
    let mut ips: Vec<IpAddr> = Vec::new();
    for ip in body
        .answer
        .iter()
        .filter(|a| a.rr_type == 1 || a.rr_type == 28)
        .filter_map(|a| a.data.parse().ok())
    {
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }
    Some(if ips.is_empty() { DohAnswerKind::Nothing } else { DohAnswerKind::Addresses(ips) })
}

async fn ask_group(client: &reqwest::Client, query: &str, endpoints: &[&str]) -> Option<DohAnswerKind> {
    let mut asked = tokio::task::JoinSet::new();
    for ep in endpoints {
        asked.spawn(ask_doh(client.clone(), format!("{ep}?{query}")));
    }
    let mut nothing = None;
    while let Some(answer) = asked.join_next().await {
        match answer.ok().flatten() {
            Some(DohAnswerKind::Nothing) => nothing = Some(DohAnswerKind::Nothing),
            Some(found) => return Some(found),
            None => {}
        }
    }
    nothing
}

/// Resolves `domain` over HTTPS: IPv4 addresses, or IPv6 when there are none.
/// `None` = no resolver answered.
pub async fn resolve_doh(client: &reqwest::Client, domain: &str, groups: &[&[&str]]) -> Option<DohAnswerKind> {
    let mut last = None;
    for rr_type in ["A", "AAAA"] {
        let query = format!("name={domain}&type={rr_type}");
        for group in groups {
            let answer = ask_group(client, &query, group).await;
            if let Some(DohAnswerKind::Addresses(_)) = answer {
                return answer;
            }
            if answer.is_some() {
                last = answer;
                break;
            }
        }
        // Nobody answers: asking for IPv6 would only take as long again.
        last.as_ref()?;
    }
    last
}

/// `"AS64500 Example Net"` → (64500, `"Example Net"`)
fn split_asn(org: &str) -> Option<(u32, &str)> {
    let rest = org.trim().strip_prefix("AS")?;
    let digits = rest.find(|c: char| !c.is_ascii_digit()).unwrap_or(rest.len());
    Some((rest[..digits].parse().ok()?, rest[digits..].trim()))
}

fn parse_network_info(val: &serde_json::Value) -> NetworkIspInfo {
    let text = |v: Option<&serde_json::Value>| {
        v.and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).map(str::to_string)
    };
    let connection = val.get("connection");
    let country_code = ["country_code", "countryCode", "country_iso", "country"]
        .iter()
        .filter_map(|k| text(val.get(*k)))
        .find(|s| s.len() == 2 && s.chars().all(|c| c.is_ascii_alphabetic()))
        .map(|s| s.to_ascii_uppercase());
    let owner = text(connection.and_then(|c| c.get("isp")))
        .or_else(|| text(connection.and_then(|c| c.get("org"))))
        .or_else(|| ["isp", "asn_org", "org"].iter().find_map(|k| text(val.get(*k))));
    let asn = connection
        .and_then(|c| c.get("asn"))
        .or_else(|| val.get("asn"))
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .or_else(|| v.as_str().and_then(|s| s.trim().trim_start_matches("AS").parse().ok()))
        })
        .or_else(|| owner.as_deref().and_then(split_asn).map(|(asn, _)| asn));
    let isp = owner
        .map(|o| split_asn(&o).map(|(_, name)| name.to_string()).filter(|n| !n.is_empty()).unwrap_or(o))
        .unwrap_or_else(|| NetworkIspInfo::default().isp);
    NetworkIspInfo { country_code, isp, asn, detected_online: true }
}

/// Detects network country, ISP name, and ASN via a single configurable HTTPS GET (Section 5.2 & 6.5).
/// Never fails hard: falls back to `"Your ISP"` when offline or blocked.
pub async fn detect_network_isp(client: &reqwest::Client, endpoint: &str) -> NetworkIspInfo {
    let lookup = async {
        let resp = client.get(endpoint).send().await.ok()?.error_for_status().ok()?;
        resp.json::<serde_json::Value>().await.ok()
    };
    match timeout(LOOKUP_TIMEOUT, lookup).await {
        Ok(Some(val)) => parse_network_info(&val),
        _ => NetworkIspInfo::default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Answers every request with the JSON that `reply` gives for its path.
    async fn json_server(reply: fn(&str) -> &'static str) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let body = reply(std::str::from_utf8(&buf[..n]).unwrap_or(""));
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
                let _ = sock.write_all(format!("{head}{body}").as_bytes()).await;
            }
        });
        addr
    }

    #[tokio::test]
    async fn doh_asks_the_next_group_only_when_nobody_answered() {
        let client = reqwest::Client::new();
        let good = json_server(|req| {
            if req.contains("type=A ") {
                r#"{"Status":0,"Answer":[{"type":5,"data":"cdn.example."},{"type":1,"data":"192.0.2.7"},{"type":1,"data":"192.0.2.7"}]}"#
            } else {
                r#"{"Status":0}"#
            }
        })
        .await;
        let good = format!("http://{good}/dns-query");
        let missing = json_server(|_| r#"{"Status":3}"#).await;
        let missing = format!("http://{missing}/resolve");
        let broken = json_server(|_| r#"{"Status":2}"#).await;
        let broken = format!("http://{broken}/resolve");
        let dead = "http://127.0.0.1:1/dns-query";

        let found = Some(DohAnswerKind::Addresses(vec!["192.0.2.7".parse().unwrap()]));
        assert_eq!(resolve_doh(&client, "a.example", &[&[&good, &broken]]).await, found);
        assert_eq!(resolve_doh(&client, "a.example", &[&[dead, &broken], &[&good]]).await, found);
        // "No such name" is an answer, not a reason to ask further.
        let nothing = Some(DohAnswerKind::Nothing);
        assert_eq!(resolve_doh(&client, "a.example", &[&[&missing], &[&good]]).await, nothing);
        assert_eq!(resolve_doh(&client, "a.example", &[&[dead, &broken]]).await, None);
    }

    #[tokio::test]
    async fn isp_lookup_falls_back_gracefully() {
        let client = reqwest::Client::new();
        let addr = json_server(|_| r#"{"country_code":"vn","connection":{"isp":"VNPT","asn":45899}}"#).await;
        let info = detect_network_isp(&client, &format!("http://{addr}/")).await;
        assert_eq!(info.country_code.as_deref(), Some("VN"));
        assert_eq!((info.isp.as_str(), info.asn, info.detected_online), ("VNPT", Some(45899), true));

        let fallback = detect_network_isp(&client, "http://127.0.0.1:1/").await;
        assert_eq!(fallback.isp, "Your ISP");
        assert!(!fallback.detected_online);
    }

    #[test]
    fn understands_every_lookup_service() {
        let parse = |s: &str| parse_network_info(&serde_json::from_str(s).unwrap());
        let ipinfo = parse(r#"{"country":"RU","org":"AS64500 PJSC \"Example\""}"#);
        assert_eq!(ipinfo.country_code.as_deref(), Some("RU"));
        assert_eq!((ipinfo.asn, ipinfo.isp.as_str()), (Some(64500), "PJSC \"Example\""));
        let ifconfig = parse(r#"{"country":"Vietnam","country_iso":"VN","asn":"AS64501","asn_org":"Example Telecom"}"#);
        assert_eq!(ifconfig.country_code.as_deref(), Some("VN"));
        assert_eq!((ifconfig.asn, ifconfig.isp.as_str()), (Some(64501), "Example Telecom"));
        let empty = parse("{}");
        assert_eq!((empty.country_code, empty.asn, empty.isp.as_str()), (None, None, "Your ISP"));
    }
}
