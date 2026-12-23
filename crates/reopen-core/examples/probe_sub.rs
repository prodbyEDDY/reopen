//! Local check (not shipped): parse a real subscription and measure every server through the
//! same ephemeral sing-box probe the service uses. Prints names + ping only (no secrets).
//! Usage: REOPEN_SUB_URL=... REOPEN_SINGBOX_EXE=... cargo run -p reopen-core --example probe_sub
use reopen_core::singbox::{generate_ephemeral_probe_config, PROBE_SOCKS_PASSWORD};
use reopen_core::vpn_parser::fetch_subscription_with_ua_rotation;
use std::time::{Duration, Instant};

#[tokio::main]
async fn main() {
    let url = std::env::var("REOPEN_SUB_URL").expect("REOPEN_SUB_URL");
    let exe = std::env::var("REOPEN_SINGBOX_EXE").expect("REOPEN_SINGBOX_EXE");
    let dir = std::env::var("REOPEN_WORK").expect("REOPEN_WORK");
    let client = reqwest::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
    let parsed = fetch_subscription_with_ua_rotation(&client, &url).await.expect("subscription");
    println!("servers parsed: {}", parsed.servers.len());
    for s in &parsed.servers {
        println!("  {:<28} {:<14} port {}", s.name, s.protocol.protocol_label(), s.port);
    }
    let port = 18799u16;
    let cfg = generate_ephemeral_probe_config(&parsed.servers, port).expect("probe config");
    let path = std::path::Path::new(&dir).join("probe-real.json");
    std::fs::write(&path, cfg.to_string()).unwrap();
    let mut child = std::process::Command::new(&exe)
        .args(["run", "-c", path.to_str().unwrap(), "--disable-color"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    for s in &parsed.servers {
        let proxy = reqwest::Proxy::all(format!("socks5h://{}:{}@127.0.0.1:{port}", s.id, PROBE_SOCKS_PASSWORD)).unwrap();
        let c = reqwest::Client::builder().proxy(proxy).timeout(Duration::from_secs(6)).build().unwrap();
        let _ = c.get("https://www.gstatic.com/generate_204").send().await;
        let t = Instant::now();
        let r = c.get("https://www.gstatic.com/generate_204").send().await;
        match r {
            Ok(resp) => println!("  {:<28} {} ms (HTTP {})", s.name, t.elapsed().as_millis(), resp.status().as_u16()),
            Err(_) => println!("  {:<28} no answer", s.name),
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_file(&path);
}
