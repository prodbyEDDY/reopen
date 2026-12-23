use crate::catalog::{parse_and_validate_catalog, ServiceCatalog};
use crate::integrity::verify_catalog_signature;
use std::time::Duration;
use thiserror::Error;

/// Default multi-mirror catalog bases (Section 12: resilient to domain/CDN blocking in RU).
/// Integrity is enforced exclusively via embedded Ed25519 signature — mirrors are untrusted.
pub const DEFAULT_CATALOG_MIRRORS: &[&str] = &[
    "https://getreopen.com/catalogs",
    "https://github.com/prodbyEDDY/reopen/releases/latest/download",
    "https://raw.githubusercontent.com/prodbyEDDY/reopen/main/catalogs",
];

#[derive(Debug, Error)]
pub enum UpdaterError {
    #[error("all catalog mirrors failed or returned invalid signatures")]
    AllMirrorsFailed,
}

/// Fetches `services.json` + detached `services.json.sig` across multiple mirrors.
/// Any mirror that fails, is blocked, or serves a tampered/unsigned payload is rejected
/// and the next mirror is tried automatically (Section 6.7 & 12).
pub async fn fetch_verified_service_catalog(
    client: &reqwest::Client,
    mirrors: &[&str],
    ed25519_public_key: &[u8; 32],
) -> Result<ServiceCatalog, UpdaterError> {
    for base in mirrors {
        let base_trimmed = base.trim_end_matches('/');
        let data_url = format!("{base_trimmed}/services.json");
        let sig_url = format!("{base_trimmed}/services.json.sig");

        let Ok(data_resp) = client
            .get(&data_url)
            .timeout(Duration::from_secs(8))
            .send()
            .await
        else {
            continue;
        };
        if !data_resp.status().is_success() {
            continue;
        }
        let Ok(payload) = data_resp.bytes().await else {
            continue;
        };

        let Ok(sig_resp) = client
            .get(&sig_url)
            .timeout(Duration::from_secs(6))
            .send()
            .await
        else {
            continue;
        };
        if !sig_resp.status().is_success() {
            continue;
        }
        let Ok(sig_b64) = sig_resp.text().await else {
            continue;
        };

        if verify_catalog_signature(ed25519_public_key, &payload, &sig_b64).is_err() {
            continue;
        }

        let Ok(text) = std::str::from_utf8(&payload) else {
            continue;
        };
        if let Ok(catalog) = parse_and_validate_catalog(text) {
            return Ok(catalog);
        }
    }

    Err(UpdaterError::AllMirrorsFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::EMBEDDED_SERVICES_JSON;
    use base64::Engine;
    use ed25519_dalek::{Signer, SigningKey};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn spawn_mirror(json_body: Vec<u8>, sig_body: Vec<u8>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..4 {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut buf = [0u8; 1024];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = if req.contains("services.json.sig") {
                        &sig_body
                    } else {
                        &json_body
                    };
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(body).await;
                }
            }
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn skips_tampered_mirror_and_accepts_ed25519_signed_backup_mirror() {
        let sk = SigningKey::from_bytes(&[42u8; 32]);
        let pk = sk.verifying_key().to_bytes();
        let valid_payload = EMBEDDED_SERVICES_JSON.as_bytes().to_vec();
        let valid_sig = base64::engine::general_purpose::STANDARD
            .encode(sk.sign(&valid_payload).to_bytes())
            .into_bytes();

        let bad_mirror = spawn_mirror(valid_payload.clone(), b"FORGED_SIGNATURE".to_vec()).await;
        let good_mirror = spawn_mirror(valid_payload, valid_sig).await;

        let client = reqwest::Client::new();
        let mirrors = [bad_mirror.as_str(), good_mirror.as_str()];
        let cat = fetch_verified_service_catalog(&client, &mirrors, &pk)
            .await
            .expect("must fall back to valid signed mirror");
        assert_eq!(cat.services_for_region("RU").len(), 100);
        assert_eq!(cat.services_for_region("VN").len(), 54);
    }
}
