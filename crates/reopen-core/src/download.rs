//! Resumable download of one large file (the app's own installer).
//!
//! Connections to GitHub are often cut or frozen on filtered networks, so every byte that
//! arrived is kept in the part file: a retry, or the next start of the app, continues from
//! there. Nothing here proves that the content is genuine: the caller verifies its signature.

use reqwest::header::{ACCEPT_ENCODING, CONTENT_RANGE, RANGE};
use reqwest::{Response, StatusCode};
use std::path::Path;
use std::time::Duration;
use thiserror::Error;
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::time::timeout;

#[derive(Debug, Error)]
pub enum DownloadError {
    /// The server refused for good (404, 403…): asking again would not help.
    #[error("the server answered with status {0}")]
    Status(u16),
    #[error("the connection kept failing ({0} attempts without new data)")]
    Interrupted(u32),
    #[error("the file is larger than expected")]
    TooLarge,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct DownloadOptions {
    /// A connection that delivers nothing for this long is dropped and continued anew.
    pub stall_timeout: Duration,
    /// Give up after this many attempts in a row that brought no new data.
    pub max_idle_attempts: u32,
    /// Pause before a retry, by the number of idle attempts so far (the last value repeats).
    pub retry_delays: Vec<Duration>,
    /// Refuse anything bigger than this.
    pub max_bytes: u64,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            stall_timeout: Duration::from_secs(20),
            max_idle_attempts: 5,
            retry_delays: [1, 3, 10, 20].map(Duration::from_secs).to_vec(),
            max_bytes: 300 * 1024 * 1024,
        }
    }
}

enum Step {
    /// The file is complete.
    Done(u64),
    /// The connection broke or the server is busy: continue from what is on disk.
    Retry,
}

/// Downloads `url` into `part`, continuing a partial file left there by an earlier attempt.
/// `on_progress` gets the bytes on disk and the full size when the server tells it.
/// Returns the size of the finished file.
pub async fn download_resumable<F: FnMut(u64, Option<u64>)>(
    client: &reqwest::Client,
    url: &str,
    part: &Path,
    opts: &DownloadOptions,
    mut on_progress: F,
) -> Result<u64, DownloadError> {
    if let Some(dir) = part.parent() {
        tokio::fs::create_dir_all(dir).await?;
    }
    let mut best = file_len(part).await;
    let mut idle = 0u32;
    loop {
        let have = file_len(part).await;
        if let Step::Done(size) = fetch_rest(client, url, part, have, opts, &mut on_progress).await? {
            return Ok(size);
        }
        let now = file_len(part).await;
        if now > best {
            best = now;
            idle = 0;
        } else {
            idle += 1;
            if idle >= opts.max_idle_attempts {
                return Err(DownloadError::Interrupted(idle));
            }
        }
        let delay = opts
            .retry_delays
            .get(idle as usize)
            .or(opts.retry_delays.last())
            .copied()
            .unwrap_or_default();
        tokio::time::sleep(delay).await;
    }
}

async fn file_len(path: &Path) -> u64 {
    tokio::fs::metadata(path).await.map(|m| m.len()).unwrap_or(0)
}

/// `Content-Range: bytes 100-199/200` → (Some(100), Some(200)); `bytes */200` → (None, Some(200)).
fn content_range(resp: &Response) -> (Option<u64>, Option<u64>) {
    let Some(value) = resp
        .headers()
        .get(CONTENT_RANGE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().strip_prefix("bytes "))
    else {
        return (None, None);
    };
    let (range, total) = value.split_once('/').unwrap_or((value, ""));
    let start = range.split_once('-').and_then(|(s, _)| s.trim().parse().ok());
    (start, total.trim().parse().ok())
}

async fn fetch_rest<F: FnMut(u64, Option<u64>)>(
    client: &reqwest::Client,
    url: &str,
    part: &Path,
    have: u64,
    opts: &DownloadOptions,
    on_progress: &mut F,
) -> Result<Step, DownloadError> {
    // Compressed bodies have no stable byte positions, so ask for the plain file.
    let mut request = client.get(url).header(ACCEPT_ENCODING, "identity");
    if have > 0 {
        request = request.header(RANGE, format!("bytes={have}-"));
    }
    let Ok(Ok(mut resp)) = timeout(opts.stall_timeout, request.send()).await else {
        return Ok(Step::Retry);
    };

    let (mut pos, total) = match resp.status() {
        // No range asked for, or the server ignores ranges: the whole file follows.
        StatusCode::OK => (0, resp.content_length()),
        StatusCode::PARTIAL_CONTENT => match content_range(&resp) {
            (Some(start), total) if start == have => (have, total),
            _ => {
                let _ = tokio::fs::remove_file(part).await;
                return Ok(Step::Retry);
            }
        },
        StatusCode::RANGE_NOT_SATISFIABLE => {
            if have > 0 && content_range(&resp).1 == Some(have) {
                return Ok(Step::Done(have));
            }
            // Longer than the real file: a leftover of something else.
            let _ = tokio::fs::remove_file(part).await;
            return Ok(Step::Retry);
        }
        s if s.is_server_error()
            || s == StatusCode::TOO_MANY_REQUESTS
            || s == StatusCode::REQUEST_TIMEOUT =>
        {
            return Ok(Step::Retry)
        }
        s => return Err(DownloadError::Status(s.as_u16())),
    };
    if total.is_some_and(|t| t > opts.max_bytes) {
        return Err(DownloadError::TooLarge);
    }

    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(pos == 0)
        .append(pos > 0)
        .open(part)
        .await?;
    on_progress(pos, total);
    loop {
        match timeout(opts.stall_timeout, resp.chunk()).await {
            Ok(Ok(Some(chunk))) => {
                pos += chunk.len() as u64;
                if pos > opts.max_bytes {
                    drop(file);
                    let _ = tokio::fs::remove_file(part).await;
                    return Err(DownloadError::TooLarge);
                }
                file.write_all(&chunk).await?;
                on_progress(pos, total);
            }
            Ok(Ok(None)) => break,
            // Cut or frozen: keep what is there, the next attempt asks for the rest.
            Ok(Err(_)) | Err(_) => {
                file.flush().await?;
                return Ok(Step::Retry);
            }
        }
    }
    file.flush().await?;
    file.sync_all().await?;
    match total {
        Some(total) if pos < total => Ok(Step::Retry),
        _ => Ok(Step::Done(pos)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// What the test server does with one connection.
    #[derive(Clone, Copy)]
    enum Reply {
        /// Serve the (rest of the) file; close or freeze after `cut` body bytes if given.
        File { cut: Option<usize>, freeze: bool },
        /// Ignore `Range` and send the whole file.
        IgnoreRange,
        Status(&'static str),
    }

    const WHOLE: Reply = Reply::File { cut: None, freeze: false };

    /// Serves `body` following `script` (its last entry repeats); records the range starts asked.
    async fn serve(body: Vec<u8>, script: Vec<Reply>) -> (String, Arc<Mutex<Vec<Option<usize>>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/setup.exe", listener.local_addr().unwrap());
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            let mut n = 0usize;
            while let Ok((mut sock, _)) = listener.accept().await {
                let reply = script[n.min(script.len() - 1)];
                n += 1;
                let mut buf = vec![0u8; 4096];
                let len = sock.read(&mut buf).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&buf[..len]).to_ascii_lowercase();
                let start = request
                    .lines()
                    .find_map(|l| l.strip_prefix("range: bytes="))
                    .and_then(|r| r.trim_end_matches('-').parse::<usize>().ok());
                log.lock().unwrap().push(start);
                let total = body.len();
                let (head, data, freeze) = match reply {
                    Reply::Status(line) => {
                        (format!("HTTP/1.1 {line}\r\nContent-Length: 0\r\n"), &body[..0], false)
                    }
                    Reply::IgnoreRange => {
                        (format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n"), &body[..], false)
                    }
                    Reply::File { cut, freeze } => match start {
                        Some(s) if s >= total => (
                            format!("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{total}\r\nContent-Length: 0\r\n"),
                            &body[..0],
                            false,
                        ),
                        _ => {
                            let from = start.unwrap_or(0);
                            let rest = &body[from..];
                            let head = if start.is_some() {
                                format!(
                                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{total}\r\nContent-Length: {}\r\n",
                                    total - 1,
                                    rest.len()
                                )
                            } else {
                                format!("HTTP/1.1 200 OK\r\nContent-Length: {total}\r\n")
                            };
                            (head, &rest[..cut.unwrap_or(rest.len()).min(rest.len())], freeze)
                        }
                    },
                };
                let _ = sock.write_all(format!("{head}Connection: close\r\n\r\n").as_bytes()).await;
                let _ = sock.write_all(data).await;
                let _ = sock.flush().await;
                if freeze {
                    // Keep the socket open without sending anything, like a filtered connection.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        drop(sock);
                    });
                }
            }
        });
        (url, seen)
    }

    fn quick() -> DownloadOptions {
        DownloadOptions {
            stall_timeout: Duration::from_millis(400),
            max_idle_attempts: 3,
            retry_delays: vec![Duration::from_millis(5)],
            max_bytes: 10 * 1024 * 1024,
        }
    }

    fn sample(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 % 251) as u8).collect()
    }

    fn part_file(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("reopen-dl-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("setup.exe.part")
    }

    #[tokio::test]
    async fn continues_after_a_cut_and_after_a_freeze() {
        let body = sample(300_000);
        let (url, seen) = serve(
            body.clone(),
            vec![
                Reply::File { cut: Some(100_000), freeze: false },
                Reply::File { cut: Some(50_000), freeze: true },
                WHOLE,
            ],
        )
        .await;
        let part = part_file("cut");
        let mut last = (0, None);
        let size = download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |now, total| {
            last = (now, total)
        })
        .await
        .unwrap();
        assert_eq!(size, 300_000);
        assert_eq!(std::fs::read(&part).unwrap(), body);
        assert_eq!(last, (300_000, Some(300_000)));
        let starts = seen.lock().unwrap().clone();
        assert_eq!(starts, vec![None, Some(100_000), Some(150_000)]);
    }

    #[tokio::test]
    async fn continues_a_part_left_by_an_earlier_run() {
        let body = sample(80_000);
        let (url, seen) = serve(body.clone(), vec![WHOLE]).await;
        let part = part_file("earlier");
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, &body[..30_000]).unwrap();
        download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), body);
        assert_eq!(*seen.lock().unwrap(), vec![Some(30_000)]);

        // Complete already: the server says "nothing left" and the file stays as it is.
        let size = download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await.unwrap();
        assert_eq!(size, 80_000);
        assert_eq!(std::fs::read(&part).unwrap(), body);
    }

    #[tokio::test]
    async fn starts_over_when_ranges_are_ignored_or_the_part_is_foreign() {
        let body = sample(40_000);
        let (url, _) = serve(body.clone(), vec![Reply::IgnoreRange]).await;
        let part = part_file("ignored");
        std::fs::create_dir_all(part.parent().unwrap()).unwrap();
        std::fs::write(&part, vec![7u8; 10_000]).unwrap();
        download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), body);

        let (url, _) = serve(body.clone(), vec![WHOLE]).await;
        std::fs::write(&part, vec![7u8; 90_000]).unwrap();
        download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await.unwrap();
        assert_eq!(std::fs::read(&part).unwrap(), body);
    }

    #[tokio::test]
    async fn retries_busy_servers_but_not_missing_files() {
        let body = sample(5_000);
        let (url, seen) = serve(
            body.clone(),
            vec![Reply::Status("503 Service Unavailable"), Reply::Status("429 Too Many Requests"), WHOLE],
        )
        .await;
        let part = part_file("busy");
        download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await.unwrap();
        assert_eq!(seen.lock().unwrap().len(), 3);

        let (url, seen) = serve(body, vec![Reply::Status("404 Not Found")]).await;
        let part = part_file("missing");
        let err = download_resumable(&reqwest::Client::new(), &url, &part, &quick(), |_, _| {}).await;
        assert!(matches!(err, Err(DownloadError::Status(404))));
        assert_eq!(seen.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn gives_up_when_nothing_arrives_and_refuses_huge_files() {
        let part = part_file("dead");
        let err = download_resumable(&reqwest::Client::new(), "http://127.0.0.1:1/x", &part, &quick(), |_, _| {}).await;
        assert!(matches!(err, Err(DownloadError::Interrupted(3))));

        let (url, _) = serve(sample(50_000), vec![WHOLE]).await;
        let opts = DownloadOptions { max_bytes: 10_000, ..quick() };
        let part = part_file("huge");
        let err = download_resumable(&reqwest::Client::new(), &url, &part, &opts, |_, _| {}).await;
        assert!(matches!(err, Err(DownloadError::TooLarge)));
        assert!(!part.exists());
    }
}
