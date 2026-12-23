//! One HTTPS request with full control over the connection: the tool of every check.
//!
//! * A check can leave from a *lane*, a small group of local ports that the running bypass never
//!   touches ([`PROBE_PORTS`]). It sees the network without the bypass while the bypass keeps
//!   working for everything else, and strategies are tried side by side, each on its own lane.
//! * It can leave from the address of the real adapter, past our own VPN tunnel.
//! * It tells at which step the connection broke, which is what tells one block from another.

use reopen_core::scanner::MIN_VERIFICATION_BYTES;
use reopen_core::strategy::{PortRange, PROBE_PORTS};
use rustls::pki_types::ServerName;
use std::collections::BTreeSet;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio::time::{timeout_at, Instant};

/// Honest and says nothing about the user. A fake Chrome name gets worse answers (Meta sends
/// 400, others a "checking your browser" page), because the rest does not look like Chrome.
const NEUTRAL_UA: &str = "connectivity-check/1.0";
pub const BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

const LANE_PORTS: u16 = 32;
const LANES: u16 = (PROBE_PORTS.last - PROBE_PORTS.first + 1) / LANE_PORTS;

/// Local ports of one check, or of all requests made to try one strategy.
#[derive(Debug, Clone)]
pub struct Lane {
    first: u16,
    used: Arc<AtomicU16>,
}

impl Lane {
    /// The next free group of ports. They come round again after [`LANES`] calls.
    pub fn next() -> Self {
        static NEXT: AtomicU16 = AtomicU16::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed) % LANES;
        Self { first: PROBE_PORTS.first + n * LANE_PORTS, used: Arc::default() }
    }

    pub fn ports(&self) -> PortRange {
        PortRange { first: self.first, last: self.first + LANE_PORTS - 1 }
    }

    /// A port that was not used for the longest time. Connecting to the same server from the port
    /// of a connection that has just ended often hangs: the server still remembers the old one.
    fn port(&self) -> u16 {
        self.first + self.used.fetch_add(1, Ordering::Relaxed) % LANE_PORTS
    }
}

/// Where a connection leaves from.
#[derive(Debug, Clone, Default)]
pub struct Origin {
    /// `None` = an ordinary port: the running bypass treats it like a browser's connection.
    pub lane: Option<Lane>,
    /// IPv4 address of the real adapter while our VPN is on.
    pub local_ip: Option<Ipv4Addr>,
}

/// TLS fingerprints used by the checks (Section 5.3 #3 and #7).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TlsVer {
    /// What modern Chrome/Edge send: a post-quantum X25519MLKEM768 key share. The ClientHello is
    /// ~1.8 KB and does not fit in one packet — DPI treats it differently.
    Chrome,
    /// Classic small ClientHello (X25519 / P-256 only).
    Classic,
    /// TLS 1.2 only: older launchers and updaters.
    V12,
}

#[derive(Debug, Clone, Copy)]
pub struct Patience {
    pub connect: Duration,
    /// For the TLS handshake, and then for the beginning of the answer. Less on a fast line.
    pub answer: Duration,
    /// Longest silence in the middle of the answer.
    pub idle: Duration,
    pub total: Duration,
}

impl Patience {
    pub const NORMAL: Self = Self {
        connect: Duration::from_secs(4),
        answer: Duration::from_secs(6),
        idle: Duration::from_secs(4),
        total: Duration::from_secs(15),
    };
    /// First look at a strategy: most of them fail, and a filter that drops the hello silently
    /// costs the whole wait.
    pub const QUICK: Self = Self {
        connect: Duration::from_secs(3),
        answer: Duration::from_secs(3),
        idle: Duration::from_secs(3),
        total: Duration::from_secs(8),
    };
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    Connect,
    Tls,
    Http,
}

/// Why there is no answer, and how far the request got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Silence: packets are dropped on the way.
    Timeout(Step),
    /// The connection was cut (RST or an early end).
    Cut(Step),
    /// Refused, no route, or a local firewall.
    Unreachable,
    /// Somebody else answered: a block page or a stub server.
    BadCertificate,
    /// The server does not accept any hello of ours, or something spoils them on the way.
    TlsRefused,
    Other(Step),
}

#[derive(Debug, Clone, Default)]
pub struct Answer {
    pub status: Option<u16>,
    /// Body bytes received.
    pub bytes: usize,
    /// The body started and then stopped or was cut: the "16 KB freeze" of some filters.
    pub stalled: bool,
    pub geo_hint: bool,
    /// Speed of the body.
    pub kbps: Option<u32>,
    /// Time by the server's clock (unix seconds).
    pub server_time: Option<i64>,
    pub failure: Option<Failure>,
}

impl Answer {
    fn failed(failure: Failure) -> Self {
        Self { failure: Some(failure), ..Default::default() }
    }

    /// The site was reached: any HTTP status counts, even "403".
    pub fn ok(&self) -> bool {
        self.status.is_some() && !self.stalled
    }

    pub fn is_geo_block(&self) -> bool {
        matches!(self.status, Some(451)) || (matches!(self.status, Some(403)) && self.geo_hint)
    }

    /// The address itself does not answer, whatever the name.
    pub fn is_unreachable(&self) -> bool {
        matches!(self.failure, Some(Failure::Unreachable | Failure::Timeout(Step::Connect)))
    }
}

#[derive(Debug, Clone)]
pub struct Request {
    pub host: String,
    pub port: u16,
    /// Path with the query.
    pub path: String,
    /// Tried in this order until one accepts the connection.
    pub ips: Vec<IpAddr>,
    /// `None` = plain HTTP.
    pub tls: Option<TlsVer>,
    pub origin: Origin,
    /// Enough body bytes to stop at.
    pub want: usize,
    pub patience: Patience,
}

impl Request {
    /// `None` if the address is not a URL with a host name.
    pub fn parse(url: &str, ips: Vec<IpAddr>, tls: TlsVer, origin: Origin) -> Option<Self> {
        let url = url::Url::parse(url).ok()?;
        let secure = url.scheme() == "https";
        Some(Self {
            host: url.host_str()?.to_ascii_lowercase(),
            port: url.port_or_known_default()?,
            path: url[url::Position::BeforePath..url::Position::AfterQuery].to_string(),
            ips,
            tls: secure.then_some(tls),
            origin,
            want: MIN_VERIFICATION_BYTES,
            patience: Patience::NORMAL,
        })
    }
}

/// Sites that hang up on clients they do not know and want to hear a browser's name.
fn picky_hosts() -> &'static Mutex<BTreeSet<String>> {
    static HOSTS: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();
    HOSTS.get_or_init(Default::default)
}

/// Longest wait for the TLS handshake after a TCP handshake that took `round_trip`. It needs two
/// or three of those, and a lost packet is sent again within a second or so; the rest of the
/// patience is for lines that are slow.
fn tls_patience(round_trip: Duration, longest: Duration) -> Duration {
    (round_trip * 10 + Duration::from_secs(2)).clamp(Duration::from_secs(3).min(longest), longest)
}

/// Makes the request. Never fails: the answer says what went wrong.
pub async fn get(req: &Request) -> Answer {
    let answer = ask(req, req.tls).await;
    // A server may speak only one version of TLS, or stumble over what is odd in our hello: it
    // takes another kind then. When it refuses that too, it did not get what we have sent, which
    // is what a strategy does that spoils the hello instead of hiding it.
    match (answer.failure, req.tls) {
        (Some(Failure::TlsRefused), Some(TlsVer::Classic)) => ask(req, Some(TlsVer::Chrome)).await,
        (Some(Failure::TlsRefused), Some(_)) => ask(req, Some(TlsVer::Classic)).await,
        _ => answer,
    }
}

async fn ask(req: &Request, tls: Option<TlsVer>) -> Answer {
    let picky = picky_hosts().lock().map(|h| h.contains(&req.host)).unwrap_or(false);
    let (first, second) = if picky { (BROWSER_UA, NEUTRAL_UA) } else { (NEUTRAL_UA, BROWSER_UA) };
    let answer = attempt(req, tls, first).await;
    // A filter cannot see the client's name inside TLS, so an encrypted connection that ends
    // without an answer may well be the site's own doing.
    if !matches!(answer.failure, Some(Failure::Timeout(Step::Http) | Failure::Cut(Step::Http))) {
        return answer;
    }
    let retry = attempt(req, tls, second).await;
    if retry.ok() {
        if let Ok(mut hosts) = picky_hosts().lock() {
            if picky {
                hosts.remove(&req.host);
            } else {
                hosts.insert(req.host.clone());
            }
        }
    }
    retry
}

async fn attempt(req: &Request, tls: Option<TlsVer>, user_agent: &str) -> Answer {
    let deadline = Instant::now() + req.patience.total;
    let (tcp, round_trip) = match connect_any(req, deadline).await {
        Ok(connected) => connected,
        Err(failure) => return Answer::failed(failure),
    };
    let _ = tcp.set_nodelay(true);
    let Some(ver) = tls else { return exchange(tcp, req, user_agent, deadline).await };
    let (Some(config), Ok(name)) = (tls_config(ver), ServerName::try_from(req.host.clone())) else {
        return Answer::failed(Failure::Other(Step::Tls));
    };
    let by = deadline.min(Instant::now() + tls_patience(round_trip, req.patience.answer));
    let handshake = tokio_rustls::TlsConnector::from(config).connect(name, tcp);
    match timeout_at(by, handshake).await {
        Err(_) => Answer::failed(Failure::Timeout(Step::Tls)),
        Ok(Err(e)) => Answer::failed(tls_failure(&e)),
        Ok(Ok(stream)) => exchange(stream, req, user_agent, deadline).await,
    }
}

/// The connection and how long it took to open it.
async fn connect_any(req: &Request, deadline: Instant) -> Result<(TcpStream, Duration), Failure> {
    let mut failure = Failure::Unreachable;
    for ip in &req.ips {
        let started = Instant::now();
        let by = deadline.min(started + req.patience.connect);
        match connect(&req.origin, SocketAddr::new(*ip, req.port), by).await {
            Ok(tcp) => return Ok((tcp, started.elapsed())),
            Err(f) => failure = f,
        }
    }
    Err(failure)
}

/// Opens a TCP connection from the given origin.
pub async fn connect(origin: &Origin, to: SocketAddr, by: Instant) -> Result<TcpStream, Failure> {
    let local_ip: IpAddr = match (to, origin.local_ip) {
        (SocketAddr::V4(_), Some(ip)) => ip.into(),
        (SocketAddr::V4(_), None) => Ipv4Addr::UNSPECIFIED.into(),
        (SocketAddr::V6(_), _) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let open = |local_port: u16| {
        let socket = if to.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }?;
        if local_port != 0 || !local_ip.is_unspecified() {
            socket.bind(SocketAddr::new(local_ip, local_port))?;
        }
        Ok::<_, std::io::Error>(socket)
    };
    for _ in 0..LANE_PORTS {
        let port = origin.lane.as_ref().map(Lane::port).unwrap_or(0);
        // Taken by another program or still closing: the next one.
        let Ok(socket) = open(port) else { continue };
        match timeout_at(by, socket.connect(to)).await {
            Err(_) => return Err(Failure::Timeout(Step::Connect)),
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => match e.kind() {
                ErrorKind::AddrInUse | ErrorKind::AddrNotAvailable => continue,
                ErrorKind::TimedOut => return Err(Failure::Timeout(Step::Connect)),
                _ => return Err(Failure::Unreachable),
            },
        }
    }
    Err(Failure::Other(Step::Connect))
}

fn tls_failure(e: &std::io::Error) -> Failure {
    if let Some(e) = e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
        return match e {
            rustls::Error::InvalidCertificate(_) => Failure::BadCertificate,
            rustls::Error::AlertReceived(_) | rustls::Error::PeerIncompatible(_) => Failure::TlsRefused,
            _ => Failure::Other(Step::Tls),
        };
    }
    match e.kind() {
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof => Failure::Cut(Step::Tls),
        _ => Failure::Other(Step::Tls),
    }
}

/// How the end of the body is recognised.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyEnd {
    Length(usize),
    Chunked,
    /// The server closes the connection.
    Close,
}

struct Head {
    status: u16,
    body_at: usize,
    end: BodyEnd,
    server_time: Option<i64>,
}

/// `Ok(None)` = not complete yet.
fn parse_head(buf: &[u8]) -> Result<Option<Head>, ()> {
    let mut at = 0;
    loop {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut resp = httparse::Response::new(&mut headers);
        let len = match resp.parse(&buf[at..]).map_err(|_| ())? {
            httparse::Status::Complete(len) => len,
            httparse::Status::Partial => return Ok(None),
        };
        at += len;
        let status = resp.code.ok_or(())?;
        if (100..200).contains(&status) {
            continue; // "early hints" and the like come before the real answer
        }
        let header = |name: &str| {
            resp.headers
                .iter()
                .find(|h| h.name.eq_ignore_ascii_case(name))
                .and_then(|h| std::str::from_utf8(h.value).ok())
                .map(str::trim)
        };
        let end = if matches!(status, 204 | 304) {
            BodyEnd::Length(0)
        } else if header("transfer-encoding").is_some_and(|v| v.to_ascii_lowercase().contains("chunked")) {
            BodyEnd::Chunked
        } else if let Some(len) = header("content-length").and_then(|v| v.parse().ok()) {
            BodyEnd::Length(len)
        } else {
            BodyEnd::Close
        };
        let server_time =
            header("date").and_then(|d| chrono::DateTime::parse_from_rfc2822(d).ok()).map(|d| d.timestamp());
        return Ok(Some(Head { status, body_at: at, end, server_time }));
    }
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

async fn exchange<S>(mut stream: S, req: &Request, user_agent: &str, deadline: Instant) -> Answer
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const SAMPLE: usize = 4096;
    let request = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {user_agent}\r\nAccept: */*\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        req.path, req.host
    );
    let by = deadline.min(Instant::now() + req.patience.answer);
    let sent = async {
        stream.write_all(request.as_bytes()).await?;
        stream.flush().await
    };
    match timeout_at(by, sent).await {
        Err(_) => return Answer::failed(Failure::Timeout(Step::Http)),
        Ok(Err(_)) => return Answer::failed(Failure::Cut(Step::Http)),
        Ok(Ok(())) => {}
    }

    let mut buf: Vec<u8> = Vec::with_capacity(16 * 1024);
    let head = loop {
        match parse_head(&buf) {
            Ok(Some(head)) => break head,
            Ok(None) if buf.len() < 256 * 1024 => {}
            _ => return Answer::failed(Failure::Other(Step::Http)),
        }
        match timeout_at(by, stream.read_buf(&mut buf)).await {
            Err(_) => return Answer::failed(Failure::Timeout(Step::Http)),
            Ok(Ok(0) | Err(_)) => return Answer::failed(Failure::Cut(Step::Http)),
            Ok(Ok(_)) => {}
        }
    };

    let started = Instant::now();
    buf.drain(..head.body_at);
    let first_part = buf.len();
    let mut sample = buf.clone();
    let mut bytes = buf.len();
    let mut tail = buf.split_off(buf.len().saturating_sub(5));
    let complete = |bytes: usize, tail: &[u8]| match head.end {
        BodyEnd::Length(len) => bytes >= len,
        BodyEnd::Chunked => tail.ends_with(b"0\r\n\r\n"),
        BodyEnd::Close => false,
    };
    let mut stalled = false;
    let mut chunk = vec![0u8; 16 * 1024];
    while bytes < req.want && !complete(bytes, &tail) {
        let quiet_since = Instant::now();
        let by = deadline.min(quiet_since + req.patience.idle);
        match timeout_at(by, stream.read(&mut chunk)).await {
            // Slow but alive until the very end is not a freeze.
            Err(_) => {
                stalled = quiet_since.elapsed() >= req.patience.idle / 2;
                break;
            }
            Ok(Ok(n)) if n > 0 => {
                bytes += n;
                if sample.len() < SAMPLE {
                    sample.extend_from_slice(&chunk[..n.min(SAMPLE - sample.len())]);
                }
                tail.extend_from_slice(&chunk[n.saturating_sub(5)..n]);
                tail.drain(..tail.len().saturating_sub(5));
            }
            // Many servers just close the connection; that is an error only in mid-sentence.
            Ok(Ok(_)) => {
                stalled = head.end != BodyEnd::Close;
                break;
            }
            Ok(Err(e)) => {
                stalled = head.end != BodyEnd::Close || e.kind() != ErrorKind::UnexpectedEof;
                break;
            }
        }
    }

    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    let body = String::from_utf8_lossy(&sample).to_ascii_lowercase();
    let received = (bytes - first_part) as u64;
    Answer {
        status: Some(head.status),
        bytes,
        stalled,
        geo_hint: GEO_BLOCK_SNIPPETS.iter().any(|s| body.contains(s)),
        kbps: (received > 0).then(|| u32::try_from(received * 8 / elapsed_ms).unwrap_or(u32::MAX).max(1)),
        server_time: head.server_time,
        failure: None,
    }
}

/// Public certificate authorities and those installed in Windows: an antivirus that inspects
/// HTTPS signs with its own certificate, and browsers accept it too.
fn trusted_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

fn build_tls_config(ver: TlsVer) -> Option<rustls::ClientConfig> {
    use rustls::crypto::aws_lc_rs;
    let mut provider = aws_lc_rs::default_provider();
    if ver != TlsVer::Chrome {
        provider.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    }
    let versions: &[&rustls::SupportedProtocolVersion] = match ver {
        TlsVer::V12 => &[&rustls::version::TLS12],
        // Like a browser: a server that only knows TLS 1.2 is not a blocked one.
        _ => &[&rustls::version::TLS13, &rustls::version::TLS12],
    };
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(versions)
        .ok()?
        .with_root_certificates(trusted_roots())
        .with_no_client_auth();
    // Every check is a first visit: a resumed session has a different hello.
    config.resumption = rustls::client::Resumption::disabled();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    if ver == TlsVer::Chrome {
        // Real Chrome sends ~1.8 KB (GREASE, ECH, padding), i.e. two TCP segments; rustls with
        // ML-KEM sends ~1.5 KB. Pad with extra ALPN ids (servers ignore unknown ones and pick
        // http/1.1) so the hello is split across segments like Chrome's. Not more than 256 bytes
        // of them: that is all some servers have room for (Netflix).
        for i in 0..7 {
            config.alpn_protocols.push(format!("x-reopen-pad-{i:02}-0123456789abcd").into_bytes());
        }
    }
    Some(config)
}

/// Building one means parsing all root certificates, so they are made once.
fn tls_config(ver: TlsVer) -> Option<Arc<rustls::ClientConfig>> {
    static CONFIGS: [OnceLock<Option<Arc<rustls::ClientConfig>>>; 3] =
        [OnceLock::new(), OnceLock::new(), OnceLock::new()];
    CONFIGS[ver as usize].get_or_init(|| build_tls_config(ver).map(Arc::new)).clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    /// Serves one canned answer per connection; returns the address and the peers seen.
    async fn server(parts: Vec<(Vec<u8>, Duration)>) -> (SocketAddr, Arc<Mutex<Vec<(SocketAddr, String)>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<Mutex<Vec<(SocketAddr, String)>>> = Arc::default();
        let log = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut sock, peer)) = listener.accept().await {
                let (parts, log) = (parts.clone(), Arc::clone(&log));
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    log.lock().unwrap().push((peer, String::from_utf8_lossy(&buf[..n]).into_owned()));
                    for (data, pause) in parts {
                        if sock.write_all(&data).await.is_err() {
                            return;
                        }
                        let _ = sock.flush().await;
                        tokio::time::sleep(pause).await;
                    }
                });
            }
        });
        (addr, seen)
    }

    fn request(addr: SocketAddr) -> Request {
        let mut req =
            Request::parse("http://site.example/a?b=1", vec![addr.ip()], TlsVer::Chrome, Origin::default()).unwrap();
        req.port = addr.port();
        req.patience = Patience {
            connect: Duration::from_secs(1),
            answer: Duration::from_millis(400),
            idle: Duration::from_millis(400),
            total: Duration::from_secs(3),
        };
        req
    }

    fn body(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!("HTTP/1.1 {status}\r\n{headers}\r\n").into_bytes();
        out.extend_from_slice(body);
        out
    }

    const NOW: Duration = Duration::ZERO;
    const LONG: Duration = Duration::from_secs(5);

    #[tokio::test]
    async fn healthy_answers_of_every_kind() {
        let big = vec![b'x'; 300 * 1024];
        let big_len = format!("Content-Length: {}\r\n", big.len());
        for (answer, bytes) in [
            (body("200 OK", &big_len, &big), None),
            (body("403 Forbidden", "Content-Length: 2\r\n", b"no"), Some(2)),
            (body("200 OK", "Transfer-Encoding: chunked\r\n", b"5\r\nhello\r\n0\r\n\r\n"), Some(15)),
            (body("204 No Content", "", b""), Some(0)),
            // A server that talks first about what it is going to say.
            ([body("103 Early Hints", "Link: x\r\n", b""), body("200 OK", "Content-Length: 1\r\n", b"y")].concat(), Some(1)),
        ] {
            // The connection stays open: the end must be recognised by the headers.
            let (addr, seen) = server(vec![(answer, LONG)]).await;
            let got = get(&request(addr)).await;
            assert!(got.ok(), "{got:?}");
            match bytes {
                Some(n) => assert_eq!(got.bytes, n),
                None => assert!(got.bytes >= MIN_VERIFICATION_BYTES && got.kbps.is_some()),
            }
            let sent = seen.lock().unwrap()[0].1.clone();
            assert!(sent.starts_with("GET /a?b=1 HTTP/1.1\r\nHost: site.example\r\n"), "{sent}");
        }
        // No length at all: the end of the connection is the end of the page.
        let date = "Date: Wed, 23 Dec 2026 13:28:26 GMT\r\n";
        let (addr, _) = server(vec![(body("200 OK", date, b"short page"), NOW)]).await;
        let got = get(&request(addr)).await;
        assert!(got.ok() && got.bytes == 10, "{got:?}");
        assert_eq!(got.server_time, Some(1_798_032_506));
    }

    #[tokio::test]
    async fn a_freeze_and_a_cut_in_the_middle_are_not_ok() {
        let part = body("200 OK", "Content-Length: 200000\r\n", &vec![b'x'; 16 * 1024]);
        let (addr, _) = server(vec![(part.clone(), LONG)]).await;
        let frozen = get(&request(addr)).await;
        assert!(frozen.stalled && !frozen.ok() && frozen.bytes == 16 * 1024, "{frozen:?}");
        let (addr, _) = server(vec![(part, NOW)]).await;
        let cut = get(&request(addr)).await;
        assert!(cut.stalled && !cut.ok(), "{cut:?}");
    }

    #[tokio::test]
    async fn a_slow_answer_is_not_a_freeze() {
        let mut parts = vec![(body("200 OK", "Content-Length: 200000\r\n", b"x"), Duration::from_millis(50))];
        parts.extend(std::iter::repeat_n((vec![b'x'; 100], Duration::from_millis(50)), 200));
        let (addr, _) = server(parts).await;
        let mut req = request(addr);
        req.patience.total = Duration::from_millis(900);
        let got = get(&req).await;
        assert!(got.ok() && got.bytes > 500, "{got:?}");
    }

    #[tokio::test]
    async fn tells_where_the_connection_broke() {
        // Nobody listens.
        let mut req = request("127.0.0.1:1".parse().unwrap());
        assert!(get(&req).await.is_unreachable());
        // Connected, then silence, or cut at once.
        let (silent, _) = server(vec![(Vec::new(), LONG)]).await;
        let (cut, _) = server(vec![(Vec::new(), NOW)]).await;
        assert_eq!(get(&request(silent)).await.failure, Some(Failure::Timeout(Step::Http)));
        assert_eq!(get(&request(cut)).await.failure, Some(Failure::Cut(Step::Http)));
        for (addr, want) in [(silent, Failure::Timeout(Step::Tls)), (cut, Failure::Cut(Step::Tls))] {
            req = request(addr);
            req.tls = Some(TlsVer::Classic);
            assert_eq!(get(&req).await.failure, Some(want));
        }
        // A server that refuses the hello is asked with another kind before that is believed.
        let alert = vec![0x15, 3, 3, 0, 2, 2, 120];
        let (addr, seen) = server(vec![(alert, LONG)]).await;
        for (tries, ver) in [TlsVer::Chrome, TlsVer::Classic, TlsVer::V12].into_iter().enumerate() {
            req = request(addr);
            req.tls = Some(ver);
            let refused = get(&req).await;
            assert_eq!(refused.failure, Some(Failure::TlsRefused));
            assert!(!refused.ok());
            assert_eq!(seen.lock().unwrap().len(), 2 * (tries + 1));
        }
        // The first address is dead, the second one works.
        let (addr, _) = server(vec![(body("200 OK", "Content-Length: 1\r\n", b"y"), LONG)]).await;
        let mut req = request(addr);
        req.ips.insert(0, "127.0.0.2".parse().unwrap());
        if cfg!(windows) {
            assert!(get(&req).await.ok());
        }
    }

    #[tokio::test]
    async fn geo_block_needs_the_status_and_the_words() {
        let text = b"Sorry, this service is Not Available In Your Country.";
        let len = format!("Content-Length: {}\r\n", text.len());
        let (addr, _) = server(vec![(body("403 Forbidden", &len, text), LONG)]).await;
        assert!(get(&request(addr)).await.is_geo_block());
        let (addr, _) = server(vec![(body("200 OK", &len, text), LONG)]).await;
        let news = get(&request(addr)).await;
        assert!(news.geo_hint && !news.is_geo_block());
    }

    #[tokio::test]
    async fn a_lane_uses_only_its_own_ports() {
        let (addr, seen) = server(vec![(body("200 OK", "Content-Length: 1\r\n", b"y"), LONG)]).await;
        let lane = Lane::next();
        let ports = lane.ports();
        assert!(ports.first >= PROBE_PORTS.first && ports.last <= PROBE_PORTS.last);
        let mut req = request(addr);
        req.origin.lane = Some(lane);
        for _ in 0..5 {
            assert!(get(&req).await.ok());
        }
        let used: Vec<u16> = seen.lock().unwrap().iter().map(|(peer, _)| peer.port()).collect();
        assert!(used.iter().all(|p| (ports.first..=ports.last).contains(p)), "{used:?}");
        // Each request has a port of its own, not the first free one again and again.
        assert!(used.windows(2).all(|p| p[0] < p[1]), "{used:?}");
        assert_ne!(Lane::next().ports(), ports);
    }

    #[test]
    fn slow_lines_get_more_time_for_the_handshake() {
        let wait = |ms| tls_patience(Duration::from_millis(ms), Duration::from_secs(6)).as_millis();
        assert_eq!([wait(5), wait(60), wait(250), wait(800)], [3000, 3000, 4500, 6000]);
        assert_eq!(tls_patience(Duration::from_millis(5), Duration::from_millis(400)).as_millis(), 400);
    }

    #[test]
    fn tls_fingerprints_build() {
        for ver in [TlsVer::Chrome, TlsVer::Classic, TlsVer::V12] {
            assert!(tls_config(ver).is_some(), "{ver:?}");
        }
        let chrome = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(chrome.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);

        let hello = |ver| {
            let name = ServerName::try_from("site.example").unwrap();
            let mut client = rustls::ClientConnection::new(tls_config(ver).unwrap(), name).unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            hello.len()
        };
        assert!((1550..2000).contains(&hello(TlsVer::Chrome)), "two packets, like Chrome's");
        assert!(hello(TlsVer::Classic) < 500 && hello(TlsVer::V12) < 500);
        let alpn = tls_config(TlsVer::Chrome).unwrap().alpn_protocols.iter().map(|p| p.len() + 1).sum::<usize>();
        assert!(alpn <= 256, "{alpn}");
    }
}
