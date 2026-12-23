//! Is a service blocked, how, and which strategy opens it.
//!
//! Every request of a scan leaves from its own local ports, which the running bypass does not
//! touch (see `webprobe`). So services that are open stay open during a scan, and several
//! strategies can be tried at once, each by its own winws2 on its own ports.

use super::network::Internet;
use super::*;
use crate::dnsprobe::{self, DnsAnswer};
use crate::state::ScanResult;
use crate::webprobe::{self, Answer, Failure, Lane, Patience, Request, TlsVer};
use chrono::Utc;
use futures_util::stream::{FuturesUnordered, StreamExt};
use reopen_core::probe::{resolve_doh, DohAnswerKind, DOH_ENDPOINTS};
use reopen_core::scanner::{pick_best_strategy, rank_candidate_strategies, MIN_VERIFICATION_BYTES};
use reopen_core::strategy::compile_scan_worker_args;
use reopen_ipc::{BlockClassification, ScanDepth, ScanScope};

/// Groups of services checked at the same time.
const SCAN_CONCURRENCY: usize = 4;
/// Strategies tried at the same time for one service.
const STRATEGIES_AT_ONCE: usize = 3;
/// Time to spend looking for a working strategy per service.
const FAST_SCAN_BUDGET: Duration = Duration::from_secs(90);
const DEEP_SCAN_BUDGET: Duration = Duration::from_secs(300);
/// The deep scan compares this many working strategies.
const DEEP_CHOICES: usize = 3;
const MAX_IPS: usize = 3;
const HOST_FRESH: Duration = Duration::from_secs(300);
/// New strategies are put to work during a scan, but not more often than this.
const PUBLISH_EVERY: Duration = Duration::from_secs(3);

/// Something that is checked: a catalog service or a user domain.
#[derive(Debug, Clone)]
pub(super) struct ScanTarget {
    pub id: String,
    pub is_custom: bool,
    pub infra_group: String,
    pub endpoints: Vec<String>,
    /// Goes through the VPN: no strategy is looked for.
    pub vpn_route: bool,
    /// The service itself refuses visitors from this country. Its pages may open all the same,
    /// so an open page proves nothing.
    pub refuses_country: bool,
    /// Below this download speed the service counts as throttled (catalog `throttleKbps`).
    pub throttle_kbps: Option<u32>,
}

impl ScanTarget {
    /// Id as in requests: a service id or `domain:<name>`.
    pub fn key(&self) -> String {
        if self.is_custom {
            format!("domain:{}", self.id)
        } else {
            self.id.clone()
        }
    }
}

pub(super) fn host_of(url: &str) -> Option<String> {
    url::Url::parse(url).ok()?.host_str().map(|h| h.to_ascii_lowercase())
}

/// Addresses to connect to, and whether the provider's DNS lies about the name.
#[derive(Debug, Clone)]
pub(super) struct HostInfo {
    ips: Vec<IpAddr>,
    /// `None` = the provider's resolver did not answer.
    dns_lies: Option<bool>,
}

pub(super) type HostCache = BTreeMap<String, (Instant, HostInfo)>;

#[derive(Debug, Clone)]
struct Endpoint {
    url: String,
    ips: Vec<IpAddr>,
}

#[derive(Debug)]
struct Resolved {
    endpoints: Vec<Endpoint>,
    dns_lies: Option<bool>,
}

/// For the debug log.
fn brief(answers: &[Answer]) -> Vec<String> {
    let one = |a: &Answer| match (a.failure, a.status) {
        (Some(f), _) => format!("{f:?}"),
        (None, Some(s)) => format!("{s} {}K{}", a.bytes / 1024, if a.stalled { " stalled" } else { "" }),
        (None, None) => "nothing".into(),
    };
    answers.iter().map(one).collect()
}

fn all_ok(answers: &[Answer]) -> bool {
    !answers.is_empty() && answers.iter().all(Answer::ok)
}

/// Throttled = the biggest download (>= 64 KB, enough to measure) is slower than the
/// catalog threshold for this service (`throttleKbps`, Section 5.3 #5).
fn is_throttled(t: &ScanTarget, answers: &[Answer]) -> bool {
    let Some(limit) = t.throttle_kbps else { return false };
    let speed = answers.iter().filter(|a| a.bytes >= 64 * 1024).filter_map(|a| a.kbps).max();
    speed.is_some_and(|kbps| kbps < limit)
}

/// What a look without the bypass says about a service.
fn classify(t: &ScanTarget, answers: &[Answer], control_kbps: Option<u32>) -> BlockClassification {
    if answers.iter().any(Answer::is_geo_block) {
        return BlockClassification::GeoBlock;
    }
    if all_ok(answers) {
        // Throttled only if a neutral control host is clearly faster (not a cable outage).
        let line_is_fast = match (t.throttle_kbps, control_kbps) {
            (Some(limit), Some(control)) => control >= limit.saturating_mul(2),
            _ => true,
        };
        return if is_throttled(t, answers) && line_is_fast {
            BlockClassification::Throttle
        } else if t.refuses_country {
            BlockClassification::GeoBlock
        } else {
            BlockClassification::Ok
        };
    }
    if answers.iter().any(Answer::is_unreachable) {
        BlockClassification::IpBlock
    } else if answers.iter().any(|a| a.stalled) {
        BlockClassification::Freeze
    } else {
        BlockClassification::DpiSni
    }
}

/// Everything that stays the same during one scan.
struct ScanContext {
    depth: ScanDepth,
    control_kbps: Option<u32>,
    /// Strategies in the order of promise, from this and similar networks.
    hints: Vec<String>,
    /// Service -> strategy that must not be chosen again.
    avoid: BTreeMap<String, String>,
    previous: BTreeMap<String, ScanResult>,
    /// Leaves past our VPN.
    origin: Origin,
}

impl ScanContext {
    fn on_lane(&self, lane: Lane) -> Origin {
        Origin { lane: Some(lane), ..self.origin.clone() }
    }
}

enum Attempt {
    /// Average time of one round, for comparing strategies.
    Passed(u32),
    Failed,
    /// The engine did not start: says nothing about the strategy.
    NotTried(String),
}

#[derive(Default)]
struct Search {
    /// (position in the queue, strategy, invasiveness, time)
    passing: Vec<(usize, String, u8, u32)>,
    /// Not everything was tried, so "nothing works" would be too strong.
    incomplete: bool,
}

/// What a program on this PC sees now.
#[derive(Debug, Clone, Copy)]
pub(super) struct Look {
    pub opens: bool,
    pub dns_lies: Option<bool>,
}

/// Who asked for a scan.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Visibility {
    /// The user: progress is shown.
    Shown,
    /// A background check: only the results are.
    Quiet,
}

/// What a scan found, and whether it got to the end.
#[derive(Default)]
pub(super) struct ScanOutcome {
    pub results: Vec<(ScanTarget, ScanResult)>,
    pub complete: bool,
}

struct Progress {
    total: usize,
    done: usize,
    started: Instant,
    states: BTreeMap<String, ServiceState>,
}

impl Progress {
    fn event(&self, current: Option<String>) -> ServiceEvent {
        let left = self.total.saturating_sub(self.done);
        // The first estimate is a guess, then the pace so far.
        let per_service = match self.done {
            0 => 6.0,
            n => self.started.elapsed().as_secs_f64() / n as f64,
        };
        let opened = |s: &&ServiceState| matches!(s, ServiceState::Ok | ServiceState::Direct);
        ServiceEvent::ScanProgress {
            percent: match left {
                0 => 100,
                _ => (self.done * 100 / self.total.max(1)).min(99) as u8,
            },
            done: self.done,
            total: self.total,
            eta_seconds: (left as f64 * per_service).ceil() as u32,
            current_service_id: current,
            found_working_count: self.states.values().filter(opened).count(),
            service_states: self.states.clone(),
        }
    }
}

impl Engine {
    pub(super) fn target_for_service(&self, id: &str, route: ServiceRoute, country: &str) -> Option<ScanTarget> {
        let svc = self.service(id)?;
        let vpn_route = route == ServiceRoute::Vpn;
        Some(ScanTarget {
            id: svc.id.clone(),
            is_custom: false,
            // "standalone" is a marker, not a shared infrastructure (Section 6.3).
            infra_group: if svc.infra_group == "standalone" || svc.infra_group.is_empty() {
                format!("standalone:{}", svc.id)
            } else {
                svc.infra_group.clone()
            },
            endpoints: svc.test_endpoints.clone(),
            vpn_route,
            refuses_country: vpn_route && svc.regions.get(country).is_some_and(|r| r.block == "geo_block"),
            throttle_kbps: svc.throttle_kbps,
        })
    }

    pub(super) fn target_for_domain(&self, domain: &str, route: ServiceRoute) -> ScanTarget {
        ScanTarget {
            id: domain.to_string(),
            is_custom: true,
            infra_group: format!("custom:{domain}"),
            endpoints: vec![format!("https://{domain}/")],
            vpn_route: route == ServiceRoute::Vpn,
            refuses_country: false,
            throttle_kbps: None,
        }
    }

    /// Target for an id as in requests: a service id or `domain:<name>`.
    pub(super) fn target_for_key(&self, st: &SystemStatus, country: &str, key: &str) -> Option<ScanTarget> {
        match key.strip_prefix("domain:") {
            Some(domain) => {
                let entry = st.custom_domains.iter().find(|d| d.domain == domain)?;
                Some(self.target_for_domain(&entry.domain, entry.route))
            }
            None => self.target_for_service(key, st.services.get(key)?.route, country),
        }
    }

    fn targets_for(&self, st: &SystemStatus, country: &str, scope: ScanScope, key: Option<&str>) -> Vec<ScanTarget> {
        let mut out: Vec<ScanTarget> = match scope {
            ScanScope::Single => key.and_then(|k| self.target_for_key(st, country, k)).into_iter().collect(),
            ScanScope::Fast | ScanScope::Full => {
                let services = st.services.values().filter(|rs| {
                    self.service(&rs.id).is_some_and(|svc| svc.regions.contains_key(country))
                        && rs.enabled
                        && rs.route != ServiceRoute::Direct
                        && (scope == ScanScope::Full || rs.pinned)
                });
                let domains = st.custom_domains.iter().filter(|d| d.enabled && d.route != ServiceRoute::Direct);
                services
                    .filter_map(|rs| self.target_for_service(&rs.id, rs.route, country))
                    .chain(domains.map(|d| self.target_for_domain(&d.domain, d.route)))
                    .collect()
            }
        };
        // Pinned first (by pinRank), so the home screen fills in quickly.
        out.sort_by_key(|t| {
            let rank = self.service(&t.id).and_then(|s| s.pin_rank_for(country)).unwrap_or(1000);
            (rank, t.infra_group.clone(), t.id.clone())
        });
        out
    }

    // ------------------------------------------------------------------ addresses

    async fn host_info(&self, client: &reqwest::Client, host: &str) -> HostInfo {
        let fresh = |h: &HostCache| h.get(host).filter(|(at, _)| at.elapsed() < HOST_FRESH).map(|(_, i)| i.clone());
        if let Some(info) = self.hosts.lock().ok().and_then(|h| fresh(&h)) {
            return info;
        }
        let info = self.look_up_host(client, host).await;
        if !info.ips.is_empty() {
            if let Ok(mut hosts) = self.hosts.lock() {
                hosts.insert(host.to_string(), (Instant::now(), info.clone()));
            }
        }
        info
    }

    async fn look_up_host(&self, client: &reqwest::Client, host: &str) -> HostInfo {
        let resolver = self.isp_resolvers().first().copied();
        let ask_provider = async {
            match resolver {
                Some(server) => dnsprobe::query_a(server, host, Duration::from_secs(2)).await,
                None => None,
            }
        };
        let (real, provider) = tokio::join!(resolve_doh(client, host, &DOH_ENDPOINTS), ask_provider);
        let real = match real {
            Some(DohAnswerKind::Addresses(ips)) => ips,
            Some(DohAnswerKind::Nothing) => return HostInfo { ips: Vec::new(), dns_lies: Some(false) },
            // DNS over HTTPS is filtered: public resolvers the old way are the next best thing.
            None => ask_public_resolvers(host).await,
        };
        let theirs: Vec<IpAddr> = match &provider {
            Some(DnsAnswer::Addresses(a)) => a.iter().copied().map(IpAddr::V4).collect(),
            _ => Vec::new(),
        };
        let dns_lies = match &provider {
            None | Some(DnsAnswer::Refused(_)) => None,
            Some(DnsAnswer::NxDomain | DnsAnswer::Empty) => Some(!real.is_empty()),
            Some(DnsAnswer::Addresses(a)) if a.iter().all(dnsprobe::is_bogon) => Some(true),
            Some(DnsAnswer::Addresses(_)) if real.is_empty() || theirs.iter().any(|ip| real.contains(ip)) => {
                Some(false)
            }
            // Different public addresses are normal for a CDN: see who is there.
            Some(DnsAnswer::Addresses(_)) => Some(!self.serves_host(host, theirs[0], real[0]).await),
        };
        // Browsers use the provider's answer when it is true (a CDN node next door may not even
        // be filtered), and the real addresses when Safe DNS has to be on.
        let mut ips = match dns_lies {
            Some(false) => [theirs, real].concat(),
            _ => real,
        };
        if ips.is_empty() {
            let lookup = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::lookup_host((host, 443)));
            if let Ok(Ok(found)) = lookup.await {
                let public = |ip: &IpAddr| !matches!(ip, IpAddr::V4(v4) if dnsprobe::is_bogon(v4));
                ips = found.map(|a| a.ip()).filter(public).collect();
            }
        }
        if ips.iter().any(|ip| ip.is_ipv4()) {
            ips.retain(|ip| ip.is_ipv4());
        }
        let mut seen = BTreeSet::new();
        ips.retain(|ip| seen.insert(*ip));
        ips.truncate(MAX_IPS);
        HostInfo { ips, dns_lies }
    }

    /// Is `ip` (from the provider's DNS) a server of `host`, like `real`? A stub that shows a
    /// block page has the wrong certificate or does not answer at all.
    async fn serves_host(&self, host: &str, ip: IpAddr, real: IpAddr) -> bool {
        let mut origin = self.outside_origin();
        origin.lane = Some(Lane::next());
        let url = format!("https://{host}/");
        let Some(mut req) = Request::parse(&url, vec![ip], TlsVer::Classic, origin) else { return true };
        req.want = 1;
        let answer = webprobe::get(&req).await;
        match answer.failure {
            None => true,
            Some(Failure::BadCertificate) => false,
            _ if answer.is_unreachable() => {
                req.ips = vec![real];
                webprobe::get(&req).await.is_unreachable()
            }
            // The filter cut the name out on the way to a server that is there.
            _ => true,
        }
    }

    async fn resolve_target(&self, t: &ScanTarget) -> Resolved {
        let client = self.http_client();
        let hosts: BTreeSet<String> = t.endpoints.iter().filter_map(|u| host_of(u)).collect();
        let mut asked: FuturesUnordered<_> = hosts
            .into_iter()
            .map(|host| {
                let client = &client;
                async move {
                    let info = self.host_info(client, &host).await;
                    (host, info)
                }
            })
            .collect();
        let mut infos = BTreeMap::new();
        while let Some((host, info)) = asked.next().await {
            infos.insert(host, info);
        }
        // A host that does not exist any more says nothing about the others.
        let endpoints = t
            .endpoints
            .iter()
            .filter_map(|url| {
                let ips = infos.get(&host_of(url)?)?.ips.clone();
                (!ips.is_empty()).then(|| Endpoint { url: url.clone(), ips })
            })
            .collect();
        // Poisoning of any host breaks the service in a browser.
        let known: Vec<bool> = infos.values().filter_map(|i| i.dns_lies).collect();
        let dns_lies = (!known.is_empty()).then(|| known.contains(&true));
        Resolved { endpoints, dns_lies }
    }

    // ------------------------------------------------------------------ requests

    /// One request per endpoint. Different addresses in turn: a strategy must not depend on one.
    fn requests(&self, r: &Resolved, tls: TlsVer, origin: &Origin, turn: usize) -> Vec<Request> {
        r.endpoints
            .iter()
            .filter_map(|e| {
                let mut ips = e.ips.clone();
                ips.rotate_left(turn % e.ips.len());
                Request::parse(&e.url, ips, tls, origin.clone())
            })
            .collect()
    }

    /// Asks every endpoint at once, but gives up at the first bad answer.
    async fn ask_until_failure(&self, r: &Resolved, tls: TlsVer, origin: &Origin, turn: usize) -> Option<Vec<Answer>> {
        let requests = self.requests(r, tls, origin, turn);
        let mut asked: FuturesUnordered<_> = requests.iter().map(webprobe::get).collect();
        let mut answers = Vec::new();
        while let Some(a) = asked.next().await {
            if !a.ok() {
                tracing::debug!("{tls:?}: {:?}", brief(&[a]));
                return None;
            }
            answers.push(a);
        }
        Some(answers)
    }

    /// Does the service open for a program on this PC, with whatever is running now? Asks with
    /// both kinds of hello for the same reason as [`Self::look_without_bypass`]; the second time
    /// the first bytes of the answer are enough.
    pub(super) async fn look(&self, t: &ScanTarget, want: usize) -> Look {
        let r = self.resolve_target(t).await;
        let mut requests = self.requests(&r, TlsVer::Chrome, &Origin::default(), 0);
        requests.iter_mut().for_each(|req| req.want = want);
        let mut small = self.requests(&r, TlsVer::Classic, &Origin::default(), 0);
        small.iter_mut().for_each(|req| req.want = 1);
        requests.append(&mut small);
        let mut asked: FuturesUnordered<_> = requests.iter().map(webprobe::get).collect();
        let mut opens = !requests.is_empty();
        while opens {
            let Some(a) = asked.next().await else { break };
            opens = a.ok();
        }
        Look { opens, dns_lies: r.dns_lies }
    }

    // ------------------------------------------------------------------ one service

    async fn scan_one(&self, ctx: &ScanContext, t: &ScanTarget, winner: Option<String>) -> ScanResult {
        let old = ctx.previous.get(&t.key());
        let old_strategy = old.and_then(|o| o.strategy_id.clone());
        let r = self.resolve_target(t).await;
        // The provider's resolver kept silent: the last known answer still counts.
        let dns_blocked = r.dns_lies.unwrap_or_else(|| old.is_some_and(|o| o.dns_blocked));
        let result = |state, strategy_id, classification| ScanResult {
            state,
            strategy_id,
            classification: Some(classification),
            dns_blocked,
            checked_at: Utc::now(),
        };
        if r.endpoints.is_empty() {
            return result(ServiceState::Failed, old_strategy, BlockClassification::Unknown);
        }

        let block = self.look_without_bypass(ctx, t, &r).await;
        match block {
            BlockClassification::Ok if dns_blocked => {
                return result(ServiceState::Ok, None, BlockClassification::Dns);
            }
            BlockClassification::Ok => return result(ServiceState::Direct, None, block),
            BlockClassification::GeoBlock => return result(ServiceState::GeoBlock, None, block),
            BlockClassification::IpBlock => return result(ServiceState::NeedVpn, None, block),
            _ if t.vpn_route => return result(ServiceState::NeedVpn, None, block),
            _ => {}
        }

        let avoid = ctx.avoid.get(&t.key());
        let hints: Vec<String> =
            winner.into_iter().chain(old_strategy.clone()).chain(ctx.hints.iter().cloned()).collect();
        let mut found = self.find_strategy(ctx, t, &r, &hints, avoid).await;
        found.passing.sort_by_key(|p| p.0);
        let passing: Vec<(String, u8, u32)> =
            found.passing.into_iter().map(|(_, id, invasiveness, ms)| (id, invasiveness, ms)).collect();
        match pick_best_strategy(&passing, ctx.depth) {
            Some(id) => result(ServiceState::Ok, Some(id), block),
            // Ran out of time / workers broke: not proof that only VPN helps — keep the
            // previous strategy and say "doesn't open" instead of demoting to NeedVpn.
            None if found.incomplete || avoid.is_some() => result(ServiceState::Failed, old_strategy, block),
            None => result(ServiceState::NeedVpn, None, block),
        }
    }

    /// Looks with both kinds of hello. A filter that does not put packets together misses the
    /// name in about every second big hello (its parts come in random order), so the big one
    /// alone would call a service open that opens every other time.
    /// One good look is enough; a block is believed when it is seen twice, because a lost packet
    /// looks the same.
    async fn look_without_bypass(&self, ctx: &ScanContext, t: &ScanTarget, r: &Resolved) -> BlockClassification {
        let open = |c: &BlockClassification| matches!(c, BlockClassification::Ok | BlockClassification::GeoBlock);
        let mut looks: Vec<BlockClassification> = Vec::new();
        for turn in 0..3 {
            let origin = ctx.on_lane(Lane::next());
            let mut requests = self.requests(r, TlsVer::Chrome, &origin, turn);
            requests.extend(self.requests(r, TlsVer::Classic, &origin, turn));
            if turn > 0 {
                requests.iter_mut().for_each(|req| req.patience = Patience::QUICK);
            }
            let answers = futures_util::future::join_all(requests.iter().map(webprobe::get)).await;
            let seen = classify(t, &answers, ctx.control_kbps);
            tracing::debug!("{} without bypass: {seen:?} {:?}", t.key(), brief(&answers));
            if looks.contains(&seen) || (turn == 0 && open(&seen)) {
                return seen;
            }
            looks.push(seen);
        }
        // Different every time: something interferes, or nothing would fail.
        looks.into_iter().rev().find(|c| !open(c)).unwrap_or(BlockClassification::Unknown)
    }

    /// Tries strategies in the order of promise, a few at a time.
    async fn find_strategy(
        &self,
        ctx: &ScanContext,
        t: &ScanTarget,
        r: &Resolved,
        hints: &[String],
        avoid: Option<&String>,
    ) -> Search {
        let (budget, choices) = match ctx.depth {
            ScanDepth::Fast => (FAST_SCAN_BUDGET, 1),
            ScanDepth::Deep => (DEEP_SCAN_BUDGET, DEEP_CHOICES),
        };
        let deadline = Instant::now() + budget;
        let mut queue = rank_candidate_strategies(&self.strategies.strategies, "tls", None, hints, false)
            .into_iter()
            .filter(|s| Some(&s.id) != avoid)
            .enumerate();
        let mut search = Search::default();
        let mut running = FuturesUnordered::new();
        let mut in_work: BTreeSet<usize> = BTreeSet::new();
        let mut not_started = 0u32;
        loop {
            let enough = search.passing.len() >= choices;
            if enough {
                // Wait only for strategies that would be preferred to those found.
                let best = search.passing.iter().map(|p| p.0).min();
                if in_work.first().is_none_or(|first| Some(*first) > best) {
                    break;
                }
            }
            while !enough && running.len() < STRATEGIES_AT_ONCE {
                if Instant::now() > deadline {
                    search.incomplete |= queue.next().is_some();
                    break;
                }
                let Some((turn, strategy)) = queue.next() else { break };
                in_work.insert(turn);
                running.push(async move { (turn, strategy, self.try_strategy(ctx, t, r, strategy, turn).await) });
            }
            let Some((turn, strategy, attempt)) = running.next().await else { break };
            in_work.remove(&turn);
            match attempt {
                Attempt::Passed(ms) => {
                    not_started = 0;
                    search.passing.push((turn, strategy.id.clone(), strategy.invasiveness, ms));
                }
                Attempt::Failed => not_started = 0,
                Attempt::NotTried(code) => {
                    tracing::warn!("strategy {} not tried: {code}", strategy.id);
                    search.incomplete = true;
                    not_started += 1;
                    if code == "driver_failed" || code == "integrity_failed" || not_started >= 3 {
                        break;
                    }
                }
            }
        }
        search
    }

    /// One strategy on its own lane. It passes if every endpoint works with a Chrome-like hello,
    /// a classic one and TLS 1.2, twice in a row (Sections 5.3 #7 and 5.4); a throttled service
    /// must also reach its catalog speed threshold.
    async fn try_strategy(
        &self,
        ctx: &ScanContext,
        t: &ScanTarget,
        r: &Resolved,
        strategy: &StrategySpec,
        turn: usize,
    ) -> Attempt {
        const ROUNDS: [(TlsVer, usize); 5] =
            [(TlsVer::Chrome, 0), (TlsVer::Classic, 0), (TlsVer::V12, 0), (TlsVer::Chrome, 1), (TlsVer::V12, 1)];
        if strategy.init_preset.as_deref() == Some("randomize_default_tls") && !self.ensure_tls_rnd_preset() {
            return Attempt::NotTried("preset_failed".into());
        }
        let lane = Lane::next();
        let hostlists = self.paths.hostlists_dir();
        let args = match compile_scan_worker_args(
            &self.paths.install_dir,
            &hostlists,
            strategy,
            lane.ports(),
            self.tun_ifidx(),
        ) {
            Ok(args) => args,
            Err(e) => return Attempt::NotTried(e.to_string()),
        };
        // Killed when dropped, also when the scan is stopped at any point below.
        let worker = match self.start_winws2(&args, Duration::from_millis(1500)).await {
            Ok(process) => process,
            Err(code) => return Attempt::NotTried(code),
        };
        let outcome = self.judge_strategy(t, r, &ctx.on_lane(lane), turn, &ROUNDS).await;
        worker.kill().await;
        outcome
    }

    async fn judge_strategy(
        &self,
        t: &ScanTarget,
        r: &Resolved,
        origin: &Origin,
        turn: usize,
        rounds: &[(TlsVer, usize)],
    ) -> Attempt {
        // Cheap gate first: one request with little patience. Most strategies end here.
        let first = self.requests(r, TlsVer::Chrome, origin, turn).into_iter().next();
        let Some(mut first) = first else { return Attempt::Failed };
        first.patience = Patience::QUICK;
        first.want = 16 * 1024;
        let answer = webprobe::get(&first).await;
        if !answer.ok() {
            tracing::debug!("{} try {turn}: {:?}", t.key(), brief(&[answer]));
            return Attempt::Failed;
        }
        let started = Instant::now();
        for (tls, round) in rounds {
            let answers = self.ask_until_failure(r, *tls, origin, turn + round).await;
            let good = |a: &Vec<Answer>| *tls != TlsVer::Chrome || !is_throttled(t, a);
            if !answers.as_ref().is_some_and(good) {
                tracing::debug!("{} try {turn}: failed with {tls:?}, round {round}", t.key());
                return Attempt::Failed;
            }
        }
        tracing::debug!("{} try {turn}: passed", t.key());
        Attempt::Passed(started.elapsed().as_millis() as u32 / rounds.len().max(1) as u32)
    }

    // ------------------------------------------------------------------ whole scan

    /// Scan asked for by the user. The caller has set `scanning`; it is off when this returns.
    pub async fn run_scan(
        self: &Arc<Self>,
        store: &Arc<ServiceStateStore>,
        scope: ScanScope,
        depth: ScanDepth,
        service_id: Option<String>,
    ) {
        let started = Instant::now();
        // A check in the background gives way.
        self.check_stop.press();
        let _one_at_a_time = self.scan_lock.lock().await;
        // The user wants to know how it is now.
        if let Ok(mut hosts) = self.hosts.lock() {
            hosts.clear();
        }
        self.update_network(store, false).await;
        let country = store.persisted.read().await.country();
        let st = store.status.read().await.clone();
        let targets = self.targets_for(&st, &country, scope, service_id.as_deref());
        let total = targets.len();
        let outcome = self.scan_targets(store, targets, depth, Visibility::Shown).await;
        store
            .rebuild_view(|s| {
                s.scanning = false;
                s.network.is_new_network &= !outcome.complete;
            })
            .await;
        store.broadcast_status().await;
        let opened = |r: &&(ScanTarget, ScanResult)| matches!(r.1.state, ServiceState::Ok | ServiceState::Direct);
        let working_count = outcome.results.iter().filter(opened).count();
        let note = if outcome.complete { "" } else { " (not finished)" };
        store.log_redacted("info", &format!("Scan finished: {working_count}/{total} working{note}")).await;
        if outcome.complete {
            let needs_vpn =
                |r: &&(ScanTarget, ScanResult)| matches!(r.1.state, ServiceState::NeedVpn | ServiceState::GeoBlock);
            let _ = store.events.send(ServiceEvent::ScanCompleted {
                working_count,
                total_count: total,
                vpn_only_ids: outcome.results.iter().filter(needs_vpn).map(|(t, _)| t.id.clone()).collect(),
                duration_seconds: started.elapsed().as_secs().max(1) as u32,
            });
        }
    }

    /// Checks the targets, finds strategies and puts them to work as they are found. The caller
    /// holds `scan_lock`. Results found before a stop are kept.
    pub(super) async fn scan_targets(
        self: &Arc<Self>,
        store: &Arc<ServiceStateStore>,
        targets: Vec<ScanTarget>,
        depth: ScanDepth,
        visibility: Visibility,
    ) -> ScanOutcome {
        if targets.is_empty() {
            return ScanOutcome { complete: true, ..Default::default() };
        }
        let stop = match visibility {
            Visibility::Shown => &store.scan_cancel,
            Visibility::Quiet => &self.check_stop,
        };
        // From here on the running bypass must leave our ports alone.
        self.reconcile(store).await;
        let look = async { tokio::join!(self.internet(), self.control_speed()) };
        let (internet, control_kbps) = tokio::select! {
            found = look => found,
            _ = stop.pressed() => return ScanOutcome::default(),
        };
        self.report_internet(store, internet, visibility).await;
        if internet != Internet::Works {
            return ScanOutcome::default();
        }
        let mut ctx = self.scan_context(store, depth, control_kbps).await;
        let mut outcome = self.scan_round(store, &ctx, targets, visibility, stop).await;
        if !outcome.complete || !store.persisted.read().await.bypass_on {
            return outcome;
        }

        // Together the strategies may behave differently than one by one: look once more the way
        // a browser would, and give those that fail another strategy.
        let failed = tokio::select! {
            failed = self.fail_in_production(&outcome.results) => failed,
            _ = stop.pressed() => return outcome,
        };
        if !failed.is_empty() {
            let note = format!("{} service(s) failed with the combined config", failed.len());
            store.log_redacted("warn", &note).await;
            ctx.avoid = failed.iter().filter_map(|(t, r)| Some((t.key(), r.strategy_id.clone()?))).collect();
            let again = failed.into_iter().map(|(t, _)| t).collect();
            let second = self.scan_round(store, &ctx, again, Visibility::Quiet, stop).await;
            for (t, r) in second.results {
                outcome.results.retain(|(old, _)| old.key() != t.key());
                outcome.results.push((t, r));
            }
        }
        outcome
    }

    pub(super) async fn report_internet(&self, store: &Arc<ServiceStateStore>, internet: Internet, visibility: Visibility) {
        let (offline, whitelist) = (internet == Internet::Offline, internet == Internet::WhitelistOnly);
        let changed = {
            let mut s = store.status.write().await;
            let changed = (s.offline, s.whitelist_mode) != (offline, whitelist);
            (s.offline, s.whitelist_mode) = (offline, whitelist);
            changed
        };
        if changed {
            store.broadcast_status().await;
        }
        let code = match internet {
            Internet::Works => return,
            Internet::WhitelistOnly => "scan_whitelist",
            Internet::Offline => "scan_offline",
        };
        if visibility == Visibility::Shown {
            store.log_redacted("warn", &format!("Scan stopped: {code}")).await;
            let _ = store.events.send(ServiceEvent::Notification { code: code.into(), service_id: None });
        }
    }

    async fn scan_context(&self, store: &Arc<ServiceStateStore>, depth: ScanDepth, control_kbps: Option<u32>) -> ScanContext {
        let p = store.persisted.read().await;
        let favourites = self.country_favourites(&p.country()).iter().map(|s| s.to_string());
        let mut previous = BTreeMap::new();
        if let Some(rec) = p.profile() {
            previous.extend(rec.results.iter().map(|(id, r)| (id.clone(), r.clone())));
            previous.extend(rec.custom_results.iter().map(|(d, r)| (format!("domain:{d}"), r.clone())));
        }
        ScanContext {
            depth,
            control_kbps,
            hints: p.known_strategies().into_iter().chain(favourites).collect(),
            avoid: BTreeMap::new(),
            previous,
            origin: self.outside_origin(),
        }
    }

    async fn scan_round(
        self: &Arc<Self>,
        store: &Arc<ServiceStateStore>,
        ctx: &ScanContext,
        targets: Vec<ScanTarget>,
        visibility: Visibility,
        stop: &StopButton,
    ) -> ScanOutcome {
        // Results belong to the network the scan started on, even if it changes meanwhile.
        let profile_id = store.persisted.read().await.current_profile.clone();
        let progress = std::sync::Mutex::new(Progress {
            total: targets.len(),
            done: 0,
            started: Instant::now(),
            states: targets.iter().map(|t| (t.id.clone(), ServiceState::Waiting)).collect(),
        });
        // Changes the progress and tells the user about it.
        let report = |current: Option<String>, change: &dyn Fn(&mut Progress)| {
            let Ok(mut p) = progress.lock() else { return };
            change(&mut p);
            if visibility == Visibility::Shown {
                let _ = store.events.send(p.event(current));
            }
        };
        report(None, &|_| {});

        // Members of an infrastructure group are checked one after another, so that what opened
        // the first one is tried first for the next (Section 6.3); groups run in parallel.
        let mut groups: Vec<Vec<ScanTarget>> = Vec::new();
        for t in targets {
            match groups.iter_mut().find(|g| g[0].infra_group == t.infra_group) {
                Some(g) => g.push(t),
                None => groups.push(vec![t]),
            }
        }
        let results = std::sync::Mutex::new(Vec::new());
        let news = Notify::new();
        let connection_lost = StopButton::default();
        let scan_group = |group: Vec<ScanTarget>| {
            let (report, results, news, profile_id) = (&report, &results, &news, &profile_id);
            let connection_lost = &connection_lost;
            async move {
                let mut winner = None;
                for t in group {
                    report(Some(t.id.clone()), &|p| {
                        p.states.insert(t.id.clone(), ServiceState::Scanning);
                    });
                    let res = self.scan_one(ctx, &t, winner.clone()).await;
                    let closed = matches!(res.state, ServiceState::NeedVpn | ServiceState::Failed);
                    // Without internet everything looks blocked: such a verdict is worth nothing.
                    if closed && self.internet().await != Internet::Works {
                        connection_lost.press();
                        return;
                    }
                    if res.state == ServiceState::Ok && res.strategy_id.is_some() {
                        winner.clone_from(&res.strategy_id);
                    }
                    record(store, profile_id, &t, &res).await;
                    report(None, &|p| {
                        p.done += 1;
                        p.states.insert(t.id.clone(), res.state);
                    });
                    if let Ok(mut all) = results.lock() {
                        all.push((t, res));
                    }
                    news.notify_one();
                }
            }
        };
        let work = async {
            let mut queue = groups.into_iter();
            let mut running = FuturesUnordered::new();
            loop {
                while running.len() < SCAN_CONCURRENCY {
                    let Some(group) = queue.next() else { break };
                    running.push(scan_group(group));
                }
                if running.next().await.is_none() {
                    break;
                }
            }
        };
        // What was found works for the user at once, not only after the last service.
        let publish = async {
            loop {
                news.notified().await;
                self.publish(store).await;
                tokio::time::sleep(PUBLISH_EVERY).await;
            }
        };
        let complete = tokio::select! {
            _ = work => true,
            _ = connection_lost.pressed() => false,
            _ = stop.pressed() => false,
            () = publish => false,
        };
        self.publish(store).await;
        if connection_lost.is_pressed() {
            let internet = self.internet().await;
            // It may be back already, but this scan has a hole in it.
            let internet = if internet == Internet::Works { Internet::Offline } else { internet };
            self.report_internet(store, internet, visibility).await;
        }
        ScanOutcome { results: results.into_inner().unwrap_or_default(), complete }
    }

    /// Saves and shows what was found so far and puts it to work.
    async fn publish(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        store.broadcast_status().await;
        store.persist().await;
        // A task of its own: a scan that is stopped now must not leave it half done.
        let (e, s) = (Arc::clone(self), Arc::clone(store));
        let _ = tokio::spawn(async move { e.reconcile(&s).await }).await;
    }

    /// Of the services that a strategy opened, those that do not open with everything running.
    async fn fail_in_production(&self, results: &[(ScanTarget, ScanResult)]) -> Vec<(ScanTarget, ScanResult)> {
        if !self.rt.lock().await.winws2.is_running() {
            return Vec::new(); // off, or it has its own error to show
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        let opened: Vec<_> = results
            .iter()
            .filter(|(_, r)| r.state == ServiceState::Ok && r.strategy_id.is_some())
            .cloned()
            .collect();
        let checks = opened.into_iter().map(|(t, r)| async move {
            let ok = self.look(&t, MIN_VERIFICATION_BYTES).await.opens
                || self.look(&t, MIN_VERIFICATION_BYTES).await.opens;
            (!ok).then_some((t, r))
        });
        let checked: Vec<_> = futures_util::stream::iter(checks).buffer_unordered(4).collect().await;
        checked.into_iter().flatten().collect()
    }
}

/// Addresses from public resolvers over plain DNS.
async fn ask_public_resolvers(host: &str) -> Vec<IpAddr> {
    let ask = |server: &'static str| async move {
        match dnsprobe::query_a(server.parse().ok()?, host, Duration::from_secs(2)).await {
            Some(DnsAnswer::Addresses(a)) if !a.iter().all(dnsprobe::is_bogon) => Some(a),
            _ => None,
        }
    };
    let [first, second] = reopen_core::dns::SAFE_DNS_IPV4;
    let (a, b) = tokio::join!(ask(first), ask(second));
    a.or(b).unwrap_or_default().into_iter().map(IpAddr::V4).collect()
}

/// Saves one result in the profile of the network it was found on.
async fn record(store: &Arc<ServiceStateStore>, profile_id: &str, t: &ScanTarget, res: &ScanResult) {
    {
        let mut p = store.persisted.write().await;
        let rec = p.profiles.entry(profile_id.to_string()).or_default();
        let results = if t.is_custom { &mut rec.custom_results } else { &mut rec.results };
        results.insert(t.id.clone(), res.clone());
        rec.last_scan_at = Some(Utc::now());
        p.first_run = false;
    }
    store.rebuild_view(|_| {}).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::webprobe::Step;
    use BlockClassification as C;

    fn target() -> ScanTarget {
        ScanTarget {
            id: "x".into(),
            is_custom: false,
            infra_group: "x".into(),
            endpoints: vec!["https://x.example/".into()],
            vpn_route: false,
            refuses_country: false,
            throttle_kbps: None,
        }
    }

    fn good(bytes: usize, kbps: u32) -> Answer {
        Answer { status: Some(200), bytes, kbps: Some(kbps), ..Default::default() }
    }

    fn broken(failure: Failure) -> Answer {
        Answer { failure: Some(failure), ..Default::default() }
    }

    #[test]
    fn tells_blocks_apart() {
        let t = target();
        let ok = good(200_000, 20_000);
        assert_eq!(classify(&t, &[ok.clone(), ok.clone()], None), C::Ok);
        for cut in [
            Failure::Cut(Step::Tls),
            Failure::Timeout(Step::Tls),
            Failure::BadCertificate,
            Failure::TlsRefused,
        ] {
            assert_eq!(classify(&t, &[ok.clone(), broken(cut)], None), C::DpiSni);
        }
        for gone in [Failure::Timeout(Step::Connect), Failure::Unreachable] {
            assert_eq!(classify(&t, &[ok.clone(), broken(gone)], None), C::IpBlock);
        }
        let frozen = Answer { stalled: true, ..good(16 * 1024, 100) };
        assert_eq!(classify(&t, &[frozen], None), C::Freeze);
        let geo = Answer { status: Some(403), geo_hint: true, ..good(500, 1) };
        assert_eq!(classify(&t, &[geo], None), C::GeoBlock);
        // Any answer of the site is an answer, even a grumpy one.
        assert_eq!(classify(&t, &[Answer { status: Some(403), ..good(500, 1) }], None), C::Ok);
    }

    #[test]
    fn throttling_is_judged_against_the_line_itself() {
        let t = ScanTarget { throttle_kbps: Some(150), ..target() };
        let slow = [good(130_000, 100)];
        assert_eq!(classify(&t, &slow, Some(20_000)), C::Throttle);
        assert_eq!(classify(&t, &slow, None), C::Throttle);
        assert_eq!(classify(&t, &slow, Some(200)), C::Ok, "everything is slow");
        assert_eq!(classify(&t, &[good(5_000, 100)], Some(20_000)), C::Ok, "too little to measure");
        assert_eq!(classify(&t, &[good(130_000, 100), good(130_000, 900)], Some(20_000)), C::Ok);
    }

    #[test]
    fn an_open_page_does_not_prove_that_the_service_accepts_the_country() {
        let engine = Engine::new(Paths::for_tests("geo"), false);
        let t = engine.target_for_service("chatgpt", ServiceRoute::Vpn, "RU").unwrap();
        assert!(t.refuses_country && t.vpn_route);
        assert_eq!(classify(&t, &[good(200_000, 20_000)], None), C::GeoBlock);
        // The user decided otherwise: judged by the page like any other.
        let t = engine.target_for_service("chatgpt", ServiceRoute::Bypass, "RU").unwrap();
        assert_eq!(classify(&t, &[good(200_000, 20_000)], None), C::Ok);
    }

    #[test]
    fn scopes_choose_the_right_targets() {
        let store = ServiceStateStore::new();
        let engine = &store.engine;
        let mut st = store.status.try_read().unwrap().clone();
        st.custom_domains.push(reopen_ipc::CustomDomainEntry {
            domain: "site.example".into(),
            route: ServiceRoute::Bypass,
            enabled: true,
            state: ServiceState::Waiting,
            strategy_id: None,
        });
        st.services.get_mut("discord").unwrap().route = ServiceRoute::Direct;
        let keys = |scope, key: Option<&str>| {
            let list = engine.targets_for(&st, "RU", scope, key);
            list.iter().map(ScanTarget::key).collect::<Vec<_>>()
        };
        let own = "domain:site.example".to_string();
        let full = keys(ScanScope::Full, None);
        assert_eq!(full[0], "youtube", "pinned services come first");
        assert!(full.contains(&own) && !full.contains(&"discord".to_string()));
        let fast = keys(ScanScope::Fast, None);
        assert!(fast.len() < full.len() && fast.contains(&own));
        assert_eq!(keys(ScanScope::Single, Some(&own)), ["domain:site.example"]);
        assert_eq!(keys(ScanScope::Single, Some("discord")), ["discord"]);
        assert!(keys(ScanScope::Single, Some("domain:unknown.example")).is_empty());
    }

    #[test]
    fn progress_is_estimated_from_the_pace() {
        let mut p = Progress {
            total: 4,
            done: 0,
            started: Instant::now() - Duration::from_secs(10),
            states: BTreeMap::from([("a".to_string(), ServiceState::Waiting)]),
        };
        let read = |p: &Progress| match p.event(None) {
            ServiceEvent::ScanProgress { percent, eta_seconds, found_working_count, .. } => {
                (percent, eta_seconds, found_working_count)
            }
            other => panic!("{other:?}"),
        };
        assert_eq!(read(&p), (0, 24, 0));
        p.done = 2;
        p.states.insert("a".into(), ServiceState::Ok);
        let (percent, eta, working) = read(&p);
        assert!(percent == 50 && (10..=11).contains(&eta) && working == 1);
        p.done = 4;
        assert_eq!(read(&p).0, 100);
    }
}
