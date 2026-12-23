//! Do the opened services still open? (Section 5.7)
//!
//! Every 10 minutes the pinned services and a few of the others are asked for a page, the way a
//! browser would. One that fails is asked again a minute later, and after the second failure a
//! new strategy is looked for in the background. Services that were never checked on this
//! network (a new place, no scan yet) go the same way, so they start working by themselves.

use super::network::Internet;
use super::scan::{Look, ScanTarget, Visibility};
use super::*;
use crate::state::ScanResult;
use futures_util::stream::StreamExt;
use reopen_ipc::ScanDepth;

const ROUND_EVERY: Duration = Duration::from_secs(600);
const SECOND_LOOK_AFTER: Duration = Duration::from_secs(60);
/// Without internet nothing can be said about the services.
const OFFLINE_RETRY: Duration = Duration::from_secs(60);
/// Pauses before a strategy is looked for again for a service that nothing opens.
const REPICK_PAUSES: [Duration; 4] = [
    Duration::from_secs(10 * 60),
    Duration::from_secs(30 * 60),
    Duration::from_secs(2 * 3600),
    Duration::from_secs(6 * 3600),
];
const CHECKS_AT_ONCE: usize = 4;
/// Enough to notice a connection that freezes after the first 16-20 KB.
const CHECK_BYTES: usize = 64 * 1024;
/// Services that are not pinned take turns: checking all of them every time would cost about a
/// gigabyte a day.
const OTHERS_PER_ROUND: usize = 5;
/// Messages about one background search.
const NOTICES: usize = 3;
/// When nearly everything stops at once, the bypass engine itself is restarted first.
const ENGINE_RESTART_EVERY: Duration = Duration::from_secs(1800);

#[derive(Default)]
pub(super) struct Schedule {
    /// `None` = as soon as possible.
    next_round: Option<Instant>,
    second_look: Option<Instant>,
    rounds: usize,
    failures: AutoCheckTracker,
    /// Services that stayed closed: when to look for a strategy again, and how often it was done.
    closed: BTreeMap<String, (Instant, usize)>,
    engine_restarted: Option<Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Due {
    Nothing,
    /// Only the services that failed last time.
    SecondLook,
    Round,
}

impl Schedule {
    fn due(&self, now: Instant) -> Due {
        if self.next_round.is_none_or(|t| now >= t) {
            Due::Round
        } else if self.second_look.is_some_and(|t| now >= t) {
            Due::SecondLook
        } else {
            Due::Nothing
        }
    }

    /// Nothing was learned; the same thing again after the pause.
    fn postpone(&mut self, due: Due, until: Instant) {
        match due {
            Due::Round => self.next_round = Some(until),
            _ => self.second_look = Some(until),
        }
    }

    fn finish(&mut self, due: Due, now: Instant) {
        if due == Due::Round {
            self.next_round = Some(now + ROUND_EVERY);
            self.rounds += 1;
        }
        let waiting = !self.failures.suspects().is_empty();
        self.second_look = waiting.then(|| now + SECOND_LOOK_AFTER);
    }

    /// Counts a failure. `true` = time to look for another strategy.
    fn failed(&mut self, key: &str, now: Instant) -> bool {
        if !self.failures.record_probe(key, false) {
            return false;
        }
        self.failures.record_probe(key, true); // one new strategy per two failures
        self.closed.get(key).is_none_or(|(until, _)| now >= *until)
    }

    fn opened(&mut self, key: &str) {
        self.failures.record_probe(key, true);
        self.closed.remove(key);
    }

    /// No strategy was found. Returns `true` the first time.
    fn stays_closed(&mut self, key: &str, now: Instant) -> bool {
        let tries = self.closed.get(key).map(|(_, n)| *n).unwrap_or(0);
        let pause = REPICK_PAUSES[tries.min(REPICK_PAUSES.len() - 1)];
        self.closed.insert(key.to_string(), (now + pause, tries + 1));
        tries == 0
    }

    /// Almost everything failed at once: more likely the engine than every service.
    fn blames_engine(&mut self, opened: usize, closed: usize, now: Instant) -> bool {
        let suspicious = closed >= 3 && opened * 3 < closed;
        let may_restart = self.engine_restarted.is_none_or(|t| now >= t + ENGINE_RESTART_EVERY);
        if suspicious && may_restart {
            self.engine_restarted = Some(now);
        }
        suspicious && may_restart
    }
}

/// Those that take part in this round: all of the first kind and some of the second, in turn.
fn take_turns<T>(always: Vec<T>, others: Vec<T>, round: usize) -> Vec<T> {
    let groups = others.len().div_ceil(OTHERS_PER_ROUND).max(1);
    let turn = round % groups;
    let mine = others.into_iter().skip(turn * OTHERS_PER_ROUND).take(OTHERS_PER_ROUND);
    always.into_iter().chain(mine).collect()
}

impl Engine {
    fn schedule(&self) -> std::sync::MutexGuard<'_, Schedule> {
        self.checks.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Starts over: after sleep or on another network old failures mean nothing.
    pub fn check_services_soon(&self, pause: Duration) {
        let mut s = self.schedule();
        s.next_round = Some(Instant::now() + pause);
        s.second_look = None;
        s.failures.clear();
        s.closed.clear();
    }

    /// Services that a new strategy is being looked for right now.
    pub fn repicking(&self) -> Vec<String> {
        self.repicking.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default()
    }

    /// Called every few seconds; returns at once unless something is due.
    pub async fn auto_check_tick(self: &Arc<Self>, store: &Arc<ServiceStateStore>) {
        if !self.live || self.is_shutting_down() {
            return;
        }
        let due = self.schedule().due(Instant::now());
        if due == Due::Nothing || !self.may_check(store).await {
            return;
        }
        let Ok(_one_at_a_time) = self.check_lock.try_lock() else { return };

        let internet = self.internet().await;
        self.report_internet(store, internet, Visibility::Quiet).await;
        if internet != Internet::Works {
            self.schedule().postpone(due, Instant::now() + OFFLINE_RETRY);
            return;
        }
        let (country, network) = {
            let p = store.persisted.read().await;
            (p.country(), p.current_profile.clone())
        };
        let st = store.status.read().await.clone();
        let targets = self.targets_of_check(&st, &country, due);
        let looks: Vec<(ScanTarget, Look)> = futures_util::stream::iter(targets)
            .map(|t| async move {
                let look = self.look(&t, CHECK_BYTES).await;
                (t, look)
            })
            .buffer_unordered(CHECKS_AT_ONCE)
            .collect()
            .await;
        // Switched off, scanning or on another network by now: the answers mean nothing.
        if !self.may_check(store).await || store.persisted.read().await.current_profile != network {
            return;
        }

        let now = Instant::now();
        let opened = looks.iter().filter(|(_, l)| l.opens).count();
        if self.schedule().blames_engine(opened, looks.len() - opened, now) {
            store.log_redacted("warn", "Nearly nothing opens: restarting the bypass engine").await;
            {
                let mut rt = self.rt.lock().await;
                rt.winws2.stop().await;
                rt.winws2.reset();
            }
            self.reconcile(store).await;
            self.schedule().postpone(due, Instant::now() + Duration::from_secs(10));
            return;
        }
        let repick = {
            let mut s = self.schedule();
            let mut repick = Vec::new();
            for (t, look) in &looks {
                if look.opens {
                    s.opened(&t.key());
                } else if s.failed(&t.key(), now) {
                    repick.push(t.key());
                }
            }
            s.finish(due, now);
            repick
        };
        self.record_looks(store, &looks).await;
        if !repick.is_empty() {
            self.repick(store, repick).await;
        }
    }

    async fn may_check(&self, store: &Arc<ServiceStateStore>) -> bool {
        let st = store.status.read().await;
        st.bypass_on
            && !st.scanning
            && st.settings.auto_check
            && st.game_pause_active.is_none()
            // The engine is not running: that is known already, and it is being restarted.
            && st.bypass_error.as_deref().is_none_or(|e| e == "dns_failed")
    }

    fn targets_of_check(&self, st: &SystemStatus, country: &str, due: Due) -> Vec<ScanTarget> {
        if due == Due::SecondLook {
            let suspects = self.schedule().failures.suspects();
            return suspects.iter().filter_map(|key| self.target_for_key(st, country, key)).collect();
        }
        let watched = |s: ServiceState, pinned: bool| match s {
            ServiceState::Ok | ServiceState::Direct | ServiceState::Failed => true,
            ServiceState::Waiting => pinned,
            _ => false,
        };
        let services = st.services.values().filter(|rs| {
            rs.enabled
                && rs.route == ServiceRoute::Bypass
                && watched(rs.state, rs.pinned)
                && self.service(&rs.id).is_some_and(|svc| svc.regions.contains_key(country))
        });
        let (pinned, others): (Vec<_>, Vec<_>) = services.partition(|rs| rs.pinned);
        let target = |rs: &reopen_ipc::ServiceRuntimeStatus| self.target_for_service(&rs.id, rs.route, country);
        let own = st
            .custom_domains
            .iter()
            .filter(|d| d.enabled && d.route == ServiceRoute::Bypass && watched(d.state, true))
            .map(|d| self.target_for_domain(&d.domain, d.route));
        let always = pinned.into_iter().filter_map(target).chain(own).collect();
        let others = others.into_iter().filter_map(target).collect();
        let round = self.schedule().rounds;
        let mut targets: Vec<ScanTarget> = take_turns(always, others, round);
        // One page per service is enough for a first look; each time another one.
        for t in &mut targets {
            let n = t.endpoints.len().max(1);
            t.endpoints = t.endpoints.iter().skip(round % n).take(1).cloned().collect();
        }
        targets
    }

    /// Good news go into the results: "last checked", and services that open again or were never
    /// checked before. A new lie of the provider's DNS too, so that Safe DNS is switched on.
    async fn record_looks(self: &Arc<Self>, store: &Arc<ServiceStateStore>, looks: &[(ScanTarget, Look)]) {
        let now = chrono::Utc::now();
        let mut dns_changed = false;
        {
            let mut p = store.persisted.write().await;
            let guesses = self.guesses(&p);
            let rec = p.profile_mut();
            for (t, look) in looks {
                let results = if t.is_custom { &mut rec.custom_results } else { &mut rec.results };
                let lies = look.dns_lies == Some(true);
                if !look.opens {
                    if let Some(r) = results.get_mut(&t.id) {
                        dns_changed |= lies && !r.dns_blocked;
                        r.dns_blocked |= lies;
                    }
                    continue;
                }
                let strategy = || match self.service(&t.id) {
                    Some(svc) if !t.is_custom => guesses.for_service(svc).to_string(),
                    _ => guesses.general.clone(),
                };
                let r = results.entry(t.id.clone()).or_insert_with(|| ScanResult {
                    state: ServiceState::Waiting,
                    strategy_id: None,
                    classification: None,
                    dns_blocked: false,
                    checked_at: now,
                });
                r.checked_at = now;
                if !matches!(r.state, ServiceState::Ok | ServiceState::Direct) {
                    // It opens with what is running now.
                    r.state = ServiceState::Ok;
                    r.strategy_id.get_or_insert_with(strategy);
                }
                dns_changed |= lies && !r.dns_blocked;
                r.dns_blocked |= lies;
            }
        }
        store.rebuild_view(|_| {}).await;
        store.persist().await;
        store.broadcast_status().await;
        if dns_changed {
            store.log_redacted("info", "The provider's DNS began to lie about a service").await;
            self.reconcile(store).await;
        }
    }

    /// Looks for new strategies in the background. The services show that they are being checked.
    async fn repick(self: &Arc<Self>, store: &Arc<ServiceStateStore>, keys: Vec<String>) {
        let Ok(_one_at_a_time) = self.scan_lock.try_lock() else { return };
        self.check_stop.reset();
        if !self.may_check(store).await {
            return;
        }
        store.log_redacted("info", &format!("Auto-check: {} service(s) need a new strategy", keys.len())).await;
        // Only about what the user has chosen, and not about everything at once: the services
        // themselves show their state anyway.
        let st = store.status.read().await.clone();
        let worth_a_notice =
            |key: &str| key.starts_with("domain:") || st.services.get(key).is_some_and(|s| s.pinned);
        let notify = |code: &str, key: &str| {
            let _ = store
                .events
                .send(ServiceEvent::Notification { code: code.into(), service_id: Some(key.to_string()) });
        };
        for key in keys.iter().filter(|key| worth_a_notice(key)).take(NOTICES) {
            notify("auto_repick", key);
        }
        if let Ok(mut r) = self.repicking.lock() {
            r.extend(keys.iter().cloned());
        }
        store.broadcast_status().await;
        let country = store.persisted.read().await.country();
        let targets = keys.iter().filter_map(|key| self.target_for_key(&st, &country, key)).collect();
        let outcome = self.scan_targets(store, targets, ScanDepth::Fast, Visibility::Quiet).await;
        if let Ok(mut r) = self.repicking.lock() {
            r.clear();
        }
        store.broadcast_status().await;
        let mut notices = 0;
        for (t, r) in &outcome.results {
            let key = t.key();
            let code = if matches!(r.state, ServiceState::Ok | ServiceState::Direct) {
                self.schedule().opened(&key);
                "service_recovered"
            } else if self.schedule().stays_closed(&key, Instant::now()) {
                "service_broken"
            } else {
                continue;
            };
            if worth_a_notice(&key) && notices < NOTICES {
                notify(code, &key);
                notices += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_look_follows_a_failure_and_then_a_new_strategy() {
        let mut s = Schedule::default();
        let t0 = Instant::now();
        assert_eq!(s.due(t0), Due::Round);
        assert!(!s.failed("youtube", t0), "one failure proves nothing");
        s.finish(Due::Round, t0);
        assert_eq!(s.due(t0 + Duration::from_secs(30)), Due::Nothing);
        let t1 = t0 + SECOND_LOOK_AFTER;
        assert_eq!(s.due(t1), Due::SecondLook);
        assert!(s.failed("youtube", t1));
        s.finish(Due::SecondLook, t1);
        assert_eq!(s.due(t1 + SECOND_LOOK_AFTER), Due::Nothing);
        assert_eq!(s.due(t0 + ROUND_EVERY), Due::Round);
    }

    #[test]
    fn offline_time_is_not_counted_against_services() {
        let mut s = Schedule::default();
        let t0 = Instant::now();
        s.postpone(Due::Round, t0 + OFFLINE_RETRY);
        assert_eq!(s.due(t0), Due::Nothing);
        assert_eq!(s.due(t0 + OFFLINE_RETRY), Due::Round);
    }

    #[test]
    fn a_service_that_nothing_opens_is_tried_less_and_less_often() {
        let mut s = Schedule::default();
        let mut now = Instant::now();
        let twice = |s: &mut Schedule, now| {
            s.failed("x", now);
            s.failed("x", now)
        };
        assert!(twice(&mut s, now));
        assert!(s.stays_closed("x", now), "the user is told once");
        for pause in REPICK_PAUSES {
            assert!(!twice(&mut s, now + pause / 2));
            now += pause;
            assert!(twice(&mut s, now));
            assert!(!s.stays_closed("x", now));
        }
        s.opened("x");
        assert!(twice(&mut s, now));
        assert!(s.stays_closed("x", now));
    }

    #[test]
    fn when_nothing_opens_the_engine_is_restarted_first_but_not_forever() {
        let mut s = Schedule::default();
        let t0 = Instant::now();
        assert!(!s.blames_engine(5, 3, t0));
        assert!(!s.blames_engine(0, 2, t0));
        assert!(s.blames_engine(1, 6, t0));
        assert!(!s.blames_engine(1, 6, t0 + Duration::from_secs(60)), "it did not help: the services it is");
        assert!(s.blames_engine(0, 6, t0 + ENGINE_RESTART_EVERY));
    }

    #[test]
    fn everybody_gets_a_turn() {
        let others: Vec<u32> = (0..12).collect();
        let mut seen = BTreeSet::new();
        for round in 0..3 {
            let mine = take_turns(vec![100, 101], others.clone(), round);
            assert_eq!(&mine[..2], [100, 101]);
            assert!(mine.len() <= 2 + OTHERS_PER_ROUND);
            seen.extend(mine);
        }
        assert_eq!(seen.len(), 14);
        assert_eq!(take_turns(vec![1], Vec::new(), 7), [1]);
    }
}
