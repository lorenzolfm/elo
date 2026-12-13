pub(crate) const FEELER_INTERVAL_SECS: u64 = 120;
pub(crate) const FEELER_MIN_DELAY_SECS: u64 = 60;
pub(crate) const FEELER_DELAY_SPAN_SECS: u64 = 121;
pub(crate) const EXTRA_BLOCK_RELAY_INTERVAL_SECS: u64 = 300;
pub(crate) const EXTRA_BLOCK_RELAY_MIN_DELAY_SECS: u64 = 150;
pub(crate) const EXTRA_BLOCK_RELAY_DELAY_SPAN_SECS: u64 = 301;

const _: () = assert!(FEELER_INTERVAL_SECS == 120);
const _: () = assert!(FEELER_MIN_DELAY_SECS == 60);
const _: () = assert!(FEELER_DELAY_SPAN_SECS == 121);
const _: () = assert!(EXTRA_BLOCK_RELAY_INTERVAL_SECS == 300);
const _: () = assert!(EXTRA_BLOCK_RELAY_MIN_DELAY_SECS == 150);
const _: () = assert!(EXTRA_BLOCK_RELAY_DELAY_SPAN_SECS == 301);

pub(crate) const fn sample_feeler_delay_secs(draw: u64) -> u64 {
    FEELER_MIN_DELAY_SECS.saturating_add(draw % FEELER_DELAY_SPAN_SECS)
}

pub(crate) const fn sample_extra_block_relay_delay_secs(draw: u64) -> u64 {
    EXTRA_BLOCK_RELAY_MIN_DELAY_SECS.saturating_add(draw % EXTRA_BLOCK_RELAY_DELAY_SPAN_SECS)
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #193-#194")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    Feeler,
    ExtraBlockRelayOnly,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #193-#194")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeAction {
    StartFeeler,
    StartExtraBlockRelayOnly,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #193-#194")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ProbeScheduler {
    next_feeler_at: u64,
    next_extra_block_relay_at: u64,
    active_feeler: Option<u64>,
    active_extra_block_relay: Option<u64>,
}

impl ProbeScheduler {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn new(now_secs: u64, feeler_draw: u64, extra_draw: u64) -> Self {
        Self {
            next_feeler_at: now_secs.saturating_add(sample_feeler_delay_secs(feeler_draw)),
            next_extra_block_relay_at: now_secs
                .saturating_add(sample_extra_block_relay_delay_secs(extra_draw)),
            active_feeler: None,
            active_extra_block_relay: None,
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn next_feeler_at(&self) -> u64 {
        self.next_feeler_at
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn next_extra_block_relay_at(&self) -> u64 {
        self.next_extra_block_relay_at
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn active_feeler(&self) -> Option<u64> {
        self.active_feeler
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn active_extra_block_relay(&self) -> Option<u64> {
        self.active_extra_block_relay
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn poll_due(
        &mut self,
        now_secs: u64,
        feeler_draw: u64,
        extra_draw: u64,
    ) -> Vec<ProbeAction> {
        let mut actions = Vec::new();
        if self.active_feeler.is_none() && now_secs >= self.next_feeler_at {
            self.next_feeler_at = now_secs.saturating_add(sample_feeler_delay_secs(feeler_draw));
            actions.push(ProbeAction::StartFeeler);
        }
        if self.active_extra_block_relay.is_none() && now_secs >= self.next_extra_block_relay_at {
            self.next_extra_block_relay_at =
                now_secs.saturating_add(sample_extra_block_relay_delay_secs(extra_draw));
            actions.push(ProbeAction::StartExtraBlockRelayOnly);
        }
        actions
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn register_active(&mut self, kind: ProbeKind, peer_id: u64) -> bool {
        let slot = match kind {
            ProbeKind::Feeler => &mut self.active_feeler,
            ProbeKind::ExtraBlockRelayOnly => &mut self.active_extra_block_relay,
        };
        if slot.is_some() {
            return false;
        }
        *slot = Some(peer_id);
        true
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn on_feeler_handshake_complete(&mut self, peer_id: u64) -> bool {
        if self.active_feeler == Some(peer_id) {
            self.active_feeler = None;
            return true;
        }
        false
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn on_extra_block_relay_headers_checked(&mut self, peer_id: u64) -> bool {
        if self.active_extra_block_relay == Some(peer_id) {
            self.active_extra_block_relay = None;
            return true;
        }
        false
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn on_disconnected(&mut self, peer_id: u64) {
        if self.active_feeler == Some(peer_id) {
            self.active_feeler = None;
        }
        if self.active_extra_block_relay == Some(peer_id) {
            self.active_extra_block_relay = None;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn delay_sampling_bounds_and_mean() {
        assert_eq!(super::sample_feeler_delay_secs(0), 60);
        assert_eq!(super::sample_feeler_delay_secs(60), 120);
        assert_eq!(super::sample_feeler_delay_secs(120), 180);
        assert_eq!(super::sample_feeler_delay_secs(121), 60);

        assert_eq!(super::sample_extra_block_relay_delay_secs(0), 150);
        assert_eq!(super::sample_extra_block_relay_delay_secs(150), 300);
        assert_eq!(super::sample_extra_block_relay_delay_secs(300), 450);
        assert_eq!(super::sample_extra_block_relay_delay_secs(301), 150);
    }

    #[test]
    fn probe_scheduler_enforces_timers_single_slot_and_lifecycle() {
        let mut sched = super::ProbeScheduler::new(1_000, 60, 150);
        assert_eq!(sched.next_feeler_at(), 1_120);
        assert_eq!(sched.next_extra_block_relay_at(), 1_300);
        assert_eq!(sched.active_feeler(), None);
        assert_eq!(sched.active_extra_block_relay(), None);

        assert!(sched.poll_due(1_119, 0, 0).is_empty());
        assert_eq!(
            sched.poll_due(1_120, 0, 0),
            vec![super::ProbeAction::StartFeeler]
        );
        assert_eq!(sched.next_feeler_at(), 1_180);

        assert!(sched.register_active(super::ProbeKind::Feeler, 10));
        assert!(!sched.register_active(super::ProbeKind::Feeler, 11));
        assert_eq!(sched.active_feeler(), Some(10));

        assert!(sched.poll_due(1_299, 0, 0).is_empty());
        assert_eq!(
            sched.poll_due(1_300, 0, 0),
            vec![super::ProbeAction::StartExtraBlockRelayOnly]
        );
        assert_eq!(sched.next_extra_block_relay_at(), 1_450);
        assert!(sched.register_active(super::ProbeKind::ExtraBlockRelayOnly, 20));
        assert!(!sched.register_active(super::ProbeKind::ExtraBlockRelayOnly, 21));
        assert_eq!(sched.active_extra_block_relay(), Some(20));

        assert!(sched.poll_due(2_000, 0, 0).is_empty());

        assert!(!sched.on_feeler_handshake_complete(99));
        assert!(sched.on_feeler_handshake_complete(10));
        assert_eq!(sched.active_feeler(), None);

        assert!(!sched.on_extra_block_relay_headers_checked(99));
        assert!(sched.on_extra_block_relay_headers_checked(20));
        assert_eq!(sched.active_extra_block_relay(), None);

        assert_eq!(
            sched.poll_due(2_000, 60, 150),
            vec![
                super::ProbeAction::StartFeeler,
                super::ProbeAction::StartExtraBlockRelayOnly,
            ]
        );
        assert_eq!(sched.next_feeler_at(), 2_120);
        assert_eq!(sched.next_extra_block_relay_at(), 2_300);

        assert!(sched.register_active(super::ProbeKind::Feeler, 30));
        assert!(sched.register_active(super::ProbeKind::ExtraBlockRelayOnly, 40));
        sched.on_disconnected(999);
        assert_eq!(sched.active_feeler(), Some(30));
        assert_eq!(sched.active_extra_block_relay(), Some(40));
        sched.on_disconnected(30);
        assert_eq!(sched.active_feeler(), None);
        assert_eq!(sched.active_extra_block_relay(), Some(40));
        sched.on_disconnected(40);
        assert_eq!(sched.active_extra_block_relay(), None);
    }
}
