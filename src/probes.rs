const FEELER_INTERVAL_SECS: u64 = 120;
const EXTRA_BLOCK_RELAY_INTERVAL_SECS: u64 = 300;

const _: () = assert!(FEELER_INTERVAL_SECS > 0);
const _: () = assert!(FEELER_INTERVAL_SECS.is_multiple_of(2));
const _: () = assert!(EXTRA_BLOCK_RELAY_INTERVAL_SECS > 0);
const _: () = assert!(EXTRA_BLOCK_RELAY_INTERVAL_SECS.is_multiple_of(2));

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #193-#194")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    Feeler,
    ExtraBlockRelayOnly,
}

impl ProbeKind {
    const fn interval_secs(self) -> u64 {
        match self {
            Self::Feeler => FEELER_INTERVAL_SECS,
            Self::ExtraBlockRelayOnly => EXTRA_BLOCK_RELAY_INTERVAL_SECS,
        }
    }

    const fn delay_secs(self, draw: u64) -> u64 {
        let interval_secs = self.interval_secs();
        interval_secs / 2 + draw % (interval_secs + 1)
    }
}

#[derive(Clone, Copy, Debug)]
struct Slot {
    due_secs: u64,
    peer_id: Option<u64>,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #193-#194")
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ProbeScheduler {
    feeler: Slot,
    extra_block_relay: Slot,
}

impl ProbeScheduler {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) const fn new(now_secs: u64, feeler_draw: u64, extra_block_relay_draw: u64) -> Self {
        Self {
            feeler: Slot {
                due_secs: now_secs.saturating_add(ProbeKind::Feeler.delay_secs(feeler_draw)),
                peer_id: None,
            },
            extra_block_relay: Slot {
                due_secs: now_secs.saturating_add(
                    ProbeKind::ExtraBlockRelayOnly.delay_secs(extra_block_relay_draw),
                ),
                peer_id: None,
            },
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn start_due(
        &mut self,
        kind: ProbeKind,
        now_secs: u64,
        draw: u64,
        peer_id: u64,
    ) -> bool {
        assert!(self.kind_of(peer_id).is_none());
        let slot = self.slot_mut(kind);
        if slot.peer_id.is_some() {
            return false;
        }
        if now_secs < slot.due_secs {
            return false;
        }
        slot.due_secs = now_secs.saturating_add(kind.delay_secs(draw));
        slot.peer_id = Some(peer_id);
        assert_eq!(self.kind_of(peer_id), Some(kind));
        true
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn kind_of(&self, peer_id: u64) -> Option<ProbeKind> {
        let feeler = self.feeler.peer_id == Some(peer_id);
        let extra_block_relay = self.extra_block_relay.peer_id == Some(peer_id);
        assert!(!(feeler && extra_block_relay));
        if feeler {
            Some(ProbeKind::Feeler)
        } else if extra_block_relay {
            Some(ProbeKind::ExtraBlockRelayOnly)
        } else {
            None
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #193-#194")
    )]
    pub(crate) fn on_disconnected(&mut self, peer_id: u64) {
        if let Some(kind) = self.kind_of(peer_id) {
            self.slot_mut(kind).peer_id = None;
        }
        assert!(self.kind_of(peer_id).is_none());
    }

    const fn slot_mut(&mut self, kind: ProbeKind) -> &mut Slot {
        match kind {
            ProbeKind::Feeler => &mut self.feeler,
            ProbeKind::ExtraBlockRelayOnly => &mut self.extra_block_relay,
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn delay_spans_half_to_one_and_a_half_intervals() {
        let feeler = super::ProbeKind::Feeler;
        assert_eq!(feeler.delay_secs(0), 60);
        assert_eq!(feeler.delay_secs(60), 120);
        assert_eq!(feeler.delay_secs(120), 180);
        assert_eq!(feeler.delay_secs(121), 60);

        let extra_block_relay = super::ProbeKind::ExtraBlockRelayOnly;
        assert_eq!(extra_block_relay.delay_secs(0), 150);
        assert_eq!(extra_block_relay.delay_secs(150), 300);
        assert_eq!(extra_block_relay.delay_secs(300), 450);
        assert_eq!(extra_block_relay.delay_secs(301), 150);
    }

    #[test]
    fn start_due_waits_for_the_timer_and_a_free_slot() {
        let feeler = super::ProbeKind::Feeler;
        let extra_block_relay = super::ProbeKind::ExtraBlockRelayOnly;
        let mut scheduler = super::ProbeScheduler::new(1_000, 60, 150);
        assert_eq!(scheduler.feeler.due_secs, 1_120);
        assert_eq!(scheduler.extra_block_relay.due_secs, 1_300);

        assert!(!scheduler.start_due(feeler, 1_119, 0, 10));
        assert_eq!(scheduler.kind_of(10), None);
        assert!(scheduler.start_due(feeler, 1_120, 0, 10));
        assert_eq!(scheduler.feeler.due_secs, 1_180);
        assert_eq!(scheduler.kind_of(10), Some(feeler));
        assert!(!scheduler.start_due(feeler, 2_000, 0, 11));
        assert_eq!(scheduler.kind_of(11), None);

        assert!(!scheduler.start_due(extra_block_relay, 1_299, 0, 20));
        assert!(scheduler.start_due(extra_block_relay, 1_300, 0, 20));
        assert_eq!(scheduler.extra_block_relay.due_secs, 1_450);
        assert_eq!(scheduler.kind_of(20), Some(extra_block_relay));
        assert!(!scheduler.start_due(extra_block_relay, 2_000, 0, 21));
        assert_eq!(scheduler.kind_of(10), Some(feeler));
    }

    #[test]
    fn disconnect_frees_only_the_slot_of_that_peer() {
        let feeler = super::ProbeKind::Feeler;
        let extra_block_relay = super::ProbeKind::ExtraBlockRelayOnly;
        let mut scheduler = super::ProbeScheduler::new(0, 0, 0);
        assert!(scheduler.start_due(feeler, 1_000, 0, 30));
        assert!(scheduler.start_due(extra_block_relay, 1_000, 0, 40));

        scheduler.on_disconnected(999);
        assert_eq!(scheduler.kind_of(30), Some(feeler));
        assert_eq!(scheduler.kind_of(40), Some(extra_block_relay));

        scheduler.on_disconnected(30);
        assert_eq!(scheduler.kind_of(30), None);
        assert_eq!(scheduler.kind_of(40), Some(extra_block_relay));
        assert!(!scheduler.start_due(feeler, 1_059, 0, 31));
        assert!(scheduler.start_due(feeler, 2_000, 0, 31));
        assert_eq!(scheduler.feeler.due_secs, 2_060);

        scheduler.on_disconnected(40);
        assert_eq!(scheduler.kind_of(40), None);
        assert!(scheduler.start_due(extra_block_relay, 2_000, 0, 41));
    }
}
