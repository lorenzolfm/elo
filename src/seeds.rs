pub const TABLE_SMALL_THRESHOLD: usize = 1_000;
pub const DNS_SEED_NO_CONNECTION_TIMEOUT_SECS: u64 = 60;
pub const DNS_SEED_COOLDOWN_SECS: u64 = 600;
pub const DNS_SEED_AGE_SECS: u64 = 3 * 86_400;
pub const FIXED_SEED_AGE_SECS: u64 = 7 * 86_400;
pub const SEED_SERVICES: u64 = crate::protocol::ServiceFlags::NETWORK_WITNESS.bits();

const _: () = assert!(TABLE_SMALL_THRESHOLD == 1_000);
const _: () = assert!(DNS_SEED_NO_CONNECTION_TIMEOUT_SECS == 60);
const _: () = assert!(DNS_SEED_COOLDOWN_SECS >= DNS_SEED_NO_CONNECTION_TIMEOUT_SECS);
const _: () = assert!(DNS_SEED_AGE_SECS < crate::addrman::HORIZON_SECS);
const _: () = assert!(FIXED_SEED_AGE_SECS < crate::addrman::HORIZON_SECS);
const _: () = assert!(DNS_SEED_AGE_SECS < FIXED_SEED_AGE_SECS);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeedAction {
    DialAddrMan,
    QueryDnsSeed {
        seed: &'static str,
        port: std::num::NonZeroU16,
    },
    UseFixedSeeds(&'static [std::net::SocketAddr]),
    Wait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnectionState {
    Connected,
    Disconnected { since_secs: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DnsRoundState {
    Idle { last_completed_secs: Option<u64> },
    InProgress { tried: usize },
    Exhausted { completed_secs: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedFallback {
    network: crate::chainparams::Network,
    seed_offset: usize,
    connection: ConnectionState,
    dns: DnsRoundState,
    fixed_seeds_used: bool,
}

impl SeedFallback {
    pub fn new(network: crate::chainparams::Network, now_secs: u64, draw: u64) -> Self {
        let seeds_len = network.seeds().len();
        let seed_offset = if seeds_len == 0 {
            0
        } else {
            let bound = u64::try_from(seeds_len).expect("seeds count fits in u64");
            usize::try_from(draw % bound).expect("remainder fits in usize")
        };
        Self {
            network,
            seed_offset,
            connection: ConnectionState::Disconnected {
                since_secs: now_secs,
            },
            dns: DnsRoundState::Idle {
                last_completed_secs: None,
            },
            fixed_seeds_used: false,
        }
    }

    pub fn is_dns_eligible(&self, table_len: usize, now_secs: u64) -> bool {
        if table_len < TABLE_SMALL_THRESHOLD {
            return true;
        }
        match self.connection {
            ConnectionState::Connected => false,
            ConnectionState::Disconnected { since_secs } => {
                now_secs.saturating_sub(since_secs) >= DNS_SEED_NO_CONNECTION_TIMEOUT_SECS
            }
        }
    }

    pub fn next_action(
        &mut self,
        table_len: usize,
        has_dialable_addr: bool,
        now_secs: u64,
    ) -> SeedAction {
        let dns_seeds = self.network.seeds();
        let fixed_seeds = self.network.fixed_seeds();

        if !dns_seeds.is_empty() && self.is_dns_eligible(table_len, now_secs) {
            match self.dns {
                DnsRoundState::Idle {
                    last_completed_secs,
                } => {
                    let ready = last_completed_secs
                        .is_none_or(|t| now_secs.saturating_sub(t) >= DNS_SEED_COOLDOWN_SECS);
                    if ready {
                        self.dns = DnsRoundState::InProgress { tried: 0 };
                        return self.dns_action(0);
                    }
                }
                DnsRoundState::InProgress { tried } => {
                    assert!(tried < dns_seeds.len());
                    return self.dns_action(tried);
                }
                DnsRoundState::Exhausted { completed_secs } => {
                    if !self.fixed_seeds_used && !fixed_seeds.is_empty() {
                        self.fixed_seeds_used = true;
                        return SeedAction::UseFixedSeeds(fixed_seeds);
                    }
                    if now_secs.saturating_sub(completed_secs) >= DNS_SEED_COOLDOWN_SECS {
                        self.dns = DnsRoundState::InProgress { tried: 0 };
                        return self.dns_action(0);
                    }
                }
            }
        }

        if has_dialable_addr {
            return SeedAction::DialAddrMan;
        }
        if !self.fixed_seeds_used && !fixed_seeds.is_empty() {
            self.fixed_seeds_used = true;
            return SeedAction::UseFixedSeeds(fixed_seeds);
        }
        SeedAction::Wait
    }

    pub fn on_dns_result(&mut self, added_count: usize, now_secs: u64) {
        let dns_seeds_len = self.network.seeds().len();
        assert!(dns_seeds_len > 0);
        if added_count > 0 {
            self.dns = DnsRoundState::Idle {
                last_completed_secs: Some(now_secs),
            };
            self.fixed_seeds_used = false;
            return;
        }
        let DnsRoundState::InProgress { tried } = self.dns else {
            panic!("on_dns_result called outside an in-progress DNS round");
        };
        let next_tried = tried + 1;
        if next_tried < dns_seeds_len {
            self.dns = DnsRoundState::InProgress { tried: next_tried };
        } else {
            self.dns = DnsRoundState::Exhausted {
                completed_secs: now_secs,
            };
        }
    }

    pub fn on_connected(&mut self) {
        self.connection = ConnectionState::Connected;
        self.fixed_seeds_used = false;
    }

    pub fn on_disconnected(&mut self, now_secs: u64) {
        self.connection = ConnectionState::Disconnected {
            since_secs: now_secs,
        };
    }

    fn dns_action(&self, tried: usize) -> SeedAction {
        let dns_seeds = self.network.seeds();
        let index = (self.seed_offset + tried) % dns_seeds.len();
        SeedAction::QueryDnsSeed {
            seed: dns_seeds[index],
            port: self.network.default_port(),
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn large_table_skips_dns_seeds_until_no_connection_timeout() {
        let net = crate::chainparams::Network::Mainnet;
        let mut fallback = super::SeedFallback::new(net, 1_000, 0);

        assert!(!fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD, 1_000));
        assert!(!fallback.is_dns_eligible(
            super::TABLE_SMALL_THRESHOLD,
            1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS - 1
        ));
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD,
                true,
                1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS - 1
            ),
            super::SeedAction::DialAddrMan
        );

        let at_timeout = 1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS;
        assert!(fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD, at_timeout));
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, true, at_timeout),
            super::SeedAction::QueryDnsSeed {
                seed: net.seeds()[0],
                port: net.default_port(),
            }
        );

        fallback.on_dns_result(5, at_timeout);
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, true, at_timeout + 1),
            super::SeedAction::DialAddrMan
        );

        fallback.on_connected();
        assert!(!fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD, at_timeout + 10_000));
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, true, at_timeout + 10_000),
            super::SeedAction::DialAddrMan
        );

        fallback.on_disconnected(at_timeout + 10_000);
        assert!(!fallback.is_dns_eligible(
            super::TABLE_SMALL_THRESHOLD,
            at_timeout + 10_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS - 1
        ));
        assert!(fallback.is_dns_eligible(
            super::TABLE_SMALL_THRESHOLD,
            at_timeout + 10_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS
        ));
    }

    #[test]
    fn small_table_queries_dns_seeds_immediately_and_respects_cooldown() {
        let net = crate::chainparams::Network::Testnet4;
        let mut fallback = super::SeedFallback::new(net, 500, 1);

        assert!(fallback.is_dns_eligible(0, 500));
        assert!(fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD - 1, 500));

        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD - 1, true, 500),
            super::SeedAction::QueryDnsSeed {
                seed: net.seeds()[1],
                port: net.default_port(),
            }
        );
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD - 1, true, 500),
            super::SeedAction::QueryDnsSeed {
                seed: net.seeds()[1],
                port: net.default_port(),
            }
        );

        fallback.on_dns_result(12, 501);
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD - 1,
                true,
                501 + super::DNS_SEED_COOLDOWN_SECS - 1
            ),
            super::SeedAction::DialAddrMan
        );
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD - 1,
                true,
                501 + super::DNS_SEED_COOLDOWN_SECS
            ),
            super::SeedAction::QueryDnsSeed {
                seed: net.seeds()[1],
                port: net.default_port(),
            }
        );
    }

    #[test]
    fn failed_dns_seeds_rotate_through_every_seed_then_fall_back_to_fixed_seeds() {
        let net = crate::chainparams::Network::Signet;
        let mut fallback = super::SeedFallback::new(net, 100, 1);

        let mut seen = Vec::new();
        for step in 0..net.seeds().len() {
            let super::SeedAction::QueryDnsSeed { seed, port } =
                fallback.next_action(0, false, 100 + u64::try_from(step).unwrap())
            else {
                panic!("expected QueryDnsSeed at step {step}");
            };
            assert_eq!(port, net.default_port());
            seen.push(seed);
            fallback.on_dns_result(0, 100 + u64::try_from(step).unwrap());
        }
        assert_eq!(seen, vec![net.seeds()[1], net.seeds()[0]]);

        assert_eq!(
            fallback.next_action(0, false, 105),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );

        assert_eq!(
            fallback.next_action(24, true, 106),
            super::SeedAction::DialAddrMan
        );
        assert_eq!(fallback.next_action(0, false, 107), super::SeedAction::Wait);

        let after_cooldown = 101 + super::DNS_SEED_COOLDOWN_SECS;
        assert_eq!(
            fallback.next_action(0, false, after_cooldown - 1),
            super::SeedAction::Wait
        );
        assert_eq!(
            fallback.next_action(0, false, after_cooldown),
            super::SeedAction::QueryDnsSeed {
                seed: net.seeds()[1],
                port: net.default_port(),
            }
        );
    }

    #[test]
    fn exhausted_dns_triggers_fixed_seeds_even_when_addrman_has_stale_entries() {
        let net = crate::chainparams::Network::Testnet4;
        let mut fallback = super::SeedFallback::new(net, 1_000, 0);
        let at_timeout = 1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS;

        for step in 0..net.seeds().len() {
            assert_eq!(
                fallback.next_action(
                    super::TABLE_SMALL_THRESHOLD,
                    true,
                    at_timeout + u64::try_from(step).unwrap()
                ),
                super::SeedAction::QueryDnsSeed {
                    seed: net.seeds()[step],
                    port: net.default_port(),
                }
            );
            fallback.on_dns_result(0, at_timeout + u64::try_from(step).unwrap());
        }

        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, true, at_timeout + 10),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, true, at_timeout + 11),
            super::SeedAction::DialAddrMan
        );

        fallback.on_connected();
        fallback.on_disconnected(at_timeout + 20);
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD,
                true,
                at_timeout + 20 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS
            ),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );
    }

    #[test]
    fn cooldown_with_no_dialable_address_falls_back_to_fixed_seeds_then_waits() {
        let net = crate::chainparams::Network::Testnet4;
        let mut fallback = super::SeedFallback::new(net, 100, 0);
        assert!(matches!(
            fallback.next_action(0, false, 100),
            super::SeedAction::QueryDnsSeed { .. }
        ));
        fallback.on_dns_result(3, 100);

        assert_eq!(
            fallback.next_action(3, false, 110),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );
        assert_eq!(fallback.next_action(3, false, 111), super::SeedAction::Wait);

        let regtest = crate::chainparams::Network::Regtest;
        let mut regtest_fallback = super::SeedFallback::new(regtest, 100, 42);
        assert_eq!(
            regtest_fallback.next_action(0, false, 100),
            super::SeedAction::Wait
        );
        assert_eq!(
            regtest_fallback.next_action(1, true, 100),
            super::SeedAction::DialAddrMan
        );
    }
}
