pub const TABLE_SMALL_THRESHOLD: usize = 1_000;
pub const DNS_SEED_NO_CONNECTION_TIMEOUT_SECS: u64 = 60;
pub const DNS_SEED_COOLDOWN_SECS: u64 = 600;
pub const DNS_SEED_AGE_SECS: u64 = 3 * 86_400;
pub const FIXED_SEED_AGE_SECS: u64 = 7 * 86_400;
pub const SEED_SERVICES: u64 = crate::protocol::ServiceFlags::NETWORK_WITNESS.bits();

pub const SIGNET_SEED_NODES_MAX: usize = 8;

const _: () = assert!(TABLE_SMALL_THRESHOLD == 1_000);
const _: () = assert!(DNS_SEED_NO_CONNECTION_TIMEOUT_SECS == 60);
const _: () = assert!(DNS_SEED_COOLDOWN_SECS >= DNS_SEED_NO_CONNECTION_TIMEOUT_SECS);
const _: () = assert!(DNS_SEED_AGE_SECS == 259_200);
const _: () = assert!(FIXED_SEED_AGE_SECS == 604_800);
const _: () = assert!(DNS_SEED_AGE_SECS < crate::addrman::HORIZON_SECS);
const _: () = assert!(FIXED_SEED_AGE_SECS < crate::addrman::HORIZON_SECS);
const _: () = assert!(DNS_SEED_AGE_SECS < FIXED_SEED_AGE_SECS);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SeedAction<T> {
    DialAddrMan(T),
    QuerySeed(crate::net::SeedNode),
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedFallback {
    network: crate::chainparams::Network,
    seeds: Vec<crate::net::SeedNode>,
    seed_offset: usize,
    connection: ConnectionState,
    dns: DnsRoundState,
    fixed_seeds_used: bool,
}

impl SeedFallback {
    #[cfg(test)]
    pub(crate) fn new(network: crate::chainparams::Network, now_secs: u64, draw: u64) -> Self {
        Self::new_with_dns_allowed(network, now_secs, draw, true)
    }

    pub fn new_with_dns_allowed(
        network: crate::chainparams::Network,
        now_secs: u64,
        draw: u64,
        dns_allowed: bool,
    ) -> Self {
        let port = network.default_port();
        let seeds = network
            .seeds()
            .iter()
            .map(|&seed| crate::net::SeedNode::from_static(seed, port))
            .collect();
        Self::with_seed_nodes(network, seeds, now_secs, draw, dns_allowed)
    }

    pub fn with_seed_nodes(
        network: crate::chainparams::Network,
        mut seeds: Vec<crate::net::SeedNode>,
        now_secs: u64,
        draw: u64,
        dns_allowed: bool,
    ) -> Self {
        seeds.retain(|seed| dns_allowed || !seed.needs_dns());
        let seeds_len = seeds.len();
        let seed_offset = if seeds_len == 0 {
            0
        } else {
            let bound = u64::try_from(seeds_len).expect("seeds count fits in u64");
            let offset = usize::try_from(draw % bound).expect("remainder fits in usize");
            assert!(offset < seeds_len);
            offset
        };
        Self {
            network,
            seeds,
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
        if self.seeds.is_empty() {
            return false;
        }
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

    pub fn next_action<T>(
        &mut self,
        table_len: usize,
        select_dialable: impl FnOnce() -> Option<T>,
        now_secs: u64,
    ) -> SeedAction<T> {
        let fixed_seeds = self.network.fixed_seeds();

        if self.is_dns_eligible(table_len, now_secs) {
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
                    assert!(tried < self.seeds.len());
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

        if let Some(peer) = select_dialable() {
            return SeedAction::DialAddrMan(peer);
        }
        if !self.fixed_seeds_used && !fixed_seeds.is_empty() {
            self.fixed_seeds_used = true;
            return SeedAction::UseFixedSeeds(fixed_seeds);
        }
        SeedAction::Wait
    }

    pub fn on_dns_result(&mut self, added_count: usize, now_secs: u64) {
        let dns_seeds_len = self.seeds.len();
        assert!(dns_seeds_len > 0);
        let DnsRoundState::InProgress { tried } = self.dns else {
            panic!("on_dns_result called outside an in-progress DNS round");
        };
        assert!(tried < dns_seeds_len);
        if added_count > 0 {
            self.dns = DnsRoundState::Idle {
                last_completed_secs: Some(now_secs),
            };
            self.fixed_seeds_used = false;
            return;
        }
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
        if matches!(self.dns, DnsRoundState::InProgress { .. }) {
            self.dns = DnsRoundState::Idle {
                last_completed_secs: None,
            };
        }
    }

    pub fn on_disconnected(&mut self, now_secs: u64) {
        self.connection = ConnectionState::Disconnected {
            since_secs: now_secs,
        };
    }

    pub(crate) fn first_seed(&self) -> Option<&crate::net::SeedNode> {
        self.seeds.get(self.seed_offset)
    }

    fn dns_action<T>(&self, tried: usize) -> SeedAction<T> {
        assert!(tried < self.seeds.len());
        let index = (self.seed_offset + tried) % self.seeds.len();
        assert!(index < self.seeds.len());
        SeedAction::QuerySeed(self.seeds[index].clone())
    }
}

#[cfg(test)]
mod tests {
    fn query<T>(net: crate::chainparams::Network, index: usize) -> super::SeedAction<T> {
        super::SeedAction::QuerySeed(crate::net::SeedNode::from_static(
            net.seeds()[index],
            net.default_port(),
        ))
    }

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
                || Some(1_u32),
                1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS - 1
            ),
            super::SeedAction::DialAddrMan(1)
        );

        let at_timeout = 1_000 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS;
        assert!(fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD, at_timeout));
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD,
                || -> Option<u32> { panic!("must not select when DNS query takes precedence") },
                at_timeout
            ),
            query(net, 0)
        );

        fallback.on_dns_result(5, at_timeout);
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, || Some(2_u32), at_timeout + 1),
            super::SeedAction::DialAddrMan(2)
        );

        fallback.on_connected();
        assert!(!fallback.is_dns_eligible(super::TABLE_SMALL_THRESHOLD, at_timeout + 10_000));
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD,
                || Some(3_u32),
                at_timeout + 10_000
            ),
            super::SeedAction::DialAddrMan(3)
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
            fallback.next_action(super::TABLE_SMALL_THRESHOLD - 1, || Some(()), 500),
            query(net, 1)
        );
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD - 1, || Some(()), 500),
            query(net, 1)
        );

        fallback.on_dns_result(12, 501);
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD - 1,
                || Some(()),
                501 + super::DNS_SEED_COOLDOWN_SECS - 1
            ),
            super::SeedAction::DialAddrMan(())
        );
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD - 1,
                || Some(()),
                501 + super::DNS_SEED_COOLDOWN_SECS
            ),
            query(net, 1)
        );
    }

    #[test]
    fn failed_dns_seeds_rotate_through_every_seed_then_fall_back_to_fixed_seeds() {
        let net = crate::chainparams::Network::Signet;
        let mut fallback = super::SeedFallback::new(net, 100, 1);

        let mut seen = Vec::new();
        for step in 0..net.seeds().len() {
            seen.push(fallback.next_action(0, || None::<()>, 100 + u64::try_from(step).unwrap()));
            fallback.on_dns_result(0, 100 + u64::try_from(step).unwrap());
        }
        assert_eq!(seen, vec![query(net, 1), query(net, 0)]);

        assert_eq!(
            fallback.next_action(0, || None::<()>, 105),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );

        assert_eq!(
            fallback.next_action(24, || Some(()), 106),
            super::SeedAction::DialAddrMan(())
        );
        assert_eq!(
            fallback.next_action(0, || None::<()>, 107),
            super::SeedAction::Wait
        );

        let after_cooldown = 101 + super::DNS_SEED_COOLDOWN_SECS;
        assert_eq!(
            fallback.next_action(0, || None::<()>, after_cooldown - 1),
            super::SeedAction::Wait
        );
        assert_eq!(
            fallback.next_action(0, || None::<()>, after_cooldown),
            query(net, 1)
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
                    || Some(()),
                    at_timeout + u64::try_from(step).unwrap()
                ),
                query(net, step)
            );
            fallback.on_dns_result(0, at_timeout + u64::try_from(step).unwrap());
        }

        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, || Some(()), at_timeout + 10),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );
        assert_eq!(
            fallback.next_action(super::TABLE_SMALL_THRESHOLD, || Some(()), at_timeout + 11),
            super::SeedAction::DialAddrMan(())
        );

        fallback.on_connected();
        fallback.on_disconnected(at_timeout + 20);
        assert_eq!(
            fallback.next_action(
                super::TABLE_SMALL_THRESHOLD,
                || Some(()),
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
            fallback.next_action(0, || None::<()>, 100),
            super::SeedAction::QuerySeed(_)
        ));
        fallback.on_dns_result(3, 100);

        assert_eq!(
            fallback.next_action(3, || None::<()>, 110),
            super::SeedAction::UseFixedSeeds(net.fixed_seeds())
        );
        assert_eq!(
            fallback.next_action(3, || None::<()>, 111),
            super::SeedAction::Wait
        );

        let regtest = crate::chainparams::Network::Regtest;
        let mut regtest_fallback = super::SeedFallback::new(regtest, 100, 42);
        assert_eq!(
            regtest_fallback.next_action(0, || None::<()>, 100),
            super::SeedAction::Wait
        );
        assert_eq!(
            regtest_fallback.next_action(1, || Some(()), 100),
            super::SeedAction::DialAddrMan(())
        );
    }

    #[test]
    fn connecting_resets_an_interrupted_dns_round() {
        let net = crate::chainparams::Network::Signet;
        let mut fallback = super::SeedFallback::new(net, 100, 0);
        assert_eq!(fallback.next_action(0, || None::<()>, 100), query(net, 0));
        fallback.on_dns_result(0, 101);
        fallback.on_connected();
        fallback.on_disconnected(200);
        assert_eq!(fallback.next_action(0, || None::<()>, 200), query(net, 0));
    }

    #[test]
    #[should_panic(expected = "on_dns_result called outside an in-progress DNS round")]
    fn on_dns_result_panics_when_called_outside_round_even_with_positive_count() {
        let mut fallback = super::SeedFallback::new(crate::chainparams::Network::Mainnet, 100, 0);
        fallback.on_dns_result(5, 101);
    }

    #[test]
    fn dns_disallowed_skips_dns_seeds_and_falls_back_to_fixed_seeds_or_addrman() {
        let net = crate::chainparams::Network::Mainnet;
        let mut fallback = super::SeedFallback::new_with_dns_allowed(net, 100, 0, false);
        assert!(!fallback.is_dns_eligible(0, 100));
        assert!(
            !fallback.is_dns_eligible(0, 100 + super::DNS_SEED_NO_CONNECTION_TIMEOUT_SECS + 100)
        );
        assert!(matches!(
            fallback.next_action(0, || None::<()>, 100),
            super::SeedAction::UseFixedSeeds(_)
        ));
        assert_eq!(
            fallback.next_action(0, || None::<()>, 101),
            super::SeedAction::Wait
        );
        assert_eq!(
            fallback.next_action(1, || Some(42_u32), 102),
            super::SeedAction::DialAddrMan(42)
        );
    }

    #[test]
    fn configured_seed_nodes_replace_the_built_in_seeds() {
        let custom = crate::fixtures::mutinynet();
        let name = crate::config::signet_seed_node("seed.example.org:39000").unwrap();
        let address = crate::config::signet_seed_node("45.79.52.207").unwrap();
        let seeds = vec![name.clone(), address.clone()];

        let mut fallback =
            super::SeedFallback::with_seed_nodes(custom, seeds.clone(), 100, 1, true);
        assert_eq!(fallback.first_seed(), Some(&address));
        for seed in [&address, &name] {
            assert_eq!(
                fallback.next_action(0, || None::<()>, 100),
                super::SeedAction::QuerySeed(seed.clone())
            );
            fallback.on_dns_result(0, 100);
        }
        assert_eq!(
            fallback.next_action(0, || None::<()>, 100),
            super::SeedAction::Wait
        );

        let mut without_dns =
            super::SeedFallback::with_seed_nodes(custom, seeds.clone(), 100, 0, false);
        assert_eq!(
            without_dns.next_action(0, || None::<()>, 100),
            super::SeedAction::QuerySeed(address)
        );
        without_dns.on_dns_result(0, 100);
        assert_eq!(
            without_dns.next_action(0, || None::<()>, 100),
            super::SeedAction::Wait
        );

        let signet = crate::chainparams::Network::Signet;
        let mut on_signet = super::SeedFallback::with_seed_nodes(signet, vec![name], 100, 0, true);
        assert!(matches!(
            on_signet.next_action(0, || None::<()>, 100),
            super::SeedAction::QuerySeed(_)
        ));
        on_signet.on_dns_result(0, 100);
        assert_eq!(
            on_signet.next_action(0, || None::<()>, 100),
            super::SeedAction::UseFixedSeeds(signet.fixed_seeds())
        );
    }
}
