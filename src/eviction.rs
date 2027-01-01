use std::cmp::Reverse;

use crate::netgroup::NetGroup;
use crate::p2p_bounds::PeerId;

pub const PROTECT_BY_NETGROUP: usize = 4;
pub const PROTECT_BY_MIN_PING: usize = 8;
pub const PROTECT_BY_TX_TIME: usize = 4;
pub const PROTECT_BY_BLOCK_RELAY_ONLY: usize = 8;
pub const PROTECT_BY_BLOCK_TIME: usize = 4;

const _: () = assert!(PROTECT_BY_NETGROUP == 4);
const _: () = assert!(PROTECT_BY_MIN_PING == 8);
const _: () = assert!(PROTECT_BY_TX_TIME == 4);
const _: () = assert!(PROTECT_BY_BLOCK_RELAY_ONLY == 8);
const _: () = assert!(PROTECT_BY_BLOCK_TIME == 4);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvictionCandidate {
    pub peer: PeerId,
    pub connected_at_secs: u64,
    pub min_ping_us: Option<u64>,
    pub last_block_at_secs: Option<u64>,
    pub last_tx_at_secs: Option<u64>,
    pub connection: Connection,
    pub relay_txs: bool,
    pub relevant_services: bool,
    pub eviction_exempt: bool,
    pub prefer_evict: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Connection {
    Outbound,
    Inbound(NetGroup),
    InboundOnion,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DisadvantagedNetwork {
    Local,
    TorV3,
}

impl Connection {
    const fn disadvantaged_network(self) -> Option<DisadvantagedNetwork> {
        match self {
            Self::Inbound(NetGroup::Local) => Some(DisadvantagedNetwork::Local),
            Self::InboundOnion | Self::Inbound(NetGroup::TorV3(_)) => {
                Some(DisadvantagedNetwork::TorV3)
            }
            Self::Outbound | Self::Inbound(_) => None,
        }
    }

    fn keyed_netgroup(self, keys: (u64, u64)) -> Option<u64> {
        let bytes = match self {
            Self::Inbound(group) => group.to_bytes(),
            Self::InboundOnion => *b"onion",
            Self::Outbound => return None,
        };
        Some(bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(
            keys.0, keys.1, &bytes,
        ))
    }
}

impl EvictionCandidate {
    fn uptime(&self) -> Reverse<(u64, PeerId)> {
        Reverse((self.connected_at_secs, self.peer))
    }

    fn block_priority(&self) -> (Option<u64>, bool, Reverse<(u64, PeerId)>) {
        (
            self.last_block_at_secs,
            self.relevant_services,
            self.uptime(),
        )
    }
}

fn protect_last_k<K: Ord>(
    candidates: &mut Vec<EvictionCandidate>,
    count_max: usize,
    priority: impl Fn(&EvictionCandidate) -> K,
) {
    let len_before = candidates.len();
    assert!(len_before <= crate::p2p_bounds::PEERS_COUNT_MAX);
    candidates.sort_unstable_by_key(priority);
    candidates.truncate(len_before.saturating_sub(count_max));
    assert_eq!(len_before - candidates.len(), len_before.min(count_max));
}

fn protect_block_relay_only(candidates: &mut Vec<EvictionCandidate>) {
    let len_before = candidates.len();
    assert!(len_before <= crate::p2p_bounds::PEERS_COUNT_MAX);
    candidates.sort_unstable_by_key(|peer| (!peer.relay_txs, peer.block_priority()));
    let start = len_before.saturating_sub(PROTECT_BY_BLOCK_RELAY_ONLY);
    let protected = candidates
        .extract_if(start.., |peer| !peer.relay_txs && peer.relevant_services)
        .count();
    assert!(protected <= PROTECT_BY_BLOCK_RELAY_ONLY);
    assert_eq!(candidates.len(), len_before - protected);
}

fn protect_by_ratio_and_uptime(candidates: &mut Vec<EvictionCandidate>) {
    let len_before = candidates.len();
    assert!(len_before <= crate::p2p_bounds::PEERS_COUNT_MAX);
    let total_protect = len_before / 2;
    if total_protect == 0 {
        return;
    }
    let max_disadvantaged = total_protect / 2;

    let mut local_count = 0_usize;
    let mut tor_count = 0_usize;
    for candidate in candidates.iter() {
        match candidate.connection.disadvantaged_network() {
            Some(DisadvantagedNetwork::Local) => local_count += 1,
            Some(DisadvantagedNetwork::TorV3) => tor_count += 1,
            None => {}
        }
    }
    assert!(local_count + tor_count <= len_before);

    let mut networks = [
        (DisadvantagedNetwork::Local, local_count),
        (DisadvantagedNetwork::TorV3, tor_count),
    ];
    networks.sort_by_key(|&(network, count)| (count, network));

    let mut protected_disadvantaged = 0_usize;
    for (index, &(network, count)) in networks.iter().enumerate() {
        let remaining_networks = networks.len() - index;
        assert!(remaining_networks >= 1);
        let remaining_slots = max_disadvantaged - protected_disadvantaged;
        let quota = remaining_slots.div_ceil(remaining_networks).min(count);
        if quota > 0 {
            protect_last_k(candidates, quota, |peer| {
                (
                    peer.connection.disadvantaged_network() == Some(network),
                    peer.uptime(),
                )
            });
            protected_disadvantaged += quota;
        }
    }
    assert!(protected_disadvantaged <= max_disadvantaged);

    let remaining_uptime = total_protect - protected_disadvantaged;
    protect_last_k(candidates, remaining_uptime, EvictionCandidate::uptime);
    assert_eq!(candidates.len(), len_before - total_protect);
}

pub fn select_inbound_eviction_candidate(
    mut remaining: Vec<EvictionCandidate>,
    keys: (u64, u64),
) -> Option<PeerId> {
    assert!(remaining.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);
    remaining.retain(|candidate| {
        candidate.connection != Connection::Outbound && !candidate.eviction_exempt
    });
    if remaining.is_empty() {
        return None;
    }

    remaining.sort_by_cached_key(|peer| (peer.connection.keyed_netgroup(keys), peer.uptime()));
    remaining.truncate(remaining.len().saturating_sub(PROTECT_BY_NETGROUP));
    protect_last_k(&mut remaining, PROTECT_BY_MIN_PING, |peer| {
        (peer.min_ping_us.map(Reverse), peer.uptime())
    });
    protect_last_k(&mut remaining, PROTECT_BY_TX_TIME, |peer| {
        (peer.last_tx_at_secs, peer.relay_txs, peer.uptime())
    });
    protect_block_relay_only(&mut remaining);
    protect_last_k(
        &mut remaining,
        PROTECT_BY_BLOCK_TIME,
        EvictionCandidate::block_priority,
    );
    protect_by_ratio_and_uptime(&mut remaining);

    if remaining.is_empty() {
        return None;
    }

    if remaining.iter().any(|candidate| candidate.prefer_evict) {
        remaining.retain(|candidate| candidate.prefer_evict);
    }
    assert!(!remaining.is_empty());

    let mut group_counts = std::collections::BTreeMap::<Connection, usize>::new();
    for candidate in &remaining {
        *group_counts.entry(candidate.connection).or_default() += 1;
    }
    let victim = remaining
        .iter()
        .max_by_key(|peer| {
            (
                group_counts[&peer.connection],
                peer.connected_at_secs,
                peer.peer,
            )
        })
        .expect("at least one eligible inbound peer remains");
    assert_ne!(victim.connection, Connection::Outbound);
    assert!(!victim.eviction_exempt);
    Some(victim.peer)
}

#[cfg(test)]
mod tests {
    use super::Connection;
    use crate::netgroup::NetGroup;
    use crate::p2p_bounds::PeerId;

    const KEYS: (u64, u64) = (11, 22);

    fn select(candidates: &[super::EvictionCandidate]) -> Option<PeerId> {
        super::select_inbound_eviction_candidate(candidates.to_vec(), KEYS)
    }

    fn base_candidate(id: u64) -> super::EvictionCandidate {
        super::EvictionCandidate {
            peer: PeerId::new(id),
            connected_at_secs: 1_000 + id,
            min_ping_us: None,
            last_block_at_secs: None,
            last_tx_at_secs: None,
            connection: Connection::Inbound(NetGroup::Ipv4Prefix16([77, 10])),
            relay_txs: true,
            relevant_services: true,
            eviction_exempt: false,
            prefer_evict: false,
        }
    }

    fn filler_candidates(count: usize, start_id: u64) -> Vec<super::EvictionCandidate> {
        assert!(count <= crate::p2p_bounds::PEERS_COUNT_MAX);
        let mut list = Vec::with_capacity(count);
        for offset in 0..count {
            let id = start_id + u64::try_from(offset).unwrap();
            let mut candidate = base_candidate(id);
            candidate.connected_at_secs = 10_000 + id;
            list.push(candidate);
        }
        list
    }

    #[test]
    fn empty_non_inbound_and_all_exempt_return_none() {
        assert_eq!(select(&[]), None);

        let mut non_inbound = filler_candidates(30, 1);
        for candidate in &mut non_inbound {
            candidate.connection = Connection::Outbound;
        }
        assert_eq!(select(&non_inbound), None);

        let mut all_exempt = filler_candidates(30, 1);
        for candidate in &mut all_exempt {
            candidate.eviction_exempt = true;
        }
        assert_eq!(select(&all_exempt), None);
    }

    #[test]
    fn exempt_and_non_inbound_peers_are_never_evicted_and_do_not_consume_protection() {
        let mut candidates = filler_candidates(21, 1);
        let mut exempt = base_candidate(100);
        exempt.connected_at_secs = 99_999;
        exempt.eviction_exempt = true;
        candidates.push(exempt);

        let mut outbound = base_candidate(101);
        outbound.connected_at_secs = 99_999;
        outbound.connection = Connection::Outbound;
        candidates.push(outbound);

        let victim = select(&candidates).unwrap();
        assert_ne!(victim, PeerId::new(100));
        assert_ne!(victim, PeerId::new(101));
    }

    #[test]
    fn twenty_full_relay_candidates_are_all_protected() {
        let candidates = filler_candidates(20, 1);
        assert_eq!(select(&candidates), None);

        let twenty_one = filler_candidates(21, 1);
        assert!(select(&twenty_one).is_some());
    }

    #[test]
    fn pass_1_protects_four_highest_keyed_netgroups() {
        let mut peers = filler_candidates(21, 1);
        for peer in &mut peers {
            let prefix = u8::try_from(peer.peer.get()).unwrap();
            peer.connection = Connection::Inbound(NetGroup::Ipv4Prefix16([77, prefix]));
        }
        peers.sort_by_key(|peer| peer.connection.keyed_netgroup(KEYS));
        for (index, peer) in peers.iter_mut().enumerate() {
            peer.connected_at_secs = 1_000 + u64::try_from(index).unwrap();
        }
        let expected = peers[16].peer;
        assert_eq!(select(&peers), Some(expected));
        peers.reverse();
        assert_eq!(select(&peers), Some(expected));
    }

    #[test]
    fn pass_2_protects_eight_lowest_min_ping_peers() {
        let mut candidates = filler_candidates(25, 1);
        let protected_ids: Vec<u64> = (301..=308).collect();
        for (idx, &id) in protected_ids.iter().enumerate() {
            let mut peer = base_candidate(id);
            peer.connected_at_secs = 90_000 + u64::try_from(idx).unwrap();
            peer.min_ping_us = Some(1_000 + u64::try_from(idx).unwrap() * 100);
            candidates.push(peer);
        }

        let mut slower_ninth = base_candidate(309);
        slower_ninth.connected_at_secs = 80_000;
        slower_ninth.min_ping_us = Some(50_000);
        candidates.push(slower_ninth);

        let victim = select(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(309));
    }

    #[test]
    fn pass_3_protects_four_most_recent_tx_relay_peers() {
        let mut candidates = filler_candidates(25, 1);
        let protected_ids = [401_u64, 402, 403, 404];
        for (idx, &id) in protected_ids.iter().enumerate() {
            let mut peer = base_candidate(id);
            peer.connected_at_secs = 90_000 + u64::try_from(idx).unwrap();
            peer.last_tx_at_secs = Some(50_000 + u64::try_from(idx).unwrap());
            candidates.push(peer);
        }

        let mut older_fifth = base_candidate(405);
        older_fifth.connected_at_secs = 80_000;
        older_fifth.last_tx_at_secs = Some(40_000);
        candidates.push(older_fifth);

        let victim = select(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(405));
    }

    #[test]
    fn equal_tx_times_favor_transaction_relay_before_uptime() {
        let mut peers = filler_candidates(21, 1);
        for peer in &mut peers[12..17] {
            peer.relay_txs = false;
            peer.relevant_services = false;
        }
        for peer in &mut peers[17..] {
            peer.relevant_services = false;
        }
        assert_eq!(select(&peers), Some(PeerId::new(17)));
        peers[16].last_tx_at_secs = Some(20_000);
        assert_eq!(select(&peers), Some(PeerId::new(21)));
    }

    #[test]
    fn equal_block_times_favor_relevant_services_before_uptime() {
        let mut peers = filler_candidates(21, 1);
        for peer in &mut peers[16..20] {
            peer.relevant_services = false;
        }
        assert_eq!(select(&peers), Some(PeerId::new(20)));
        for peer in &mut peers[16..20] {
            peer.last_block_at_secs = Some(20_000);
        }
        assert_eq!(select(&peers), Some(PeerId::new(21)));
    }

    #[test]
    fn block_relay_only_checks_services_within_the_eight_most_recent() {
        let mut peers = filler_candidates(9, 1);
        for peer in &mut peers {
            peer.relay_txs = false;
            peer.last_block_at_secs = Some(20_000 + peer.peer.get());
        }
        peers[8].relevant_services = false;
        super::protect_block_relay_only(&mut peers);
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[0].peer, PeerId::new(1));
        assert_eq!(peers[1].peer, PeerId::new(9));
    }

    #[test]
    fn pass_4_protects_up_to_eight_block_relay_only_peers_with_relevant_services() {
        let mut candidates = filler_candidates(25, 1);
        for idx in 0..8_u64 {
            let mut peer = base_candidate(501 + idx);
            peer.connected_at_secs = 90_000 + idx;
            peer.relay_txs = false;
            peer.relevant_services = true;
            peer.last_block_at_secs = Some(60_000 + idx);
            candidates.push(peer);
        }

        let mut irrelevant = base_candidate(520);
        irrelevant.connected_at_secs = 80_000;
        irrelevant.relay_txs = false;
        irrelevant.relevant_services = false;
        irrelevant.last_block_at_secs = None;
        candidates.push(irrelevant);

        let victim = select(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(520));
    }

    #[test]
    fn pass_5_protects_four_most_recent_block_peers() {
        let mut candidates = filler_candidates(25, 1);
        for idx in 0..4_u64 {
            let mut peer = base_candidate(601 + idx);
            peer.connected_at_secs = 90_000 + idx;
            peer.last_block_at_secs = Some(70_000 + idx);
            candidates.push(peer);
        }

        let mut older_block_fifth = base_candidate(605);
        older_block_fifth.connected_at_secs = 80_000;
        older_block_fifth.last_block_at_secs = Some(60_000);
        candidates.push(older_block_fifth);

        let victim = select(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(605));
    }

    #[test]
    fn pass_6_protects_local_and_tor_by_ratio_and_remaining_by_longest_uptime() {
        let mut peers = filler_candidates(13, 1);
        peers[9].connection = Connection::Inbound(NetGroup::Local);
        for peer in &mut peers[10..] {
            peer.connection = Connection::Inbound(NetGroup::TorV3(3));
        }
        super::protect_by_ratio_and_uptime(&mut peers);
        assert_eq!(peers.len(), 7);
        assert_eq!(
            peers.iter().map(|peer| peer.peer.get()).collect::<Vec<_>>(),
            [13, 9, 8, 7, 6, 5, 4]
        );
    }

    #[test]
    fn inbound_onion_and_local_share_the_ratio_budget_even_behind_one_proxy() {
        let mut peers = filler_candidates(8, 1);
        for peer in &mut peers[4..7] {
            peer.connection = Connection::Inbound(NetGroup::Local);
        }
        peers[7].connection = Connection::InboundOnion;
        assert_ne!(
            peers[4].connection.keyed_netgroup((11, 22)),
            peers[7].connection.keyed_netgroup((11, 22))
        );
        super::protect_by_ratio_and_uptime(&mut peers);
        assert_eq!(peers.len(), 4);
        assert_eq!(
            peers.iter().map(|peer| peer.peer.get()).collect::<Vec<_>>(),
            [7, 6, 4, 3]
        );
    }

    #[test]
    fn prefer_evict_targets_preferred_candidates_after_protections() {
        let mut candidates = filler_candidates(26, 1);
        candidates[20].connected_at_secs = 50_000;
        candidates[20].prefer_evict = true;
        candidates[25].connected_at_secs = 90_000;
        candidates[25].prefer_evict = false;

        let victim = select(&candidates).unwrap();
        assert_eq!(victim, candidates[20].peer);
    }

    #[test]
    fn final_selection_evicts_newest_peer_from_largest_netgroup_with_deterministic_tie_break() {
        let mut candidates = filler_candidates(27, 1);
        let mut groups =
            [11, 20, 99].map(|prefix| Connection::Inbound(NetGroup::Ipv4Prefix16([prefix, 1])));
        groups.sort_by_key(|group| group.keyed_netgroup(KEYS));
        for peer in &mut candidates[..24] {
            peer.connection = groups[2];
        }
        for peer in &mut candidates[24..26] {
            peer.connected_at_secs = 20_000;
            peer.connection = groups[1];
        }
        candidates[26].connected_at_secs = 30_000;
        candidates[26].connection = groups[0];

        let victim_first = select(&candidates).unwrap();
        let mut reversed = candidates.clone();
        reversed.reverse();
        let victim_second = select(&reversed).unwrap();
        assert_eq!(victim_first, PeerId::new(26));
        assert_eq!(victim_second, PeerId::new(26));
    }

    #[test]
    fn keyed_netgroup_depends_on_keys_and_group() {
        let g1 = NetGroup::Ipv4Prefix16([1, 2]);
        let g2 = NetGroup::Ipv4Prefix16([1, 3]);
        assert_eq!(
            Connection::Inbound(g1).keyed_netgroup((11, 22)),
            Connection::Inbound(g1).keyed_netgroup((11, 22))
        );
        assert_ne!(
            Connection::Inbound(g1).keyed_netgroup((11, 22)),
            Connection::Inbound(g2).keyed_netgroup((11, 22))
        );
        assert_ne!(
            Connection::Inbound(g1).keyed_netgroup((11, 22)),
            Connection::Inbound(g1).keyed_netgroup((33, 44))
        );
    }
}
