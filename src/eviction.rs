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
    pub peer: crate::p2p_bounds::PeerId,
    pub connected_at_secs: u64,
    pub min_ping_us: Option<u64>,
    pub last_block_at_secs: Option<u64>,
    pub last_tx_at_secs: Option<u64>,
    pub keyed_netgroup: u64,
    pub group: crate::netgroup::NetGroup,
    pub relay_txs: bool,
    pub relevant_services: bool,
    pub is_inbound: bool,
    pub eviction_exempt: bool,
    pub prefer_evict: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum DisadvantagedNetwork {
    Local,
    TorV3,
}

const fn disadvantaged_network(group: crate::netgroup::NetGroup) -> Option<DisadvantagedNetwork> {
    match group {
        crate::netgroup::NetGroup::Local => Some(DisadvantagedNetwork::Local),
        crate::netgroup::NetGroup::TorV3(_) => Some(DisadvantagedNetwork::TorV3),
        crate::netgroup::NetGroup::Asn(_)
        | crate::netgroup::NetGroup::Ipv4Prefix16(_)
        | crate::netgroup::NetGroup::Ipv6Prefix32(_) => None,
    }
}

pub fn keyed_netgroup(group: crate::netgroup::NetGroup, keys: (u64, u64)) -> u64 {
    let bytes = group.to_bytes();
    assert_eq!(bytes.len(), crate::netgroup::NET_GROUP_BYTES);
    bitcoin_hashes::siphash24::Hash::hash_to_u64_with_keys(keys.0, keys.1, &bytes)
}

fn protect_last_k<F>(candidates: &mut Vec<EvictionCandidate>, count_max: usize, mut compare: F)
where
    F: FnMut(&EvictionCandidate, &EvictionCandidate) -> std::cmp::Ordering,
{
    let len_before = candidates.len();
    assert!(len_before <= crate::p2p_bounds::PEERS_COUNT_MAX);
    candidates.sort_by(|a, b| compare(a, b));
    let keep = len_before.saturating_sub(count_max);
    candidates.truncate(keep);
    assert!(candidates.len() <= len_before);
    assert_eq!(candidates.len(), len_before.saturating_sub(count_max));
}

fn protect_block_relay_only(candidates: &mut Vec<EvictionCandidate>) {
    let len_before = candidates.len();
    assert!(len_before <= crate::p2p_bounds::PEERS_COUNT_MAX);
    candidates.sort_by(|a, b| {
        let a_eligible = !a.relay_txs && a.relevant_services;
        let b_eligible = !b.relay_txs && b.relevant_services;
        (
            a_eligible,
            a.last_block_at_secs,
            std::cmp::Reverse(a.connected_at_secs),
            std::cmp::Reverse(a.peer),
        )
            .cmp(&(
                b_eligible,
                b.last_block_at_secs,
                std::cmp::Reverse(b.connected_at_secs),
                std::cmp::Reverse(b.peer),
            ))
    });
    let mut eligible_tail = 0_usize;
    for candidate in candidates.iter().rev() {
        if eligible_tail == PROTECT_BY_BLOCK_RELAY_ONLY {
            break;
        }
        if !candidate.relay_txs && candidate.relevant_services {
            eligible_tail += 1;
        } else {
            break;
        }
    }
    assert!(eligible_tail <= PROTECT_BY_BLOCK_RELAY_ONLY);
    candidates.truncate(len_before - eligible_tail);
    assert_eq!(candidates.len(), len_before - eligible_tail);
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
        match disadvantaged_network(candidate.group) {
            Some(DisadvantagedNetwork::Local) => local_count += 1,
            Some(DisadvantagedNetwork::TorV3) => tor_count += 1,
            None => {}
        }
    }
    assert!(local_count + tor_count <= len_before);

    let mut networks = [(DisadvantagedNetwork::Local, 0_usize); 2];
    let mut network_len = 0_usize;
    if local_count > 0 {
        networks[network_len] = (DisadvantagedNetwork::Local, local_count);
        network_len += 1;
    }
    if tor_count > 0 {
        networks[network_len] = (DisadvantagedNetwork::TorV3, tor_count);
        network_len += 1;
    }
    let active_networks = &mut networks[..network_len];
    active_networks.sort_by_key(|&(network, count)| (count, network));

    let mut protected_disadvantaged = 0_usize;
    for (index, &(network, count)) in active_networks.iter().enumerate() {
        let remaining_networks = active_networks.len() - index;
        assert!(remaining_networks >= 1);
        let remaining_slots = max_disadvantaged - protected_disadvantaged;
        let quota = remaining_slots.div_ceil(remaining_networks).min(count);
        if quota > 0 {
            protect_last_k(candidates, quota, |a, b| {
                let a_match = disadvantaged_network(a.group) == Some(network);
                let b_match = disadvantaged_network(b.group) == Some(network);
                (
                    a_match,
                    std::cmp::Reverse(a.connected_at_secs),
                    std::cmp::Reverse(a.peer),
                )
                    .cmp(&(
                        b_match,
                        std::cmp::Reverse(b.connected_at_secs),
                        std::cmp::Reverse(b.peer),
                    ))
            });
            protected_disadvantaged += quota;
        }
    }
    assert!(protected_disadvantaged <= max_disadvantaged);

    let remaining_uptime = total_protect - protected_disadvantaged;
    if remaining_uptime > 0 {
        protect_last_k(candidates, remaining_uptime, |a, b| {
            (
                std::cmp::Reverse(a.connected_at_secs),
                std::cmp::Reverse(a.peer),
            )
                .cmp(&(
                    std::cmp::Reverse(b.connected_at_secs),
                    std::cmp::Reverse(b.peer),
                ))
        });
    }
    assert_eq!(candidates.len(), len_before - total_protect);
}

pub fn select_inbound_eviction_candidate(
    candidates: &[EvictionCandidate],
) -> Option<crate::p2p_bounds::PeerId> {
    assert!(candidates.len() <= crate::p2p_bounds::PEERS_COUNT_MAX);

    let mut remaining: Vec<EvictionCandidate> = candidates
        .iter()
        .copied()
        .filter(|candidate| candidate.is_inbound && !candidate.eviction_exempt)
        .collect();
    assert!(remaining.len() <= candidates.len());
    if remaining.is_empty() {
        return None;
    }

    protect_last_k(&mut remaining, PROTECT_BY_NETGROUP, |a, b| {
        (
            a.keyed_netgroup,
            std::cmp::Reverse(a.connected_at_secs),
            std::cmp::Reverse(a.peer),
        )
            .cmp(&(
                b.keyed_netgroup,
                std::cmp::Reverse(b.connected_at_secs),
                std::cmp::Reverse(b.peer),
            ))
    });

    protect_last_k(&mut remaining, PROTECT_BY_MIN_PING, |a, b| {
        (
            std::cmp::Reverse(a.min_ping_us.unwrap_or(u64::MAX)),
            std::cmp::Reverse(a.connected_at_secs),
            std::cmp::Reverse(a.peer),
        )
            .cmp(&(
                std::cmp::Reverse(b.min_ping_us.unwrap_or(u64::MAX)),
                std::cmp::Reverse(b.connected_at_secs),
                std::cmp::Reverse(b.peer),
            ))
    });

    protect_last_k(&mut remaining, PROTECT_BY_TX_TIME, |a, b| {
        (
            a.last_tx_at_secs,
            std::cmp::Reverse(a.connected_at_secs),
            std::cmp::Reverse(a.peer),
        )
            .cmp(&(
                b.last_tx_at_secs,
                std::cmp::Reverse(b.connected_at_secs),
                std::cmp::Reverse(b.peer),
            ))
    });

    protect_block_relay_only(&mut remaining);

    protect_last_k(&mut remaining, PROTECT_BY_BLOCK_TIME, |a, b| {
        (
            a.last_block_at_secs,
            std::cmp::Reverse(a.connected_at_secs),
            std::cmp::Reverse(a.peer),
        )
            .cmp(&(
                b.last_block_at_secs,
                std::cmp::Reverse(b.connected_at_secs),
                std::cmp::Reverse(b.peer),
            ))
    });

    protect_by_ratio_and_uptime(&mut remaining);

    if remaining.is_empty() {
        return None;
    }

    if remaining.iter().any(|candidate| candidate.prefer_evict) {
        remaining.retain(|candidate| candidate.prefer_evict);
    }
    assert!(!remaining.is_empty());

    let mut group_counts: std::collections::BTreeMap<crate::netgroup::NetGroup, usize> =
        std::collections::BTreeMap::new();
    for candidate in &remaining {
        *group_counts.entry(candidate.group).or_insert(0) += 1;
    }
    let max_count = group_counts
        .values()
        .copied()
        .max()
        .expect("non-empty remaining has at least one netgroup");
    assert!(max_count >= 1);

    let mut victim: Option<(u64, crate::p2p_bounds::PeerId)> = None;
    for candidate in &remaining {
        if group_counts.get(&candidate.group).copied() != Some(max_count) {
            continue;
        }
        let key = (candidate.connected_at_secs, candidate.peer);
        if victim.is_none_or(|current| key > current) {
            victim = Some(key);
        }
    }

    let selected = victim.map(|(_, peer)| peer);
    if let Some(peer) = selected {
        let matched = candidates.iter().find(|candidate| candidate.peer == peer);
        assert!(matched.is_some());
        let entry = matched.expect("selected victim exists in input");
        assert!(entry.is_inbound);
        assert!(!entry.eviction_exempt);
    }
    selected
}

#[cfg(test)]
mod tests {
    use crate::netgroup::NetGroup;
    use crate::p2p_bounds::PeerId;

    fn base_candidate(id: u64) -> super::EvictionCandidate {
        super::EvictionCandidate {
            peer: PeerId::new(id),
            connected_at_secs: 1_000 + id,
            min_ping_us: None,
            last_block_at_secs: None,
            last_tx_at_secs: None,
            keyed_netgroup: 100,
            group: NetGroup::Ipv4Prefix16([10, 1]),
            relay_txs: true,
            relevant_services: true,
            is_inbound: true,
            eviction_exempt: false,
            prefer_evict: false,
        }
    }

    fn filler_candidates(count: usize, start_id: u64) -> Vec<super::EvictionCandidate> {
        let mut list = Vec::with_capacity(count);
        for offset in 0..count {
            let id = start_id + u64::try_from(offset).unwrap();
            let mut candidate = base_candidate(id);
            candidate.connected_at_secs = 10_000 + id;
            candidate.group = NetGroup::Ipv4Prefix16([77, 10]);
            candidate.keyed_netgroup = 10;
            list.push(candidate);
        }
        list
    }

    #[test]
    fn empty_non_inbound_and_all_exempt_return_none() {
        assert_eq!(super::select_inbound_eviction_candidate(&[]), None);

        let mut non_inbound = filler_candidates(30, 1);
        for candidate in &mut non_inbound {
            candidate.is_inbound = false;
        }
        assert_eq!(super::select_inbound_eviction_candidate(&non_inbound), None);

        let mut all_exempt = filler_candidates(30, 1);
        for candidate in &mut all_exempt {
            candidate.eviction_exempt = true;
        }
        assert_eq!(super::select_inbound_eviction_candidate(&all_exempt), None);
    }

    #[test]
    fn exempt_and_non_inbound_peers_are_never_evicted_and_do_not_consume_protection() {
        let mut candidates = filler_candidates(21, 1);
        let mut exempt = base_candidate(100);
        exempt.connected_at_secs = 99_999;
        exempt.group = NetGroup::Ipv4Prefix16([77, 10]);
        exempt.keyed_netgroup = 0;
        exempt.eviction_exempt = true;
        candidates.push(exempt);

        let mut outbound = base_candidate(101);
        outbound.connected_at_secs = 99_999;
        outbound.group = NetGroup::Ipv4Prefix16([77, 10]);
        outbound.keyed_netgroup = 0;
        outbound.is_inbound = false;
        candidates.push(outbound);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_ne!(victim, PeerId::new(100));
        assert_ne!(victim, PeerId::new(101));
    }

    #[test]
    fn twenty_full_relay_candidates_are_all_protected() {
        let candidates = filler_candidates(20, 1);
        assert_eq!(super::select_inbound_eviction_candidate(&candidates), None);

        let twenty_one = filler_candidates(21, 1);
        assert!(super::select_inbound_eviction_candidate(&twenty_one).is_some());
    }

    #[test]
    fn pass_1_protects_four_highest_keyed_netgroups() {
        let mut candidates = filler_candidates(25, 1);
        let protected_ids = [201_u64, 202, 203, 204];
        for (idx, &id) in protected_ids.iter().enumerate() {
            let mut peer = base_candidate(id);
            peer.connected_at_secs = 90_000 + u64::try_from(idx).unwrap();
            peer.group = NetGroup::Ipv4Prefix16([77, 10]);
            peer.keyed_netgroup = u64::MAX - u64::try_from(idx).unwrap();
            candidates.push(peer);
        }

        let mut unprotected_fifth = base_candidate(205);
        unprotected_fifth.connected_at_secs = 99_000;
        unprotected_fifth.group = NetGroup::Ipv4Prefix16([77, 10]);
        unprotected_fifth.keyed_netgroup = u64::MAX - 10;
        candidates.push(unprotected_fifth);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(205));
        for id in protected_ids {
            assert_ne!(victim, PeerId::new(id));
        }
    }

    #[test]
    fn pass_2_protects_eight_lowest_min_ping_peers() {
        let mut candidates = filler_candidates(25, 1);
        let protected_ids: Vec<u64> = (301..=308).collect();
        for (idx, &id) in protected_ids.iter().enumerate() {
            let mut peer = base_candidate(id);
            peer.connected_at_secs = 90_000 + u64::try_from(idx).unwrap();
            peer.group = NetGroup::Ipv4Prefix16([77, 10]);
            peer.min_ping_us = Some(1_000 + u64::try_from(idx).unwrap() * 100);
            peer.keyed_netgroup = 1;
            candidates.push(peer);
        }

        let mut slower_ninth = base_candidate(309);
        slower_ninth.connected_at_secs = 99_000;
        slower_ninth.group = NetGroup::Ipv4Prefix16([77, 10]);
        slower_ninth.min_ping_us = Some(50_000);
        slower_ninth.keyed_netgroup = 1;
        candidates.push(slower_ninth);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(309));
    }

    #[test]
    fn pass_3_protects_four_most_recent_tx_relay_peers() {
        let mut candidates = filler_candidates(25, 1);
        let protected_ids = [401_u64, 402, 403, 404];
        for (idx, &id) in protected_ids.iter().enumerate() {
            let mut peer = base_candidate(id);
            peer.connected_at_secs = 90_000 + u64::try_from(idx).unwrap();
            peer.group = NetGroup::Ipv4Prefix16([77, 10]);
            peer.last_tx_at_secs = Some(50_000 + u64::try_from(idx).unwrap());
            peer.keyed_netgroup = 1;
            candidates.push(peer);
        }

        let mut older_fifth = base_candidate(405);
        older_fifth.connected_at_secs = 99_000;
        older_fifth.group = NetGroup::Ipv4Prefix16([77, 10]);
        older_fifth.last_tx_at_secs = Some(40_000);
        older_fifth.keyed_netgroup = 1;
        candidates.push(older_fifth);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(405));
    }

    #[test]
    fn pass_4_protects_up_to_eight_block_relay_only_peers_with_relevant_services() {
        let mut candidates = filler_candidates(25, 1);
        for idx in 0..8_u64 {
            let mut peer = base_candidate(501 + idx);
            peer.connected_at_secs = 90_000 + idx;
            peer.group = NetGroup::Ipv4Prefix16([77, 10]);
            peer.relay_txs = false;
            peer.relevant_services = true;
            peer.last_block_at_secs = Some(60_000 + idx);
            peer.keyed_netgroup = 1;
            candidates.push(peer);
        }

        let mut irrelevant = base_candidate(520);
        irrelevant.connected_at_secs = 99_000;
        irrelevant.group = NetGroup::Ipv4Prefix16([77, 10]);
        irrelevant.relay_txs = false;
        irrelevant.relevant_services = false;
        irrelevant.last_block_at_secs = None;
        irrelevant.keyed_netgroup = 1;
        candidates.push(irrelevant);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(520));
    }

    #[test]
    fn pass_5_protects_four_most_recent_block_peers() {
        let mut candidates = filler_candidates(25, 1);
        for idx in 0..4_u64 {
            let mut peer = base_candidate(601 + idx);
            peer.connected_at_secs = 90_000 + idx;
            peer.group = NetGroup::Ipv4Prefix16([77, 10]);
            peer.last_block_at_secs = Some(70_000 + idx);
            peer.keyed_netgroup = 1;
            candidates.push(peer);
        }

        let mut older_block_fifth = base_candidate(605);
        older_block_fifth.connected_at_secs = 99_000;
        older_block_fifth.group = NetGroup::Ipv4Prefix16([77, 10]);
        older_block_fifth.last_block_at_secs = Some(60_000);
        older_block_fifth.keyed_netgroup = 1;
        candidates.push(older_block_fifth);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, PeerId::new(605));
    }

    #[test]
    fn pass_6_protects_local_and_tor_by_ratio_and_remaining_by_longest_uptime() {
        let mut candidates = Vec::new();
        for idx in 0..20_u64 {
            let mut fixed = base_candidate(1 + idx);
            fixed.connected_at_secs = 1_000 + idx;
            fixed.keyed_netgroup = 1_000_000 + idx;
            fixed.min_ping_us = Some(100 + idx);
            fixed.last_tx_at_secs = Some(50_000 + idx);
            fixed.last_block_at_secs = Some(50_000 + idx);
            fixed.group = NetGroup::Ipv4Prefix16([11, u8::try_from(idx + 1).unwrap()]);
            candidates.push(fixed);
        }

        for idx in 0..10_u64 {
            let mut clearnet = base_candidate(100 + idx);
            clearnet.connected_at_secs = 2_000 + idx;
            clearnet.keyed_netgroup = 1;
            clearnet.group = NetGroup::Ipv4Prefix16([88, 1]);
            candidates.push(clearnet);
        }

        let mut local_peer = base_candidate(200);
        local_peer.connected_at_secs = 9_000;
        local_peer.keyed_netgroup = 1;
        local_peer.group = NetGroup::Local;
        candidates.push(local_peer);

        let mut tor_peer = base_candidate(201);
        tor_peer.connected_at_secs = 9_001;
        tor_peer.keyed_netgroup = 1;
        tor_peer.group = NetGroup::TorV3(3);
        candidates.push(tor_peer);

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_ne!(victim, PeerId::new(200));
        assert_ne!(victim, PeerId::new(201));
        assert_eq!(victim, PeerId::new(109));
    }

    #[test]
    fn prefer_evict_targets_preferred_candidates_after_protections() {
        let mut candidates = filler_candidates(26, 1);
        candidates[20].connected_at_secs = 50_000;
        candidates[20].prefer_evict = true;
        candidates[25].connected_at_secs = 90_000;
        candidates[25].prefer_evict = false;

        let victim = super::select_inbound_eviction_candidate(&candidates).unwrap();
        assert_eq!(victim, candidates[20].peer);
    }

    #[test]
    fn final_selection_evicts_newest_peer_from_largest_netgroup_with_deterministic_tie_break() {
        let mut candidates = Vec::new();
        for idx in 0..20_u64 {
            let mut fixed = base_candidate(1 + idx);
            fixed.connected_at_secs = 1_000 + idx;
            fixed.keyed_netgroup = 1_000_000 + idx;
            fixed.min_ping_us = Some(100 + idx);
            fixed.last_tx_at_secs = Some(50_000 + idx);
            fixed.last_block_at_secs = Some(50_000 + idx);
            fixed.group = NetGroup::Ipv4Prefix16([12, u8::try_from(idx + 1).unwrap()]);
            candidates.push(fixed);
        }

        for idx in 0..4_u64 {
            let mut old_clearnet = base_candidate(100 + idx);
            old_clearnet.connected_at_secs = 2_000 + idx;
            old_clearnet.keyed_netgroup = 1;
            old_clearnet.group = NetGroup::Ipv4Prefix16([20, u8::try_from(idx + 1).unwrap()]);
            candidates.push(old_clearnet);
        }

        let mut tie_a = base_candidate(300);
        tie_a.connected_at_secs = 8_000;
        tie_a.keyed_netgroup = 1;
        tie_a.group = NetGroup::Ipv4Prefix16([99, 1]);
        candidates.push(tie_a);

        let mut tie_b = base_candidate(305);
        tie_b.connected_at_secs = 8_000;
        tie_b.keyed_netgroup = 1;
        tie_b.group = NetGroup::Ipv4Prefix16([99, 1]);
        candidates.push(tie_b);

        let mut solo = base_candidate(400);
        solo.connected_at_secs = 9_999;
        solo.keyed_netgroup = 1;
        solo.group = NetGroup::Ipv4Prefix16([99, 2]);
        candidates.push(solo);

        let victim_first = super::select_inbound_eviction_candidate(&candidates).unwrap();
        let mut reversed = candidates.clone();
        reversed.reverse();
        let victim_second = super::select_inbound_eviction_candidate(&reversed).unwrap();
        assert_eq!(victim_first, PeerId::new(305));
        assert_eq!(victim_second, PeerId::new(305));
    }

    #[test]
    fn keyed_netgroup_depends_on_keys_and_group() {
        let g1 = NetGroup::Ipv4Prefix16([1, 2]);
        let g2 = NetGroup::Ipv4Prefix16([1, 3]);
        assert_eq!(
            super::keyed_netgroup(g1, (11, 22)),
            super::keyed_netgroup(g1, (11, 22))
        );
        assert_ne!(
            super::keyed_netgroup(g1, (11, 22)),
            super::keyed_netgroup(g2, (11, 22))
        );
        assert_ne!(
            super::keyed_netgroup(g1, (11, 22)),
            super::keyed_netgroup(g1, (33, 44))
        );
    }
}
