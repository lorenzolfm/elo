pub(crate) const TRIED_BUCKET_COUNT: usize = 256;

const _: () = assert!(TRIED_BUCKET_COUNT == 1 << 8);

pub(crate) const NEW_BUCKET_COUNT: usize = 1_024;

const _: () = assert!(NEW_BUCKET_COUNT == 1 << 10);

pub(crate) const BUCKET_SIZE: usize = 64;

const _: () = assert!(BUCKET_SIZE == 1 << 6);

pub(crate) const TRIED_CAPACITY: usize = TRIED_BUCKET_COUNT * BUCKET_SIZE;

const _: () = assert!(TRIED_CAPACITY == 16_384);

pub(crate) const NEW_CAPACITY: usize = NEW_BUCKET_COUNT * BUCKET_SIZE;

const _: () = assert!(NEW_CAPACITY == 65_536);

pub(crate) const TRIED_BUCKETS_PER_GROUP: u64 = 8;

const _: () = assert!(TRIED_BUCKETS_PER_GROUP >= 1);

pub(crate) const NEW_BUCKETS_PER_SOURCE_GROUP: u64 = 64;

const _: () = assert!(NEW_BUCKETS_PER_SOURCE_GROUP >= 1);

pub(crate) const NEW_BUCKETS_PER_ADDRESS: usize = 8;

const _: () = assert!(NEW_BUCKETS_PER_ADDRESS >= 1);

pub(crate) const HORIZON_SECS: u64 = 2_592_000;
pub(crate) const FUTURE_MARGIN_SECS: u64 = 600;
pub(crate) const RECENT_TRY_GRACE_SECS: u64 = 60;
pub(crate) const RECENT_TRY_DEPRIORITIZE_SECS: u64 = 600;
pub(crate) const RETRIES: u32 = 3;
pub(crate) const MAX_FAILURES: u32 = 10;
pub(crate) const MIN_FAIL_SECS: u64 = 604_800;
pub(crate) const REPLACEMENT_SECS: u64 = 14_400;
pub(crate) const TEST_WINDOW_SECS: u64 = 2_400;
pub(crate) const COLLISION_TRY_GRACE_SECS: u64 = 60;
pub(crate) const TRIED_COLLISIONS_MAX: usize = 10;

const ONLINE_WINDOW_SECS: u64 = 86_400;
const UPDATE_INTERVAL_ONLINE_SECS: u64 = 3_600;
const UPDATE_INTERVAL_OFFLINE_SECS: u64 = 86_400;
const CONNECTED_UPDATE_INTERVAL_SECS: u64 = 1_200;
const CHANCE_SCALE: u64 = 1_000_000;
const CHANCE_ATTEMPTS_CAP: u32 = 8;
const SELECT_ITERS_MAX: usize = 4_096;

const _: () = assert!(REPLACEMENT_SECS == 14_400);
const _: () = assert!(TEST_WINDOW_SECS == 2_400);
const _: () = assert!(TRIED_COLLISIONS_MAX == 10);
const _: () = assert!(SELECT_ITERS_MAX >= NEW_BUCKET_COUNT);

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
pub(crate) trait AddrRng {
    fn next_u64(&mut self) -> u64;
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum NetGroup {
    Asn(u32),
    Ipv4Prefix16([u8; 2]),
    Ipv6Prefix32([u8; 4]),
    Local,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
pub(crate) trait GroupMapper {
    fn group(&self, ip: std::net::IpAddr) -> NetGroup;
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct DefaultGroupMapper;

impl GroupMapper for DefaultGroupMapper {
    fn group(&self, ip: std::net::IpAddr) -> NetGroup {
        let canonical = ip.to_canonical();
        if !is_routable(canonical) {
            return NetGroup::Local;
        }
        match canonical {
            std::net::IpAddr::V4(v4) => {
                let [a, b, _, _] = v4.octets();
                NetGroup::Ipv4Prefix16([a, b])
            }
            std::net::IpAddr::V6(v6) => {
                let [a, b, c, d, ..] = v6.octets();
                NetGroup::Ipv6Prefix32([a, b, c, d])
            }
        }
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
pub(crate) fn is_routable(ip: std::net::IpAddr) -> bool {
    match ip.to_canonical() {
        std::net::IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let is_this_network = a == 0;
            let is_shared = a == 100 && (64..=127).contains(&b);
            let is_ietf_protocol = a == 192 && b == 0 && c == 0;
            let is_benchmarking = a == 198 && (18..=19).contains(&b);
            let is_reserved_high = a >= 240;
            !(is_this_network
                || v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || is_shared
                || is_ietf_protocol
                || is_benchmarking
                || v4.is_documentation()
                || v4.is_multicast()
                || is_reserved_high)
        }
        std::net::IpAddr::V6(v6) => {
            let [first, second, ..] = v6.segments();
            let is_documentation = first == 0x2001 && second == 0x0db8;
            let is_orchid =
                first == 0x2001 && (second & 0xfff0 == 0x0010 || second & 0xfff0 == 0x0020);
            !(v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || is_documentation
                || is_orchid)
        }
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
pub(crate) fn is_acceptable(
    addr: std::net::SocketAddr,
    network: crate::chainparams::Network,
) -> bool {
    if addr.port() == 0 {
        return false;
    }
    let ip = addr.ip().to_canonical();
    if ip.is_unspecified() {
        return false;
    }
    match network {
        crate::chainparams::Network::Regtest => true,
        crate::chainparams::Network::Mainnet
        | crate::chainparams::Network::Testnet4
        | crate::chainparams::Network::Signet => is_routable(ip),
    }
}

fn pick_index(draw: u64, len: usize) -> usize {
    let bound = u64::try_from(len).unwrap_or(1);
    usize::try_from(draw % bound).unwrap_or(0)
}

fn canonical_socket(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    std::net::SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn encode_group(group: NetGroup) -> [u8; 5] {
    match group {
        NetGroup::Asn(asn) => {
            let [b0, b1, b2, b3] = asn.to_le_bytes();
            [1, b0, b1, b2, b3]
        }
        NetGroup::Ipv4Prefix16([a, b]) => [2, a, b, 0, 0],
        NetGroup::Ipv6Prefix32([a, b, c, d]) => [3, a, b, c, d],
        NetGroup::Local => [4, 0, 0, 0, 0],
    }
}

fn encode_addr_key(addr: std::net::SocketAddr) -> [u8; 18] {
    let ip_bytes = match addr.ip().to_canonical() {
        std::net::IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(v6) => v6.octets(),
    };
    let port_bytes = addr.port().to_be_bytes();
    let mut out = [0_u8; 18];
    out[..16].copy_from_slice(&ip_bytes);
    out[16..18].copy_from_slice(&port_bytes);
    out
}

fn cheap_hash(parts: &[&[u8]]) -> u64 {
    let mut engine = bitcoin_hashes::sha256d::Hash::engine();
    for part in parts {
        bitcoin_hashes::HashEngine::input(&mut engine, part);
    }
    let digest = bitcoin_hashes::sha256d::Hash::from_engine(engine).to_byte_array();
    u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ])
}

fn tried_bucket(secret: &[u8; 32], addr: std::net::SocketAddr, group: NetGroup) -> usize {
    let addr_key = encode_addr_key(addr);
    let group_bytes = encode_group(group);
    let hash1 = cheap_hash(&[secret, &addr_key]);
    let slot = (hash1 % TRIED_BUCKETS_PER_GROUP).to_le_bytes();
    let hash2 = cheap_hash(&[secret, &group_bytes, &slot]);
    let bucket_count = u64::try_from(TRIED_BUCKET_COUNT).unwrap_or(256);
    usize::try_from(hash2 % bucket_count).unwrap_or(0)
}

fn new_bucket(secret: &[u8; 32], addr_group: NetGroup, source_group: NetGroup) -> usize {
    let addr_bytes = encode_group(addr_group);
    let source_bytes = encode_group(source_group);
    let hash1 = cheap_hash(&[secret, &addr_bytes, &source_bytes]);
    let slot = (hash1 % NEW_BUCKETS_PER_SOURCE_GROUP).to_le_bytes();
    let hash2 = cheap_hash(&[secret, &source_bytes, &slot]);
    let bucket_count = u64::try_from(NEW_BUCKET_COUNT).unwrap_or(1_024);
    usize::try_from(hash2 % bucket_count).unwrap_or(0)
}

fn bucket_position(
    secret: &[u8; 32],
    is_new: bool,
    bucket: usize,
    addr: std::net::SocketAddr,
) -> usize {
    let tag: [u8; 1] = if is_new { *b"N" } else { *b"K" };
    let bucket_u32 = u32::try_from(bucket).unwrap_or(0).to_le_bytes();
    let addr_key = encode_addr_key(addr);
    let hash = cheap_hash(&[secret, &tag, &bucket_u32, &addr_key]);
    let bucket_size = u64::try_from(BUCKET_SIZE).unwrap_or(64);
    usize::try_from(hash % bucket_size).unwrap_or(0)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct AddrId(u64);

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AddrEntry {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) services: u64,
    pub(crate) source: std::net::IpAddr,
    pub(crate) last_seen: u64,
    pub(crate) last_try: u64,
    pub(crate) last_count_attempt: u64,
    pub(crate) last_success: u64,
    pub(crate) attempts: u32,
    pub(crate) ref_count: usize,
    pub(crate) in_tried: bool,
}

impl AddrEntry {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn is_terrible(&self, now: u64) -> bool {
        if self.last_try > 0 && now.saturating_sub(self.last_try) <= RECENT_TRY_GRACE_SECS {
            return false;
        }
        if self.last_seen > now.saturating_add(FUTURE_MARGIN_SECS) {
            return true;
        }
        if now.saturating_sub(self.last_seen) > HORIZON_SECS {
            return true;
        }
        if self.last_success == 0 && self.attempts >= RETRIES {
            return true;
        }
        if now.saturating_sub(self.last_success) > MIN_FAIL_SECS && self.attempts >= MAX_FAILURES {
            return true;
        }
        false
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn chance_scaled(&self, now: u64) -> u64 {
        let mut chance = CHANCE_SCALE;
        if self.last_try > 0 && now.saturating_sub(self.last_try) < RECENT_TRY_DEPRIORITIZE_SECS {
            chance /= 100;
        }
        let capped = self.attempts.min(CHANCE_ATTEMPTS_CAP);
        for _ in 0..capped {
            chance = chance.saturating_mul(66) / 100;
        }
        chance
    }
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct SelectedAddr {
    pub(crate) addr: std::net::SocketAddr,
    pub(crate) services: u64,
    pub(crate) last_try: u64,
    pub(crate) from_tried: bool,
}

#[cfg_attr(
    not(test),
    expect(dead_code, reason = "wired to peer manager in #190-#193")
)]
pub(crate) struct AddrMan<G: GroupMapper> {
    secret_key: [u8; 32],
    network: crate::chainparams::Network,
    mapper: G,
    next_id: u64,
    last_good: u64,
    new_count: usize,
    tried_count: usize,
    new_buckets: Vec<[Option<AddrId>; BUCKET_SIZE]>,
    tried_buckets: Vec<[Option<AddrId>; BUCKET_SIZE]>,
    entries: std::collections::BTreeMap<AddrId, AddrEntry>,
    addr_to_id: std::collections::BTreeMap<std::net::SocketAddr, AddrId>,
    tried_collisions: std::collections::BTreeSet<AddrId>,
}

impl<G: GroupMapper> AddrMan<G> {
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn new(
        secret_key: [u8; 32],
        network: crate::chainparams::Network,
        mapper: G,
    ) -> Self {
        Self {
            secret_key,
            network,
            mapper,
            next_id: 1,
            last_good: 0,
            new_count: 0,
            tried_count: 0,
            new_buckets: vec![[None; BUCKET_SIZE]; NEW_BUCKET_COUNT],
            tried_buckets: vec![[None; BUCKET_SIZE]; TRIED_BUCKET_COUNT],
            entries: std::collections::BTreeMap::new(),
            addr_to_id: std::collections::BTreeMap::new(),
            tried_collisions: std::collections::BTreeSet::new(),
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn secret_key(&self) -> &[u8; 32] {
        &self.secret_key
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn len(&self) -> usize {
        self.new_count.saturating_add(self.tried_count)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn new_len(&self) -> usize {
        self.new_count
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn tried_len(&self) -> usize {
        self.tried_count
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn tried_collisions_len(&self) -> usize {
        self.tried_collisions.len()
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn get(&self, addr: std::net::SocketAddr) -> Option<&AddrEntry> {
        let canonical = canonical_socket(addr);
        let id = self.addr_to_id.get(&canonical)?;
        self.entries.get(id)
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn add(
        &mut self,
        addr: std::net::SocketAddr,
        services: u64,
        last_seen: u64,
        source: std::net::IpAddr,
        time_penalty_secs: u64,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> bool {
        if !is_acceptable(addr, self.network) {
            return false;
        }
        let canonical_addr = canonical_socket(addr);
        let canonical_source = source.to_canonical();
        let penalty = if canonical_addr.ip() == canonical_source {
            0
        } else {
            time_penalty_secs
        };

        let id = if let Some(&existing_id) = self.addr_to_id.get(&canonical_addr) {
            let Some(entry) = self.entries.get_mut(&existing_id) else {
                return false;
            };
            let currently_online = now.saturating_sub(last_seen) < ONLINE_WINDOW_SECS;
            let update_interval = if currently_online {
                UPDATE_INTERVAL_ONLINE_SECS
            } else {
                UPDATE_INTERVAL_OFFLINE_SECS
            };
            if entry
                .last_seen
                .saturating_add(update_interval)
                .saturating_add(penalty)
                < last_seen
            {
                entry.last_seen = last_seen.saturating_sub(penalty);
            }
            entry.services |= services;
            if last_seen <= entry.last_seen {
                return false;
            }
            if entry.in_tried {
                return false;
            }
            if entry.ref_count >= NEW_BUCKETS_PER_ADDRESS {
                return false;
            }
            let shift = u32::try_from(entry.ref_count).unwrap_or(0);
            let factor = 1_u64 << shift;
            if !rng.next_u64().is_multiple_of(factor) {
                return false;
            }
            existing_id
        } else {
            let new_id = AddrId(self.next_id);
            self.next_id = self.next_id.saturating_add(1);
            let entry = AddrEntry {
                addr: canonical_addr,
                services,
                source: canonical_source,
                last_seen: last_seen.saturating_sub(penalty),
                last_try: 0,
                last_count_attempt: 0,
                last_success: 0,
                attempts: 0,
                ref_count: 0,
                in_tried: false,
            };
            self.entries.insert(new_id, entry);
            self.addr_to_id.insert(canonical_addr, new_id);
            self.new_count = self.new_count.saturating_add(1);
            new_id
        };

        let addr_group = self.mapper.group(canonical_addr.ip());
        let source_group = self.mapper.group(canonical_source);
        let bucket = new_bucket(&self.secret_key, addr_group, source_group);
        let pos = bucket_position(&self.secret_key, true, bucket, canonical_addr);

        let slot = self.new_buckets[bucket][pos];
        if slot == Some(id) {
            return false;
        }
        let mut insert = slot.is_none();
        if let Some(existing_id) = slot {
            let candidate_ref_count = self.entries.get(&id).map_or(0, |entry| entry.ref_count);
            let can_evict = self.entries.get(&existing_id).is_some_and(|existing| {
                existing.is_terrible(now) || (existing.ref_count > 1 && candidate_ref_count == 0)
            });
            if can_evict {
                insert = true;
            }
        }
        if insert {
            self.clear_new(bucket, pos);
            if let Some(entry) = self.entries.get_mut(&id) {
                entry.ref_count = entry.ref_count.saturating_add(1);
                self.new_buckets[bucket][pos] = Some(id);
            }
        } else if self
            .entries
            .get(&id)
            .is_some_and(|entry| entry.ref_count == 0)
        {
            self.delete_entry(id);
        }
        insert
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn good(
        &mut self,
        addr: std::net::SocketAddr,
        test_before_evict: bool,
        now: u64,
    ) -> bool {
        self.last_good = now;
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return false;
        };
        let in_tried = {
            let Some(entry) = self.entries.get_mut(&id) else {
                return false;
            };
            entry.last_success = now;
            entry.last_try = now;
            entry.attempts = 0;
            entry.in_tried
        };
        if in_tried {
            return false;
        }

        let group = self.mapper.group(canonical.ip());
        let bucket = tried_bucket(&self.secret_key, canonical, group);
        let pos = bucket_position(&self.secret_key, false, bucket, canonical);

        if test_before_evict && self.tried_buckets[bucket][pos].is_some() {
            if self.tried_collisions.len() < TRIED_COLLISIONS_MAX {
                self.tried_collisions.insert(id);
            }
            return false;
        }
        self.make_tried(id, bucket, pos);
        true
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn attempt(&mut self, addr: std::net::SocketAddr, count_failure: bool, now: u64) {
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return;
        };
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        entry.last_try = now;
        if count_failure && entry.last_count_attempt < self.last_good {
            entry.last_count_attempt = now;
            entry.attempts = entry.attempts.saturating_add(1);
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn connected(&mut self, addr: std::net::SocketAddr, now: u64) {
        let canonical = canonical_socket(addr);
        let Some(&id) = self.addr_to_id.get(&canonical) else {
            return;
        };
        let Some(entry) = self.entries.get_mut(&id) else {
            return;
        };
        if now.saturating_sub(entry.last_seen) > CONNECTED_UPDATE_INTERVAL_SECS {
            entry.last_seen = now;
        }
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn select(
        &self,
        new_only: bool,
        now: u64,
        rng: &mut impl AddrRng,
    ) -> Option<SelectedAddr> {
        if self.len() == 0 {
            return None;
        }
        if new_only && self.new_count == 0 {
            return None;
        }
        let search_tried = if new_only || self.tried_count == 0 {
            false
        } else if self.new_count == 0 {
            true
        } else {
            (rng.next_u64() & 1) == 0
        };

        let bucket_count = if search_tried {
            TRIED_BUCKET_COUNT
        } else {
            NEW_BUCKET_COUNT
        };
        let mut chance_factor_pct = 100_u64;
        for _ in 0..SELECT_ITERS_MAX {
            let bucket = pick_index(rng.next_u64(), bucket_count);
            let start_pos = pick_index(rng.next_u64(), BUCKET_SIZE);
            if let Some(id) = self.find_in_bucket(search_tried, bucket, start_pos)
                && let Some(entry) = self.entries.get(&id)
            {
                let threshold = entry.chance_scaled(now).saturating_mul(chance_factor_pct) / 100;
                if (rng.next_u64() % CHANCE_SCALE) < threshold {
                    return Some(SelectedAddr {
                        addr: entry.addr,
                        services: entry.services,
                        last_try: entry.last_try,
                        from_tried: search_tried,
                    });
                }
                chance_factor_pct = chance_factor_pct.saturating_mul(120) / 100;
            }
        }

        let start_bucket = pick_index(rng.next_u64(), bucket_count);
        for offset in 0..bucket_count {
            let bucket = (start_bucket + offset) % bucket_count;
            if let Some(id) = self.find_in_bucket(search_tried, bucket, 0)
                && let Some(entry) = self.entries.get(&id)
            {
                return Some(SelectedAddr {
                    addr: entry.addr,
                    services: entry.services,
                    last_try: entry.last_try,
                    from_tried: search_tried,
                });
            }
        }
        None
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn select_tried_collision(
        &mut self,
        rng: &mut impl AddrRng,
    ) -> Option<SelectedAddr> {
        let count = self.tried_collisions.len();
        if count == 0 {
            return None;
        }
        let count_u64 = u64::try_from(count).unwrap_or(1);
        let pick = usize::try_from(rng.next_u64() % count_u64).unwrap_or(0);
        let new_id = *self.tried_collisions.iter().nth(pick)?;
        let Some(new_entry) = self.entries.get(&new_id) else {
            self.tried_collisions.remove(&new_id);
            return None;
        };
        let group = self.mapper.group(new_entry.addr.ip());
        let bucket = tried_bucket(&self.secret_key, new_entry.addr, group);
        let pos = bucket_position(&self.secret_key, false, bucket, new_entry.addr);
        let old_id = self.tried_buckets[bucket][pos]?;
        let old_entry = self.entries.get(&old_id)?;
        Some(SelectedAddr {
            addr: old_entry.addr,
            services: old_entry.services,
            last_try: old_entry.last_try,
            from_tried: true,
        })
    }

    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "wired to peer manager in #190-#193")
    )]
    pub(crate) fn resolve_collisions(&mut self, now: u64) {
        let pending: Vec<AddrId> = self.tried_collisions.iter().copied().collect();
        for new_id in pending {
            let Some(&new_entry) = self.entries.get(&new_id) else {
                self.tried_collisions.remove(&new_id);
                continue;
            };
            if new_entry.in_tried {
                self.tried_collisions.remove(&new_id);
                continue;
            }
            let group = self.mapper.group(new_entry.addr.ip());
            let bucket = tried_bucket(&self.secret_key, new_entry.addr, group);
            let pos = bucket_position(&self.secret_key, false, bucket, new_entry.addr);
            match self.tried_buckets[bucket][pos] {
                None => {
                    self.good(new_entry.addr, false, now);
                    self.tried_collisions.remove(&new_id);
                }
                Some(old_id) => {
                    let Some(&old_entry) = self.entries.get(&old_id) else {
                        self.tried_collisions.remove(&new_id);
                        continue;
                    };
                    if old_entry.last_success > 0
                        && now.saturating_sub(old_entry.last_success) < REPLACEMENT_SECS
                    {
                        self.tried_collisions.remove(&new_id);
                    } else if old_entry.last_try > 0
                        && now.saturating_sub(old_entry.last_try) < REPLACEMENT_SECS
                    {
                        if now.saturating_sub(old_entry.last_try) > COLLISION_TRY_GRACE_SECS {
                            self.good(new_entry.addr, false, now);
                            self.tried_collisions.remove(&new_id);
                        }
                    } else if now.saturating_sub(new_entry.last_success) > TEST_WINDOW_SECS {
                        self.good(new_entry.addr, false, now);
                        self.tried_collisions.remove(&new_id);
                    }
                }
            }
        }
    }

    fn find_in_bucket(
        &self,
        search_tried: bool,
        bucket: usize,
        start_pos: usize,
    ) -> Option<AddrId> {
        let slots = if search_tried {
            &self.tried_buckets[bucket]
        } else {
            &self.new_buckets[bucket]
        };
        for offset in 0..BUCKET_SIZE {
            let pos = (start_pos + offset) % BUCKET_SIZE;
            if let Some(id) = slots[pos] {
                return Some(id);
            }
        }
        None
    }

    fn clear_new(&mut self, bucket: usize, pos: usize) {
        if let Some(old_id) = self.new_buckets[bucket][pos].take() {
            let should_delete = if let Some(entry) = self.entries.get_mut(&old_id) {
                entry.ref_count = entry.ref_count.saturating_sub(1);
                entry.ref_count == 0
            } else {
                false
            };
            if should_delete {
                self.delete_entry(old_id);
            }
        }
    }

    fn delete_entry(&mut self, id: AddrId) {
        if let Some(removed) = self.entries.remove(&id) {
            self.addr_to_id.remove(&removed.addr);
            self.tried_collisions.remove(&id);
            if removed.in_tried {
                self.tried_count = self.tried_count.saturating_sub(1);
            } else {
                self.new_count = self.new_count.saturating_sub(1);
            }
        }
    }

    fn make_tried(&mut self, id: AddrId, target_bucket: usize, target_pos: usize) {
        let Some(&entry_copy) = self.entries.get(&id) else {
            return;
        };
        let mut remaining = entry_copy.ref_count;
        for bucket in 0..NEW_BUCKET_COUNT {
            if remaining == 0 {
                break;
            }
            let pos = bucket_position(&self.secret_key, true, bucket, entry_copy.addr);
            if self.new_buckets[bucket][pos] == Some(id) {
                self.new_buckets[bucket][pos] = None;
                remaining = remaining.saturating_sub(1);
            }
        }
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.ref_count = 0;
        }
        self.new_count = self.new_count.saturating_sub(1);

        if let Some(evicted_id) = self.tried_buckets[target_bucket][target_pos].take() {
            self.tried_count = self.tried_count.saturating_sub(1);
            if let Some(old_entry) = self.entries.get_mut(&evicted_id) {
                old_entry.in_tried = false;
                let old_addr = old_entry.addr;
                let old_source = old_entry.source;
                let old_addr_group = self.mapper.group(old_addr.ip());
                let old_source_group = self.mapper.group(old_source);
                let demote_bucket = new_bucket(&self.secret_key, old_addr_group, old_source_group);
                let demote_pos = bucket_position(&self.secret_key, true, demote_bucket, old_addr);
                self.clear_new(demote_bucket, demote_pos);
                if let Some(old_entry) = self.entries.get_mut(&evicted_id) {
                    old_entry.ref_count = 1;
                }
                self.new_buckets[demote_bucket][demote_pos] = Some(evicted_id);
                self.new_count = self.new_count.saturating_add(1);
            }
        }

        self.tried_buckets[target_bucket][target_pos] = Some(id);
        if let Some(entry) = self.entries.get_mut(&id) {
            entry.in_tried = true;
        }
        self.tried_count = self.tried_count.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    struct TestRng(u64);

    impl TestRng {
        fn new(seed: u64) -> Self {
            Self(seed)
        }
    }

    impl super::AddrRng for TestRng {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
    }

    fn v4_addr(a: u8, b: u8, c: u8, d: u8, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
            port,
        )
    }

    fn v4_ip(a: u8, b: u8, c: u8, d: u8) -> std::net::IpAddr {
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d))
    }

    fn assert_invariants<G: super::GroupMapper>(am: &super::AddrMan<G>) {
        assert_eq!(am.new_buckets.len(), super::NEW_BUCKET_COUNT);
        assert_eq!(am.tried_buckets.len(), super::TRIED_BUCKET_COUNT);
        assert!(am.tried_collisions.len() <= super::TRIED_COLLISIONS_MAX);
        assert_eq!(am.entries.len(), am.addr_to_id.len());
        assert_eq!(am.len(), am.entries.len());
        assert!(am.new_len() <= super::NEW_CAPACITY);
        assert!(am.tried_len() <= super::TRIED_CAPACITY);

        let mut seen_new_refs: std::collections::BTreeMap<super::AddrId, usize> =
            std::collections::BTreeMap::new();
        for (bucket_idx, bucket) in am.new_buckets.iter().enumerate() {
            for (pos, slot) in bucket.iter().enumerate() {
                if let Some(id) = slot {
                    let entry = am.entries.get(id).unwrap();
                    assert!(!entry.in_tried);
                    assert_eq!(
                        super::bucket_position(&am.secret_key, true, bucket_idx, entry.addr),
                        pos
                    );
                    *seen_new_refs.entry(*id).or_insert(0) += 1;
                }
            }
        }

        let mut seen_tried = 0_usize;
        for (bucket_idx, bucket) in am.tried_buckets.iter().enumerate() {
            for (pos, slot) in bucket.iter().enumerate() {
                if let Some(id) = slot {
                    let entry = am.entries.get(id).unwrap();
                    assert!(entry.in_tried);
                    assert_eq!(entry.ref_count, 0);
                    let group = am.mapper.group(entry.addr.ip());
                    assert_eq!(
                        super::tried_bucket(&am.secret_key, entry.addr, group),
                        bucket_idx
                    );
                    assert_eq!(
                        super::bucket_position(&am.secret_key, false, bucket_idx, entry.addr),
                        pos
                    );
                    seen_tried += 1;
                }
            }
        }
        assert_eq!(seen_tried, am.tried_len());

        let mut counted_new = 0_usize;
        let mut counted_tried = 0_usize;
        for (&id, entry) in &am.entries {
            assert_eq!(am.addr_to_id.get(&entry.addr), Some(&id));
            if entry.in_tried {
                counted_tried += 1;
                assert_eq!(entry.ref_count, 0);
                assert!(!seen_new_refs.contains_key(&id));
            } else {
                counted_new += 1;
                assert!(entry.ref_count >= 1);
                assert!(entry.ref_count <= super::NEW_BUCKETS_PER_ADDRESS);
                assert_eq!(
                    seen_new_refs.get(&id).copied().unwrap_or(0),
                    entry.ref_count
                );
            }
        }
        assert_eq!(counted_new, am.new_len());
        assert_eq!(counted_tried, am.tried_len());
    }

    #[test]
    fn routability_and_network_acceptability_rules() {
        let non_routable_v4 = [
            v4_ip(0, 1, 2, 3),
            v4_ip(10, 0, 0, 1),
            v4_ip(100, 64, 0, 1),
            v4_ip(100, 127, 255, 254),
            v4_ip(127, 0, 0, 1),
            v4_ip(169, 254, 1, 1),
            v4_ip(172, 16, 0, 1),
            v4_ip(192, 0, 0, 1),
            v4_ip(192, 0, 2, 1),
            v4_ip(192, 168, 1, 1),
            v4_ip(198, 18, 0, 1),
            v4_ip(198, 19, 255, 1),
            v4_ip(198, 51, 100, 1),
            v4_ip(203, 0, 113, 1),
            v4_ip(224, 0, 0, 1),
            v4_ip(240, 0, 0, 1),
            v4_ip(255, 255, 255, 255),
        ];
        for ip in non_routable_v4 {
            assert!(!super::is_routable(ip), "{ip}");
            let sock = std::net::SocketAddr::new(ip, 8333);
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Mainnet
            ));
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Testnet4
            ));
            assert!(!super::is_acceptable(
                sock,
                crate::chainparams::Network::Signet
            ));
        }
        assert!(!super::is_acceptable(
            v4_addr(0, 0, 0, 0, 8333),
            crate::chainparams::Network::Regtest
        ));
        assert!(super::is_acceptable(
            v4_addr(127, 0, 0, 1, 18444),
            crate::chainparams::Network::Regtest
        ));
        assert!(super::is_acceptable(
            v4_addr(10, 0, 0, 1, 18444),
            crate::chainparams::Network::Regtest
        ));
        assert!(!super::is_acceptable(
            v4_addr(1, 2, 3, 4, 0),
            crate::chainparams::Network::Mainnet
        ));
        assert!(super::is_acceptable(
            v4_addr(1, 2, 3, 4, 8333),
            crate::chainparams::Network::Mainnet
        ));
        assert!(super::is_routable(v4_ip(100, 63, 0, 1)));
        assert!(super::is_routable(v4_ip(100, 128, 0, 1)));
        assert!(super::is_routable(v4_ip(198, 17, 0, 1)));
        assert!(super::is_routable(v4_ip(198, 20, 0, 1)));
        assert!(super::is_routable(v4_ip(192, 0, 1, 1)));
        assert!(super::is_routable(v4_ip(192, 1, 0, 1)));
        assert!(!super::is_routable(v4_ip(239, 255, 255, 255)));
        assert!(super::is_routable(v4_ip(223, 255, 255, 254)));

        let non_routable_v6 = [
            "::",
            "::1",
            "ff02::1",
            "fc00::1",
            "fe80::1",
            "2001:db8::1",
            "2001:10::1",
            "2001:20::1",
            "::ffff:127.0.0.1",
        ];
        for text in non_routable_v6 {
            let ip: std::net::IpAddr = text.parse().unwrap();
            assert!(!super::is_routable(ip), "{text}");
        }
        let routable_v6: std::net::IpAddr = "2606:4700:4700::1111".parse().unwrap();
        assert!(super::is_routable(routable_v6));
        assert!(super::is_routable("2001:30::1".parse().unwrap()));
        assert!(super::is_routable("2001:db9::1".parse().unwrap()));

        let mapper = super::DefaultGroupMapper;
        assert_eq!(
            super::GroupMapper::group(&mapper, v4_ip(127, 0, 0, 1)),
            super::NetGroup::Local
        );
        assert_eq!(
            super::GroupMapper::group(&mapper, v4_ip(8, 8, 8, 8)),
            super::NetGroup::Ipv4Prefix16([8, 8])
        );
        assert_eq!(
            super::GroupMapper::group(&mapper, routable_v6),
            super::NetGroup::Ipv6Prefix32([0x26, 0x06, 0x47, 0x00])
        );
    }

    #[test]
    fn secret_key_bounds_source_and_target_bucket_reach() {
        let secret_a = [0x11_u8; 32];
        let secret_b = [0x22_u8; 32];
        let src_group = super::NetGroup::Asn(64512);

        let mut new_buckets_a = std::collections::BTreeSet::new();
        let mut new_buckets_b = std::collections::BTreeSet::new();
        for i in 0_u32..5_000 {
            let target_group = super::NetGroup::Asn(i + 1);
            new_buckets_a.insert(super::new_bucket(&secret_a, target_group, src_group));
            new_buckets_b.insert(super::new_bucket(&secret_b, target_group, src_group));
        }
        assert!(
            new_buckets_a.len() <= usize::try_from(super::NEW_BUCKETS_PER_SOURCE_GROUP).unwrap()
        );
        assert!(new_buckets_a.len() >= 32);
        assert_ne!(new_buckets_a, new_buckets_b);

        let mut tried_buckets_a = std::collections::BTreeSet::new();
        let mut tried_buckets_b = std::collections::BTreeSet::new();
        let target_group = super::NetGroup::Ipv4Prefix16([45, 77]);
        for i in 0_u16..2_000 {
            let addr = v4_addr(
                45,
                77,
                u8::try_from(i / 256).unwrap(),
                u8::try_from(i % 256).unwrap(),
                8333,
            );
            tried_buckets_a.insert(super::tried_bucket(&secret_a, addr, target_group));
            tried_buckets_b.insert(super::tried_bucket(&secret_b, addr, target_group));
        }
        assert!(tried_buckets_a.len() <= usize::try_from(super::TRIED_BUCKETS_PER_GROUP).unwrap());
        assert!(tried_buckets_a.len() >= 4);
        assert_ne!(tried_buckets_a, tried_buckets_b);
    }

    #[test]
    fn terrible_and_chance_boundaries() {
        let now = 10_000_000_u64;
        let base = super::AddrEntry {
            addr: v4_addr(8, 8, 8, 8, 8333),
            services: 1,
            source: v4_ip(1, 1, 1, 1),
            last_seen: now,
            last_try: 0,
            last_count_attempt: 0,
            last_success: 0,
            attempts: 0,
            ref_count: 1,
            in_tried: false,
        };
        assert!(!base.is_terrible(now));

        let mut recent_try_shields = base;
        recent_try_shields.last_seen = 0;
        recent_try_shields.last_try = now - super::RECENT_TRY_GRACE_SECS;
        assert!(!recent_try_shields.is_terrible(now));
        recent_try_shields.last_try = now - super::RECENT_TRY_GRACE_SECS - 1;
        assert!(recent_try_shields.is_terrible(now));

        let mut future = base;
        future.last_seen = now + super::FUTURE_MARGIN_SECS;
        assert!(!future.is_terrible(now));
        future.last_seen = now + super::FUTURE_MARGIN_SECS + 1;
        assert!(future.is_terrible(now));

        let mut stale = base;
        stale.last_seen = now - super::HORIZON_SECS;
        assert!(!stale.is_terrible(now));
        stale.last_seen = now - super::HORIZON_SECS - 1;
        assert!(stale.is_terrible(now));

        let mut retries = base;
        retries.attempts = super::RETRIES - 1;
        assert!(!retries.is_terrible(now));
        retries.attempts = super::RETRIES;
        assert!(retries.is_terrible(now));

        let mut old_success = base;
        old_success.last_success = now - super::MIN_FAIL_SECS;
        old_success.attempts = super::MAX_FAILURES;
        assert!(!old_success.is_terrible(now));
        old_success.last_success = now - super::MIN_FAIL_SECS - 1;
        old_success.attempts = super::MAX_FAILURES - 1;
        assert!(!old_success.is_terrible(now));
        old_success.attempts = super::MAX_FAILURES;
        assert!(old_success.is_terrible(now));

        assert_eq!(base.chance_scaled(now), super::CHANCE_SCALE);
        let mut recent = base;
        recent.last_try = now - super::RECENT_TRY_DEPRIORITIZE_SECS + 1;
        assert_eq!(recent.chance_scaled(now), super::CHANCE_SCALE / 100);
        recent.last_try = now - super::RECENT_TRY_DEPRIORITIZE_SECS;
        assert_eq!(recent.chance_scaled(now), super::CHANCE_SCALE);

        let mut failed1 = base;
        failed1.attempts = 1;
        assert_eq!(failed1.chance_scaled(now), 660_000);
        let mut failed8 = base;
        failed8.attempts = 8;
        let mut failed20 = base;
        failed20.attempts = 20;
        assert_eq!(failed8.chance_scaled(now), failed20.chance_scaled(now));
        assert!(failed8.chance_scaled(now) > 0);
        assert!(failed8.chance_scaled(now) < failed1.chance_scaled(now));
    }

    #[test]
    fn add_good_attempt_connected_and_selection_prefer_tried_and_recent() {
        let mut rng = TestRng::new(7);
        let now = 20_000_000_u64;
        let mut am = super::AddrMan::new(
            [0x42; 32],
            crate::chainparams::Network::Mainnet,
            super::DefaultGroupMapper,
        );
        assert_eq!(am.secret_key(), &[0x42; 32]);
        assert_eq!(am.select(false, now, &mut rng), None);
        assert_eq!(am.select(true, now, &mut rng), None);

        let a1 = v4_addr(45, 1, 1, 1, 8333);
        let a2 = v4_addr(46, 2, 2, 2, 8333);
        let src = v4_ip(99, 1, 1, 1);

        assert!(!am.add(
            v4_addr(127, 0, 0, 1, 8333),
            1,
            now,
            src,
            7_200,
            now,
            &mut rng
        ));
        assert!(am.add(a1, 1, now, src, 7_200, now, &mut rng));
        assert_eq!(am.get(a1).unwrap().last_seen, now - 7_200);
        assert!(am.add(a2, 9, now, a2.ip(), 7_200, now, &mut rng));
        assert_eq!(am.get(a2).unwrap().last_seen, now);

        let ipv4_mapped_a1 = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(45, 1, 1, 1).to_ipv6_mapped()),
            8333,
        );
        assert_eq!(am.get(ipv4_mapped_a1).unwrap().addr, a1);

        am.connected(a1, now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS);
        assert_eq!(am.get(a1).unwrap().last_seen, now - 7_200);
        am.connected(a1, now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS + 1);
        assert_eq!(
            am.get(a1).unwrap().last_seen,
            now - 7_200 + super::CONNECTED_UPDATE_INTERVAL_SECS + 1
        );

        assert!(am.good(a1, true, now));
        assert!(!am.good(a1, true, now + 10));
        assert!(!am.good(v4_addr(77, 77, 77, 77, 8333), true, now));
        assert_eq!(am.tried_len(), 1);
        assert_eq!(am.new_len(), 1);
        assert_eq!(am.len(), 2);

        am.attempt(a2, true, now + 10);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, true, now + 20);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, false, now + 30);
        assert_eq!(am.get(a2).unwrap().last_try, now + 30);
        am.attempt(v4_addr(77, 77, 77, 77, 8333), true, now + 30);
        am.connected(v4_addr(77, 77, 77, 77, 8333), now + 30);

        let mut tried_picks = 0_usize;
        let mut new_picks = 0_usize;
        for _ in 0..200 {
            let pick = am.select(false, now + 10_000, &mut rng).unwrap();
            if pick.from_tried {
                assert_eq!(pick.addr, a1);
                tried_picks += 1;
            } else {
                assert_eq!(pick.addr, a2);
                new_picks += 1;
            }
        }
        assert!(tried_picks > 60);
        assert!(new_picks > 60);

        for _ in 0..20 {
            let pick = am.select(true, now + 10_000, &mut rng).unwrap();
            assert!(!pick.from_tried);
            assert_eq!(pick.addr, a2);
        }

        assert!(am.good(a2, true, now + 100));
        assert_eq!(am.new_len(), 0);
        assert_eq!(am.tried_len(), 2);
        assert_eq!(am.select(true, now + 10_000, &mut rng), None);
        let only_tried = am.select(false, now + 10_000, &mut rng).unwrap();
        assert!(only_tried.from_tried);

        assert_invariants(&am);
    }

    #[test]
    fn test_before_evict_collision_keep_replace_and_window_expiry() {
        let secret = [0x99; 32];
        let mapper = super::DefaultGroupMapper;
        let base_addr = v4_addr(80, 1, 0, 1, 8333);
        let group = super::GroupMapper::group(&mapper, base_addr.ip());
        let target_bucket = super::tried_bucket(&secret, base_addr, group);
        let target_pos = super::bucket_position(&secret, false, target_bucket, base_addr);

        let mut collider = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(80, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == target_bucket && p == target_pos {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.expect("found colliding tried address in same /16");

        let mut rng = TestRng::new(11);
        let t0 = 50_000_000_u64;
        let src = v4_ip(90, 1, 1, 1);

        let mut am_keep = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert_eq!(am_keep.select_tried_collision(&mut rng), None);
        assert!(am_keep.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_keep.good(base_addr, true, t0));
        assert!(am_keep.add(collider, 1, t0 + 1, src, 0, t0 + 1, &mut rng));
        assert!(!am_keep.good(collider, true, t0 + 2));
        assert_eq!(am_keep.tried_collisions_len(), 1);
        let selected_old = am_keep.select_tried_collision(&mut rng).unwrap();
        assert_eq!(selected_old.addr, base_addr);
        assert!(selected_old.from_tried);

        am_keep.resolve_collisions(t0 + super::REPLACEMENT_SECS - 1);
        assert_eq!(am_keep.tried_collisions_len(), 0);
        assert!(am_keep.get(base_addr).unwrap().in_tried);
        assert!(!am_keep.get(collider).unwrap().in_tried);
        assert_invariants(&am_keep);

        let mut am_replace =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_replace.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_replace.good(base_addr, true, t0));
        let t1 = t0 + super::REPLACEMENT_SECS + 10;
        assert!(am_replace.add(collider, 1, t1, src, 0, t1, &mut rng));
        assert!(!am_replace.good(collider, true, t1));
        assert_eq!(am_replace.tried_collisions_len(), 1);

        am_replace.attempt(base_addr, true, t1 + 10);
        am_replace.resolve_collisions(t1 + 10 + super::COLLISION_TRY_GRACE_SECS);
        assert_eq!(am_replace.tried_collisions_len(), 1);
        assert!(am_replace.get(base_addr).unwrap().in_tried);

        am_replace.resolve_collisions(t1 + 10 + super::COLLISION_TRY_GRACE_SECS + 1);
        assert_eq!(am_replace.tried_collisions_len(), 0);
        assert!(am_replace.get(collider).unwrap().in_tried);
        assert!(!am_replace.get(base_addr).unwrap().in_tried);
        assert_eq!(am_replace.get(base_addr).unwrap().ref_count, 1);
        assert_invariants(&am_replace);

        let mut am_window =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_window.add(base_addr, 1, t0, src, 0, t0, &mut rng));
        assert!(am_window.good(base_addr, true, t0));
        let t2 = t0 + super::REPLACEMENT_SECS + 100;
        assert!(am_window.add(collider, 1, t2, src, 0, t2, &mut rng));
        assert!(!am_window.good(collider, true, t2));
        am_window.resolve_collisions(t2 + super::TEST_WINDOW_SECS);
        assert_eq!(am_window.tried_collisions_len(), 1);
        am_window.resolve_collisions(t2 + super::TEST_WINDOW_SECS + 1);
        assert_eq!(am_window.tried_collisions_len(), 0);
        assert!(am_window.get(collider).unwrap().in_tried);
        assert!(!am_window.get(base_addr).unwrap().in_tried);
        assert_invariants(&am_window);
    }

    #[test]
    fn property_randomized_operations_preserve_all_bounds_and_invariants() {
        let mut rng = TestRng::new(0xdead_beef);
        let mut am = super::AddrMan::new(
            [0x5a; 32],
            crate::chainparams::Network::Mainnet,
            super::DefaultGroupMapper,
        );
        let mut now = 100_000_000_u64;
        let mut known = Vec::new();

        for step in 0..1_500_u64 {
            now = now.saturating_add(super::AddrRng::next_u64(&mut rng) % 900);
            let op = super::AddrRng::next_u64(&mut rng) % 10;
            match op {
                0..=4 => {
                    let a = u8::try_from(1 + (super::AddrRng::next_u64(&mut rng) % 80)).unwrap();
                    let a = if a == 10 { 11 } else { a };
                    let b = u8::try_from(super::AddrRng::next_u64(&mut rng) % 250).unwrap();
                    let c = u8::try_from(super::AddrRng::next_u64(&mut rng) % 16).unwrap();
                    let d = u8::try_from(1 + (super::AddrRng::next_u64(&mut rng) % 250)).unwrap();
                    let addr = v4_addr(a, b, c, d, 8333);
                    let src_a =
                        u8::try_from(20 + (super::AddrRng::next_u64(&mut rng) % 40)).unwrap();
                    let src = v4_ip(src_a, 1, 1, 1);
                    if am.add(addr, 1, now, src, 7_200, now, &mut rng) && known.len() < 400 {
                        known.push(addr);
                    }
                }
                5..=6 => {
                    if !known.is_empty() {
                        let idx = usize::try_from(
                            super::AddrRng::next_u64(&mut rng)
                                % u64::try_from(known.len()).unwrap(),
                        )
                        .unwrap();
                        let _ = am.good(known[idx], (step % 3) != 0, now);
                    }
                }
                7 => {
                    if let Some(pick) = am.select((step % 2) == 0, now, &mut rng) {
                        am.attempt(pick.addr, true, now);
                    }
                }
                8 => {
                    if let Some(pick) = am.select_tried_collision(&mut rng) {
                        am.attempt(pick.addr, true, now);
                    }
                }
                _ => {
                    am.resolve_collisions(now);
                }
            }
            if step % 100 == 0 {
                assert_invariants(&am);
            }
        }
        assert_invariants(&am);
        assert!(am.len() > 0);
        assert!(am.tried_len() > 0);
    }

    struct ConstRng(u64);

    impl super::AddrRng for ConstRng {
        fn next_u64(&mut self) -> u64 {
            self.0
        }
    }

    #[test]
    fn ipv6_boundaries_and_encoding_distinctness() {
        assert!(super::is_routable("2002:db8::1".parse().unwrap()));
        assert!(super::is_routable("2001:0f::1".parse().unwrap()));
        assert!(!super::is_routable("2001:1f::1".parse().unwrap()));
        assert!(!super::is_routable("2001:2f::1".parse().unwrap()));
        assert!(super::is_routable("2002:10::1".parse().unwrap()));
        assert!(super::is_routable("2002:20::1".parse().unwrap()));

        let g_asn = super::encode_group(super::NetGroup::Asn(1));
        let g_v4 = super::encode_group(super::NetGroup::Ipv4Prefix16([1, 0]));
        let g_v6 = super::encode_group(super::NetGroup::Ipv6Prefix32([1, 0, 0, 0]));
        let g_local = super::encode_group(super::NetGroup::Local);
        assert_ne!(g_asn, g_v4);
        assert_ne!(g_v4, g_v6);
        assert_ne!(g_v6, g_local);
        assert_ne!(g_asn, g_local);

        let k1 = super::encode_addr_key(v4_addr(8, 8, 8, 8, 8333));
        let k2 = super::encode_addr_key(v4_addr(8, 8, 8, 8, 8334));
        let k3 = super::encode_addr_key(std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped()),
            8333,
        ));
        let k4 = super::encode_addr_key(std::net::SocketAddr::new(
            "2606:4700:4700::1111".parse().unwrap(),
            8333,
        ));
        assert_eq!(k1, k3);
        assert_ne!(k1, k2);
        assert_ne!(k1, k4);
    }

    #[test]
    fn add_update_intervals_refcount_cap_and_new_bucket_eviction() {
        let mut zero_rng = ConstRng(0);
        let mut one_rng = ConstRng(1);
        let secret = [0x33; 32];
        let mapper = super::DefaultGroupMapper;
        let now = 30_000_000_u64;
        let a = v4_addr(55, 1, 1, 1, 8333);
        let src0 = v4_ip(70, 1, 1, 1);

        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am.add(a, 1, now - 10_000, src0, 0, now, &mut zero_rng));
        assert!(!am.add(a, 2, now - 10_000, src0, 0, now, &mut zero_rng));
        assert_eq!(am.get(a).unwrap().services, 3);

        let online_ts = now - super::ONLINE_WINDOW_SECS + 1;
        let mut am_online =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_online.add(
            a,
            1,
            online_ts - super::UPDATE_INTERVAL_ONLINE_SECS,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_online.add(a, 1, online_ts, src0, 0, now, &mut zero_rng));
        assert_eq!(
            am_online.get(a).unwrap().last_seen,
            online_ts - super::UPDATE_INTERVAL_ONLINE_SECS
        );
        let _ = am_online.add(a, 1, online_ts + 1, src0, 0, now, &mut zero_rng);
        assert_eq!(am_online.get(a).unwrap().last_seen, online_ts + 1);

        let offline_ts = now - super::ONLINE_WINDOW_SECS;
        let mut am_offline =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_offline.add(
            a,
            1,
            offline_ts - super::UPDATE_INTERVAL_OFFLINE_SECS,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_offline.add(a, 1, offline_ts, src0, 0, now, &mut zero_rng));
        assert_eq!(
            am_offline.get(a).unwrap().last_seen,
            offline_ts - super::UPDATE_INTERVAL_OFFLINE_SECS
        );
        let _ = am_offline.add(a, 1, offline_ts + 1, src0, 0, now, &mut zero_rng);
        assert_eq!(am_offline.get(a).unwrap().last_seen, offline_ts + 1);

        let mut am_refs = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_refs.add(
            a,
            1,
            now - 10_000,
            v4_ip(70, 0, 1, 1),
            0,
            now,
            &mut zero_rng
        ));
        assert!(!am_refs.add(a, 1, now - 5_000, v4_ip(71, 0, 1, 1), 0, now, &mut one_rng));
        assert_eq!(am_refs.get(a).unwrap().ref_count, 1);

        let mut ts = now - 4_000;
        for src_b in 1_u8..=200 {
            ts += 1;
            let _ = am_refs.add(a, 1, ts, v4_ip(71, src_b, 1, 1), 0, now, &mut zero_rng);
            if am_refs.get(a).unwrap().ref_count == super::NEW_BUCKETS_PER_ADDRESS {
                break;
            }
        }
        assert_eq!(
            am_refs.get(a).unwrap().ref_count,
            super::NEW_BUCKETS_PER_ADDRESS
        );
        assert!(!am_refs.add(a, 1, ts + 100, v4_ip(72, 99, 1, 1), 0, now, &mut zero_rng));
        assert_eq!(
            am_refs.get(a).unwrap().ref_count,
            super::NEW_BUCKETS_PER_ADDRESS
        );
        assert_invariants(&am_refs);

        assert!(am_refs.good(a, true, now));
        assert!(!am_refs.add(a, 4, ts + 200, v4_ip(73, 1, 1, 1), 0, now, &mut zero_rng));
        assert_eq!(am_refs.get(a).unwrap().services, 5);
        assert_invariants(&am_refs);

        let a_group = super::GroupMapper::group(&mapper, a.ip());
        let src_group = super::GroupMapper::group(&mapper, src0);
        let b_a = super::new_bucket(&secret, a_group, src_group);
        let p_a = super::bucket_position(&secret, true, b_a, a);
        let mut new_collider = None;
        for c in 0_u8..=255 {
            for d in 1_u8..=254 {
                let cand = v4_addr(55, 1, c, d, 8333);
                if cand == a {
                    continue;
                }
                if super::bucket_position(&secret, true, b_a, cand) == p_a {
                    new_collider = Some(cand);
                    break;
                }
            }
            if new_collider.is_some() {
                break;
            }
        }
        let new_collider = new_collider.expect("found colliding new address");

        let mut am_col = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_col.add(a, 1, now, src0, 0, now, &mut zero_rng));
        assert!(!am_col.add(new_collider, 1, now, src0, 0, now, &mut zero_rng));
        assert_eq!(am_col.new_len(), 1);
        assert!(am_col.get(new_collider).is_none());
        assert_invariants(&am_col);

        let mut extra_src = None;
        for sb in 1_u8..=200 {
            let s = v4_ip(75, sb, 1, 1);
            let sg = super::GroupMapper::group(&mapper, s);
            if super::new_bucket(&secret, a_group, sg) != b_a {
                extra_src = Some(s);
                break;
            }
        }
        assert!(am_col.add(
            a,
            1,
            now + 10,
            extra_src.unwrap(),
            0,
            now + 10,
            &mut zero_rng
        ));
        assert_eq!(am_col.get(a).unwrap().ref_count, 2);
        assert!(am_col.add(new_collider, 1, now + 20, src0, 0, now + 20, &mut zero_rng));
        assert_eq!(am_col.get(a).unwrap().ref_count, 1);
        assert_eq!(am_col.get(new_collider).unwrap().ref_count, 1);
        assert_eq!(am_col.new_len(), 2);
        assert_invariants(&am_col);

        let mut am_terrible =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_terrible.add(
            a,
            1,
            now - super::HORIZON_SECS - 10,
            src0,
            0,
            now,
            &mut zero_rng
        ));
        assert!(am_terrible.add(new_collider, 1, now, src0, 0, now, &mut zero_rng));
        assert!(am_terrible.get(a).is_none());
        assert!(am_terrible.get(new_collider).is_some());
        assert_invariants(&am_terrible);
    }

    #[test]
    fn selection_penalizes_failures_and_fallback_and_collision_cap() {
        let secret = [0x77; 32];
        let mapper = super::DefaultGroupMapper;
        let now = 60_000_000_u64;
        let src = v4_ip(88, 1, 1, 1);
        let mut rng = TestRng::new(2026);

        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let fresh = v4_addr(61, 1, 1, 1, 8333);
        let penalized = v4_addr(62, 2, 2, 2, 8333);
        assert!(am.add(fresh, 1, now, src, 0, now, &mut rng));
        assert!(am.add(penalized, 1, now, src, 0, now, &mut rng));

        for step in 1_u64..=8 {
            am.last_good = now + step * 10;
            am.attempt(penalized, true, now + step * 10);
        }
        assert_eq!(am.get(penalized).unwrap().attempts, 8);

        let mut fresh_picks = 0_usize;
        let mut penalized_picks = 0_usize;
        for _ in 0..200 {
            let pick = am.select(true, now + 100, &mut rng).unwrap();
            if pick.addr == fresh {
                fresh_picks += 1;
            } else {
                penalized_picks += 1;
            }
        }
        assert!(fresh_picks > penalized_picks * 4);

        let mut only_penalized =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(only_penalized.add(penalized, 1, now, src, 0, now, &mut rng));
        for step in 1_u64..=8 {
            only_penalized.last_good = now + step * 10;
            only_penalized.attempt(penalized, true, now + step * 10);
        }
        let mut stuck_rng = ConstRng(super::CHANCE_SCALE - 1);
        let fallback_pick = only_penalized
            .select(true, now + 100, &mut stuck_rng)
            .unwrap();
        assert_eq!(fallback_pick.addr, penalized);

        let mut am_cap = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let base_addr = v4_addr(81, 1, 0, 1, 8333);
        let group = super::GroupMapper::group(&mapper, base_addr.ip());
        let target_bucket = super::tried_bucket(&secret, base_addr, group);
        let target_pos = super::bucket_position(&secret, false, target_bucket, base_addr);
        assert!(am_cap.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_cap.good(base_addr, true, now));

        let mut colliders = Vec::new();
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(81, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == target_bucket && p == target_pos {
                    colliders.push(candidate);
                    if colliders.len() > super::TRIED_COLLISIONS_MAX {
                        break;
                    }
                }
            }
            if colliders.len() > super::TRIED_COLLISIONS_MAX {
                break;
            }
        }
        assert!(colliders.len() > super::TRIED_COLLISIONS_MAX);
        for (i, &c) in colliders.iter().enumerate() {
            let s = v4_ip(91, u8::try_from(i + 1).unwrap(), 1, 1);
            if am_cap.add(c, 1, now + 1, s, 0, now + 1, &mut rng) {
                assert!(!am_cap.good(c, true, now + 2));
            }
        }
        assert_eq!(am_cap.tried_collisions_len(), super::TRIED_COLLISIONS_MAX);

        let first_collider = colliders[0];
        let mut am_empty_slot =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_empty_slot.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_empty_slot.good(base_addr, true, now));
        assert!(am_empty_slot.add(first_collider, 1, now + 1, src, 0, now + 1, &mut rng));
        assert!(!am_empty_slot.good(first_collider, true, now + 2));
        am_empty_slot.tried_buckets[target_bucket][target_pos] = None;
        am_empty_slot.tried_count -= 1;
        am_empty_slot.resolve_collisions(now + 3);
        assert_eq!(am_empty_slot.tried_collisions_len(), 0);
        assert!(am_empty_slot.get(first_collider).unwrap().in_tried);

        let mut am_exact_rep =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_exact_rep.add(base_addr, 1, now, src, 0, now, &mut rng));
        assert!(am_exact_rep.good(base_addr, true, now));
        let near_rep = now + super::REPLACEMENT_SECS - 10;
        assert!(am_exact_rep.add(first_collider, 1, near_rep, src, 0, near_rep, &mut rng));
        assert!(!am_exact_rep.good(first_collider, true, near_rep));
        am_exact_rep.resolve_collisions(now + super::REPLACEMENT_SECS);
        assert_eq!(am_exact_rep.tried_collisions_len(), 1);
        assert_invariants(&am_exact_rep);
    }

    struct SeqRng {
        values: Vec<u64>,
        idx: usize,
        default: u64,
    }

    impl SeqRng {
        fn new(values: Vec<u64>, default: u64) -> Self {
            Self {
                values,
                idx: 0,
                default,
            }
        }
    }

    impl super::AddrRng for SeqRng {
        fn next_u64(&mut self) -> u64 {
            let value = self.values.get(self.idx).copied().unwrap_or(self.default);
            self.idx = self.idx.saturating_add(1);
            value
        }
    }

    #[test]
    fn exact_selection_hash_position_epoch_zero_and_collision_zero_guards() {
        let secret = [0xab; 32];
        let mapper = super::DefaultGroupMapper;

        let mut positions = std::collections::BTreeSet::new();
        for i in 1_u8..=200 {
            positions.insert(super::bucket_position(
                &secret,
                true,
                0,
                v4_addr(50, 1, 1, i, 8333),
            ));
        }
        assert!(positions.len() >= 32);

        let untried_at_epoch = super::AddrEntry {
            addr: v4_addr(8, 8, 8, 8, 8333),
            services: 1,
            source: v4_ip(1, 1, 1, 1),
            last_seen: 30,
            last_try: 0,
            last_count_attempt: 0,
            last_success: 0,
            attempts: super::RETRIES,
            ref_count: 1,
            in_tried: false,
        };
        assert!(untried_at_epoch.is_terrible(30));
        let mut untried_zero_attempts = untried_at_epoch;
        untried_zero_attempts.attempts = 0;
        assert_eq!(untried_zero_attempts.chance_scaled(30), super::CHANCE_SCALE);

        let now = 80_000_000_u64;
        let mut am = super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let a1 = v4_addr(44, 1, 1, 1, 8333);
        let src1 = v4_ip(70, 1, 1, 1);
        let mut rng_two = ConstRng(2);
        assert!(am.add(a1, 1, now - 10_000, src1, 0, now, &mut rng_two));
        let mut src2 = None;
        let g1 = super::GroupMapper::group(&mapper, a1.ip());
        let b1 = super::new_bucket(&secret, g1, super::GroupMapper::group(&mapper, src1));
        for sb in 2_u8..=200 {
            let cand = v4_ip(70, sb, 1, 1);
            if super::new_bucket(&secret, g1, super::GroupMapper::group(&mapper, cand)) != b1 {
                src2 = Some(cand);
                break;
            }
        }
        assert!(am.add(a1, 1, now - 9_000, src2.unwrap(), 0, now, &mut rng_two));
        assert_eq!(am.get(a1).unwrap().ref_count, 2);

        let a2 = v4_addr(45, 2, 2, 2, 8333);
        assert!(am.add(a2, 1, now, src1, 0, now, &mut rng_two));
        assert!(am.good(a1, true, now + 10));
        am.attempt(a2, true, now + 10);
        assert_eq!(am.get(a2).unwrap().attempts, 1);
        am.attempt(a2, true, now + 20);
        assert_eq!(am.get(a2).unwrap().attempts, 1);

        let mut pick_tried_rng = ConstRng(0);
        assert!(
            am.select(false, now + 10_000, &mut pick_tried_rng)
                .unwrap()
                .from_tried
        );
        let mut pick_new_rng = ConstRng(1);
        assert!(
            !am.select(false, now + 10_000, &mut pick_new_rng)
                .unwrap()
                .from_tried
        );

        let mut am_same_bucket =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let s_addr1 = v4_addr(66, 1, 1, 1, 8333);
        let s_group = super::GroupMapper::group(&mapper, s_addr1.ip());
        let sb = super::new_bucket(&secret, s_group, super::GroupMapper::group(&mapper, src1));
        let sp1 = super::bucket_position(&secret, true, sb, s_addr1);
        let mut s_addr2 = None;
        for d in 2_u8..=250 {
            let cand = v4_addr(66, 1, 1, d, 8333);
            let p = super::bucket_position(&secret, true, sb, cand);
            if p != sp1 {
                s_addr2 = Some((cand, p));
                break;
            }
        }
        let (s_addr2, sp2) = s_addr2.unwrap();
        let mut rng0 = ConstRng(0);
        assert!(am_same_bucket.add(s_addr1, 1, now, src1, 0, now, &mut rng0));
        assert!(am_same_bucket.add(s_addr2, 1, now, src1, 0, now, &mut rng0));

        let sb_u64 = u64::try_from(sb).unwrap();
        let sp1_u64 = u64::try_from(sp1).unwrap();
        let sp2_u64 = u64::try_from(sp2).unwrap();
        let mut seq_p1 = SeqRng::new(
            vec![
                sb_u64,
                u64::try_from(super::BUCKET_SIZE).unwrap() + sp1_u64,
                super::CHANCE_SCALE - 1,
            ],
            0,
        );
        assert_eq!(
            am_same_bucket
                .select(true, now + 10_000, &mut seq_p1)
                .unwrap()
                .addr,
            s_addr1
        );
        let mut seq_p2 = SeqRng::new(
            vec![
                sb_u64,
                u64::try_from(super::BUCKET_SIZE).unwrap() + sp2_u64,
                super::CHANCE_SCALE - 1,
            ],
            0,
        );
        assert_eq!(
            am_same_bucket
                .select(true, now + 10_000, &mut seq_p2)
                .unwrap()
                .addr,
            s_addr2
        );

        let mut am_chance =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_chance.add(s_addr1, 1, now, src1, 0, now, &mut rng0));
        am_chance.last_good = now + 5;
        am_chance.attempt(s_addr1, true, now + 5);
        assert_eq!(
            am_chance.get(s_addr1).unwrap().chance_scaled(now + 10_000),
            660_000
        );

        let mut seq_factor = SeqRng::new(
            vec![sb_u64, sp1_u64, 660_000, sb_u64, sp1_u64, 700_000],
            super::CHANCE_SCALE - 1,
        );
        assert_eq!(
            am_chance
                .select(true, now + 10_000, &mut seq_factor)
                .unwrap()
                .addr,
            s_addr1
        );
        assert_eq!(seq_factor.idx, 6);

        let mut seq_mod = SeqRng::new(
            vec![sb_u64, sp1_u64, super::CHANCE_SCALE + 100],
            super::CHANCE_SCALE - 1,
        );
        assert_eq!(
            am_chance
                .select(true, now + 10_000, &mut seq_mod)
                .unwrap()
                .addr,
            s_addr1
        );
        assert_eq!(seq_mod.idx, 3);

        let mut am_fallback =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        let fb1 = v4_addr(67, 1, 1, 1, 8333);
        let fb_b1 = super::new_bucket(
            &secret,
            super::GroupMapper::group(&mapper, fb1.ip()),
            super::GroupMapper::group(&mapper, src1),
        );
        let mut fb2 = None;
        for b_oct in 2_u8..=200 {
            let cand = v4_addr(67, b_oct, 1, 1, 8333);
            let b = super::new_bucket(
                &secret,
                super::GroupMapper::group(&mapper, cand.ip()),
                super::GroupMapper::group(&mapper, src1),
            );
            if b != fb_b1 {
                fb2 = Some((cand, b));
                break;
            }
        }
        let (fb2, fb_b2) = fb2.unwrap();
        assert!(am_fallback.add(fb1, 1, now, src1, 0, now, &mut rng0));
        assert!(am_fallback.add(fb2, 1, now, src1, 0, now, &mut rng0));
        let mut empty_bucket = 0_usize;
        for b in 0..super::NEW_BUCKET_COUNT {
            if b != fb_b1 && b != fb_b2 {
                empty_bucket = b;
                break;
            }
        }
        let mut fb_values = Vec::with_capacity(super::SELECT_ITERS_MAX * 2 + 1);
        for _ in 0..super::SELECT_ITERS_MAX {
            fb_values.push(u64::try_from(empty_bucket).unwrap());
            fb_values.push(0);
        }
        fb_values
            .push(u64::try_from(super::NEW_BUCKET_COUNT).unwrap() + u64::try_from(fb_b2).unwrap());
        let mut seq_fb = SeqRng::new(fb_values, 0);
        assert_eq!(
            am_fallback
                .select(true, now + 10_000, &mut seq_fb)
                .unwrap()
                .addr,
            fb2
        );

        let base_addr = v4_addr(82, 1, 0, 1, 8333);
        let group = super::GroupMapper::group(&mapper, base_addr.ip());
        let tb = super::tried_bucket(&secret, base_addr, group);
        let tp = super::bucket_position(&secret, false, tb, base_addr);
        let mut collider = None;
        for third in 0_u8..=255 {
            for fourth in 1_u8..=254 {
                let candidate = v4_addr(82, 1, third, fourth, 8333);
                if candidate == base_addr {
                    continue;
                }
                let b = super::tried_bucket(&secret, candidate, group);
                let p = super::bucket_position(&secret, false, b, candidate);
                if b == tb && p == tp {
                    collider = Some(candidate);
                    break;
                }
            }
            if collider.is_some() {
                break;
            }
        }
        let collider = collider.unwrap();

        assert_eq!(super::pick_index(100, super::BUCKET_SIZE), 36);
        assert_eq!(super::pick_index(u64::MAX, super::BUCKET_SIZE), 63);

        let mut am_zero_guard =
            super::AddrMan::new(secret, crate::chainparams::Network::Mainnet, mapper);
        assert!(am_zero_guard.add(base_addr, 1, 100, src1, 0, 100, &mut rng0));
        assert!(am_zero_guard.good(base_addr, true, 100));
        let base_id = *am_zero_guard.addr_to_id.get(&base_addr).unwrap();
        am_zero_guard
            .entries
            .get_mut(&base_id)
            .unwrap()
            .last_success = 0;
        am_zero_guard.entries.get_mut(&base_id).unwrap().last_try = 0;
        assert!(am_zero_guard.add(collider, 1, 100, src1, 0, 100, &mut rng0));
        assert!(!am_zero_guard.good(collider, true, 100));
        am_zero_guard.resolve_collisions(100 + super::COLLISION_TRY_GRACE_SECS + 1);
        assert_eq!(am_zero_guard.tried_collisions_len(), 1);
        assert!(am_zero_guard.get(base_addr).unwrap().in_tried);
        am_zero_guard.resolve_collisions(100 + super::TEST_WINDOW_SECS + 1);
        assert_eq!(am_zero_guard.tried_collisions_len(), 0);
        assert!(am_zero_guard.get(collider).unwrap().in_tried);
        assert_invariants(&am_zero_guard);
    }
}
