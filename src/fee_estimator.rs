type Hash = bitcoin_hashes::sha256d::Hash;

const RATE_MIN: f64 = 100.0;

const RATE_MAX: f64 = 1e7;

const RATE_INFINITE: f64 = 1e99;

const RATE_SPACING: f64 = 1.05;

const HALF_SUCCESS: f64 = 0.6;

const SUCCESS: f64 = 0.85;

const DOUBLE_SUCCESS: f64 = 0.95;

const SHORT: Horizon = Horizon {
    periods: 12,
    scale: 1,
    decay: 0.962,
    sufficient_txs: 0.5,
};

const MEDIUM: Horizon = Horizon {
    periods: 24,
    scale: 2,
    decay: 0.9952,
    sufficient_txs: 0.1,
};

const LONG: Horizon = Horizon {
    periods: 42,
    scale: 24,
    decay: 0.99931,
    sufficient_txs: 0.1,
};

pub(crate) const SHORT_PERIODS: usize = SHORT.periods;
pub(crate) const MEDIUM_PERIODS: usize = MEDIUM.periods;
pub(crate) const LONG_PERIODS: usize = LONG.periods;

pub(crate) const BUCKETS_COUNT: usize = 237;

pub(crate) const TARGET_MAX: usize = LONG.target_max();

pub(crate) const STALE_GAP_MAX: usize = TARGET_MAX;

const _: () = assert!(TARGET_MAX == 1_008);
const _: () = assert!(STALE_GAP_MAX == 1_008);
const _: () = assert!(SHORT_PERIODS == 12);
const _: () = assert!(MEDIUM_PERIODS == 24);
const _: () = assert!(LONG_PERIODS == 42);
const _: () = assert!(BUCKETS_COUNT == 237);
const _: () = assert!(SHORT.target_max() < MEDIUM.target_max());
const _: () = assert!(MEDIUM.target_max() < LONG.target_max());
const _: () = assert!(SHORT.decay > 0.0);
const _: () = assert!(SHORT.decay < 1.0);
const _: () = assert!(MEDIUM.decay > 0.0);
const _: () = assert!(MEDIUM.decay < 1.0);
const _: () = assert!(LONG.decay > 0.0);
const _: () = assert!(LONG.decay < 1.0);

#[derive(Clone, Copy, Debug)]
struct Horizon {
    periods: usize,
    scale: usize,
    decay: f64,
    sufficient_txs: f64,
}

impl Horizon {
    const fn target_max(self) -> usize {
        self.periods * self.scale
    }
}

fn count(value: usize) -> f64 {
    value as f64
}

#[derive(Debug)]
struct Stats {
    horizon: Horizon,
    confirmed: Vec<f64>,
    rate_sums: Vec<f64>,
    confirmed_within: Vec<Vec<f64>>,
    failed_within: Vec<Vec<f64>>,
    waiting: Vec<usize>,
    waiting_total: Vec<usize>,
    waiting_old: Vec<usize>,
}

impl Stats {
    fn new(horizon: Horizon, buckets_count: usize) -> Stats {
        let averages = vec![vec![0.0; buckets_count]; horizon.periods];
        let slots = horizon.target_max();
        Stats {
            horizon,
            confirmed: vec![0.0; buckets_count],
            rate_sums: vec![0.0; buckets_count],
            confirmed_within: averages.clone(),
            failed_within: averages,
            waiting: vec![0; buckets_count * slots],
            waiting_total: vec![0; buckets_count],
            waiting_old: vec![0; buckets_count],
        }
    }

    fn start_block(&mut self, height: usize) {
        let slots = self.horizon.target_max();
        let slot = height % slots;
        for bucket in 0..self.waiting_old.len() {
            if self.waiting_total[bucket] == 0 {
                continue;
            }
            let evicted = std::mem::take(&mut self.waiting[bucket * slots + slot]);
            self.waiting_old[bucket] += evicted;
            self.waiting_total[bucket] -= evicted;
        }
        self.decay();
    }

    fn decay(&mut self) {
        self.scale(self.horizon.decay);
    }

    fn decay_by(&mut self, blocks: usize) {
        assert!(blocks <= STALE_GAP_MAX);
        if blocks == 0 {
            return;
        }
        let exponent = i32::try_from(blocks).expect("stale gap fits in i32");
        let factor = self.horizon.decay.powi(exponent);
        self.scale(factor);
    }

    fn scale(&mut self, factor: f64) {
        assert!(factor.is_finite());
        assert!(factor > 0.0);
        assert!(factor < 1.0);
        self.confirmed
            .iter_mut()
            .chain(&mut self.rate_sums)
            .chain(self.confirmed_within.iter_mut().flatten())
            .chain(self.failed_within.iter_mut().flatten())
            .for_each(|average| *average *= factor);
    }

    fn snapshot(&self) -> SavedHorizon {
        SavedHorizon::new(
            self.horizon.periods,
            self.confirmed.len(),
            self.confirmed.clone(),
            self.rate_sums.clone(),
            self.confirmed_within.clone(),
            self.failed_within.clone(),
        )
    }

    fn from_saved(horizon: Horizon, buckets_count: usize, saved: SavedHorizon) -> Stats {
        assert_eq!(saved.periods(), horizon.periods);
        assert_eq!(saved.buckets_count(), buckets_count);
        let slots = horizon.target_max();
        Stats {
            horizon,
            confirmed: saved.confirmed,
            rate_sums: saved.rate_sums,
            confirmed_within: saved.confirmed_within,
            failed_within: saved.failed_within,
            waiting: vec![0; buckets_count * slots],
            waiting_total: vec![0; buckets_count],
            waiting_old: vec![0; buckets_count],
        }
    }

    fn add(&mut self, height: usize, bucket: usize) {
        let slots = self.horizon.target_max();
        let slot = height % slots;
        self.waiting[bucket * slots + slot] += 1;
        self.waiting_total[bucket] += 1;
    }

    fn remove(&mut self, tracked: Tracked, best_height: usize) -> usize {
        let slots = self.horizon.target_max();
        let blocks_ago = best_height.saturating_sub(tracked.height);
        if blocks_ago >= slots {
            let waiting = &mut self.waiting_old[tracked.bucket];
            assert!(*waiting > 0);
            *waiting -= 1;
        } else {
            let slot = tracked.height % slots;
            let waiting = &mut self.waiting[tracked.bucket * slots + slot];
            assert!(*waiting > 0);
            *waiting -= 1;
            assert!(self.waiting_total[tracked.bucket] > 0);
            self.waiting_total[tracked.bucket] -= 1;
        }
        blocks_ago
    }

    fn fail(&mut self, tracked: Tracked, best_height: usize) {
        let blocks_ago = self.remove(tracked, best_height);
        let periods_ago = blocks_ago / self.horizon.scale;
        for failed in self.failed_within.iter_mut().take(periods_ago) {
            failed[tracked.bucket] += 1.0;
        }
    }

    fn confirm(&mut self, tracked: Tracked, best_height: usize) {
        let blocks_to_confirm = self.remove(tracked, best_height);
        assert!(blocks_to_confirm >= 1);
        let periods_to_confirm = blocks_to_confirm.div_ceil(self.horizon.scale);
        for confirmed in self
            .confirmed_within
            .iter_mut()
            .skip(periods_to_confirm - 1)
        {
            confirmed[tracked.bucket] += 1.0;
        }
        self.confirmed[tracked.bucket] += 1.0;
        self.rate_sums[tracked.bucket] += tracked.rate;
    }

    fn waiting_for(&self, target: usize, bucket: usize, best_height: usize) -> usize {
        let total = self.waiting_total[bucket];
        let slots = self.horizon.target_max();
        if total == 0 || target >= slots {
            return self.waiting_old[bucket];
        }
        if target == 0 {
            return total + self.waiting_old[bucket];
        }
        let row = &self.waiting[bucket * slots..(bucket + 1) * slots];
        let head = best_height % slots;
        let head_end = head + 1;
        let recent = if target <= slots / 2 {
            let excluded: usize = if head_end >= target {
                row[head_end - target..head_end].iter().sum()
            } else {
                let tail_start = slots + head_end - target;
                row[..head_end].iter().sum::<usize>() + row[tail_start..].iter().sum::<usize>()
            };
            total - excluded
        } else if head_end >= target {
            let prefix_end = head_end - target;
            row[..prefix_end].iter().sum::<usize>() + row[head_end..].iter().sum::<usize>()
        } else {
            let end = slots + head_end - target;
            row[head_end..end].iter().sum()
        };
        recent + self.waiting_old[bucket]
    }

    fn estimate(&self, target: usize, success: f64, best_height: usize) -> Option<f64> {
        assert!((1..=self.horizon.target_max()).contains(&target));
        let period = target.div_ceil(self.horizon.scale) - 1;
        let sufficient = self.horizon.sufficient_txs / (1.0 - self.horizon.decay);
        let mut confirmed_in_target = 0.0;
        let mut total = 0.0;
        let mut found_in_range = 0.0;
        let mut range_end = self.confirmed.len();
        let mut best = None;
        for bucket in (0..self.confirmed.len()).rev() {
            confirmed_in_target += self.confirmed_within[period][bucket];
            found_in_range += self.confirmed[bucket];
            total += self.confirmed[bucket]
                + self.failed_within[period][bucket]
                + count(self.waiting_for(target, bucket, best_height));
            if found_in_range < sufficient {
                continue;
            }
            found_in_range = 0.0;
            if confirmed_in_target / total < success {
                continue;
            }
            best = Some(bucket..range_end);
            range_end = bucket;
            confirmed_in_target = 0.0;
            total = 0.0;
        }
        self.median(best?)
    }

    fn median(&self, buckets: std::ops::Range<usize>) -> Option<f64> {
        let mut half = self.confirmed[buckets.clone()].iter().sum::<f64>() / 2.0;
        if half == 0.0 {
            return None;
        }
        for bucket in buckets {
            let confirmed = self.confirmed[bucket];
            if confirmed >= half {
                return Some(self.rate_sums[bucket] / confirmed);
            }
            half -= confirmed;
        }
        None
    }
}

#[derive(Clone, Copy, Debug)]
struct Tracked {
    height: usize,
    bucket: usize,
    rate: f64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mode {
    Economical,
    Conservative,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Estimate {
    pub(crate) sat_per_kvb: Option<std::num::NonZeroU64>,
    pub(crate) target: usize,
}

fn assert_non_negative_finite_slice(values: &[f64]) {
    for &value in values {
        assert!(value.is_finite(), "{value}");
        assert!(!value.is_sign_negative(), "{value}");
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SavedHorizon {
    confirmed: Vec<f64>,
    rate_sums: Vec<f64>,
    confirmed_within: Vec<Vec<f64>>,
    failed_within: Vec<Vec<f64>>,
}

impl SavedHorizon {
    pub(crate) fn new(
        periods: usize,
        buckets_count: usize,
        confirmed: Vec<f64>,
        rate_sums: Vec<f64>,
        confirmed_within: Vec<Vec<f64>>,
        failed_within: Vec<Vec<f64>>,
    ) -> SavedHorizon {
        assert!(periods >= 1);
        assert!(buckets_count >= 1);
        assert_eq!(confirmed.len(), buckets_count);
        assert_eq!(rate_sums.len(), buckets_count);
        assert_eq!(confirmed_within.len(), periods);
        assert_eq!(failed_within.len(), periods);
        assert_non_negative_finite_slice(&confirmed);
        assert_non_negative_finite_slice(&rate_sums);
        for row in &confirmed_within {
            assert_eq!(row.len(), buckets_count);
            assert_non_negative_finite_slice(row);
        }
        for row in &failed_within {
            assert_eq!(row.len(), buckets_count);
            assert_non_negative_finite_slice(row);
        }
        SavedHorizon {
            confirmed,
            rate_sums,
            confirmed_within,
            failed_within,
        }
    }

    pub(crate) fn periods(&self) -> usize {
        self.confirmed_within.len()
    }

    pub(crate) fn buckets_count(&self) -> usize {
        self.confirmed.len()
    }

    pub(crate) fn confirmed(&self) -> &[f64] {
        &self.confirmed
    }

    pub(crate) fn rate_sums(&self) -> &[f64] {
        &self.rate_sums
    }

    pub(crate) fn confirmed_within(&self) -> &[Vec<f64>] {
        &self.confirmed_within
    }

    pub(crate) fn failed_within(&self) -> &[Vec<f64>] {
        &self.failed_within
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ConfirmedHeights {
    first_height: std::num::NonZeroU64,
    best_height: u64,
}

impl ConfirmedHeights {
    pub(crate) fn new(
        first_height: std::num::NonZeroU64,
        best_height: u64,
    ) -> Option<ConfirmedHeights> {
        if first_height.get() <= best_height {
            Some(ConfirmedHeights {
                first_height,
                best_height,
            })
        } else {
            None
        }
    }

    pub(crate) fn first_height(self) -> std::num::NonZeroU64 {
        self.first_height
    }

    pub(crate) fn best_height(self) -> u64 {
        self.best_height
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SavedHeights {
    Tracking { best_height: u64 },
    Confirmed(ConfirmedHeights),
}

impl SavedHeights {
    pub(crate) fn best_height(self) -> u64 {
        match self {
            SavedHeights::Tracking { best_height } => best_height,
            SavedHeights::Confirmed(confirmed) => confirmed.best_height(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct SavedPopulated {
    heights: SavedHeights,
    short: SavedHorizon,
    medium: SavedHorizon,
    long: SavedHorizon,
}

impl SavedPopulated {
    pub(crate) fn new(
        heights: SavedHeights,
        short: SavedHorizon,
        medium: SavedHorizon,
        long: SavedHorizon,
    ) -> SavedPopulated {
        let buckets_count = short.buckets_count();
        assert!(buckets_count >= 1);
        assert!(u32::try_from(buckets_count).is_ok());
        assert_eq!(short.periods(), SHORT_PERIODS);
        assert_eq!(medium.periods(), MEDIUM_PERIODS);
        assert_eq!(long.periods(), LONG_PERIODS);
        assert_eq!(medium.buckets_count(), buckets_count);
        assert_eq!(long.buckets_count(), buckets_count);
        SavedPopulated {
            heights,
            short,
            medium,
            long,
        }
    }

    pub(crate) fn heights(&self) -> SavedHeights {
        self.heights
    }

    pub(crate) fn buckets_count(&self) -> usize {
        self.short.buckets_count()
    }

    pub(crate) fn short(&self) -> &SavedHorizon {
        &self.short
    }

    pub(crate) fn medium(&self) -> &SavedHorizon {
        &self.medium
    }

    pub(crate) fn long(&self) -> &SavedHorizon {
        &self.long
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum SavedFeeEstimator {
    Empty,
    Populated(Box<SavedPopulated>),
}

#[derive(Debug)]
pub(crate) struct FeeEstimator {
    bucket_ends: Vec<f64>,
    short: Stats,
    medium: Stats,
    long: Stats,
    tracked: std::collections::HashMap<Hash, Tracked>,
    best_height: usize,
    first_height: Option<usize>,
    has_data: bool,
}

fn max_estimate(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    }
}

fn min_estimate(a: Option<f64>, b: Option<f64>) -> Option<f64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn build_bucket_ends() -> Vec<f64> {
    let mut bucket_ends: Vec<f64> = std::iter::successors(Some(RATE_MIN), |end| {
        Some(end * RATE_SPACING).filter(|&end| end <= RATE_MAX)
    })
    .collect();
    bucket_ends.push(RATE_INFINITE);
    assert_eq!(bucket_ends.len(), BUCKETS_COUNT);
    bucket_ends
}

#[derive(Debug)]
pub(crate) enum RestoreResult {
    Loaded {
        estimator: Box<FeeEstimator>,
        report: crate::fee_persist::ReloadReport,
    },
    Empty,
    Stale,
    Rollback,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RestoreOutcome {
    Loaded(crate::fee_persist::ReloadReport),
    Empty,
    Stale,
    Rollback,
}

impl FeeEstimator {
    pub(crate) fn new() -> FeeEstimator {
        let bucket_ends = build_bucket_ends();
        let buckets_count = bucket_ends.len();
        FeeEstimator {
            bucket_ends,
            short: Stats::new(SHORT, buckets_count),
            medium: Stats::new(MEDIUM, buckets_count),
            long: Stats::new(LONG, buckets_count),
            tracked: std::collections::HashMap::new(),
            best_height: 0,
            first_height: None,
            has_data: false,
        }
    }

    pub(crate) fn snapshot(&self) -> SavedFeeEstimator {
        assert_eq!(self.bucket_ends.len(), BUCKETS_COUNT);
        if !self.has_data {
            assert!(self.first_height.is_none());
            assert!(self.tracked.is_empty());
            return SavedFeeEstimator::Empty;
        }
        let best_height = u64::try_from(self.best_height).expect("height fits in u64");
        let heights = match self.first_height {
            Some(first_height) => {
                let first_height = u64::try_from(first_height).expect("height fits in u64");
                let first_height =
                    std::num::NonZeroU64::new(first_height).expect("first_height is non-zero");
                let confirmed = ConfirmedHeights::new(first_height, best_height)
                    .expect("first_height <= best_height");
                SavedHeights::Confirmed(confirmed)
            }
            None => SavedHeights::Tracking { best_height },
        };
        SavedFeeEstimator::Populated(Box::new(SavedPopulated::new(
            heights,
            self.short.snapshot(),
            self.medium.snapshot(),
            self.long.snapshot(),
        )))
    }

    pub(crate) fn is_fresh(&self) -> bool {
        !self.has_data
            && self.best_height == 0
            && self.first_height.is_none()
            && self.tracked.is_empty()
    }

    pub(crate) fn best_height(&self) -> usize {
        self.best_height
    }

    pub(crate) fn from_saved(saved: SavedFeeEstimator, connected_height: usize) -> RestoreResult {
        let SavedFeeEstimator::Populated(populated) = saved else {
            return RestoreResult::Empty;
        };
        assert_eq!(populated.buckets_count(), BUCKETS_COUNT);
        let saved_best_height = populated.heights.best_height();
        let Ok(best_height) = usize::try_from(saved_best_height) else {
            return RestoreResult::Rollback;
        };
        let first_height = match populated.heights {
            SavedHeights::Tracking { .. } => None,
            SavedHeights::Confirmed(confirmed) => {
                let height = usize::try_from(confirmed.first_height().get())
                    .expect("first_height <= best_height fits in usize");
                assert!(height <= best_height);
                Some(height)
            }
        };
        let Some(gap) = connected_height.checked_sub(best_height) else {
            return RestoreResult::Rollback;
        };
        if gap > STALE_GAP_MAX {
            return RestoreResult::Stale;
        }
        let gap_u16 = u16::try_from(gap).expect("gap <= STALE_GAP_MAX fits in u16");
        let report = crate::fee_persist::ReloadReport::new(saved_best_height, gap_u16)
            .expect("validated best_height and gap form a valid ReloadReport");

        let bucket_ends = build_bucket_ends();
        let buckets_count = bucket_ends.len();
        let mut estimator = FeeEstimator {
            bucket_ends,
            short: Stats::from_saved(SHORT, buckets_count, populated.short),
            medium: Stats::from_saved(MEDIUM, buckets_count, populated.medium),
            long: Stats::from_saved(LONG, buckets_count, populated.long),
            tracked: std::collections::HashMap::new(),
            best_height: connected_height,
            first_height,
            has_data: true,
        };
        if gap > 0 {
            for stats in estimator.all() {
                stats.decay_by(gap);
            }
        }
        assert!(estimator.has_data);
        assert_eq!(estimator.best_height, connected_height);
        assert_eq!(
            report.best_height() + u64::from(report.gap()),
            u64::try_from(connected_height).expect("connected_height fits in u64")
        );
        if let Some(first_height) = estimator.first_height {
            assert!(first_height <= estimator.best_height);
        }
        RestoreResult::Loaded {
            estimator: Box::new(estimator),
            report,
        }
    }

    fn all(&mut self) -> [&mut Stats; 3] {
        [&mut self.short, &mut self.medium, &mut self.long]
    }

    pub(crate) fn add(&mut self, txid: Hash, height: usize, sat_per_kvb: u64) {
        if height != self.best_height || self.tracked.contains_key(&txid) {
            return;
        }
        let rate = sat_per_kvb as f64;
        let bucket = self.bucket_ends.partition_point(|&end| end < rate);
        assert!(bucket < self.bucket_ends.len());
        for stats in self.all() {
            stats.add(height, bucket);
        }
        let tracked = Tracked {
            height,
            bucket,
            rate,
        };
        self.tracked.insert(txid, tracked);
        self.has_data = true;
    }

    pub(crate) fn remove(&mut self, txid: Hash) {
        if let Some(tracked) = self.tracked.remove(&txid) {
            let best_height = self.best_height;
            for stats in self.all() {
                stats.fail(tracked, best_height);
            }
        }
    }

    pub(crate) fn connect_block(&mut self, height: usize, confirmed: impl Iterator<Item = Hash>) {
        if height <= self.best_height {
            return;
        }
        if !self.has_data {
            self.best_height = height;
            return;
        }
        assert_eq!(height, self.best_height + 1);
        self.best_height = height;
        for stats in self.all() {
            stats.start_block(height);
        }
        for txid in confirmed {
            let Some(tracked) = self.tracked.remove(&txid) else {
                continue;
            };
            for stats in self.all() {
                stats.confirm(tracked, height);
            }
            self.first_height.get_or_insert(height);
        }
    }

    fn target_usable_max(&self) -> usize {
        let span = self
            .first_height
            .map_or(0, |first_height| self.best_height - first_height);
        TARGET_MAX.min(span / 2)
    }

    fn combined(&self, target: usize, success: f64, checks_shorter: bool) -> Option<f64> {
        assert!(target >= 1);
        let at = |stats: &Stats, target| stats.estimate(target, success, self.best_height);
        let stats = if target <= SHORT.target_max() {
            &self.short
        } else if target <= MEDIUM.target_max() {
            &self.medium
        } else if target <= LONG.target_max() {
            &self.long
        } else {
            return None;
        };
        let mut estimate = at(stats, target);
        if checks_shorter {
            for shorter in [&self.medium, &self.short] {
                let target_max = shorter.horizon.target_max();
                if target > target_max {
                    estimate = min_estimate(estimate, at(shorter, target_max));
                }
            }
        }
        estimate
    }

    fn conservative(&self, target: usize) -> Option<f64> {
        let at = |stats: &Stats| stats.estimate(target, DOUBLE_SUCCESS, self.best_height);
        let medium = (target <= SHORT.target_max())
            .then(|| at(&self.medium))
            .flatten();
        let long = (target <= MEDIUM.target_max())
            .then(|| at(&self.long))
            .flatten();
        max_estimate(medium, long)
    }

    pub(crate) fn estimate(&self, target: usize, mode: Mode) -> Estimate {
        assert!((1..=TARGET_MAX).contains(&target));
        let target = target.max(2).min(self.target_usable_max());
        if target <= 1 {
            return Estimate {
                sat_per_kvb: None,
                target,
            };
        }
        let half = self.combined(target / 2, HALF_SUCCESS, true);
        let actual = self.combined(target, SUCCESS, true);
        let is_conservative = mode == Mode::Conservative;
        let double = self.combined(2 * target, DOUBLE_SUCCESS, !is_conservative);
        let mut rate = max_estimate(max_estimate(half, actual), double);
        if is_conservative || rate.is_none() {
            rate = max_estimate(rate, self.conservative(2 * target));
        }
        Estimate {
            sat_per_kvb: rate.and_then(|rate| std::num::NonZeroU64::new(rate.round() as u64)),
            target,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Estimate, FeeEstimator, Mode};

    const RATE_STEP: u64 = 10_000;

    fn txid(height: usize, level: u64, copy: u8) -> super::Hash {
        let mut bytes = [copy; 32];
        bytes[..8].copy_from_slice(&u64::try_from(height).unwrap().to_le_bytes());
        bytes[8..16].copy_from_slice(&level.to_le_bytes());
        bitcoin_hashes::sha256d::Hash::from_byte_array(bytes)
    }

    fn medium(estimator: &FeeEstimator, target: usize) -> Option<f64> {
        let best_height = estimator.best_height;
        estimator
            .medium
            .estimate(target, super::DOUBLE_SUCCESS, best_height)
    }

    fn trained(blocks: usize) -> FeeEstimator {
        let mut estimator = FeeEstimator::new();
        let mut waiting = vec![Vec::new(); 11];
        for height in 0..blocks {
            for level in 1..=10 {
                for copy in 0..4 {
                    let txid = txid(height, level, copy);
                    estimator.add(txid, height, level * RATE_STEP);
                    waiting[usize::try_from(level).unwrap()].push(txid);
                }
            }
            let lowest = 10 - height % 10;
            let confirmed: Vec<_> = waiting[lowest..]
                .iter_mut()
                .flat_map(std::mem::take)
                .collect();
            estimator.connect_block(height + 1, confirmed.into_iter());
        }
        estimator
    }

    #[test]
    fn a_transaction_waits_for_each_target_up_to_its_age() {
        let mut stats = super::Stats::new(super::SHORT, 2);
        stats.add(5, 1);
        for best_height in 5..12 {
            let age = best_height - 5;
            for target in 0..12 {
                let expected = usize::from(target <= age);
                assert_eq!(stats.waiting_for(target, 1, best_height), expected);
                assert_eq!(stats.waiting_for(target, 0, best_height), 0);
            }
        }
    }

    #[test]
    fn the_median_is_the_average_rate_of_the_bucket_with_the_middle_transaction() {
        let mut stats = super::Stats::new(super::SHORT, 4);
        stats.confirmed = vec![9.0, 3.0, 4.0, 5.0];
        stats.rate_sums = vec![9.0, 30.0, 80.0, 200.0];
        assert_eq!(stats.median(1..4), Some(20.0));
        assert_eq!(stats.median(1..2), Some(10.0));
        assert_eq!(stats.median(2..4), Some(40.0));
        stats.confirmed = vec![0.0; 4];
        assert_eq!(stats.median(0..4), None);
    }

    #[test]
    fn few_blocks_join_buckets_for_an_estimate() {
        let estimator = trained(3);
        let rate = medium(&estimator, 2).unwrap();
        assert!((rate - 90_000.0).abs() < 1.0, "{rate}");
    }

    #[test]
    fn each_target_asks_for_the_rate_that_confirms_in_time() {
        let mut estimator = trained(200);
        for target in [2, 4, 6, 8] {
            let rate = medium(&estimator, target).unwrap();
            let expected = super::count(11 - target) * 10_000.0;
            assert!((rate - expected).abs() < 1.0, "{target}: {rate}");
        }
        let before = medium(&estimator, 2).unwrap();
        for height in 201..=250 {
            estimator.connect_block(height, std::iter::empty());
        }
        assert!((medium(&estimator, 2).unwrap() - before).abs() < 1.0);
        let economical = estimator.estimate(2, Mode::Economical);
        let conservative = estimator.estimate(2, Mode::Conservative);
        assert_eq!([economical.target, conservative.target], [2, 2]);
        assert!(economical.sat_per_kvb <= conservative.sat_per_kvb);
        let relaxed = estimator.estimate(20, Mode::Economical);
        assert!(relaxed.sat_per_kvb.unwrap() < economical.sat_per_kvb.unwrap());
    }

    #[test]
    fn transactions_that_stay_unconfirmed_raise_the_estimate() {
        let mut estimator = trained(200);
        let before = medium(&estimator, 2);
        for height in 200..215 {
            for level in 1..=10 {
                for copy in 0..4 {
                    estimator.add(txid(height, level, copy), height, level * RATE_STEP);
                }
            }
            estimator.connect_block(height + 1, std::iter::empty());
        }
        let after = medium(&estimator, 2);
        assert!(after.is_none() || after > before, "{after:?} {before:?}");
    }

    #[test]
    fn an_estimate_needs_confirmations_and_limits_the_target_to_the_seen_span() {
        let mut estimator = FeeEstimator::new();
        let nothing = Estimate {
            sat_per_kvb: None,
            target: 0,
        };
        assert_eq!(estimator.estimate(6, Mode::Economical), nothing);
        estimator.connect_block(700, std::iter::empty());
        estimator.add(txid(699, 1, 0), 699, RATE_STEP);
        assert!(estimator.tracked.is_empty());
        estimator.remove(txid(699, 1, 0));
        assert_eq!(estimator.estimate(6, Mode::Economical), nothing);
        assert_eq!(trained(21).estimate(100, Mode::Economical).target, 10);
    }

    #[test]
    fn a_transaction_that_leaves_unconfirmed_counts_as_a_failure() {
        let mut estimator = FeeEstimator::new();
        let evicted = txid(0, 1, 0);
        estimator.add(evicted, 0, RATE_STEP);
        for height in 1..=5 {
            estimator.connect_block(height, std::iter::empty());
        }
        estimator.remove(evicted);
        let failed = |stats: &super::Stats, periods: usize| {
            let sum = |averages: &Vec<f64>| averages.iter().sum::<f64>();
            assert!(sum(&stats.failed_within[periods - 1]) > 0.0);
            assert_eq!(sum(&stats.failed_within[periods]), 0.0);
        };
        failed(&estimator.short, 5);
        failed(&estimator.medium, 2);
        assert!(estimator.tracked.is_empty());
        assert!(estimator.short.waiting.iter().all(|&count| count == 0));
        assert!(
            estimator
                .short
                .waiting_total
                .iter()
                .all(|&count| count == 0)
        );
    }

    type CoreAnswers = [(usize, usize, u64, u64); 13];

    const CORE_ANSWERS: [(usize, CoreAnswers); 5] = [
        (
            60,
            [
                (1, 2, 54_196, 54_196),
                (2, 2, 54_196, 54_196),
                (3, 3, 54_196, 54_196),
                (6, 6, 54_196, 54_196),
                (7, 7, 54_196, 54_196),
                (12, 12, 54_196, 54_196),
                (13, 13, 54_196, 54_196),
                (24, 24, 35_448, 35_448),
                (25, 25, 35_448, 35_448),
                (48, 29, 22_946, 22_946),
                (49, 29, 22_946, 22_946),
                (150, 29, 22_946, 22_946),
                (200, 29, 22_946, 22_946),
            ],
        ),
        (
            300,
            [
                (1, 2, 54_198, 54_198),
                (2, 2, 54_198, 54_198),
                (3, 3, 54_198, 54_198),
                (6, 6, 54_198, 54_198),
                (7, 7, 54_198, 54_198),
                (12, 12, 54_198, 54_198),
                (13, 13, 54_198, 54_198),
                (24, 24, 35_448, 35_448),
                (25, 25, 35_448, 35_448),
                (48, 48, 9_926, 9_926),
                (49, 49, 9_926, 9_926),
                (150, 149, 1_176, 1_176),
                (200, 149, 1_176, 1_176),
            ],
        ),
        (
            312,
            [
                (1, 2, 54_197, 54_197),
                (2, 2, 54_197, 54_197),
                (3, 3, 54_197, 54_197),
                (6, 6, 54_197, 54_197),
                (7, 7, 54_197, 54_197),
                (12, 12, 35_447, 35_447),
                (13, 13, 35_447, 35_447),
                (24, 24, 22_946, 22_946),
                (25, 25, 22_946, 22_946),
                (48, 48, 9_926, 9_926),
                (49, 49, 9_926, 9_926),
                (150, 150, 1_177, 1_177),
                (200, 155, 1_177, 1_177),
            ],
        ),
        (
            340,
            [
                (1, 2, 54_197, 54_197),
                (2, 2, 54_197, 54_197),
                (3, 3, 54_197, 54_197),
                (6, 6, 35_447, 35_447),
                (7, 7, 35_447, 35_447),
                (12, 12, 22_947, 22_947),
                (13, 13, 22_947, 22_947),
                (24, 24, 10_416, 10_416),
                (25, 25, 10_416, 10_416),
                (48, 48, 9_926, 9_926),
                (49, 49, 9_926, 9_926),
                (150, 150, 1_177, 1_177),
                (200, 169, 1_177, 1_177),
            ],
        ),
        (
            450,
            [
                (1, 2, 6_489, 54_197),
                (2, 2, 6_489, 54_197),
                (3, 3, 6_489, 54_197),
                (6, 6, 2_730, 35_447),
                (7, 7, 2_730, 35_447),
                (12, 12, 1_176, 15_135),
                (13, 13, 1_176, 15_135),
                (24, 24, 1_176, 4_197),
                (25, 25, 1_176, 1_176),
                (48, 48, 1_176, 1_176),
                (49, 49, 1_176, 1_176),
                (150, 150, 1_176, 1_176),
                (200, 200, 1_176, 1_176),
            ],
        ),
    ];

    const MARKET_CHANGE_HEIGHT: usize = 300;

    fn core_wait(level: usize, height: usize) -> usize {
        if height < MARKET_CHANGE_HEIGHT {
            1 + (9 - level) * (3 + height % 5)
        } else {
            1 + 4_usize.saturating_sub(level)
        }
    }

    #[test]
    fn a_market_that_clears_gets_the_estimates_of_core() {
        const FEES: [u64; 10] = [110, 170, 260, 400, 620, 950, 1_450, 2_200, 3_400, 5_200];
        const FEE_BUMPED: u64 = 1_000;
        const SIZE: u64 = 96;
        const BLOCKS_COUNT: usize = 450;
        let rate = |fee: u64| fee * 1_000 / SIZE;
        let mut estimator = FeeEstimator::new();
        let mut confirmed_at = vec![Vec::new(); BLOCKS_COUNT + 100];
        let mut bumped_at = vec![Vec::new(); BLOCKS_COUNT + 100];
        let mut answers = CORE_ANSWERS.iter();
        let mut next = answers.next();
        for height in 0..BLOCKS_COUNT {
            for (level, fee) in FEES.into_iter().enumerate() {
                let id = txid(height, fee, 0);
                let jitter = u64::try_from(height % 7).unwrap();
                estimator.add(id, height, rate(fee + jitter));
                if height < MARKET_CHANGE_HEIGHT && level == 0 && height % 5 == 4 {
                    bumped_at[height + 40].push(id);
                } else {
                    confirmed_at[height + core_wait(level, height)].push(id);
                }
            }
            for replaced in std::mem::take(&mut bumped_at[height]) {
                estimator.remove(replaced);
                let id = txid(height, FEE_BUMPED, 1);
                estimator.add(id, height, rate(FEE_BUMPED));
                confirmed_at[height + 1].push(id);
            }
            let confirmed = std::mem::take(&mut confirmed_at[height + 1]);
            estimator.connect_block(height + 1, confirmed.into_iter());
            if let Some((at, expected)) = next
                && *at == height + 1
            {
                for &(asked, target, economical, conservative) in expected {
                    for (mode, rate) in [
                        (Mode::Economical, economical),
                        (Mode::Conservative, conservative),
                    ] {
                        let sat_per_kvb = std::num::NonZeroU64::new(rate);
                        assert_eq!(
                            estimator.estimate(asked, mode),
                            Estimate {
                                sat_per_kvb,
                                target
                            },
                            "{at} {asked} {mode:?}"
                        );
                    }
                }
                next = answers.next();
            }
        }
        assert!(next.is_none());
    }

    #[test]
    fn snapshot_and_from_saved_produce_identical_estimates() {
        let mut estimator = trained(200);
        estimator.connect_block(201, std::iter::empty());
        let saved = estimator.snapshot();
        let super::RestoreResult::Loaded {
            estimator: mut restored,
            report,
        } = FeeEstimator::from_saved(saved, 201)
        else {
            panic!("expected loaded restore result");
        };
        assert_eq!(
            report,
            crate::fee_persist::ReloadReport::new(201, 0).unwrap()
        );
        assert_eq!(restored.best_height, 201);
        assert_eq!(restored.first_height, estimator.first_height);
        assert!(restored.has_data);
        assert!(restored.tracked.is_empty());

        for target in [1, 2, 6, 12, 24, 48, 100] {
            for mode in [Mode::Economical, Mode::Conservative] {
                assert_eq!(
                    restored.estimate(target, mode),
                    estimator.estimate(target, mode),
                    "target={target} mode={mode:?}"
                );
            }
        }

        restored.connect_block(202, std::iter::empty());
        assert_eq!(restored.best_height, 202);
    }

    #[test]
    fn from_saved_reconciles_forward_gaps_staleness_and_rollbacks_without_panicking() {
        let estimator = trained(200);
        let saved = estimator.snapshot();

        let super::RestoreResult::Loaded {
            estimator: mut forward,
            report: forward_report,
        } = FeeEstimator::from_saved(saved.clone(), 210)
        else {
            panic!("expected loaded forward restore result");
        };
        assert_eq!(
            forward_report,
            crate::fee_persist::ReloadReport::new(200, 10).unwrap()
        );
        assert_eq!(forward.best_height, 210);
        assert!(forward.has_data);
        let expected_decay = super::SHORT.decay.powi(10);
        for (after, before) in forward
            .short
            .confirmed
            .iter()
            .zip(&estimator.short.confirmed)
        {
            assert!((*after - *before * expected_decay).abs() < 1e-9);
        }
        assert!(forward.estimate(6, Mode::Economical).sat_per_kvb.is_some());
        forward.connect_block(211, std::iter::empty());
        assert_eq!(forward.best_height, 211);

        let max_gap = u16::try_from(super::STALE_GAP_MAX).unwrap();
        let super::RestoreResult::Loaded {
            estimator: mut at_limit,
            report: at_limit_report,
        } = FeeEstimator::from_saved(saved.clone(), 200 + super::STALE_GAP_MAX)
        else {
            panic!("expected loaded restore result at stale gap limit");
        };
        assert_eq!(
            at_limit_report,
            crate::fee_persist::ReloadReport::new(200, max_gap).unwrap()
        );
        assert_eq!(at_limit.best_height, 200 + super::STALE_GAP_MAX);
        assert!(at_limit.has_data);
        at_limit.connect_block(200 + super::STALE_GAP_MAX + 1, std::iter::empty());
        assert_eq!(at_limit.best_height, 200 + super::STALE_GAP_MAX + 1);

        assert!(matches!(
            FeeEstimator::from_saved(saved.clone(), 200 + super::STALE_GAP_MAX + 1),
            super::RestoreResult::Stale
        ));

        assert!(matches!(
            FeeEstimator::from_saved(saved, 150),
            super::RestoreResult::Rollback
        ));

        let empty_saved = FeeEstimator::new().snapshot();
        assert_eq!(empty_saved, super::SavedFeeEstimator::Empty);
        assert!(matches!(
            FeeEstimator::from_saved(empty_saved, 50),
            super::RestoreResult::Empty
        ));

        let mut tracking = FeeEstimator::new();
        let evicted = txid(0, 1, 0);
        tracking.add(evicted, 0, RATE_STEP);
        for height in 1..=5 {
            tracking.connect_block(height, std::iter::empty());
        }
        tracking.remove(evicted);
        let tracking_saved = tracking.snapshot();
        assert!(matches!(
            tracking_saved,
            super::SavedFeeEstimator::Populated(ref populated)
                if matches!(populated.heights(), super::SavedHeights::Tracking { best_height: 5 })
        ));
        let super::RestoreResult::Loaded {
            estimator: mut restored_tracking,
            report: tracking_report,
        } = FeeEstimator::from_saved(tracking_saved, 5)
        else {
            panic!("expected loaded tracking restore result");
        };
        assert_eq!(
            tracking_report,
            crate::fee_persist::ReloadReport::new(5, 0).unwrap()
        );
        assert!(restored_tracking.has_data);
        assert_eq!(restored_tracking.best_height, 5);
        assert_eq!(restored_tracking.first_height, None);
        assert_eq!(
            restored_tracking.short.failed_within,
            tracking.short.failed_within
        );
        restored_tracking.connect_block(6, std::iter::empty());
        assert_eq!(restored_tracking.best_height, 6);
    }

    fn reference_waiting_for(
        stats: &super::Stats,
        target: usize,
        bucket: usize,
        best_height: usize,
    ) -> usize {
        let slots = stats.horizon.target_max();
        let recent: usize = (target..slots)
            .map(|blocks_ago| {
                let slot = (best_height % slots + slots - blocks_ago) % slots;
                stats.waiting[bucket * slots + slot]
            })
            .sum();
        recent + stats.waiting_old[bucket]
    }

    fn assert_waiting_invariants(stats: &super::Stats, best_height: usize) {
        let slots = stats.horizon.target_max();
        let buckets = stats.waiting_total.len();
        assert_eq!(stats.waiting.len(), buckets * slots);
        for bucket in 0..buckets {
            let row_sum: usize = stats.waiting[bucket * slots..(bucket + 1) * slots]
                .iter()
                .sum();
            assert_eq!(stats.waiting_total[bucket], row_sum);
            for target in 0..=slots + 2 {
                assert_eq!(
                    stats.waiting_for(target, bucket, best_height),
                    reference_waiting_for(stats, target, bucket, best_height),
                    "bucket={bucket} best_height={best_height} target={target}"
                );
            }
        }
    }

    #[test]
    fn waiting_for_matches_reference_across_wrap_around_and_branches() {
        let slots = super::SHORT.target_max();
        let mut stats = super::Stats::new(super::SHORT, 4);
        stats.waiting_old[1] = 5;
        stats.waiting_old[3] = 7;
        for slot in 0..slots {
            for _ in 0..(slot % 3 + 1) {
                stats.add(slot, 2);
            }
            if slot % 2 == 0 {
                stats.add(slot, 3);
            }
        }
        for best_height in 0..(slots * 2) {
            assert_waiting_invariants(&stats, best_height);
        }
    }

    #[test]
    fn waiting_total_invariant_holds_across_add_remove_and_start_block() {
        let slots = super::SHORT.target_max();
        let mut stats = super::Stats::new(super::SHORT, 3);
        let mut tracked = Vec::new();
        let mut best_height = 0;

        for height in 0..(slots * 2 + 5) {
            if height > 0 {
                best_height = height;
                stats.start_block(height);
                assert_waiting_invariants(&stats, best_height);
            }
            for bucket in 0..3 {
                if (height + bucket) % 2 == 0 {
                    stats.add(height, bucket);
                    tracked.push(super::Tracked {
                        height,
                        bucket,
                        rate: 1_000.0,
                    });
                    assert_waiting_invariants(&stats, best_height);
                }
            }
            if height % 3 == 2 && !tracked.is_empty() {
                let item = tracked.remove(0);
                stats.remove(item, best_height);
                assert_waiting_invariants(&stats, best_height);
            }
        }

        while let Some(item) = tracked.pop() {
            stats.remove(item, best_height);
            assert_waiting_invariants(&stats, best_height);
        }

        assert!(stats.waiting.iter().all(|&count| count == 0));
        assert!(stats.waiting_total.iter().all(|&count| count == 0));
        assert!(stats.waiting_old.iter().all(|&count| count == 0));
    }
}
