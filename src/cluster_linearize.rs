pub(crate) const CLUSTER_COUNT_MAX: usize = 64;

pub(crate) const FEE_MAX: i64 = 21_000_000 * 100_000_000;

pub(crate) const SIZE_MAX: i32 = 4_000_000;

const DEPENDENCIES_MAX: u64 = 64 * 64 / 4;

const _: () = assert!(CLUSTER_COUNT_MAX == u64::BITS as usize);
const _: () = assert!(FEE_MAX == 2_100_000_000_000_000);
const _: () = assert!(SIZE_MAX == 4_000_000);
const _: () = assert!(usize::BITS >= u32::BITS);
const _: () = assert!(usize::BITS <= u64::BITS);
const _: () = assert!(FEE_MAX.checked_mul(64).is_some());
const _: () = assert!(SIZE_MAX.checked_mul(64).is_some());
const _: () = assert!(i64::MAX / FEE_MAX >= 64);

const fn units(count: usize) -> u64 {
    count as u64
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TxSet(u64);

impl TxSet {
    pub(crate) const EMPTY: TxSet = TxSet(0);

    pub(crate) fn singleton(index: usize) -> TxSet {
        if index < CLUSTER_COUNT_MAX {
            TxSet(1 << index)
        } else {
            TxSet::EMPTY
        }
    }

    pub(crate) fn fill(count: usize) -> TxSet {
        if count < CLUSTER_COUNT_MAX {
            TxSet((1 << count) - 1)
        } else {
            TxSet(u64::MAX)
        }
    }

    pub(crate) fn contains(self, index: usize) -> bool {
        self.overlaps(TxSet::singleton(index))
    }

    pub(crate) fn insert(&mut self, index: usize) {
        *self |= TxSet::singleton(index);
    }

    pub(crate) fn remove(&mut self, index: usize) {
        *self -= TxSet::singleton(index);
    }

    pub(crate) fn count(self) -> usize {
        self.0.count_ones() as usize
    }

    fn slot_count(self) -> usize {
        (u64::BITS - self.0.leading_zeros()) as usize
    }

    pub(crate) fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub(crate) fn first(self) -> Option<usize> {
        self.into_iter().next()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn last(self) -> Option<usize> {
        self.0.checked_ilog2().map(|bit| bit as usize)
    }

    pub(crate) fn overlaps(self, other: TxSet) -> bool {
        self.0 & other.0 != 0
    }

    pub(crate) fn is_subset_of(self, other: TxSet) -> bool {
        self.0 & !other.0 == 0
    }

    fn shifted(self, offset: usize) -> TxSet {
        let shift = u32::try_from(offset).unwrap_or(u32::MAX);
        TxSet(self.0.checked_shl(shift).unwrap_or(0))
    }
}

impl std::ops::BitOr for TxSet {
    type Output = TxSet;

    fn bitor(self, other: TxSet) -> TxSet {
        TxSet(self.0 | other.0)
    }
}

impl std::ops::BitAnd for TxSet {
    type Output = TxSet;

    fn bitand(self, other: TxSet) -> TxSet {
        TxSet(self.0 & other.0)
    }
}

impl std::ops::Sub for TxSet {
    type Output = TxSet;

    fn sub(self, other: TxSet) -> TxSet {
        TxSet(self.0 & !other.0)
    }
}

impl std::ops::BitOrAssign for TxSet {
    fn bitor_assign(&mut self, other: TxSet) {
        *self = *self | other;
    }
}

impl std::ops::SubAssign for TxSet {
    fn sub_assign(&mut self, other: TxSet) {
        *self = *self - other;
    }
}

impl IntoIterator for TxSet {
    type Item = usize;
    type IntoIter = TxSetIter;

    fn into_iter(self) -> TxSetIter {
        TxSetIter(self.0)
    }
}

pub(crate) struct TxSetIter(u64);

impl Iterator for TxSetIter {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        if self.0 == 0 {
            return None;
        }
        let index = self.0.trailing_zeros() as usize;
        self.0 &= self.0 - 1;
        Some(index)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FeeFrac {
    pub(crate) fee: i64,
    pub(crate) size: i32,
}

impl FeeFrac {
    pub(crate) const EMPTY: FeeFrac = FeeFrac { fee: 0, size: 0 };

    pub(crate) fn new(fee: i64, size: i32) -> FeeFrac {
        FeeFrac { fee, size }
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn is_empty(self) -> bool {
        self.size == 0
    }

    pub(crate) fn feerate_cmp(self, other: FeeFrac) -> std::cmp::Ordering {
        let cross_self = i128::from(self.fee) * i128::from(other.size);
        let cross_other = i128::from(other.fee) * i128::from(self.size);
        cross_self.cmp(&cross_other)
    }

    pub(crate) fn higher(self, other: FeeFrac) -> bool {
        self.feerate_cmp(other).is_gt()
    }

    pub(crate) fn lower(self, other: FeeFrac) -> bool {
        self.feerate_cmp(other).is_lt()
    }

    pub(crate) fn chunk_cmp(self, other: FeeFrac) -> std::cmp::Ordering {
        self.feerate_cmp(other)
            .then_with(|| other.size.cmp(&self.size))
    }
}

impl std::ops::Add for FeeFrac {
    type Output = FeeFrac;

    fn add(self, other: FeeFrac) -> FeeFrac {
        FeeFrac {
            fee: self.fee.saturating_add(other.fee),
            size: self.size.saturating_add(other.size),
        }
    }
}

impl std::ops::Sub for FeeFrac {
    type Output = FeeFrac;

    fn sub(self, other: FeeFrac) -> FeeFrac {
        FeeFrac {
            fee: self.fee.saturating_sub(other.fee),
            size: self.size.saturating_sub(other.size),
        }
    }
}

impl std::ops::AddAssign for FeeFrac {
    fn add_assign(&mut self, other: FeeFrac) {
        *self = *self + other;
    }
}

impl std::ops::SubAssign for FeeFrac {
    fn sub_assign(&mut self, other: FeeFrac) {
        *self = *self - other;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Full,
    FeeOutOfRange,
    SizeOutOfRange,
    UnknownPosition,
    Cycle,
    NotLinearization,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Full => f.write_str("cluster is full"),
            Error::FeeOutOfRange => f.write_str("cluster fee out of range"),
            Error::SizeOutOfRange => f.write_str("cluster size out of range"),
            Error::UnknownPosition => f.write_str("unknown cluster position"),
            Error::Cycle => f.write_str("dependency cycle in cluster"),
            Error::NotLinearization => f.write_str("invalid cluster linearization"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Entry {
    feerate: FeeFrac,
    ancestors: TxSet,
    descendants: TxSet,
}

pub(crate) const ENTRY_BYTES: usize = std::mem::size_of::<Entry>();

#[derive(Clone, Debug)]
pub(crate) struct DepGraph {
    entries: Vec<Entry>,
    used: TxSet,
}

impl PartialEq for DepGraph {
    fn eq(&self, other: &DepGraph) -> bool {
        self.used == other.used
            && self
                .used
                .into_iter()
                .all(|index| self.entry(index) == other.entry(index))
    }
}

impl Eq for DepGraph {}

impl DepGraph {
    pub(crate) fn new() -> DepGraph {
        DepGraph {
            entries: Vec::new(),
            used: TxSet::EMPTY,
        }
    }

    pub(crate) fn positions(&self) -> TxSet {
        self.used
    }

    pub(crate) fn tx_count(&self) -> usize {
        self.used.count()
    }

    fn entry(&self, index: usize) -> Entry {
        self.entries.get(index).copied().unwrap_or_default()
    }

    pub(crate) fn fee_rate(&self, index: usize) -> FeeFrac {
        self.entry(index).feerate
    }

    pub(crate) fn ancestors(&self, index: usize) -> TxSet {
        self.entry(index).ancestors
    }

    pub(crate) fn descendants(&self, index: usize) -> TxSet {
        self.entry(index).descendants
    }

    pub(crate) fn set_fee_rate(&self, set: TxSet) -> FeeFrac {
        set.into_iter()
            .fold(FeeFrac::EMPTY, |sum, index| sum + self.fee_rate(index))
    }

    pub(crate) fn add_transaction(&mut self, feerate: FeeFrac) -> Result<usize, Error> {
        if !(1..=SIZE_MAX).contains(&feerate.size) {
            return Err(Error::SizeOutOfRange);
        }
        if !(-FEE_MAX..=FEE_MAX).contains(&feerate.fee) {
            return Err(Error::FeeOutOfRange);
        }
        let Some(index) = (TxSet::fill(CLUSTER_COUNT_MAX) - self.used).first() else {
            return Err(Error::Full);
        };
        let entry = Entry {
            feerate,
            ancestors: TxSet::singleton(index),
            descendants: TxSet::singleton(index),
        };
        match self.entries.get_mut(index) {
            Some(hole) => *hole = entry,
            None => self.entries.push(entry),
        }
        self.used.insert(index);
        assert!(self.tx_count() <= CLUSTER_COUNT_MAX);
        Ok(index)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn remove_transactions(&mut self, removed: TxSet) {
        self.used -= removed;
        let used = self.used;
        for entry in &mut self.entries {
            entry.ancestors = entry.ancestors & used;
            entry.descendants = entry.descendants & used;
        }
    }

    pub(crate) fn add_dependencies(&mut self, parents: TxSet, child: usize) -> Result<(), Error> {
        if !self.used.contains(child) || !parents.is_subset_of(self.used) {
            return Err(Error::UnknownPosition);
        }
        if parents.overlaps(self.descendants(child)) {
            return Err(Error::Cycle);
        }
        let mut parent_ancestors = TxSet::EMPTY;
        for parent in parents - self.ancestors(child) {
            parent_ancestors |= self.ancestors(parent);
        }
        parent_ancestors -= self.ancestors(child);
        let child_descendants = self.descendants(child);
        for ancestor in parent_ancestors {
            self.entries[ancestor].descendants |= child_descendants;
        }
        for descendant in child_descendants {
            self.entries[descendant].ancestors |= parent_ancestors;
        }
        Ok(())
    }

    pub(crate) fn set_fee(&mut self, index: usize, fee: i64) -> Result<(), Error> {
        if !(-FEE_MAX..=FEE_MAX).contains(&fee) {
            return Err(Error::FeeOutOfRange);
        }
        if !self.used.contains(index) {
            return Err(Error::UnknownPosition);
        }
        self.entries[index].feerate.fee = fee;
        Ok(())
    }

    pub(crate) fn connected_component(&self, todo: TxSet) -> TxSet {
        let mut component = TxSet::EMPTY;
        let mut to_add = todo.first().map_or(TxSet::EMPTY, TxSet::singleton);
        while !to_add.is_empty() {
            let old = component;
            for index in to_add {
                component |= self.ancestors(index) | self.descendants(index);
            }
            component = component & todo;
            to_add = component - old;
        }
        component
    }

    pub(crate) fn select(&self, order: &[usize]) -> DepGraph {
        let renumber = |set: TxSet| {
            let mut renumbered = TxSet::EMPTY;
            for (position, &index) in order.iter().enumerate() {
                if set.contains(index) {
                    renumbered.insert(position);
                }
            }
            renumbered
        };
        DepGraph {
            entries: order
                .iter()
                .map(|&index| Entry {
                    feerate: self.fee_rate(index),
                    ancestors: renumber(self.ancestors(index)),
                    descendants: renumber(self.descendants(index)),
                })
                .collect(),
            used: renumber(self.used),
        }
    }

    pub(crate) fn append(&mut self, other: &DepGraph) -> Result<(), Error> {
        let offset = self.entries.len();
        if offset + other.entries.len() > CLUSTER_COUNT_MAX {
            return Err(Error::Full);
        }
        self.entries.extend(other.entries.iter().map(|entry| Entry {
            feerate: entry.feerate,
            ancestors: entry.ancestors.shifted(offset),
            descendants: entry.descendants.shifted(offset),
        }));
        self.used |= other.used.shifted(offset);
        Ok(())
    }

    pub(crate) fn reduced_parents(&self, index: usize) -> TxSet {
        let mut parents = self.ancestors(index) - TxSet::singleton(index);
        for parent in parents {
            if parents.contains(parent) {
                parents -= self.ancestors(parent);
                parents.insert(parent);
            }
        }
        parents
    }

    #[cfg(test)]
    pub(crate) fn reduced_children(&self, index: usize) -> TxSet {
        let mut children = self.descendants(index) - TxSet::singleton(index);
        for child in children {
            if children.contains(child) {
                children -= self.descendants(child);
                children.insert(child);
            }
        }
        children
    }

    pub(crate) fn is_topological(&self, linearization: &[usize]) -> bool {
        let mut done = TxSet::EMPTY;
        for &index in linearization {
            if !self.used.contains(index)
                || !(self.ancestors(index) - done).is_subset_of(TxSet::singleton(index))
                || done.contains(index)
            {
                return false;
            }
            done.insert(index);
        }
        done == self.used
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct SetInfo {
    pub(crate) transactions: TxSet,
    pub(crate) feerate: FeeFrac,
}

impl SetInfo {
    fn single(depgraph: &DepGraph, index: usize) -> SetInfo {
        SetInfo {
            transactions: TxSet::singleton(index),
            feerate: depgraph.fee_rate(index),
        }
    }
}

impl std::ops::BitOr for SetInfo {
    type Output = SetInfo;

    fn bitor(self, other: SetInfo) -> SetInfo {
        SetInfo {
            transactions: self.transactions | other.transactions,
            feerate: self.feerate + other.feerate,
        }
    }
}

impl std::ops::Sub for SetInfo {
    type Output = SetInfo;

    fn sub(self, other: SetInfo) -> SetInfo {
        SetInfo {
            transactions: self.transactions - other.transactions,
            feerate: self.feerate - other.feerate,
        }
    }
}

pub(crate) fn chunk_linearization_info(
    depgraph: &DepGraph,
    linearization: &[usize],
) -> Vec<SetInfo> {
    let mut chunks: Vec<SetInfo> = Vec::with_capacity(linearization.len());
    for &index in linearization {
        let mut chunk = SetInfo::single(depgraph, index);
        while let Some(&last) = chunks.last() {
            if !chunk.feerate.higher(last.feerate) {
                break;
            }
            chunk = chunk | last;
            chunks.pop();
        }
        chunks.push(chunk);
    }
    chunks
}

#[cfg(any(test, fuzzing))]
pub(crate) fn chunk_linearization(depgraph: &DepGraph, linearization: &[usize]) -> Vec<FeeFrac> {
    chunk_linearization_info(depgraph, linearization)
        .into_iter()
        .map(|chunk| chunk.feerate)
        .collect()
}

pub(crate) fn compare_chunks(
    chunks0: &[FeeFrac],
    chunks1: &[FeeFrac],
) -> Option<std::cmp::Ordering> {
    let mut next_index = [0usize; 2];
    let mut accum = [FeeFrac::EMPTY; 2];
    let mut better_somewhere = [false; 2];
    let flat = FeeFrac::new(0, 1);
    loop {
        let next = [
            chunks0.get(next_index[0]).map(|&chunk| chunk + accum[0]),
            chunks1.get(next_index[1]).map(|&chunk| chunk + accum[1]),
        ];
        let (side, order) = match next {
            [None, None] => break,
            [Some(point0), None] => (0, (point0 - accum[1]).feerate_cmp(flat)),
            [None, Some(point1)] => (1, (point1 - accum[0]).feerate_cmp(flat)),
            [Some(point0), Some(point1)] => match point0.size.cmp(&point1.size) {
                std::cmp::Ordering::Less => (0, (point0 - accum[1]).feerate_cmp(point1 - accum[1])),
                std::cmp::Ordering::Greater => {
                    (1, (point1 - accum[0]).feerate_cmp(point0 - accum[0]))
                }
                std::cmp::Ordering::Equal => {
                    accum[1] = point1;
                    next_index[1] += 1;
                    (0, point0.fee.cmp(&point1.fee))
                }
            },
        };
        let other = 1 - side;
        match order {
            std::cmp::Ordering::Greater => better_somewhere[side] = true,
            std::cmp::Ordering::Less => better_somewhere[other] = true,
            std::cmp::Ordering::Equal => {}
        }
        if let Some(point) = next[side] {
            accum[side] = point;
        }
        next_index[side] += 1;
        if better_somewhere[0] && better_somewhere[1] {
            return None;
        }
    }
    Some(better_somewhere[0].cmp(&better_somewhere[1]))
}

#[derive(Clone, Debug)]
pub(crate) struct Rng(u64);

impl Rng {
    pub(crate) fn new(seed: u64) -> Rng {
        Rng(seed)
    }

    pub(crate) fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, count: usize) -> usize {
        let draw = self.next().checked_rem(units(count)).unwrap_or(0);
        usize::try_from(draw).unwrap_or(0)
    }

    fn keep(&mut self, seen: &mut usize) -> bool {
        *seen += 1;
        self.below(*seen) == 0
    }

    fn bit(&mut self) -> bool {
        self.next() & 1 == 1
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Cost(u64);

impl Cost {
    fn add(&mut self, units: u64) {
        self.0 = self.0.saturating_add(units);
    }

    fn initialize(&mut self, txns: usize, deps: usize) {
        self.add(39 * units(txns) + 48 * units(txns) + 4 * units(deps));
    }

    fn make_topological(&mut self, chunks: usize, steps: usize) {
        self.add(20 * units(chunks) + 28 * units(steps));
    }

    fn start_optimizing(&mut self, chunks: usize) {
        self.add(13 * units(chunks));
    }

    fn activate(&mut self, deps: usize) {
        self.add(10 * units(deps) + 1);
    }

    fn deactivate(&mut self, deps: usize) {
        self.add(11 * units(deps) + 8);
    }

    fn merge_chunks_mid(&mut self, txns: usize) {
        self.add(2 * units(txns));
    }

    fn merge_chunks_end(&mut self, steps: usize) {
        self.add(3 * units(steps) + 5);
    }

    fn pick_merge_candidate(&mut self, steps: usize) {
        self.add(8 * units(steps));
    }

    fn pick_chunk_to_optimize(&mut self, steps: usize) {
        self.add(units(steps) + 4);
    }

    fn pick_dependency_to_split(&mut self, txns: usize) {
        self.add(8 * units(txns) + 9);
    }

    fn start_minimizing(&mut self, chunks: usize) {
        self.add(18 * units(chunks));
    }

    fn minimize_step_mid(&mut self, txns: usize) {
        self.add(11 * units(txns) + 11);
    }

    fn minimize_step_end(&mut self, split: bool) {
        self.add(17 * u64::from(split) + 7);
    }
}

const N: u64 = 64;

const MERGE_COST_MAX: u64 = 8 * (N - 1) + 2 * (N - 1) + 3 * (N - 1) + 5 + 10 * (N - 1) + 1;

const PICK_MERGE_FAILED_COST_MAX: u64 = 8 * (N - 1);

const INITIALIZE_COST_MAX: u64 = 39 * N + 48 * N + 4 * DEPENDENCIES_MAX;

const MAKE_TOPOLOGICAL_STEPS_MAX: u64 = N + (N - 1);

const TOPOLOGICAL_COST_MAX: u64 = (N - 1) * MERGE_COST_MAX
    + N * PICK_MERGE_FAILED_COST_MAX
    + 2 * MAKE_TOPOLOGICAL_STEPS_MAX * PICK_MERGE_FAILED_COST_MAX
    + 20 * N
    + 28 * MAKE_TOPOLOGICAL_STEPS_MAX;

const OPTIMIZE_STEP_COST_MAX: u64 = N
    + 4
    + 8 * N
    + 9
    + 11 * (N - 1)
    + 8
    + (N - 1) * MERGE_COST_MAX
    + 2 * PICK_MERGE_FAILED_COST_MAX;

const MINIMIZE_STEP_COST_MAX: u64 =
    11 * N + 11 + 11 * (N - 1) + 8 + 2 * (N - 1) + 3 * (N - 1) + 5 + 10 * (N - 1) + 1 + 17 + 7;

pub(crate) const FIXED_COST_MAX: u64 = INITIALIZE_COST_MAX + TOPOLOGICAL_COST_MAX;

pub(crate) const STEP_COST_MAX: u64 = 13 * N + OPTIMIZE_STEP_COST_MAX;

const _: () = assert!(N == 64);
const _: () = assert!(DEPENDENCIES_MAX == 1024);
const _: () = assert!(18 * N + MINIMIZE_STEP_COST_MAX <= STEP_COST_MAX);
const _: () = assert!(MINIMIZE_STEP_COST_MAX == 2_391);
const _: () = assert!(FIXED_COST_MAX == 266_437);
const _: () = assert!(STEP_COST_MAX == 94_795);

pub(crate) fn cost_max(max_cost: u64) -> u64 {
    max_cost.max(FIXED_COST_MAX).saturating_add(STEP_COST_MAX)
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct ChunkIdx(u8);

impl ChunkIdx {
    fn new(index: usize) -> ChunkIdx {
        assert!(index < CLUSTER_COUNT_MAX);
        ChunkIdx(u8::try_from(index).expect("chunk index fits in u8"))
    }

    fn index(self) -> usize {
        usize::from(self.0)
    }
}

#[derive(Clone, Copy)]
struct TxData {
    dep_top_idx: [ChunkIdx; CLUSTER_COUNT_MAX],
    parents: TxSet,
    children: TxSet,
    active_children: TxSet,
    chunk_idx: ChunkIdx,
}

const _: () = assert!(CLUSTER_COUNT_MAX <= u8::MAX as usize);
const _: () = assert!(std::mem::size_of::<ChunkIdx>() == 1);
const _: () = assert!(std::mem::size_of::<TxData>() <= 96);

impl Default for TxData {
    fn default() -> TxData {
        TxData {
            dep_top_idx: [ChunkIdx::default(); CLUSTER_COUNT_MAX],
            parents: TxSet::EMPTY,
            children: TxSet::EMPTY,
            active_children: TxSet::EMPTY,
            chunk_idx: ChunkIdx::default(),
        }
    }
}

#[derive(Clone, Copy)]
struct Nonminimal {
    chunk_idx: usize,
    pivot: usize,
    move_pivot_down: bool,
    second_stage: bool,
}

struct SpanningForestState<'a> {
    rng: Rng,
    transaction_idxs: TxSet,
    chunk_idxs: TxSet,
    suboptimal_idxs: TxSet,
    tx_data: Vec<TxData>,
    set_info: Vec<SetInfo>,
    reachable: Vec<(TxSet, TxSet)>,
    suboptimal_chunks: std::collections::VecDeque<usize>,
    nonminimal_chunks: std::collections::VecDeque<Nonminimal>,
    depgraph: &'a DepGraph,
    cost: Cost,
}

impl<'a> SpanningForestState<'a> {
    fn new(depgraph: &'a DepGraph, rng_seed: u64) -> SpanningForestState<'a> {
        let transaction_idxs = depgraph.positions();
        let num_transactions = transaction_idxs.count();
        let mut tx_data = vec![TxData::default(); transaction_idxs.slot_count()];
        assert!(num_transactions <= tx_data.len());
        assert!(tx_data.len() <= CLUSTER_COUNT_MAX);
        let mut set_info = vec![SetInfo::default(); num_transactions];
        let mut reachable = vec![(TxSet::EMPTY, TxSet::EMPTY); num_transactions];
        let mut num_deps = 0;
        for (chunk_idx, tx_idx) in transaction_idxs.into_iter().enumerate() {
            let parents = depgraph.reduced_parents(tx_idx);
            assert!(parents.is_subset_of(transaction_idxs));
            tx_data[tx_idx].parents = parents;
            for parent in parents {
                tx_data[parent].children.insert(tx_idx);
            }
            num_deps += parents.count();
            tx_data[tx_idx].chunk_idx = ChunkIdx::new(chunk_idx);
            set_info[chunk_idx] = SetInfo::single(depgraph, tx_idx);
        }
        for (chunk_idx, tx_idx) in transaction_idxs.into_iter().enumerate() {
            reachable[chunk_idx] = (tx_data[tx_idx].parents, tx_data[tx_idx].children);
        }
        let mut cost = Cost::default();
        cost.initialize(num_transactions, num_deps);
        SpanningForestState {
            rng: Rng(rng_seed),
            transaction_idxs,
            chunk_idxs: TxSet::fill(num_transactions),
            suboptimal_idxs: TxSet::EMPTY,
            tx_data,
            set_info,
            reachable,
            suboptimal_chunks: std::collections::VecDeque::with_capacity(CLUSTER_COUNT_MAX),
            nonminimal_chunks: std::collections::VecDeque::with_capacity(CLUSTER_COUNT_MAX),
            depgraph,
            cost,
        }
    }

    fn pick_random_tx(&mut self, tx_idxs: TxSet) -> usize {
        let pos = self.rng.below(tx_idxs.count());
        tx_idxs.into_iter().nth(pos).unwrap_or_default()
    }

    fn push_suboptimal(&mut self, chunk_idx: usize) {
        if !self.suboptimal_idxs.contains(chunk_idx) {
            self.suboptimal_idxs.insert(chunk_idx);
            self.suboptimal_chunks.push_back(chunk_idx);
            assert!(self.suboptimal_chunks.len() <= CLUSTER_COUNT_MAX);
        }
    }

    fn push_nonminimal(&mut self, entry: Nonminimal) {
        self.nonminimal_chunks.push_back(entry);
        assert!(self.nonminimal_chunks.len() <= CLUSTER_COUNT_MAX);
    }

    fn update_tops(&mut self, txns: TxSet, member: usize, update: impl Fn(SetInfo) -> SetInfo) {
        for tx_idx in txns {
            for dep_child_idx in self.tx_data[tx_idx].active_children {
                let top_idx = self.tx_data[tx_idx].dep_top_idx[dep_child_idx].index();
                if self.set_info[top_idx].transactions.contains(member) {
                    self.set_info[top_idx] = update(self.set_info[top_idx]);
                }
            }
        }
    }

    fn activate(&mut self, parent_idx: usize, child_idx: usize) -> usize {
        let parent_chunk = self.tx_data[parent_idx].chunk_idx;
        let child_chunk = self.tx_data[child_idx].chunk_idx;
        assert_ne!(parent_chunk, child_chunk);
        assert!(!self.tx_data[parent_idx].active_children.contains(child_idx));
        let parent_chunk_idx = parent_chunk.index();
        let child_chunk_idx = child_chunk.index();
        let top_info = self.set_info[parent_chunk_idx];
        let bottom_info = self.set_info[child_chunk_idx];
        for tx_idx in top_info.transactions {
            self.tx_data[tx_idx].chunk_idx = child_chunk;
        }
        self.update_tops(top_info.transactions, parent_idx, |top| top | bottom_info);
        self.update_tops(bottom_info.transactions, child_idx, |top| top | top_info);
        let merged = bottom_info | top_info;
        self.set_info[child_chunk_idx] = merged;
        let (top_up, top_down) = self.reachable[parent_chunk_idx];
        let (bottom_up, bottom_down) = self.reachable[child_chunk_idx];
        self.reachable[child_chunk_idx] = (
            (bottom_up | top_up) - merged.transactions,
            (bottom_down | top_down) - merged.transactions,
        );
        self.tx_data[parent_idx].dep_top_idx[child_idx] = parent_chunk;
        self.tx_data[parent_idx].active_children.insert(child_idx);
        self.chunk_idxs.remove(parent_chunk_idx);
        self.cost
            .activate(merged.transactions.count().saturating_sub(1));
        child_chunk_idx
    }

    fn neighbours(&self, txns: TxSet) -> (TxSet, TxSet) {
        let mut parents = TxSet::EMPTY;
        let mut children = TxSet::EMPTY;
        for tx_idx in txns {
            parents |= self.tx_data[tx_idx].parents;
            children |= self.tx_data[tx_idx].children;
        }
        (parents - txns, children - txns)
    }

    fn deactivate(&mut self, parent_idx: usize, child_idx: usize) -> (usize, usize) {
        assert!(self.tx_data[parent_idx].active_children.contains(child_idx));
        let parent_chunk = self.tx_data[parent_idx].dep_top_idx[child_idx];
        let child_chunk = self.tx_data[parent_idx].chunk_idx;
        assert_ne!(parent_chunk, child_chunk);
        let parent_chunk_idx = parent_chunk.index();
        let child_chunk_idx = child_chunk.index();
        self.tx_data[parent_idx].active_children.remove(child_idx);
        self.chunk_idxs.insert(parent_chunk_idx);
        let ntx = self.set_info[child_chunk_idx].transactions.count();
        let top_info = self.set_info[parent_chunk_idx];
        let bottom_info = self.set_info[child_chunk_idx] - top_info;
        self.set_info[child_chunk_idx] = bottom_info;
        for tx_idx in top_info.transactions {
            self.tx_data[tx_idx].chunk_idx = parent_chunk;
        }
        self.update_tops(top_info.transactions, parent_idx, |top| top - bottom_info);
        self.update_tops(bottom_info.transactions, child_idx, |top| top - top_info);
        self.reachable[parent_chunk_idx] = self.neighbours(top_info.transactions);
        self.reachable[child_chunk_idx] = self.neighbours(bottom_info.transactions);
        self.cost.deactivate(ntx.saturating_sub(1));
        (parent_chunk_idx, child_chunk_idx)
    }

    fn merge_chunks(&mut self, top_idx: usize, bottom_idx: usize) -> Option<usize> {
        let top_txns = self.set_info[top_idx].transactions;
        let bottom_txns = self.set_info[bottom_idx].transactions;
        let num_deps: usize = top_txns
            .into_iter()
            .map(|tx_idx| (self.tx_data[tx_idx].children & bottom_txns).count())
            .sum();
        self.cost.merge_chunks_mid(top_txns.count());
        let mut pick = self.rng.below(num_deps);
        for (steps, tx_idx) in top_txns.into_iter().enumerate() {
            let intersect = self.tx_data[tx_idx].children & bottom_txns;
            let count = intersect.count();
            if pick < count {
                let child_idx = intersect.into_iter().nth(pick)?;
                self.cost.merge_chunks_end(steps + 1);
                return Some(self.activate(tx_idx, child_idx));
            }
            pick -= count;
        }
        None
    }

    fn pick_merge_candidate(&mut self, chunk_idx: usize, downward: bool) -> Option<usize> {
        let mut best_feerate = self.set_info[chunk_idx].feerate;
        let mut best_idx = None;
        let mut ties = 0;
        let (up, down) = self.reachable[chunk_idx];
        let mut todo = if downward { down } else { up };
        let mut steps = 0;
        while let Some(first) = todo.first() {
            steps += 1;
            let reached_idx = self.tx_data[first].chunk_idx.index();
            let reached = self.set_info[reached_idx];
            todo -= reached.transactions;
            let order = if downward {
                best_feerate.feerate_cmp(reached.feerate)
            } else {
                reached.feerate.feerate_cmp(best_feerate)
            };
            if order.is_gt() {
                continue;
            }
            if order.is_lt() {
                ties = 0;
            }
            if self.rng.keep(&mut ties) {
                best_feerate = reached.feerate;
                best_idx = Some(reached_idx);
            }
        }
        self.cost.pick_merge_candidate(steps);
        best_idx
    }

    fn merge_step(&mut self, chunk_idx: usize, downward: bool) -> Option<usize> {
        let merge_idx = self.pick_merge_candidate(chunk_idx, downward)?;
        if downward {
            self.merge_chunks(chunk_idx, merge_idx)
        } else {
            self.merge_chunks(merge_idx, chunk_idx)
        }
    }

    fn merge_sequence(&mut self, mut chunk_idx: usize, downward: bool) {
        while let Some(merged_idx) = self.merge_step(chunk_idx, downward) {
            chunk_idx = merged_idx;
        }
        self.push_suboptimal(chunk_idx);
    }

    fn improve(&mut self, parent_idx: usize, child_idx: usize) {
        let (parent_chunk_idx, child_chunk_idx) = self.deactivate(parent_idx, child_idx);
        let (parent_up, _) = self.reachable[parent_chunk_idx];
        if parent_up.overlaps(self.set_info[child_chunk_idx].transactions) {
            if let Some(merged_idx) = self.merge_chunks(child_chunk_idx, parent_chunk_idx) {
                self.push_suboptimal(merged_idx);
            }
        } else {
            self.merge_sequence(parent_chunk_idx, false);
            self.merge_sequence(child_chunk_idx, true);
        }
    }

    fn pick_chunk_to_optimize(&mut self) -> Option<usize> {
        let mut steps = 0;
        while let Some(chunk_idx) = self.suboptimal_chunks.pop_front() {
            steps += 1;
            self.suboptimal_idxs.remove(chunk_idx);
            if self.chunk_idxs.contains(chunk_idx) {
                self.cost.pick_chunk_to_optimize(steps);
                return Some(chunk_idx);
            }
        }
        self.cost.pick_chunk_to_optimize(steps);
        None
    }

    fn pick_dependency_to_split(&mut self, chunk_idx: usize) -> Option<(usize, usize)> {
        let chunk_info = self.set_info[chunk_idx];
        let mut candidate = None;
        let mut seen = 0;
        for tx_idx in chunk_info.transactions {
            for child_idx in self.tx_data[tx_idx].active_children {
                let dep_top = self.set_info[self.tx_data[tx_idx].dep_top_idx[child_idx].index()];
                if dep_top.feerate.higher(chunk_info.feerate) && self.rng.keep(&mut seen) {
                    candidate = Some((tx_idx, child_idx));
                }
            }
        }
        self.cost
            .pick_dependency_to_split(chunk_info.transactions.count());
        candidate
    }

    fn shuffle_in(&mut self, chunk_idx: usize) {
        self.suboptimal_chunks.push_back(chunk_idx);
        let last = self.suboptimal_chunks.len() - 1;
        let j = self.rng.below(self.suboptimal_chunks.len());
        self.suboptimal_chunks.swap(j, last);
    }

    fn load_linearization(&mut self, old_linearization: &[usize]) {
        let mut loaded = TxSet::EMPTY;
        for &tx_idx in old_linearization {
            if !self.transaction_idxs.contains(tx_idx) || loaded.contains(tx_idx) {
                continue;
            }
            loaded.insert(tx_idx);
            let mut chunk_idx = self.tx_data[tx_idx].chunk_idx.index();
            while let Some(merged_idx) = self.merge_step(chunk_idx, false) {
                chunk_idx = merged_idx;
            }
        }
    }

    fn make_topological(&mut self) {
        let init_dir = u8::from(self.rng.bit());
        let mut merged_chunks = TxSet::EMPTY;
        self.suboptimal_idxs = self.chunk_idxs;
        for chunk_idx in self.chunk_idxs {
            self.shuffle_in(chunk_idx);
        }
        let chunks = self.chunk_idxs.count();
        let mut steps = 0;
        while let Some(chunk_idx) = self.suboptimal_chunks.pop_front() {
            steps += 1;
            self.suboptimal_idxs.remove(chunk_idx);
            if !self.chunk_idxs.contains(chunk_idx) {
                continue;
            }
            let direction = if merged_chunks.contains(chunk_idx) {
                3
            } else {
                init_dir + 1
            };
            let flip = self.rng.bit();
            for downward in [!flip, flip] {
                let mask = if downward { 2 } else { 1 };
                if direction & mask == 0 {
                    continue;
                }
                if let Some(merged_idx) = self.merge_step(chunk_idx, downward) {
                    self.push_suboptimal(merged_idx);
                    merged_chunks.insert(merged_idx);
                    break;
                }
            }
        }
        self.cost.make_topological(chunks, steps);
    }

    fn start_optimizing(&mut self) {
        self.suboptimal_idxs = self.chunk_idxs;
        for chunk_idx in self.chunk_idxs {
            self.shuffle_in(chunk_idx);
        }
        self.cost.start_optimizing(self.suboptimal_chunks.len());
    }

    fn optimize_step(&mut self) -> bool {
        let Some(chunk_idx) = self.pick_chunk_to_optimize() else {
            return false;
        };
        let Some((parent_idx, child_idx)) = self.pick_dependency_to_split(chunk_idx) else {
            return !self.suboptimal_chunks.is_empty();
        };
        self.improve(parent_idx, child_idx);
        true
    }

    fn start_minimizing(&mut self) {
        self.nonminimal_chunks.clear();
        for chunk_idx in self.chunk_idxs {
            let pivot = self.pick_random_tx(self.set_info[chunk_idx].transactions);
            let move_pivot_down = self.rng.bit();
            self.push_nonminimal(Nonminimal {
                chunk_idx,
                pivot,
                move_pivot_down,
                second_stage: false,
            });
            let last = self.nonminimal_chunks.len() - 1;
            let j = self.rng.below(self.nonminimal_chunks.len());
            self.nonminimal_chunks.swap(j, last);
        }
        self.cost.start_minimizing(self.nonminimal_chunks.len());
    }

    fn minimize_step(&mut self) -> bool {
        let Some(entry) = self.nonminimal_chunks.pop_front() else {
            return false;
        };
        let chunk_info = self.set_info[entry.chunk_idx];
        let mut candidate = None;
        let mut seen = 0;
        let mut have_any = false;
        for tx_idx in chunk_info.transactions {
            for child_idx in self.tx_data[tx_idx].active_children {
                let dep_top = self.set_info[self.tx_data[tx_idx].dep_top_idx[child_idx].index()];
                if dep_top.feerate.lower(chunk_info.feerate) {
                    continue;
                }
                have_any = true;
                if entry.move_pivot_down != dep_top.transactions.contains(entry.pivot)
                    && self.rng.keep(&mut seen)
                {
                    candidate = Some((tx_idx, child_idx));
                }
            }
        }
        self.cost.minimize_step_mid(chunk_info.transactions.count());
        if !have_any {
            return true;
        }
        let Some((parent_idx, child_idx)) = candidate else {
            if !entry.second_stage {
                self.push_nonminimal(Nonminimal {
                    move_pivot_down: !entry.move_pivot_down,
                    second_stage: true,
                    ..entry
                });
            }
            return true;
        };
        let (parent_chunk_idx, child_chunk_idx) = self.deactivate(parent_idx, child_idx);
        let (parent_up, _) = self.reachable[parent_chunk_idx];
        if parent_up.overlaps(self.set_info[child_chunk_idx].transactions) {
            if let Some(merged_idx) = self.merge_chunks(child_chunk_idx, parent_chunk_idx) {
                self.push_nonminimal(Nonminimal {
                    chunk_idx: merged_idx,
                    ..entry
                });
            }
            self.cost.minimize_step_end(false);
        } else {
            let (kept_idx, other_idx) = if entry.move_pivot_down {
                (child_chunk_idx, parent_chunk_idx)
            } else {
                (parent_chunk_idx, child_chunk_idx)
            };
            let other = Nonminimal {
                chunk_idx: other_idx,
                pivot: self.pick_random_tx(self.set_info[other_idx].transactions),
                move_pivot_down: self.rng.bit(),
                second_stage: false,
            };
            let kept = Nonminimal {
                chunk_idx: kept_idx,
                ..entry
            };
            let (parent, child) = if entry.move_pivot_down {
                (other, kept)
            } else {
                (kept, other)
            };
            let (first, second) = if self.rng.bit() {
                (child, parent)
            } else {
                (parent, child)
            };
            self.push_nonminimal(first);
            self.push_nonminimal(second);
            self.cost.minimize_step_end(true);
        }
        true
    }

    fn get_linearization(
        &self,
        fallback_order: &impl Fn(usize, usize) -> std::cmp::Ordering,
    ) -> Vec<usize> {
        let mut linearization = Vec::with_capacity(self.transaction_idxs.count());
        let mut chunk_deps = [0usize; CLUSTER_COUNT_MAX];
        let mut tx_deps = [0usize; CLUSTER_COUNT_MAX];
        for child_idx in self.transaction_idxs {
            let parents = self.tx_data[child_idx].parents;
            let child_chunk_idx = self.tx_data[child_idx].chunk_idx.index();
            tx_deps[child_idx] = parents.count();
            chunk_deps[child_chunk_idx] +=
                (parents - self.set_info[child_chunk_idx].transactions).count();
        }
        let order = |a: usize, b: usize| fallback_order(a, b).then_with(|| a.cmp(&b));
        let mut chunk_max = [0usize; CLUSTER_COUNT_MAX];
        for chunk_idx in self.chunk_idxs {
            let transactions = self.set_info[chunk_idx].transactions;
            chunk_max[chunk_idx] = transactions
                .into_iter()
                .reduce(|max, tx_idx| {
                    if order(tx_idx, max).is_gt() {
                        tx_idx
                    } else {
                        max
                    }
                })
                .unwrap_or_default();
        }
        let chunk_first = |a: usize, b: usize| {
            let a_feerate = self.set_info[a].feerate;
            let b_feerate = self.set_info[b].feerate;
            a_feerate
                .chunk_cmp(b_feerate)
                .then_with(|| order(chunk_max[b], chunk_max[a]))
                .is_gt()
        };
        let tx_first = |a: usize, b: usize| {
            self.depgraph
                .fee_rate(a)
                .chunk_cmp(self.depgraph.fee_rate(b))
                .then_with(|| order(b, a))
                .is_gt()
        };
        let mut ready_chunks = TxSet::EMPTY;
        for chunk_idx in self.chunk_idxs {
            if chunk_deps[chunk_idx] == 0 {
                ready_chunks.insert(chunk_idx);
            }
        }
        while let Some(chunk_idx) = best(ready_chunks, chunk_first) {
            ready_chunks.remove(chunk_idx);
            let chunk_txns = self.set_info[chunk_idx].transactions;
            let mut ready_tx = TxSet::EMPTY;
            for tx_idx in chunk_txns {
                if tx_deps[tx_idx] == 0 {
                    ready_tx.insert(tx_idx);
                }
            }
            while let Some(tx_idx) = best(ready_tx, tx_first) {
                ready_tx.remove(tx_idx);
                linearization.push(tx_idx);
                for child_idx in self.tx_data[tx_idx].children {
                    tx_deps[child_idx] = tx_deps[child_idx].saturating_sub(1);
                    if tx_deps[child_idx] == 0 && chunk_txns.contains(child_idx) {
                        ready_tx.insert(child_idx);
                    }
                    let child_chunk_idx = self.tx_data[child_idx].chunk_idx.index();
                    if child_chunk_idx != chunk_idx {
                        chunk_deps[child_chunk_idx] = chunk_deps[child_chunk_idx].saturating_sub(1);
                        if chunk_deps[child_chunk_idx] == 0 {
                            ready_chunks.insert(child_chunk_idx);
                        }
                    }
                }
            }
        }
        assert!(linearization.len() == self.transaction_idxs.count());
        linearization
    }
}

fn best(candidates: TxSet, first: impl Fn(usize, usize) -> bool) -> Option<usize> {
    candidates
        .into_iter()
        .reduce(|best, index| if first(index, best) { index } else { best })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Linearized {
    pub(crate) linearization: Vec<usize>,
    pub(crate) optimal: bool,
    pub(crate) cost: u64,
}

pub(crate) fn linearize(
    depgraph: &DepGraph,
    max_cost: u64,
    rng_seed: u64,
    fallback_order: impl Fn(usize, usize) -> std::cmp::Ordering,
    old_linearization: &[usize],
) -> Linearized {
    let mut forest = SpanningForestState::new(depgraph, rng_seed);
    forest.load_linearization(old_linearization);
    if old_linearization.is_empty() || !depgraph.is_topological(old_linearization) {
        forest.make_topological();
    }
    if forest.cost.0 < max_cost {
        forest.start_optimizing();
        while forest.optimize_step() && forest.cost.0 < max_cost {}
    }
    let mut optimal = false;
    if forest.cost.0 < max_cost {
        forest.start_minimizing();
        loop {
            if !forest.minimize_step() {
                optimal = true;
                break;
            }
            if forest.cost.0 >= max_cost {
                break;
            }
        }
    }
    let cost = forest.cost.0;
    assert!(cost <= cost_max(max_cost));
    Linearized {
        linearization: forest.get_linearization(&fallback_order),
        optimal,
        cost,
    }
}

#[derive(Clone, Copy, Default)]
struct PostEntry {
    prev_tx: usize,
    first_tx: usize,
    prev_group: usize,
    group: TxSet,
    deps: TxSet,
    feerate: FeeFrac,
}

pub(crate) fn post_linearize(
    depgraph: &DepGraph,
    linearization: &mut [usize],
) -> Result<(), Error> {
    const SENTINEL: usize = 0;
    const NO_PREV_TX: usize = 0;
    if !depgraph.is_topological(linearization) {
        return Err(Error::NotLinearization);
    }
    let len = linearization.len();
    let mut entries = [PostEntry::default(); CLUSTER_COUNT_MAX + 1];
    for rev in [true, false] {
        entries[SENTINEL].prev_group = SENTINEL;
        for i in 0..len {
            let idx = linearization[if rev { len - 1 - i } else { i }];
            let cur_group = idx + 1;
            let mut feerate = depgraph.fee_rate(idx);
            if rev {
                feerate.fee = feerate.fee.saturating_neg();
            }
            entries[cur_group] = PostEntry {
                prev_tx: NO_PREV_TX,
                first_tx: cur_group,
                prev_group: entries[SENTINEL].prev_group,
                group: TxSet::singleton(idx),
                deps: if rev {
                    depgraph.descendants(idx)
                } else {
                    depgraph.ancestors(idx)
                },
                feerate,
            };
            entries[SENTINEL].prev_group = cur_group;
            let mut next_group = SENTINEL;
            let mut prev_group = entries[cur_group].prev_group;
            while entries[cur_group]
                .feerate
                .higher(entries[prev_group].feerate)
            {
                if entries[cur_group].deps.overlaps(entries[prev_group].group) {
                    let prev = entries[prev_group];
                    let first_tx = entries[cur_group].first_tx;
                    entries[first_tx].prev_tx = prev_group;
                    let cur = &mut entries[cur_group];
                    cur.group |= prev.group;
                    cur.deps |= prev.deps;
                    cur.feerate += prev.feerate;
                    cur.first_tx = prev.first_tx;
                    cur.prev_group = prev.prev_group;
                    prev_group = prev.prev_group;
                } else {
                    let preprev_group = entries[prev_group].prev_group;
                    entries[next_group].prev_group = prev_group;
                    entries[prev_group].prev_group = cur_group;
                    entries[cur_group].prev_group = preprev_group;
                    next_group = prev_group;
                    prev_group = preprev_group;
                }
            }
        }
        let mut cur_group = entries[SENTINEL].prev_group;
        let mut cur_tx = cur_group;
        for done in 0..len {
            let slot = if rev { done } else { len - 1 - done };
            linearization[slot] = cur_tx.saturating_sub(1);
            cur_tx = entries[cur_tx].prev_tx;
            if cur_tx == NO_PREV_TX {
                cur_group = entries[cur_group].prev_group;
                cur_tx = cur_group;
            }
        }
        assert!(cur_group == SENTINEL);
    }
    Ok(())
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
mod support {
    use super::{DepGraph, FeeFrac, TxSet};

    const SIZE_VARINT_MAX: u64 = 0x7fff_ffff;
    const SIZE_MASK: u64 = 0x3f_ffff;
    const FEE_MASK: u64 = 0xf_ffff_ffff_ffff;

    pub(super) const EXHAUSTIVE_TX_MAX: usize = 8;

    const FEE_CHANGES_COUNT_MAX: u64 = 3;

    const OPERATIONS_COUNT_MAX: usize = 128;

    const OPTIMAL_COSTS: [u64; 65] = [
        0, 0, 545, 928, 1633, 2647, 4065, 5598, 8258, 9505, 11471, 14137, 19553, 20460, 26191,
        28397, 32599, 41631, 47419, 56329, 57767, 72196, 63652, 95366, 96537, 115653, 125407,
        131734, 145090, 156349, 164665, 194224, 203953, 207710, 225878, 239971, 252284, 256534,
        222142, 251332, 357098, 325788, 295867, 410053, 497483, 533892, 576572, 577845, 572400,
        592536, 455082, 609249, 659130, 714091, 544507, 718788, 562378, 601926, 1025081, 732725,
        708896, 738224, 900445, 1092519, 1139946,
    ];

    pub(super) fn max_optimal_cost(tx_count: usize) -> u64 {
        match OPTIMAL_COSTS.get(tx_count) {
            Some(&cost) if tx_count >= 2 => cost * 2,
            _ => u64::MAX / 2,
        }
    }

    pub(super) fn index_order(a: usize, b: usize) -> std::cmp::Ordering {
        a.cmp(&b)
    }

    pub(super) fn read_u8(input: &mut &[u8]) -> Option<u8> {
        let (&byte, rest) = input.split_first()?;
        *input = rest;
        Some(byte)
    }

    pub(super) fn read_u64(input: &mut &[u8]) -> Option<u64> {
        let (bytes, rest) = input.split_first_chunk::<8>()?;
        *input = rest;
        Some(u64::from_le_bytes(*bytes))
    }

    fn read_varint_max(input: &mut &[u8], max: u64) -> Option<u64> {
        let mut value: u64 = 0;
        loop {
            let byte = read_u8(input)?;
            if value > (max >> 7) {
                return None;
            }
            value = (value << 7) | u64::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                return Some(value);
            }
            if value == max {
                return None;
            }
            value += 1;
        }
    }

    pub(super) fn read_varint(input: &mut &[u8]) -> Option<u64> {
        read_varint_max(input, u64::MAX)
    }

    fn unsigned_to_signed(value: u64) -> i64 {
        let half = i64::try_from(value / 2).unwrap_or(i64::MAX);
        if value & 1 == 1 { -half - 1 } else { half }
    }

    pub(super) fn decode_depgraph(input: &mut &[u8]) -> DepGraph {
        let mut topo = DepGraph::new();
        let mut reordering: Vec<usize> = Vec::new();
        let mut total_size = 0usize;
        loop {
            let mut new_feerate = FeeFrac::EMPTY;
            let mut new_ancestors = TxSet::EMPTY;
            let mut diff = 0u64;
            let mut read_error = false;
            'read: {
                let Some(size) = read_varint_max(input, SIZE_VARINT_MAX) else {
                    read_error = true;
                    break 'read;
                };
                let size = i32::try_from(size & SIZE_MASK).unwrap_or(0);
                if size == 0 || topo.tx_count() == super::CLUSTER_COUNT_MAX {
                    break 'read;
                }
                let Some(coded_fee) = read_varint(input) else {
                    read_error = true;
                    break 'read;
                };
                let fee = unsigned_to_signed(coded_fee & FEE_MASK);
                new_feerate = FeeFrac::new(
                    fee.clamp(-super::FEE_MAX, super::FEE_MAX),
                    size.min(super::SIZE_MAX),
                );
                let topo_idx = reordering.len();
                let Some(first_diff) = read_varint(input) else {
                    read_error = true;
                    break 'read;
                };
                diff = first_diff;
                for dep_dist in 0..topo_idx {
                    let dep_topo_idx = topo_idx - 1 - dep_dist;
                    if new_ancestors.contains(dep_topo_idx) {
                        continue;
                    }
                    if diff == 0 {
                        new_ancestors |= topo.ancestors(dep_topo_idx);
                        let Some(next_diff) = read_varint(input) else {
                            read_error = true;
                            break 'read;
                        };
                        diff = next_diff;
                    } else {
                        diff -= 1;
                    }
                }
            }
            if new_feerate.is_empty() {
                break;
            }
            let Ok(topo_idx) = topo.add_transaction(new_feerate) else {
                break;
            };
            if topo.add_dependencies(new_ancestors, topo_idx).is_err() {
                break;
            }
            if total_size < super::CLUSTER_COUNT_MAX {
                let diff = usize::try_from(diff % 64).unwrap_or(0);
                if diff <= total_size {
                    for position in &mut reordering {
                        if *position >= total_size - diff {
                            *position += 1;
                        }
                    }
                    reordering.push(total_size - diff);
                    total_size += 1;
                } else {
                    reordering.push(diff);
                    total_size = diff + 1;
                }
            } else {
                let mut holes = TxSet::fill(super::CLUSTER_COUNT_MAX);
                for &position in &reordering {
                    holes.remove(position);
                }
                let skip = usize::try_from(diff % super::units(holes.count())).unwrap_or(0);
                if let Some(position) = holes.into_iter().nth(skip) {
                    reordering.push(position);
                }
            }
            if read_error {
                break;
            }
        }
        let mut at_position = [None; super::CLUSTER_COUNT_MAX];
        for (topo_idx, &position) in reordering.iter().enumerate() {
            at_position[position] = Some(topo_idx);
        }
        let mut depgraph = DepGraph::new();
        let mut holes = TxSet::EMPTY;
        for (position, topo_idx) in at_position.iter().enumerate().take(total_size) {
            let feerate = match topo_idx {
                Some(topo_idx) => topo.fee_rate(*topo_idx),
                None => {
                    holes.insert(position);
                    FeeFrac::new(0, 1)
                }
            };
            assert_eq!(depgraph.add_transaction(feerate), Ok(position));
        }
        depgraph.remove_transactions(holes);
        for (topo_idx, &position) in reordering.iter().enumerate() {
            let mut parents = TxSet::EMPTY;
            for parent in topo.reduced_parents(topo_idx) {
                parents.insert(reordering[parent]);
            }
            assert_eq!(depgraph.add_dependencies(parents, position), Ok(()));
        }
        depgraph
    }

    pub(super) fn read_linearization(
        depgraph: &DepGraph,
        input: &mut &[u8],
        topological: bool,
    ) -> Vec<usize> {
        let mut linearization = Vec::new();
        let mut todo = depgraph.positions();
        while !todo.is_empty() {
            let mut candidates = todo;
            if topological {
                candidates = TxSet::EMPTY;
                for index in todo {
                    if depgraph.ancestors(index) & todo == TxSet::singleton(index) {
                        candidates.insert(index);
                    }
                }
            }
            let pick = read_varint(input)
                .unwrap_or(0)
                .checked_rem(super::units(candidates.count()))
                .unwrap_or(0);
            let Some(index) = candidates
                .into_iter()
                .nth(usize::try_from(pick).unwrap_or(0))
            else {
                break;
            };
            linearization.push(index);
            todo.remove(index);
        }
        linearization
    }

    pub(super) fn make_connected(depgraph: &mut DepGraph) {
        let mut todo = depgraph.positions();
        let mut component = depgraph.connected_component(todo);
        todo -= component;
        while !todo.is_empty() {
            let next = depgraph.connected_component(todo);
            if let (Some(parent), Some(child)) = (component.last(), next.first()) {
                assert_eq!(
                    depgraph.add_dependencies(TxSet::singleton(parent), child),
                    Ok(())
                );
            }
            todo -= next;
            component = next;
        }
    }

    fn exhaustive_search(
        depgraph: &DepGraph,
        prefix: &mut Vec<usize>,
        done: TxSet,
        best: &mut Option<(Vec<usize>, Vec<FeeFrac>)>,
    ) {
        if done == depgraph.positions() {
            let chunking = super::chunk_linearization(depgraph, prefix);
            let replace =
                best.as_ref().is_none_or(|(_, best_chunking)| {
                    match super::compare_chunks(&chunking, best_chunking) {
                        Some(std::cmp::Ordering::Greater) => true,
                        Some(std::cmp::Ordering::Equal) => chunking.len() > best_chunking.len(),
                        _ => false,
                    }
                });
            if replace {
                *best = Some((prefix.clone(), chunking));
            }
            return;
        }
        for index in depgraph.positions() - done {
            if (depgraph.ancestors(index) - done) == TxSet::singleton(index) {
                prefix.push(index);
                exhaustive_search(depgraph, prefix, done | TxSet::singleton(index), best);
                prefix.pop();
            }
        }
    }

    pub(super) fn exhaustive_linearize(depgraph: &DepGraph) -> Vec<usize> {
        let mut best = None;
        exhaustive_search(depgraph, &mut Vec::new(), TxSet::EMPTY, &mut best);
        best.map(|(linearization, _)| linearization)
            .unwrap_or_default()
    }

    fn diagram_points(chunks: &[FeeFrac]) -> Vec<FeeFrac> {
        let mut points = vec![FeeFrac::EMPTY];
        let mut sum = FeeFrac::EMPTY;
        for &chunk in chunks {
            sum += chunk;
            points.push(sum);
        }
        points
    }

    fn fee_at(points: &[FeeFrac], size: i32) -> (i128, i128) {
        for [start, end] in points.array_windows() {
            if size <= end.size {
                let width = i128::from(end.size - start.size);
                let rise = i128::from(end.fee - start.fee);
                let offset = i128::from(size - start.size);
                return (i128::from(start.fee) * width + rise * offset, width);
            }
        }
        let last = points.last().copied().unwrap_or_default();
        (i128::from(last.fee), 1)
    }

    pub(super) fn brute_compare(
        chunks0: &[FeeFrac],
        chunks1: &[FeeFrac],
    ) -> Option<std::cmp::Ordering> {
        let points = [diagram_points(chunks0), diagram_points(chunks1)];
        let mut better = [false; 2];
        for point in points.iter().flatten() {
            let (fee0, den0) = fee_at(&points[0], point.size);
            let (fee1, den1) = fee_at(&points[1], point.size);
            match (fee0 * den1).cmp(&(fee1 * den0)) {
                std::cmp::Ordering::Greater => better[0] = true,
                std::cmp::Ordering::Less => better[1] = true,
                std::cmp::Ordering::Equal => {}
            }
        }
        if better[0] && better[1] {
            None
        } else {
            Some(better[0].cmp(&better[1]))
        }
    }

    fn assert_chunking(depgraph: &super::DepGraph, linearization: &[usize]) {
        let chunks = super::chunk_linearization_info(depgraph, linearization);
        let feerates = super::chunk_linearization(depgraph, linearization);
        assert_eq!(feerates.len(), chunks.len());
        let mut todo = depgraph.positions();
        for (chunk, feerate) in chunks.iter().zip(&feerates) {
            assert_eq!(chunk.feerate, *feerate);
            assert_eq!(depgraph.set_fee_rate(chunk.transactions), chunk.feerate);
            let mut prefix = super::SetInfo::default();
            let mut best = super::SetInfo::default();
            for &index in linearization {
                if todo.contains(index) {
                    prefix = prefix | super::SetInfo::single(depgraph, index);
                    if best.feerate.is_empty() || prefix.feerate.higher(best.feerate) {
                        best = prefix;
                    }
                }
            }
            assert_eq!(*chunk, best);
            todo -= chunk.transactions;
        }
        assert!(todo.is_empty());
        assert!(feerates.is_sorted_by(|high, low| !low.higher(*high)));
    }

    fn assert_tie_order(depgraph: &super::DepGraph, linearization: &[usize]) {
        let chunks = super::chunk_linearization_info(depgraph, linearization);
        let mut done = TxSet::EMPTY;
        let mut rest = linearization;
        for chunk in &chunks {
            let (members, after) = rest.split_at(chunk.transactions.count());
            rest = after;
            for (at, &first) in members.iter().enumerate() {
                for &second in &members[at + 1..] {
                    if depgraph.ancestors(second) - done == TxSet::singleton(second) {
                        let order = depgraph
                            .fee_rate(first)
                            .chunk_cmp(depgraph.fee_rate(second));
                        assert!(order.is_gt() || (order.is_eq() && first < second));
                    }
                }
                done.insert(first);
            }
        }
        done = TxSet::EMPTY;
        for (at, first) in chunks.iter().enumerate() {
            for second in &chunks[at + 1..] {
                let ancestors = second
                    .transactions
                    .into_iter()
                    .fold(TxSet::EMPTY, |set, index| set | depgraph.ancestors(index));
                if (ancestors - done).is_subset_of(second.transactions) {
                    let order = first.feerate.chunk_cmp(second.feerate);
                    assert!(
                        order.is_gt()
                            || (order.is_eq()
                                && first.transactions.last() < second.transactions.last())
                    );
                }
            }
            done |= first.transactions;
        }
    }

    fn assert_compare(
        chunks0: &[super::FeeFrac],
        chunks1: &[super::FeeFrac],
    ) -> Option<std::cmp::Ordering> {
        let order = super::compare_chunks(chunks0, chunks1);
        assert_eq!(order, brute_compare(chunks0, chunks1));
        assert_eq!(
            super::compare_chunks(chunks1, chunks0),
            order.map(std::cmp::Ordering::reverse)
        );
        order
    }

    pub(super) fn cluster_linearize(data: &[u8]) {
        let mut input = data;
        let flags = read_u8(&mut input).unwrap_or(0);
        let max_cost = read_varint(&mut input).map_or(0x3f_ffff, |cost| cost & 0x3f_ffff);
        let rng_seed = read_u64(&mut input).unwrap_or(0);
        let mut depgraph = decode_depgraph(&mut input);
        if flags & 1 == 1 {
            make_connected(&mut depgraph);
        }
        let old = if flags & 2 == 2 {
            read_linearization(&depgraph, &mut input, flags & 4 == 4)
        } else {
            Vec::new()
        };
        let tx_count = depgraph.tx_count();

        let result = super::linearize(&depgraph, max_cost, rng_seed, index_order, &old);
        assert!(depgraph.is_topological(&result.linearization));
        assert!(result.cost <= super::cost_max(max_cost));
        assert_chunking(&depgraph, &result.linearization);
        let chunking = super::chunk_linearization(&depgraph, &result.linearization);
        if depgraph.is_topological(&old) {
            let old_chunking = super::chunk_linearization(&depgraph, &old);
            assert!(
                assert_compare(&chunking, &old_chunking).is_some_and(std::cmp::Ordering::is_ge)
            );
        }
        if max_cost > max_optimal_cost(tx_count) {
            assert!(result.optimal);
        }

        let optimal = super::linearize(
            &depgraph,
            max_optimal_cost(tx_count) + 1,
            rng_seed ^ 0x1337,
            index_order,
            &[],
        );
        assert!(optimal.optimal);
        assert!(depgraph.is_topological(&optimal.linearization));
        assert_tie_order(&depgraph, &optimal.linearization);
        if result.optimal {
            assert_eq!(result.linearization, optimal.linearization);
        }
        let optimal_chunking = super::chunk_linearization(&depgraph, &optimal.linearization);
        assert!(
            assert_compare(&optimal_chunking, &chunking).is_some_and(std::cmp::Ordering::is_ge)
        );

        if tx_count <= EXHAUSTIVE_TX_MAX {
            let exhaustive = exhaustive_linearize(&depgraph);
            assert!(depgraph.is_topological(&exhaustive));
            let exhaustive_chunking = super::chunk_linearization(&depgraph, &exhaustive);
            assert_eq!(
                assert_compare(&optimal_chunking, &exhaustive_chunking),
                Some(std::cmp::Ordering::Equal)
            );
            assert_eq!(optimal_chunking.len(), exhaustive_chunking.len());
        }

        let read = read_linearization(&depgraph, &mut input, true);
        assert!(depgraph.is_topological(&read));
        let read_chunking = super::chunk_linearization(&depgraph, &read);
        assert!(
            assert_compare(&optimal_chunking, &read_chunking)
                .is_some_and(std::cmp::Ordering::is_ge)
        );

        let mut post = read.clone();
        assert_eq!(super::post_linearize(&depgraph, &mut post), Ok(()));
        assert!(depgraph.is_topological(&post));
        assert_chunking(&depgraph, &post);
        let post_chunking = super::chunk_linearization(&depgraph, &post);
        assert!(
            assert_compare(&post_chunking, &read_chunking).is_some_and(std::cmp::Ordering::is_ge)
        );
        for chunk in super::chunk_linearization_info(&depgraph, &post) {
            assert_eq!(
                depgraph.connected_component(chunk.transactions),
                chunk.transactions
            );
        }
        let mut post_post = post.clone();
        assert_eq!(super::post_linearize(&depgraph, &mut post_post), Ok(()));
        let post_post_chunking = super::chunk_linearization(&depgraph, &post_post);
        assert!(
            assert_compare(&post_post_chunking, &post_chunking)
                .is_some_and(std::cmp::Ordering::is_ge)
        );

        let mut shuffled = read_linearization(&depgraph, &mut input, false);
        if !depgraph.is_topological(&shuffled) {
            let before = shuffled.clone();
            assert_eq!(
                super::post_linearize(&depgraph, &mut shuffled),
                Err(super::Error::NotLinearization)
            );
            assert_eq!(shuffled, before);
        }

        match flags >> 3 & 7 {
            1 => selected_check(&depgraph, &optimal.linearization, rng_seed, &mut input),
            2 => appended_check(&depgraph, &optimal_chunking, rng_seed),
            3 => changed_fees_check(
                &mut depgraph,
                optimal.linearization,
                max_cost,
                rng_seed,
                &mut input,
            ),
            4 => moved_leaf_check(&mut depgraph, &read, &mut input),
            5 => tree_check(&depgraph, rng_seed, &mut input),
            6 => operations_check(&mut input),
            _ => {}
        }
    }

    fn linearize_whole(
        depgraph: &DepGraph,
        rng_seed: u64,
        order: impl Fn(usize, usize) -> std::cmp::Ordering,
    ) -> Vec<usize> {
        let max_cost = max_optimal_cost(depgraph.tx_count()) + 1;
        let result = super::linearize(depgraph, max_cost, rng_seed, order, &[]);
        assert!(result.optimal);
        assert!(depgraph.is_topological(&result.linearization));
        result.linearization
    }

    fn assert_selected(depgraph: &DepGraph, selected: &DepGraph, order: &[usize]) {
        assert_eq!(selected.positions(), TxSet::fill(order.len()));
        for (position, &index) in order.iter().enumerate() {
            assert_eq!(selected.fee_rate(position), depgraph.fee_rate(index));
            for (other_position, &other) in order.iter().enumerate() {
                assert_eq!(
                    selected.ancestors(position).contains(other_position),
                    depgraph.ancestors(index).contains(other)
                );
                assert_eq!(
                    selected.descendants(position).contains(other_position),
                    depgraph.descendants(index).contains(other)
                );
            }
        }
    }

    fn selected_check(depgraph: &DepGraph, optimal: &[usize], rng_seed: u64, input: &mut &[u8]) {
        let order = read_linearization(depgraph, input, false);
        let selected = depgraph.select(&order);
        assert_selected(depgraph, &selected, &order);
        let linearization = linearize_whole(&selected, rng_seed.rotate_left(7), |a, b| {
            order[a].cmp(&order[b])
        });
        let mapped: Vec<usize> = linearization.iter().map(|&at| order[at]).collect();
        assert_eq!(mapped, optimal);

        let ascending: Vec<usize> = depgraph.positions().into_iter().collect();
        let mut positions: Vec<usize> = (0..order.len()).collect();
        positions.sort_unstable_by_key(|&position| order[position]);
        assert_eq!(selected.select(&positions), depgraph.select(&ascending));
    }

    fn appended_check(depgraph: &DepGraph, optimal_chunking: &[FeeFrac], rng_seed: u64) {
        let mut joined = DepGraph::new();
        let mut members: Vec<usize> = Vec::new();
        let mut chunking: Vec<FeeFrac> = Vec::new();
        let mut todo = depgraph.positions();
        while !todo.is_empty() {
            let component = depgraph.connected_component(todo);
            assert!(!component.is_empty() && component.is_subset_of(todo));
            todo -= component;
            let indexes: Vec<usize> = component.into_iter().collect();
            let part = depgraph.select(&indexes);
            assert_eq!(part.connected_component(part.positions()), part.positions());
            let linearization = linearize_whole(&part, rng_seed, index_order);
            let part_chunking = super::chunk_linearization(&part, &linearization);
            assert_compare(&part_chunking, optimal_chunking);
            chunking.extend(part_chunking);
            assert_eq!(joined.append(&part), Ok(()));
            members.extend(indexes);
        }
        assert_selected(depgraph, &joined, &members);
        let mut whole_chunking = optimal_chunking.to_vec();
        for chunks in [&mut chunking, &mut whole_chunking] {
            chunks.sort_by(|a, b| b.chunk_cmp(*a));
        }
        assert_eq!(chunking, whole_chunking);

        let once = joined.clone();
        let result = joined.append(&once);
        if members.len() * 2 <= super::CLUSTER_COUNT_MAX {
            assert_eq!(result, Ok(()));
            members.extend_from_within(..);
            assert_eq!(joined.positions(), TxSet::fill(members.len()));
            let count = once.tx_count();
            for start in [0, count] {
                let positions: Vec<usize> = (start..start + count).collect();
                assert_eq!(joined.select(&positions), once);
                for (index, &position) in positions.iter().enumerate() {
                    assert_eq!(
                        joined.ancestors(position).count(),
                        once.ancestors(index).count()
                    );
                    assert_eq!(
                        joined.descendants(position).count(),
                        once.descendants(index).count()
                    );
                }
            }
        } else {
            assert_eq!(result, Err(super::Error::Full));
            assert_eq!(joined, once);
        }

        let mut single = DepGraph::new();
        assert_eq!(single.add_transaction(FeeFrac::new(1, 1)), Ok(0));
        for position in joined.tx_count()..super::CLUSTER_COUNT_MAX {
            assert_eq!(joined.append(&single), Ok(()));
            assert_eq!(joined.ancestors(position), TxSet::singleton(position));
        }
        assert_eq!(joined.positions(), TxSet::fill(super::CLUSTER_COUNT_MAX));
        assert_eq!(joined.append(&single), Err(super::Error::Full));
    }

    fn read_fee(input: &mut &[u8]) -> i64 {
        let coded = unsigned_to_signed(read_varint(input).unwrap_or(0) & FEE_MASK);
        coded.clamp(-super::FEE_MAX - 1, super::FEE_MAX + 1)
    }

    fn changed_fees_check(
        depgraph: &mut DepGraph,
        mut linearization: Vec<usize>,
        max_cost: u64,
        rng_seed: u64,
        input: &mut &[u8],
    ) {
        for round in 0..FEE_CHANGES_COUNT_MAX {
            let index = usize::from(read_u8(input).unwrap_or(0)) % (super::CLUSTER_COUNT_MAX + 1);
            let fee = read_fee(input);
            let before = depgraph.clone();
            let result = depgraph.set_fee(index, fee);
            if fee.abs() > super::FEE_MAX {
                assert_eq!(result, Err(super::Error::FeeOutOfRange));
                assert_eq!(*depgraph, before);
                continue;
            }
            if !depgraph.positions().contains(index) {
                assert_eq!(result, Err(super::Error::UnknownPosition));
                assert_eq!(*depgraph, before);
                continue;
            }
            assert_eq!(result, Ok(()));
            assert_eq!(depgraph.fee_rate(index).fee, fee);
            assert_eq!(depgraph.fee_rate(index).size, before.fee_rate(index).size);
            assert_eq!(depgraph.set_fee(index, before.fee_rate(index).fee), Ok(()));
            assert_eq!(*depgraph, before);
            assert_eq!(depgraph.set_fee(index, fee), Ok(()));

            let seed = rng_seed.wrapping_add(round);
            let result = super::linearize(depgraph, max_cost, seed, index_order, &linearization);
            assert!(depgraph.is_topological(&result.linearization));
            let optimal = linearize_whole(depgraph, seed.reverse_bits(), index_order);
            if result.optimal {
                assert_eq!(result.linearization, optimal);
            }
            let [old, new, best] = [&linearization, &result.linearization, &optimal]
                .map(|order| super::chunk_linearization(depgraph, order));
            assert!(assert_compare(&new, &old).is_some_and(std::cmp::Ordering::is_ge));
            assert!(assert_compare(&best, &new).is_some_and(std::cmp::Ordering::is_ge));
            linearization = result.linearization;
        }
    }

    fn moved_leaf_check(depgraph: &mut DepGraph, linearization: &[usize], input: &mut &[u8]) {
        let leaves: Vec<usize> = linearization
            .iter()
            .copied()
            .filter(|&index| depgraph.descendants(index) == TxSet::singleton(index))
            .collect();
        let pick = usize::from(read_u8(input).unwrap_or(0));
        let Some(&leaf) = leaves.get(pick % leaves.len().max(1)) else {
            assert!(linearization.is_empty());
            return;
        };
        let old_chunking = super::chunk_linearization(depgraph, linearization);
        let mut moved: Vec<usize> = linearization
            .iter()
            .copied()
            .filter(|&index| index != leaf)
            .collect();
        moved.push(leaf);
        let fee = depgraph.fee_rate(leaf).fee + read_fee(input).abs();
        assert_eq!(depgraph.set_fee(leaf, fee.min(super::FEE_MAX)), Ok(()));
        assert_eq!(super::post_linearize(depgraph, &mut moved), Ok(()));
        assert!(depgraph.is_topological(&moved));
        let moved_chunking = super::chunk_linearization(depgraph, &moved);
        assert!(
            assert_compare(&moved_chunking, &old_chunking).is_some_and(std::cmp::Ordering::is_ge)
        );
    }

    fn tree_check(depgraph: &DepGraph, rng_seed: u64, input: &mut &[u8]) {
        let is_reversed = read_u8(input).unwrap_or(0) & 1 == 1;
        let positions: Vec<usize> = depgraph.positions().into_iter().collect();
        let compact = depgraph.select(&positions);
        let mut tree = DepGraph::new();
        for index in compact.positions() {
            assert_eq!(tree.add_transaction(compact.fee_rate(index)), Ok(index));
        }
        let mut has_child = TxSet::EMPTY;
        for child in compact.positions() {
            for parent in compact.reduced_parents(child) {
                let is_kept = if is_reversed {
                    !has_child.contains(parent)
                } else {
                    tree.ancestors(child) == TxSet::singleton(child)
                };
                if is_kept {
                    has_child.insert(parent);
                    let result = tree.add_dependencies(TxSet::singleton(parent), child);
                    assert_eq!(result, Ok(()));
                }
            }
        }
        let mut linearization = read_linearization(&tree, input, true);
        assert_eq!(super::post_linearize(&tree, &mut linearization), Ok(()));
        let post_chunking = super::chunk_linearization(&tree, &linearization);
        let optimal = linearize_whole(&tree, rng_seed, index_order);
        let optimal_chunking = super::chunk_linearization(&tree, &optimal);
        assert_eq!(
            assert_compare(&post_chunking, &optimal_chunking),
            Some(std::cmp::Ordering::Equal)
        );
    }

    #[derive(Default)]
    struct Model {
        parents: Vec<Vec<usize>>,
        nodes: std::collections::BTreeMap<usize, (usize, FeeFrac)>,
    }

    impl Model {
        fn positions(&self) -> TxSet {
            let mut positions = TxSet::EMPTY;
            for &position in self.nodes.keys() {
                positions.insert(position);
            }
            positions
        }

        fn ancestors(&self, position: usize) -> TxSet {
            let Some(&(start, _)) = self.nodes.get(&position) else {
                return TxSet::EMPTY;
            };
            let mut is_seen = vec![false; self.parents.len()];
            let mut todo = vec![start];
            while let Some(node) = todo.pop() {
                if !is_seen[node] {
                    is_seen[node] = true;
                    todo.extend(&self.parents[node]);
                }
            }
            let mut ancestors = TxSet::EMPTY;
            for (&position, &(node, _)) in &self.nodes {
                if is_seen[node] {
                    ancestors.insert(position);
                }
            }
            ancestors
        }

        fn add_transaction(&mut self, feerate: FeeFrac) -> Result<usize, super::Error> {
            if feerate.size < 1 || feerate.size > super::SIZE_MAX {
                return Err(super::Error::SizeOutOfRange);
            }
            if feerate.fee.abs() > super::FEE_MAX {
                return Err(super::Error::FeeOutOfRange);
            }
            let position = (0..super::CLUSTER_COUNT_MAX)
                .find(|position| !self.nodes.contains_key(position))
                .ok_or(super::Error::Full)?;
            self.nodes.insert(position, (self.parents.len(), feerate));
            self.parents.push(Vec::new());
            Ok(position)
        }

        fn add_dependencies(&mut self, parents: TxSet, child: usize) -> Result<(), super::Error> {
            let positions = self.positions();
            let Some(&(child_node, _)) = self.nodes.get(&child) else {
                return Err(super::Error::UnknownPosition);
            };
            if !(parents - positions).is_empty() {
                return Err(super::Error::UnknownPosition);
            }
            if parents
                .into_iter()
                .any(|parent| self.ancestors(parent).contains(child))
            {
                return Err(super::Error::Cycle);
            }
            for parent in parents {
                let (parent_node, _) = self.nodes[&parent];
                self.parents[child_node].push(parent_node);
            }
            Ok(())
        }

        fn set_fee(&mut self, position: usize, fee: i64) -> Result<(), super::Error> {
            if fee.abs() > super::FEE_MAX {
                return Err(super::Error::FeeOutOfRange);
            }
            let (_, feerate) = self
                .nodes
                .get_mut(&position)
                .ok_or(super::Error::UnknownPosition)?;
            feerate.fee = fee;
            Ok(())
        }

        fn check(&self, depgraph: &DepGraph) {
            let positions = self.positions();
            assert_eq!(depgraph.positions(), positions);
            assert_eq!(depgraph.tx_count(), self.nodes.len());
            let ancestors: Vec<TxSet> = (0..super::CLUSTER_COUNT_MAX)
                .map(|position| self.ancestors(position))
                .collect();
            let mut sum = FeeFrac::EMPTY;
            for (&position, &(_, feerate)) in &self.nodes {
                sum += feerate;
                assert_eq!(depgraph.fee_rate(position), feerate);
                assert_eq!(depgraph.ancestors(position), ancestors[position]);
                assert_eq!(
                    depgraph.descendants(position),
                    descendants_of(&ancestors, position)
                );
                let above = ancestors[position] - TxSet::singleton(position);
                let mut reduced = TxSet::EMPTY;
                for parent in above {
                    let below = descendants_of(&ancestors, parent) - TxSet::singleton(parent);
                    if !below.overlaps(above) {
                        reduced.insert(parent);
                    }
                }
                assert_eq!(depgraph.reduced_parents(position), reduced);
            }
            assert_eq!(depgraph.set_fee_rate(positions), sum);
            let mut order: Vec<usize> = positions.into_iter().collect();
            order.sort_by_key(|&position| ancestors[position].count());
            assert!(depgraph.is_topological(&order));
            order.reverse();
            let has_dependency = positions
                .into_iter()
                .any(|position| ancestors[position].count() > 1);
            assert_eq!(depgraph.is_topological(&order), !has_dependency);
        }
    }

    fn descendants_of(ancestors: &[TxSet], position: usize) -> TxSet {
        let mut descendants = TxSet::EMPTY;
        for (other, set) in ancestors.iter().enumerate() {
            if set.contains(position) {
                descendants.insert(other);
            }
        }
        descendants
    }

    fn operations_check(input: &mut &[u8]) {
        let mut depgraph = DepGraph::new();
        let mut model = Model::default();
        for _ in 0..OPERATIONS_COUNT_MAX {
            let Some(operation) = read_u8(input) else {
                break;
            };
            let position =
                usize::from(read_u8(input).unwrap_or(0)) % (super::CLUSTER_COUNT_MAX + 1);
            match operation % 8 {
                0..=3 => {
                    let sizes_count = u64::from(super::SIZE_MAX.unsigned_abs()) + 2;
                    let size = read_varint(input).unwrap_or(1) % sizes_count;
                    let size = i32::try_from(size).expect("a size is at most SIZE_MAX + 1");
                    let feerate = FeeFrac::new(read_fee(input), size);
                    assert_eq!(
                        depgraph.add_transaction(feerate),
                        model.add_transaction(feerate)
                    );
                }
                4 | 5 => {
                    let mut parents = TxSet(read_u64(input).unwrap_or(0));
                    if operation & 0x80 == 0 {
                        parents = parents & model.positions();
                    }
                    let before = depgraph.clone();
                    let result = depgraph.add_dependencies(parents, position);
                    assert_eq!(result, model.add_dependencies(parents, position));
                    if result.is_err() {
                        assert_eq!(depgraph, before);
                    }
                }
                6 => {
                    model.check(&depgraph);
                    let removed = TxSet(read_u64(input).unwrap_or(0));
                    depgraph.remove_transactions(removed);
                    for position in removed {
                        model.nodes.remove(&position);
                    }
                }
                _ => {
                    let fee = read_fee(input);
                    assert_eq!(
                        depgraph.set_fee(position, fee),
                        model.set_fee(position, fee)
                    );
                }
            }
        }
        model.check(&depgraph);
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn cluster_linearize(data: &[u8]) {
        super::support::cluster_linearize(data);
    }
}

#[cfg(test)]
mod tests {
    use super::support;

    fn fee(fee: i64, size: i32) -> super::FeeFrac {
        super::FeeFrac::new(fee, size)
    }

    fn set(indexes: &[usize]) -> super::TxSet {
        indexes.iter().fold(super::TxSet::EMPTY, |set, &index| {
            set | super::TxSet::singleton(index)
        })
    }

    fn graph(transactions: &[((i64, i32), &[usize])]) -> super::DepGraph {
        let mut depgraph = super::DepGraph::new();
        for &((fee, size), _) in transactions {
            depgraph
                .add_transaction(super::FeeFrac::new(fee, size))
                .unwrap();
        }
        for (child, &(_, parents)) in transactions.iter().enumerate() {
            depgraph.add_dependencies(set(parents), child).unwrap();
        }
        depgraph
    }

    fn decode(hex: &str) -> super::DepGraph {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect();
        let mut input = bytes.as_slice();
        let depgraph = support::decode_depgraph(&mut input);
        assert!(input.is_empty());
        depgraph
    }

    #[test]
    fn fee_frac_orders_by_feerate_then_by_size() {
        let high = fee(1000, 100);
        let low = fee(500, 300);
        assert_eq!(high.feerate_cmp(low), std::cmp::Ordering::Greater);
        assert_eq!(low.feerate_cmp(high), std::cmp::Ordering::Less);
        assert!(high.higher(low) && !low.higher(high) && !high.higher(high));
        assert!(low.lower(high) && !high.lower(low) && !low.lower(low));
        assert_eq!(fee(1, 1).feerate_cmp(fee(2, 2)), std::cmp::Ordering::Equal);
        assert_eq!(fee(1, 1).chunk_cmp(fee(2, 2)), std::cmp::Ordering::Greater);
        assert_eq!(fee(2, 2).chunk_cmp(fee(1, 1)), std::cmp::Ordering::Less);
        assert_eq!(high.chunk_cmp(low), std::cmp::Ordering::Greater);
        assert_eq!(fee(-1, 1).feerate_cmp(fee(0, 1)), std::cmp::Ordering::Less);
        assert_eq!(high + low, fee(1500, 400));
        assert_eq!(high - low, fee(500, -200));
        let mut sum = high;
        sum += low;
        sum -= high;
        assert_eq!(sum, low);
        assert!(super::FeeFrac::EMPTY.is_empty() && !fee(0, 1).is_empty());
        assert_eq!(fee(i64::MAX, 1) + fee(1, 1), fee(i64::MAX, 2));
        assert_eq!(fee(i64::MIN, i32::MIN) - fee(1, 1), fee(i64::MIN, i32::MIN));
        let big = fee(super::FEE_MAX * 64, super::SIZE_MAX * 64);
        assert_eq!(
            big.feerate_cmp(fee(super::FEE_MAX * 64 - 1, super::SIZE_MAX * 64)),
            std::cmp::Ordering::Greater
        );
    }

    #[test]
    fn tx_set_holds_positions_below_64() {
        let mut positions = set(&[0, 5, 63]);
        assert_eq!(positions.count(), 3);
        assert_eq!(positions.first(), Some(0));
        assert_eq!(positions.last(), Some(63));
        assert_eq!(positions.into_iter().collect::<Vec<_>>(), [0, 5, 63]);
        assert!(positions.contains(5) && !positions.contains(4) && !positions.contains(64));
        assert_eq!(super::TxSet::singleton(64), super::TxSet::EMPTY);
        assert_eq!(super::TxSet::fill(0), super::TxSet::EMPTY);
        assert_eq!(super::TxSet::fill(3), set(&[0, 1, 2]));
        assert_eq!(super::TxSet::fill(64).count(), 64);
        assert_eq!(super::TxSet::fill(65).count(), 64);
        assert_eq!(super::TxSet::EMPTY.first(), None);
        assert_eq!(super::TxSet::EMPTY.last(), None);
        assert!(super::TxSet::EMPTY.is_empty() && !positions.is_empty());
        positions.remove(5);
        positions.insert(7);
        assert_eq!(positions, set(&[0, 7, 63]));
        assert!(set(&[0, 7]).is_subset_of(positions) && !set(&[1]).is_subset_of(positions));
        assert!(set(&[1, 7]).overlaps(positions) && !set(&[1, 2]).overlaps(positions));
        assert_eq!(positions & set(&[7, 8]), set(&[7]));
        assert_eq!(positions - set(&[7, 8]), set(&[0, 63]));
        let mut union = positions;
        union |= set(&[8]);
        union -= set(&[0]);
        assert_eq!(union, set(&[7, 8, 63]));
    }

    #[test]
    fn depgraph_tracks_ancestors_and_descendants() {
        let mut depgraph = graph(&[
            ((1, 2), &[]),
            ((3, 1), &[]),
            ((2, 1), &[0]),
            ((1, 3), &[0, 1]),
            ((1, 1), &[3]),
        ]);
        assert_eq!(depgraph.tx_count(), 5);
        assert_eq!(depgraph.positions(), set(&[0, 1, 2, 3, 4]));
        assert_eq!(depgraph.ancestors(4), set(&[0, 1, 3, 4]));
        assert_eq!(depgraph.descendants(0), set(&[0, 2, 3, 4]));
        assert_eq!(depgraph.reduced_parents(4), set(&[3]));
        assert_eq!(depgraph.reduced_parents(3), set(&[0, 1]));
        assert_eq!(depgraph.reduced_children(0), set(&[2, 3]));
        assert_eq!(depgraph.reduced_children(4), super::TxSet::EMPTY);
        assert_eq!(depgraph.set_fee_rate(set(&[0, 1, 4])), fee(5, 4));
        assert_eq!(depgraph.add_dependencies(set(&[0]), 4), Ok(()));
        assert_eq!(depgraph.ancestors(4), set(&[0, 1, 3, 4]));
        assert_eq!(depgraph.add_dependencies(set(&[2]), 4), Ok(()));
        assert_eq!(depgraph.ancestors(4), set(&[0, 1, 2, 3, 4]));
        assert_eq!(depgraph.reduced_parents(4), set(&[2, 3]));
        assert_eq!(
            depgraph.add_dependencies(set(&[4]), 0),
            Err(super::Error::Cycle)
        );
        assert_eq!(
            depgraph.add_dependencies(set(&[2]), 2),
            Err(super::Error::Cycle)
        );
        assert_eq!(
            depgraph.add_dependencies(set(&[5]), 2),
            Err(super::Error::UnknownPosition)
        );
        assert_eq!(
            depgraph.add_dependencies(set(&[1]), 5),
            Err(super::Error::UnknownPosition)
        );
        depgraph.remove_transactions(set(&[3]));
        assert_eq!(depgraph.positions(), set(&[0, 1, 2, 4]));
        assert_eq!(depgraph.ancestors(4), set(&[0, 1, 2, 4]));
        assert_eq!(depgraph.descendants(1), set(&[1, 4]));
        assert_eq!(depgraph.add_transaction(fee(7, 7)), Ok(3));
        assert_eq!(depgraph.ancestors(3), set(&[3]));
        assert_eq!(depgraph.descendants(3), set(&[3]));
        assert_eq!(depgraph.fee_rate(3), fee(7, 7));
        assert_eq!(depgraph.fee_rate(64), super::FeeFrac::EMPTY);
    }

    #[test]
    fn depgraph_rejects_out_of_range_transactions() {
        let mut depgraph = super::DepGraph::new();
        assert_eq!(
            depgraph.add_transaction(fee(0, 0)),
            Err(super::Error::SizeOutOfRange)
        );
        assert_eq!(
            depgraph.add_transaction(fee(0, -1)),
            Err(super::Error::SizeOutOfRange)
        );
        assert_eq!(
            depgraph.add_transaction(fee(0, super::SIZE_MAX + 1)),
            Err(super::Error::SizeOutOfRange)
        );
        assert_eq!(
            depgraph.add_transaction(fee(super::FEE_MAX + 1, 1)),
            Err(super::Error::FeeOutOfRange)
        );
        assert_eq!(
            depgraph.add_transaction(fee(-super::FEE_MAX - 1, 1)),
            Err(super::Error::FeeOutOfRange)
        );
        assert_eq!(
            depgraph.add_transaction(fee(super::FEE_MAX, super::SIZE_MAX)),
            Ok(0)
        );
        assert_eq!(depgraph.add_transaction(fee(-super::FEE_MAX, 1)), Ok(1));
        for index in 2..super::CLUSTER_COUNT_MAX {
            assert_eq!(depgraph.add_transaction(fee(1, 1)), Ok(index));
        }
        assert_eq!(depgraph.add_transaction(fee(1, 1)), Err(super::Error::Full));
        assert_eq!(depgraph.tx_count(), super::CLUSTER_COUNT_MAX);
    }

    #[test]
    fn depgraph_equality_ignores_removed_positions() {
        let mut left = graph(&[((1, 1), &[]), ((2, 1), &[0])]);
        let mut right = graph(&[((1, 1), &[]), ((5, 5), &[0])]);
        assert_ne!(left, right);
        left.remove_transactions(set(&[1]));
        assert_ne!(left, right);
        right.remove_transactions(set(&[1]));
        assert_eq!(left, right);
    }

    #[test]
    fn depgraph_changes_a_fee_in_range() {
        let mut depgraph = graph(&[((1, 1), &[]), ((2, 3), &[0])]);
        assert_eq!(depgraph.set_fee(1, -super::FEE_MAX), Ok(()));
        assert_eq!(depgraph.fee_rate(1), fee(-super::FEE_MAX, 3));
        assert_eq!(depgraph.fee_rate(0), fee(1, 1));
        assert_eq!(
            depgraph.set_fee(1, super::FEE_MAX + 1),
            Err(super::Error::FeeOutOfRange)
        );
        assert_eq!(depgraph.set_fee(2, 1), Err(super::Error::UnknownPosition));
        assert_eq!(depgraph.fee_rate(1), fee(-super::FEE_MAX, 3));
    }

    #[test]
    fn depgraph_finds_connected_components() {
        let depgraph = graph(&[
            ((1, 1), &[]),
            ((2, 1), &[]),
            ((3, 1), &[0]),
            ((4, 1), &[0]),
            ((5, 1), &[1]),
        ]);
        let all = depgraph.positions();
        assert_eq!(depgraph.connected_component(all), set(&[0, 2, 3]));
        assert_eq!(depgraph.connected_component(set(&[1, 2, 4])), set(&[1, 4]));
        assert_eq!(depgraph.connected_component(set(&[2, 3])), set(&[2]));
        assert_eq!(
            depgraph.connected_component(super::TxSet::EMPTY),
            super::TxSet::EMPTY
        );
    }

    #[test]
    fn depgraph_selects_and_appends_transactions() {
        let chain = graph(&[((1, 1), &[]), ((2, 1), &[0]), ((3, 1), &[1])]);
        assert_eq!(
            chain.select(&[2, 0]),
            graph(&[((3, 1), &[1]), ((1, 1), &[])])
        );
        assert_eq!(chain.select(&[]), super::DepGraph::new());
        let mut joined = graph(&[((7, 1), &[])]);
        assert_eq!(joined.append(&chain), Ok(()));
        assert_eq!(
            joined,
            graph(&[((7, 1), &[]), ((1, 1), &[]), ((2, 1), &[1]), ((3, 1), &[2])])
        );
        let half = graph(&[((1, 1), [].as_slice()); 32]);
        let mut full = half.clone();
        assert_eq!(full.append(&half), Ok(()));
        assert_eq!(full.tx_count(), 64);
        assert_eq!(full.append(&super::DepGraph::new()), Ok(()));
        let before = full.clone();
        assert_eq!(full.append(&joined), Err(super::Error::Full));
        assert_eq!(full, before);
    }

    #[test]
    fn depgraph_checks_linearizations() {
        let depgraph = graph(&[((1, 1), &[]), ((1, 1), &[0]), ((1, 1), &[])]);
        assert!(depgraph.is_topological(&[0, 1, 2]));
        assert!(depgraph.is_topological(&[2, 0, 1]));
        assert!(!depgraph.is_topological(&[1, 0, 2]));
        assert!(!depgraph.is_topological(&[0, 1]));
        assert!(!depgraph.is_topological(&[0, 0, 1, 2]));
        assert!(!depgraph.is_topological(&[0, 1, 2, 3]));
        assert!(super::DepGraph::new().is_topological(&[]));
    }

    #[test]
    fn decode_reads_core_serializations() {
        assert_eq!(decode("00"), super::DepGraph::new());
        assert_eq!(decode("01000000"), graph(&[((0, 1), &[])]));
        assert_eq!(
            decode("0b54000719000000"),
            graph(&[((42, 11), &[]), ((-13, 7), &[0])])
        );
        assert_eq!(
            decode("80008000008100810001010200000000"),
            graph(&[((64, 128), &[]), ((128, 256), &[]), ((1, 1), &[0, 1])])
        );
        assert_eq!(
            decode("71710072720001737301007474000100"),
            graph(&[
                ((57, 114), &[1]),
                ((-57, 113), &[]),
                ((-58, 115), &[1]),
                ((58, 116), &[2])
            ])
        );
        assert_eq!(
            decode("0202000106010104010003020100030102000200"),
            graph(&[
                ((1, 3), &[1, 2]),
                ((1, 2), &[]),
                ((3, 1), &[]),
                ((1, 1), &[0]),
                ((2, 1), &[1])
            ])
        );
        let holes = decode("0202030106060104010b030201000b0102000400");
        assert_eq!(holes.positions(), set(&[1, 4, 6, 10, 13]));
        assert_eq!(holes.fee_rate(1), fee(1, 3));
        assert_eq!(holes.ancestors(1), set(&[1, 4, 6]));
        assert_eq!(holes.ancestors(10), set(&[1, 4, 6, 10]));
        assert_eq!(holes.ancestors(13), set(&[4, 13]));
        assert_eq!(holes.fee_rate(13), fee(2, 1));
    }

    #[test]
    fn chunking_merges_higher_feerate_suffixes() {
        let depgraph = graph(&[((1, 1), &[]), ((5, 1), &[0]), ((2, 1), &[]), ((1, 2), &[])]);
        let chunks = super::chunk_linearization_info(&depgraph, &[0, 1, 2, 3]);
        assert_eq!(
            chunks,
            [
                super::SetInfo {
                    transactions: set(&[0, 1]),
                    feerate: fee(6, 2)
                },
                super::SetInfo {
                    transactions: set(&[2]),
                    feerate: fee(2, 1)
                },
                super::SetInfo {
                    transactions: set(&[3]),
                    feerate: fee(1, 2)
                },
            ]
        );
        assert_eq!(
            super::chunk_linearization(&depgraph, &[0, 1, 2, 3]),
            [fee(6, 2), fee(2, 1), fee(1, 2)]
        );
        assert_eq!(
            super::chunk_linearization(&depgraph, &[2, 0, 1, 3]),
            [fee(8, 3), fee(1, 2)]
        );
        assert_eq!(
            super::chunk_linearization(&depgraph, &[0, 2, 1]),
            [fee(8, 3)]
        );
        assert_eq!(super::chunk_linearization(&depgraph, &[]), []);
    }

    #[test]
    fn compare_chunks_orders_feerate_diagrams() {
        let equal = std::cmp::Ordering::Equal;
        let greater = std::cmp::Ordering::Greater;
        let less = std::cmp::Ordering::Less;
        let cases: [(
            &[super::FeeFrac],
            &[super::FeeFrac],
            Option<std::cmp::Ordering>,
        ); 14] = [
            (&[], &[], Some(equal)),
            (&[fee(10, 1)], &[fee(10, 1)], Some(equal)),
            (&[fee(2, 2)], &[fee(1, 1), fee(1, 1)], Some(equal)),
            (&[fee(10, 1), fee(1, 1)], &[fee(11, 2)], Some(greater)),
            (&[fee(11, 2)], &[fee(10, 1), fee(1, 1)], Some(less)),
            (&[fee(10, 1)], &[fee(10, 1), fee(5, 1)], Some(less)),
            (&[fee(10, 1)], &[fee(10, 1), fee(-5, 1)], Some(greater)),
            (&[fee(10, 1)], &[fee(10, 1), fee(0, 1)], Some(equal)),
            (&[fee(10, 1), fee(5, 1)], &[fee(10, 1)], Some(greater)),
            (&[fee(10, 1), fee(-5, 1)], &[fee(10, 1)], Some(less)),
            (&[fee(3, 1), fee(0, 1)], &[fee(5, 1)], Some(less)),
            (&[fee(5, 1)], &[fee(3, 1), fee(0, 1)], Some(greater)),
            (&[fee(10, 1), fee(0, 3)], &[fee(6, 2), fee(6, 2)], None),
            (&[fee(6, 2), fee(6, 2)], &[fee(10, 1), fee(0, 3)], None),
        ];
        for (left, right, order) in cases {
            assert_eq!(
                super::compare_chunks(left, right),
                order,
                "{left:?} {right:?}"
            );
            assert_eq!(
                support::brute_compare(left, right),
                order,
                "{left:?} {right:?}"
            );
        }
        assert_eq!(
            super::compare_chunks(&[fee(3, 1), fee(3, 1)], &[fee(3, 1), fee(2, 1)]),
            Some(greater)
        );
        assert_eq!(
            super::compare_chunks(&[fee(4, 2), fee(1, 1)], &[fee(3, 1), fee(1, 2)]),
            None
        );
    }

    #[test]
    fn linearize_finds_core_optimal_linearizations() {
        let mut rng = super::Rng(0x5eed);
        for (hex, expected) in &crate::fixtures::cluster_linearize::OPTIMAL {
            let depgraph = decode(hex);
            let positions: Vec<usize> = depgraph.positions().into_iter().collect();
            let mut shuffled = positions.clone();
            for at in (1..shuffled.len()).rev() {
                shuffled.swap(at, rng.below(at + 1));
            }
            let mut topological = shuffled.clone();
            topological.sort_by_key(|&index| depgraph.ancestors(index).count());
            for old in [Vec::new(), expected.to_vec(), topological, shuffled] {
                let result =
                    super::linearize(&depgraph, u64::MAX, rng.next(), support::index_order, &old);
                assert!(result.optimal, "{hex}");
                assert!(
                    result.cost <= support::max_optimal_cost(depgraph.tx_count()),
                    "{hex}"
                );
                assert_eq!(result.linearization, *expected, "{hex}");
            }
        }
    }

    #[test]
    fn linearize_breaks_ties_by_the_fallback_order() {
        let depgraph = graph(&[((1, 1), &[]), ((1, 1), &[]), ((2, 2), &[]), ((2, 1), &[])]);
        let forward = super::linearize(&depgraph, u64::MAX, 1, support::index_order, &[]);
        assert_eq!(forward.linearization, [3, 0, 1, 2]);
        let backward =
            super::linearize(&depgraph, u64::MAX, 1, |a: usize, b: usize| b.cmp(&a), &[]);
        assert_eq!(backward.linearization, [3, 1, 0, 2]);
        let none = super::linearize(
            &depgraph,
            u64::MAX,
            1,
            |_: usize, _: usize| std::cmp::Ordering::Equal,
            &[],
        );
        assert_eq!(none.linearization, [3, 0, 1, 2]);
        let parent_first = graph(&[((2, 2), &[]), ((1, 1), &[0])]);
        let result = super::linearize(&parent_first, u64::MAX, 1, support::index_order, &[]);
        assert_eq!(result.linearization, [0, 1]);
        assert_eq!(
            super::chunk_linearization(&parent_first, &result.linearization),
            [fee(2, 2), fee(1, 1)]
        );
        let chunks = graph(&[((1, 1), &[]), ((3, 1), &[0]), ((2, 1), &[]), ((2, 1), &[])]);
        assert_eq!(
            super::linearize(&chunks, u64::MAX, 1, support::index_order, &[]).linearization,
            [2, 3, 0, 1]
        );
        assert_eq!(
            super::linearize(&chunks, u64::MAX, 1, |a: usize, b: usize| b.cmp(&a), &[])
                .linearization,
            [3, 2, 0, 1]
        );
        let late_parent = graph(&[((0, 1), &[]), ((2, 1), &[0, 2]), ((2, 2), &[])]);
        assert_eq!(
            super::linearize(&late_parent, u64::MAX, 1, support::index_order, &[]).linearization,
            [2, 0, 1]
        );
    }

    #[test]
    fn linearize_cost_follows_the_cost_model() {
        let independent = graph(&[((1, 1), &[]), ((2, 1), &[])]);
        let result = super::linearize(&independent, u64::MAX, 7, support::index_order, &[]);
        assert!(result.optimal);
        assert_eq!(result.linearization, [1, 0]);
        assert_eq!(
            result.cost,
            87 * 2 + (20 * 2 + 28 * 2) + 13 * 2 + 2 * (1 + 4 + 8 + 9) + 18 * 2 + 2 * (11 + 11)
        );
        let empty = super::linearize(
            &super::DepGraph::new(),
            u64::MAX,
            7,
            support::index_order,
            &[],
        );
        assert_eq!(
            empty,
            super::Linearized {
                linearization: Vec::new(),
                optimal: true,
                cost: 4
            }
        );
    }

    #[test]
    fn linearize_cost_is_reproducible_for_a_seed() {
        let cases = [
            (0, 7377),
            (3, 9459),
            (40, 8897),
            (100, 8226),
            (150, 12917),
            (226, 4018),
        ];
        for (at, cost) in cases {
            let (hex, expected) = crate::fixtures::cluster_linearize::OPTIMAL[at];
            let depgraph = decode(hex);
            let result = super::linearize(&depgraph, u64::MAX, 42, support::index_order, &[]);
            assert_eq!(result.linearization, expected);
            assert_eq!(result.cost, cost, "{at}");
            let again = super::linearize(&depgraph, u64::MAX, 42, support::index_order, &[]);
            assert_eq!(again, result);
        }
    }

    #[test]
    fn linearize_never_starts_a_step_past_its_budget() {
        for (hex, expected) in crate::fixtures::cluster_linearize::OPTIMAL
            .iter()
            .step_by(9)
        {
            let depgraph = decode(hex);
            let mut old: Vec<usize> = depgraph.positions().into_iter().collect();
            old.reverse();
            old.sort_by_key(|&index| depgraph.ancestors(index).count());
            let old_chunking = super::chunk_linearization(&depgraph, &old);
            let run = |budget| super::linearize(&depgraph, budget, 3, support::index_order, &old);
            let full = run(u64::MAX);
            assert!(full.optimal);
            assert_eq!(full.linearization, *expected);
            let fixed = run(0);
            assert!(!fixed.optimal);
            assert!(fixed.cost <= super::FIXED_COST_MAX);
            assert_eq!(run(fixed.cost), fixed);
            let mut budget = fixed.cost;
            while budget < full.cost {
                let result = run(budget);
                if !result.optimal {
                    assert_eq!(run(result.cost), result);
                }
                assert!(!result.optimal || result == full);
                assert!(result.cost >= budget);
                assert!(result.cost <= super::cost_max(budget));
                assert!(depgraph.is_topological(&result.linearization));
                let chunking = super::chunk_linearization(&depgraph, &result.linearization);
                assert!(
                    super::compare_chunks(&chunking, &old_chunking)
                        .is_some_and(std::cmp::Ordering::is_ge)
                );
                budget += (full.cost - fixed.cost) / 7 + 1;
            }
            assert_eq!(run(full.cost + 1), full);
        }
    }

    #[test]
    fn exhaustive_search_agrees_with_core_on_small_clusters() {
        let mut checked = 0;
        for (hex, expected) in &crate::fixtures::cluster_linearize::OPTIMAL {
            let depgraph = decode(hex);
            if depgraph.tx_count() > support::EXHAUSTIVE_TX_MAX {
                continue;
            }
            let exhaustive = support::exhaustive_linearize(&depgraph);
            assert!(depgraph.is_topological(&exhaustive));
            assert_eq!(
                super::chunk_linearization(&depgraph, &exhaustive),
                super::chunk_linearization(&depgraph, expected)
            );
            checked += 1;
        }
        assert!(checked >= 10, "{checked}");
    }

    fn varint(mut value: u64) -> Vec<u8> {
        let mut bytes = vec![u8::try_from(value & 0x7f).unwrap()];
        while value > 0x7f {
            value = (value >> 7) - 1;
            bytes.push(u8::try_from(value & 0x7f).unwrap() | 0x80);
        }
        bytes.reverse();
        bytes
    }

    #[test]
    fn varint_round_trips() {
        for value in [0, 1, 0x7f, 0x80, 0x3fff, 0x4080, 0x3f_ffff, u64::MAX] {
            let bytes = varint(value);
            let mut input = bytes.as_slice();
            assert_eq!(support::read_varint(&mut input), Some(value));
            assert!(input.is_empty());
        }
        assert_eq!(varint(128), [0x80, 0x00]);
        assert_eq!(support::read_varint(&mut [0x80].as_slice()), None);
        assert_eq!(support::read_varint(&mut [0xff; 10].as_slice()), None);
    }

    #[test]
    fn fuzz_checks_hold_on_core_clusters() {
        let mut runs = 0;
        for (at, (hex, _)) in crate::fixtures::cluster_linearize::OPTIMAL
            .iter()
            .enumerate()
            .step_by(5)
        {
            let graph: Vec<u8> = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect();
            for flags in 0..8u8 {
                for budget in [0, 600, 0x3f_ffff] {
                    let mut data = vec![flags];
                    data.extend(varint(budget));
                    data.extend(u64::try_from(at).unwrap().to_le_bytes());
                    data.extend(&graph);
                    for pick in 0..80 {
                        data.extend(varint(pick % 3));
                    }
                    support::cluster_linearize(&data);
                    runs += 1;
                }
            }
        }
        assert_eq!(runs, 46 * 8 * 3);
        support::cluster_linearize(&[]);
        support::cluster_linearize(&[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 0, 0]);
        let mut repeat_merge = vec![0x34, 0, 0, 0, 0, 0, 0, 0];
        repeat_merge.extend([0x7d; 44]);
        repeat_merge.extend([8, 8, 4, 8, 8, 8, 8, 8, 8, 8, 0x0c]);
        repeat_merge.extend([8; 10]);
        support::cluster_linearize(&repeat_merge);
    }

    #[test]
    fn fuzz_seeds_hold_the_invariants() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/cluster_linearize");
        let mut seeds = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            support::cluster_linearize(&std::fs::read(entry.unwrap().path()).unwrap());
            seeds += 1;
        }
        assert!(seeds >= 24, "{seeds}");
    }

    #[test]
    fn linearize_keeps_a_topological_input_or_better() {
        let depgraph = graph(&[((1, 1), &[]), ((9, 1), &[0]), ((4, 1), &[])]);
        let result = super::linearize(&depgraph, 0, 5, support::index_order, &[2, 0, 1]);
        assert!(!result.optimal);
        let old = super::chunk_linearization(&depgraph, &[2, 0, 1]);
        let new = super::chunk_linearization(&depgraph, &result.linearization);
        assert!(super::compare_chunks(&new, &old).is_some_and(std::cmp::Ordering::is_ge));
        let invalid = super::linearize(&depgraph, 0, 5, support::index_order, &[1, 0, 9, 100, 1]);
        assert!(depgraph.is_topological(&invalid.linearization));
        assert_eq!(
            super::linearize(
                &depgraph,
                u64::MAX,
                5,
                support::index_order,
                &[1, 0, 9, 100, 1]
            )
            .linearization,
            [0, 1, 2]
        );
    }

    #[test]
    fn cost_bounds_cover_the_largest_cluster() {
        assert_eq!(
            super::cost_max(0),
            super::FIXED_COST_MAX + super::STEP_COST_MAX
        );
        assert_eq!(super::cost_max(1_000_000), 1_000_000 + super::STEP_COST_MAX);
        assert_eq!(super::cost_max(u64::MAX), u64::MAX);
        let mut chain = super::DepGraph::new();
        for index in 0..super::CLUSTER_COUNT_MAX {
            let fee = i64::try_from(index % 7).unwrap();
            chain.add_transaction(super::FeeFrac::new(fee, 1)).unwrap();
            if index > 0 {
                chain
                    .add_dependencies(super::TxSet::singleton(index - 1), index)
                    .unwrap();
            }
        }
        let result = super::linearize(&chain, u64::MAX, 11, support::index_order, &[]);
        assert!(result.optimal);
        let in_order: Vec<usize> = (0..super::CLUSTER_COUNT_MAX).collect();
        assert_eq!(result.linearization, in_order);
        let mut post = result.linearization.clone();
        assert_eq!(super::post_linearize(&chain, &mut post), Ok(()));
        assert_eq!(post, in_order);
        let mut flat = super::DepGraph::new();
        for index in 0..super::CLUSTER_COUNT_MAX {
            let fee = i64::try_from(index).unwrap();
            flat.add_transaction(super::FeeFrac::new(fee, 1)).unwrap();
        }
        let mut ascending = in_order.clone();
        assert_eq!(super::post_linearize(&flat, &mut ascending), Ok(()));
        assert_eq!(
            ascending,
            in_order.iter().rev().copied().collect::<Vec<_>>()
        );
    }

    #[test]
    fn post_linearize_moves_independent_transactions_up() {
        let depgraph = graph(&[((1, 1), &[]), ((10, 1), &[0]), ((2, 1), &[])]);
        let mut linearization = [0, 2, 1];
        assert_eq!(super::post_linearize(&depgraph, &mut linearization), Ok(()));
        assert_eq!(linearization, [0, 1, 2]);
        let mut reversed = [2, 0, 1];
        assert_eq!(super::post_linearize(&depgraph, &mut reversed), Ok(()));
        assert_eq!(reversed, [0, 1, 2]);
        let leaves = graph(&[((1, 1), &[]), ((2, 1), &[0]), ((8, 1), &[0]), ((5, 1), &[])]);
        let mut fan = [0, 1, 2, 3];
        assert_eq!(super::post_linearize(&leaves, &mut fan), Ok(()));
        assert_eq!(fan, [3, 0, 2, 1]);
        let mut empty: [usize; 0] = [];
        assert_eq!(
            super::post_linearize(&super::DepGraph::new(), &mut empty),
            Ok(())
        );
    }

    #[test]
    fn post_linearize_rejects_a_non_topological_input() {
        let depgraph = graph(&[((1, 1), &[]), ((10, 1), &[0])]);
        for invalid in [
            &mut [1, 0][..],
            &mut [0][..],
            &mut [0, 1, 1][..],
            &mut [0, 7][..],
        ] {
            let before = invalid.to_vec();
            assert_eq!(
                super::post_linearize(&depgraph, invalid),
                Err(super::Error::NotLinearization)
            );
            assert_eq!(invalid, before.as_slice());
        }
    }

    #[test]
    fn rng_draws_below_its_bound() {
        let mut rng = super::Rng(0);
        assert_eq!(rng.next(), 0xe220_a839_7b1d_cdaf);
        assert_eq!(rng.below(0), 0);
        assert!((0..100).all(|_| rng.below(3) < 3));
        let bits: Vec<bool> = (0..64).map(|_| rng.bit()).collect();
        assert!(bits.contains(&true) && bits.contains(&false));
    }

    #[test]
    fn tx_data_layout_and_active_slot_sizing() {
        assert_eq!(std::mem::size_of::<super::ChunkIdx>(), 1);
        assert!(std::mem::size_of::<super::TxData>() <= 96);
        assert_eq!(super::ChunkIdx::new(0).index(), 0);
        assert_eq!(
            super::ChunkIdx::new(super::CLUSTER_COUNT_MAX - 1).index(),
            super::CLUSTER_COUNT_MAX - 1
        );
        assert_eq!(super::TxSet::EMPTY.slot_count(), 0);
        assert_eq!(super::TxSet::singleton(0).slot_count(), 1);
        assert_eq!(super::TxSet::fill(2).slot_count(), 2);
        assert_eq!(set(&[3, 7]).slot_count(), 8);
        assert_eq!(super::TxSet::singleton(63).slot_count(), 64);
        assert_eq!(
            super::TxSet::fill(super::CLUSTER_COUNT_MAX).slot_count(),
            64
        );

        let empty = super::DepGraph::new();
        assert_eq!(super::SpanningForestState::new(&empty, 0).tx_data.len(), 0);
        let empty_res = super::linearize(&empty, u64::MAX, 0, support::index_order, &[0, 63, 100]);
        assert!(empty_res.optimal);
        assert!(empty_res.linearization.is_empty());

        let dense_two = graph(&[((1, 1), &[]), ((10, 1), &[0])]);
        assert_eq!(
            super::SpanningForestState::new(&dense_two, 1).tx_data.len(),
            2
        );
        let dense_res = super::linearize(
            &dense_two,
            u64::MAX,
            1,
            support::index_order,
            &[63, 100, 1, 0],
        );
        assert!(dense_res.optimal);
        assert_eq!(dense_res.linearization, [0, 1]);

        let mut mid_sparse = super::DepGraph::new();
        for index in 0..8 {
            let fee = match index {
                3 => 1,
                7 => 10,
                _ => 1,
            };
            mid_sparse
                .add_transaction(super::FeeFrac::new(fee, 1))
                .unwrap();
        }
        mid_sparse
            .add_dependencies(super::TxSet::singleton(3), 7)
            .unwrap();
        let mid_keep = set(&[3, 7]);
        mid_sparse.remove_transactions(super::TxSet::fill(8) - mid_keep);
        assert_eq!(mid_sparse.positions(), mid_keep);
        assert_eq!(
            super::SpanningForestState::new(&mid_sparse, 3)
                .tx_data
                .len(),
            8
        );
        let mid_res = super::linearize(&mid_sparse, u64::MAX, 3, support::index_order, &[63, 7, 3]);
        assert!(mid_res.optimal);
        assert_eq!(mid_res.linearization, [3, 7]);

        let mut sparse = super::DepGraph::new();
        for index in 0..super::CLUSTER_COUNT_MAX {
            let fee = match index {
                0 => 1,
                58 => 2,
                61 => 10,
                63 => 20,
                _ => 1,
            };
            sparse.add_transaction(super::FeeFrac::new(fee, 1)).unwrap();
        }
        sparse
            .add_dependencies(super::TxSet::singleton(58), 63)
            .unwrap();
        sparse
            .add_dependencies(super::TxSet::singleton(0), 61)
            .unwrap();
        let keep = set(&[0, 58, 61, 63]);
        sparse.remove_transactions(super::TxSet::fill(super::CLUSTER_COUNT_MAX) - keep);
        assert_eq!(sparse.positions(), keep);
        assert_eq!(
            super::SpanningForestState::new(&sparse, 7).tx_data.len(),
            64
        );
        let sparse_res = super::linearize(&sparse, u64::MAX, 7, support::index_order, &[]);
        assert!(sparse_res.optimal);
        assert!(sparse.is_topological(&sparse_res.linearization));
        assert_eq!(sparse_res.linearization, [58, 63, 0, 61]);
        let exhaustive = support::exhaustive_linearize(&sparse);
        assert_eq!(
            super::chunk_linearization(&sparse, &sparse_res.linearization),
            super::chunk_linearization(&sparse, &exhaustive)
        );

        let mut single_high = super::DepGraph::new();
        for _ in 0..super::CLUSTER_COUNT_MAX {
            single_high
                .add_transaction(super::FeeFrac::new(5, 1))
                .unwrap();
        }
        single_high.remove_transactions(super::TxSet::fill(super::CLUSTER_COUNT_MAX - 1));
        assert_eq!(single_high.positions(), super::TxSet::singleton(63));
        assert_eq!(
            super::SpanningForestState::new(&single_high, 9)
                .tx_data
                .len(),
            64
        );
        let single_res = super::linearize(&single_high, u64::MAX, 9, support::index_order, &[]);
        assert!(single_res.optimal);
        assert_eq!(single_res.linearization, [63]);
    }

    #[test]
    #[should_panic]
    fn chunk_idx_rejects_out_of_range_index() {
        let _ = super::ChunkIdx::new(super::CLUSTER_COUNT_MAX);
    }
}
