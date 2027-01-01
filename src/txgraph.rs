pub(crate) const CLUSTER_WEIGHT_MAX: i64 = 101_000 * 4;

pub(crate) const ACCEPTABLE_COST: u64 = 75_000;

pub(crate) const LIMITS: Limits = Limits {
    tx_count: crate::cluster_linearize::CLUSTER_COUNT_MAX,
    weight: CLUSTER_WEIGHT_MAX,
    acceptable_cost: ACCEPTABLE_COST,
};

const ALLOCATION_BYTES: usize = 16;

const TREE_SPREAD: usize = 2;

const TX_BYTES: usize = crate::cluster_linearize::ENTRY_BYTES
    + std::mem::size_of::<Member>()
    + std::mem::size_of::<Chunk>()
    + TREE_SPREAD * (std::mem::size_of::<(TxId, Location)>() + std::mem::size_of::<Chunk>());

const CLUSTER_BYTES: usize = 3 * ALLOCATION_BYTES
    + TREE_SPREAD
        * (std::mem::size_of::<(ClusterId, Cluster)>()
            + std::mem::size_of::<(Quality, ClusterId)>());

const _: () = assert!(CLUSTER_WEIGHT_MAX == 404_000);
const _: () = assert!(LIMITS.tx_count == 64);

const IDENTITY_ORDER: [usize; crate::cluster_linearize::CLUSTER_COUNT_MAX] = {
    let mut order = [0; crate::cluster_linearize::CLUSTER_COUNT_MAX];
    let mut index = 0;
    while index < order.len() {
        order[index] = index;
        index += 1;
    }
    order
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Limits {
    pub(crate) tx_count: usize,
    pub(crate) weight: i64,
    pub(crate) acceptable_cost: u64,
}

impl Limits {
    fn allow(&self, total: Total) -> bool {
        total.tx_count <= self.tx_count && total.weight <= self.weight
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct TxId(u64);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
struct ClusterId(u64);

impl ClusterId {
    fn next(self) -> ClusterId {
        ClusterId(self.0 + 1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Level {
    Main,
    Top,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Oversized,
    UnknownTransaction,
    NoStaging,
    StagingExists,
    Cluster(crate::cluster_linearize::Error),
}

impl From<crate::cluster_linearize::Error> for Error {
    fn from(error: crate::cluster_linearize::Error) -> Error {
        Error::Cluster(error)
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Oversized => f.write_str("transaction graph cluster oversized"),
            Error::UnknownTransaction => f.write_str("unknown transaction in graph"),
            Error::NoStaging => f.write_str("no active graph staging level"),
            Error::StagingExists => f.write_str("graph staging level already active"),
            Error::Cluster(error) => write!(f, "cluster error: {error}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ChunkTxs {
    pub(crate) txs: Vec<TxId>,
    pub(crate) feerate: crate::cluster_linearize::FeeFrac,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Diagrams {
    pub(crate) main: Vec<crate::cluster_linearize::FeeFrac>,
    pub(crate) staging: Vec<crate::cluster_linearize::FeeFrac>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Total {
    tx_count: usize,
    weight: i64,
}

impl std::ops::Add for Total {
    type Output = Total;

    fn add(self, other: Total) -> Total {
        Total {
            tx_count: self.tx_count + other.tx_count,
            weight: self.weight + other.weight,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Quality {
    Stale,
    Acceptable,
    Optimal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Member {
    id: TxId,
    order: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Location {
    cluster: ClusterId,
    position: usize,
}

#[derive(Clone, Copy, Debug)]
struct Chunk {
    feerate: crate::cluster_linearize::FeeFrac,
    equal_feerate_size: i32,
    order_max: [u8; 32],
    cluster: ClusterId,
    start: usize,
    tx_count: usize,
}

impl Ord for Chunk {
    fn cmp(&self, other: &Chunk) -> std::cmp::Ordering {
        other
            .feerate
            .feerate_cmp(self.feerate)
            .then_with(|| self.equal_feerate_size.cmp(&other.equal_feerate_size))
            .then_with(|| self.order_max.cmp(&other.order_max))
            .then_with(|| self.cluster.cmp(&other.cluster))
            .then_with(|| self.start.cmp(&other.start))
    }
}

impl PartialOrd for Chunk {
    fn partial_cmp(&self, other: &Chunk) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Chunk {
    fn eq(&self, other: &Chunk) -> bool {
        self.cmp(other).is_eq()
    }
}

impl Eq for Chunk {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LinearizedQuality {
    Acceptable,
    Optimal,
}

impl LinearizedQuality {
    fn quality(self) -> Quality {
        match self {
            LinearizedQuality::Acceptable => Quality::Acceptable,
            LinearizedQuality::Optimal => Quality::Optimal,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum ClusterState {
    Stale,
    Linearized {
        quality: LinearizedQuality,
        chunks: Box<[Chunk]>,
    },
}

impl ClusterState {
    fn quality(&self) -> Quality {
        match self {
            ClusterState::Stale => Quality::Stale,
            ClusterState::Linearized { quality, .. } => quality.quality(),
        }
    }
}

fn compute_chunks(
    depgraph: &crate::cluster_linearize::DepGraph,
    members: &[Member],
    cluster: ClusterId,
) -> Box<[Chunk]> {
    assert!(!members.is_empty());
    assert!(members.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
    assert_eq!(depgraph.tx_count(), members.len());
    let infos = crate::cluster_linearize::chunk_linearization_info(
        depgraph,
        &IDENTITY_ORDER[..members.len()],
    );
    assert!(!infos.is_empty());
    assert!(infos.len() <= members.len());
    let mut chunks: Vec<Chunk> = Vec::with_capacity(infos.len());
    let mut start = 0;
    for info in infos {
        let tx_count = info.transactions.count();
        assert!(tx_count > 0);
        assert!(info.feerate.size > 0);
        assert!(start + tx_count <= members.len());
        let equal_before = chunks
            .last()
            .filter(|last| last.feerate.feerate_cmp(info.feerate).is_eq())
            .map_or(0, |last| last.equal_feerate_size);
        let equal_feerate_size = equal_before
            .checked_add(info.feerate.size)
            .expect("chunk sizes fit in i32");
        let order_max = members[start..start + tx_count]
            .iter()
            .map(|member| member.order)
            .max()
            .expect("chunk has at least one member");
        chunks.push(Chunk {
            feerate: info.feerate,
            equal_feerate_size,
            order_max,
            cluster,
            start,
            tx_count,
        });
        start += tx_count;
    }
    assert_eq!(start, members.len());
    assert!(!chunks.is_empty());
    assert_eq!(chunks.len(), chunks.capacity());
    chunks.into_boxed_slice()
}

struct DetachedCluster {
    depgraph: crate::cluster_linearize::DepGraph,
    members: Vec<Member>,
}

impl DetachedCluster {
    fn into_cluster(self, id: ClusterId) -> Cluster {
        assert!(!self.members.is_empty());
        assert!(self.members.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        assert_eq!(self.depgraph.tx_count(), self.members.len());
        let state = match self.members.as_slice() {
            [_] => ClusterState::Linearized {
                quality: LinearizedQuality::Optimal,
                chunks: compute_chunks(&self.depgraph, &self.members, id),
            },
            _ => ClusterState::Stale,
        };
        Cluster {
            depgraph: self.depgraph,
            members: self.members,
            state,
        }
    }
}

struct LinearizedCluster<'a> {
    cluster: &'a Cluster,
    chunks: &'a [Chunk],
}

impl<'a> LinearizedCluster<'a> {
    fn cached_chunks(&self) -> &'a [Chunk] {
        assert!(!self.chunks.is_empty());
        assert!(self.chunks.len() <= self.cluster.members.len());
        self.chunks
    }

    fn chunk_at(&self, position: usize) -> Option<Chunk> {
        if position >= self.cluster.members.len() {
            return None;
        }
        assert!(!self.chunks.is_empty());
        let index = self
            .chunks
            .partition_point(|chunk| chunk.start <= position)
            .checked_sub(1)?;
        let chunk = *self.chunks.get(index)?;
        assert!(chunk.start <= position);
        assert!(position < chunk.start + chunk.tx_count);
        Some(chunk)
    }

    fn position(&self, id: TxId) -> Option<usize> {
        self.cluster.position(id)
    }

    fn chunk_txs(&self, chunk: &Chunk) -> ChunkTxs {
        self.cluster.chunk_txs(chunk)
    }

    fn members(&self) -> &'a [Member] {
        &self.cluster.members
    }

    #[cfg(any(test, fuzzing))]
    fn fee_rate(&self, position: usize) -> crate::cluster_linearize::FeeFrac {
        self.cluster.depgraph.fee_rate(position)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Cluster {
    depgraph: crate::cluster_linearize::DepGraph,
    members: Vec<Member>,
    state: ClusterState,
}

impl Cluster {
    fn single(
        id: ClusterId,
        member: Member,
        feerate: crate::cluster_linearize::FeeFrac,
    ) -> Result<Cluster, crate::cluster_linearize::Error> {
        let mut depgraph = crate::cluster_linearize::DepGraph::new();
        depgraph.add_transaction(feerate)?;
        let members = vec![member];
        let chunks = compute_chunks(&depgraph, &members, id);
        assert_eq!(chunks.len(), 1);
        Ok(Cluster {
            depgraph,
            members,
            state: ClusterState::Linearized {
                quality: LinearizedQuality::Optimal,
                chunks,
            },
        })
    }

    fn quality(&self) -> Quality {
        self.state.quality()
    }

    fn linearized_view(&self) -> Option<LinearizedCluster<'_>> {
        match &self.state {
            ClusterState::Stale => None,
            ClusterState::Linearized { chunks, .. } => {
                assert!(!chunks.is_empty());
                assert!(chunks.len() <= self.members.len());
                Some(LinearizedCluster {
                    cluster: self,
                    chunks,
                })
            }
        }
    }

    fn total(&self) -> Total {
        Total {
            tx_count: self.members.len(),
            weight: i64::from(self.depgraph.set_fee_rate(self.depgraph.positions()).size),
        }
    }

    fn select(&self, id: ClusterId, order: &[usize], quality: Quality) -> Cluster {
        assert!(!order.is_empty());
        assert!(order.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let depgraph = self.depgraph.select(order);
        let members: Vec<Member> = order
            .iter()
            .filter_map(|&position| self.members.get(position).copied())
            .collect();
        assert_eq!(members.len(), order.len());
        assert_eq!(depgraph.tx_count(), members.len());
        let state = match quality {
            Quality::Stale => ClusterState::Stale,
            Quality::Acceptable => ClusterState::Linearized {
                quality: LinearizedQuality::Acceptable,
                chunks: compute_chunks(&depgraph, &members, id),
            },
            Quality::Optimal => ClusterState::Linearized {
                quality: LinearizedQuality::Optimal,
                chunks: compute_chunks(&depgraph, &members, id),
            },
        };
        Cluster {
            depgraph,
            members,
            state,
        }
    }

    fn without(&self, position: usize) -> Vec<DetachedCluster> {
        let mut todo = self.depgraph.positions();
        todo.remove(position);
        let mut parts = Vec::new();
        while !todo.is_empty() {
            let component = self.depgraph.connected_component(todo);
            todo -= component;
            let order: Vec<usize> = component.into_iter().collect();
            let depgraph = self.depgraph.select(&order);
            let members: Vec<Member> = order
                .iter()
                .filter_map(|&position| self.members.get(position).copied())
                .collect();
            assert_eq!(members.len(), order.len());
            assert_eq!(depgraph.tx_count(), members.len());
            parts.push(DetachedCluster { depgraph, members });
        }
        parts
    }

    fn position(&self, id: TxId) -> Option<usize> {
        self.members.iter().position(|member| member.id == id)
    }

    fn merged<'a>(
        parts: impl IntoIterator<Item = &'a Cluster>,
        deps: &[(TxId, TxId)],
    ) -> Result<Cluster, Error> {
        let mut merged = Cluster {
            depgraph: crate::cluster_linearize::DepGraph::new(),
            members: Vec::new(),
            state: ClusterState::Stale,
        };
        for part in parts {
            merged.depgraph.append(&part.depgraph)?;
            merged.members.extend(&part.members);
        }
        for &(parent, child) in deps {
            let (Some(parent), Some(child)) = (merged.position(parent), merged.position(child))
            else {
                return Err(Error::UnknownTransaction);
            };
            merged
                .depgraph
                .add_dependencies(crate::cluster_linearize::TxSet::singleton(parent), child)?;
        }
        assert!(!merged.members.is_empty());
        assert_eq!(merged.depgraph.tx_count(), merged.members.len());
        Ok(merged)
    }

    fn linearized(
        &self,
        id: ClusterId,
        cost_max: u64,
        limits: &Limits,
        seed: u64,
    ) -> Result<(Cluster, u64), Error> {
        assert!(!self.members.is_empty());
        assert!(self.members.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        let old = &IDENTITY_ORDER[..self.members.len()];
        let order = |a: usize, b: usize| {
            let order_of = |index: usize| self.members.get(index).map(|member| member.order);
            order_of(a).cmp(&order_of(b))
        };
        let mut result =
            crate::cluster_linearize::linearize(&self.depgraph, cost_max, seed, order, old);
        crate::cluster_linearize::post_linearize(&self.depgraph, &mut result.linearization)?;
        let quality = if result.optimal {
            Quality::Optimal
        } else if cost_max >= limits.acceptable_cost {
            Quality::Acceptable
        } else {
            self.quality()
        };
        Ok((self.select(id, &result.linearization, quality), result.cost))
    }

    fn chunk_txs(&self, chunk: &Chunk) -> ChunkTxs {
        ChunkTxs {
            txs: self
                .members
                .iter()
                .skip(chunk.start)
                .take(chunk.tx_count)
                .map(|member| member.id)
                .collect(),
            feerate: chunk.feerate,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Graph {
    clusters: std::collections::BTreeMap<ClusterId, Cluster>,
    txs: std::collections::BTreeMap<TxId, Location>,
    chunks: std::collections::BTreeSet<Chunk>,
    improvable: std::collections::BTreeSet<(Quality, ClusterId)>,
    heavy: std::collections::BTreeSet<TxId>,
    deps: std::collections::BTreeSet<(TxId, TxId)>,
    settled: bool,
    next_cluster: ClusterId,
}

impl Graph {
    fn take(&mut self, id: ClusterId) -> Option<Cluster> {
        let cluster = self.clusters.remove(&id)?;
        let quality = cluster.quality();
        assert_eq!(
            self.improvable.remove(&(quality, id)),
            quality != Quality::Optimal
        );
        if let ClusterState::Linearized { chunks, .. } = &cluster.state {
            assert!(!chunks.is_empty());
            for chunk in chunks {
                assert_eq!(chunk.cluster, id);
                assert!(self.chunks.remove(chunk));
            }
        }
        Some(cluster)
    }

    fn put(&mut self, id: ClusterId, cluster: Cluster) {
        assert!(!cluster.members.is_empty());
        assert!(cluster.members.len() <= crate::cluster_linearize::CLUSTER_COUNT_MAX);
        assert_eq!(cluster.depgraph.tx_count(), cluster.members.len());
        self.take(id);
        for (position, member) in cluster.members.iter().enumerate() {
            self.txs.insert(
                member.id,
                Location {
                    cluster: id,
                    position,
                },
            );
        }
        if let ClusterState::Linearized { chunks, .. } = &cluster.state {
            assert!(!chunks.is_empty());
            assert!(chunks.len() <= cluster.members.len());
            for &chunk in chunks {
                assert_eq!(chunk.cluster, id);
                assert!(self.chunks.insert(chunk));
            }
        }
        let quality = cluster.quality();
        if quality != Quality::Optimal {
            assert!(self.improvable.insert((quality, id)));
        }
        assert!(self.clusters.insert(id, cluster).is_none());
    }

    fn put_new(&mut self, build: impl FnOnce(ClusterId) -> Cluster) {
        let id = self.next_cluster;
        let cluster = build(id);
        self.next_cluster = id.next();
        self.put(id, cluster);
    }

    fn set_fee(&mut self, id: TxId, fee: i64) -> Result<(), Error> {
        let Some(&location) = self.txs.get(&id) else {
            return Ok(());
        };
        let Some(old) = self.clusters.get(&location.cluster) else {
            return Ok(());
        };
        assert!(location.position < old.members.len());
        assert!(old.depgraph.positions().contains(location.position));
        if old.depgraph.fee_rate(location.position).fee == fee {
            return Ok(());
        }
        let mut depgraph = old.depgraph.clone();
        depgraph.set_fee(location.position, fee)?;
        let members = old.members.clone();
        let state = if members.len() == 1 {
            ClusterState::Linearized {
                quality: LinearizedQuality::Optimal,
                chunks: compute_chunks(&depgraph, &members, location.cluster),
            }
        } else {
            ClusterState::Stale
        };
        self.put(
            location.cluster,
            Cluster {
                depgraph,
                members,
                state,
            },
        );
        Ok(())
    }

    fn oversized(&self) -> bool {
        !self.deps.is_empty() || !self.heavy.is_empty()
    }

    fn improvable_after(&self, quality: Quality, after: ClusterId) -> Option<ClusterId> {
        let first_from = |id: ClusterId| {
            self.improvable
                .range((quality, id)..)
                .next()
                .filter(|(found, _)| *found == quality)
                .map(|&(_, id)| id)
        };
        first_from(after.next()).or_else(|| first_from(ClusterId::default()))
    }
}

#[derive(Clone, Debug)]
struct Staging {
    graph: Graph,
    hidden: std::collections::BTreeSet<ClusterId>,
}

struct View<'a> {
    graph: &'a Graph,
    below: Option<(&'a Graph, &'a std::collections::BTreeSet<ClusterId>)>,
}

impl<'a> View<'a> {
    fn find(&self, id: TxId) -> Option<Location> {
        self.graph.txs.get(&id).copied().or_else(|| {
            let (main, hidden) = self.below?;
            let location = main.txs.get(&id).copied()?;
            (!hidden.contains(&location.cluster)).then_some(location)
        })
    }

    fn cluster(&self, id: ClusterId) -> Option<&'a Cluster> {
        self.graph
            .clusters
            .get(&id)
            .or_else(|| self.below?.0.clusters.get(&id))
    }

    fn tx_count(&self) -> usize {
        let inherited = self.below.map_or(0, |(main, hidden)| {
            let replaced: usize = hidden
                .iter()
                .filter_map(|id| main.clusters.get(id))
                .map(|cluster| cluster.members.len())
                .sum();
            main.txs.len() - replaced
        });
        inherited + self.graph.txs.len()
    }
}

struct Below<'a> {
    main: &'a Graph,
    hidden: &'a mut std::collections::BTreeSet<ClusterId>,
}

struct Scope<'a> {
    below: Option<Below<'a>>,
    graph: &'a mut Graph,
    limits: Limits,
    rng: &'a mut crate::cluster_linearize::Rng,
}

impl Scope<'_> {
    fn view(&self) -> View<'_> {
        View {
            graph: self.graph,
            below: self
                .below
                .as_ref()
                .map(|below| (below.main, &*below.hidden)),
        }
    }

    fn find(&self, id: TxId) -> Option<Location> {
        self.view().find(id)
    }

    fn cluster(&self, id: ClusterId) -> Option<&Cluster> {
        self.view().cluster(id)
    }

    fn hide(&mut self, id: ClusterId) {
        if let Some(below) = &mut self.below
            && below.main.clusters.contains_key(&id)
        {
            below.hidden.insert(id);
        }
    }

    fn discard(&mut self, id: ClusterId) {
        self.graph.take(id);
        self.hide(id);
    }

    fn improve(&mut self, id: ClusterId, cost_max: u64) -> Result<(u64, Quality), Error> {
        let seed = self.rng.next();
        let cluster = self.cluster(id).ok_or(Error::UnknownTransaction)?;
        let (better, cost) = cluster.linearized(id, cost_max, &self.limits, seed)?;
        let quality = better.quality();
        self.hide(id);
        self.graph.put(id, better);
        Ok((cost, quality))
    }

    fn acceptable(&mut self, id: ClusterId) -> Result<LinearizedCluster<'_>, Error> {
        if self
            .cluster(id)
            .is_some_and(|cluster| cluster.quality() == Quality::Stale)
        {
            self.improve(id, self.limits.acceptable_cost)?;
        }
        let cluster = self.cluster(id).ok_or(Error::UnknownTransaction)?;
        Ok(cluster
            .linearized_view()
            .expect("acceptable cluster must be linearized"))
    }

    fn all_acceptable(&mut self) -> Result<(), Error> {
        while let Some(&(Quality::Stale, id)) = self.graph.improvable.first() {
            self.acceptable(id)?;
        }
        Ok(())
    }

    fn add(
        &mut self,
        member: Member,
        feerate: crate::cluster_linearize::FeeFrac,
    ) -> Result<(), Error> {
        let id = self.graph.next_cluster;
        let cluster = Cluster::single(id, member, feerate)?;
        self.graph.next_cluster = id.next();
        self.graph.put(id, cluster);
        if i64::from(feerate.size) > self.limits.weight {
            self.graph.heavy.insert(member.id);
        }
        Ok(())
    }

    fn remove(&mut self, id: TxId) {
        let Some(location) = self.find(id) else {
            return;
        };
        let parts = self
            .cluster(location.cluster)
            .map(|cluster| cluster.without(location.position))
            .unwrap_or_default();
        self.discard(location.cluster);
        self.graph.txs.remove(&id);
        self.graph.heavy.remove(&id);
        self.graph.settled = false;
        for part in parts {
            self.graph.put_new(|id| part.into_cluster(id));
        }
    }

    fn settle(&mut self) {
        if std::mem::replace(&mut self.graph.settled, true) {
            return;
        }
        let mut groups = Groups::default();
        let mut slots = std::collections::BTreeMap::new();
        let mut wanted = Vec::new();
        for (parent, child) in std::mem::take(&mut self.graph.deps) {
            let (Some(above), Some(under)) = (self.find(parent), self.find(child)) else {
                continue;
            };
            if parent == child {
                continue;
            }
            let [above, under] = [above.cluster, under.cluster].map(|id| {
                *slots
                    .entry(id)
                    .or_insert_with(|| groups.add(self.cluster(id).map(Cluster::total)))
            });
            groups.join(above, under);
            wanted.push((under, (parent, child)));
        }
        let mut merges: std::collections::BTreeMap<usize, Merge> =
            std::collections::BTreeMap::new();
        for (id, slot) in slots {
            let merge = merges.entry(groups.root(slot)).or_default();
            merge.clusters.push(id);
        }
        for (slot, dep) in wanted {
            let merge = merges.entry(groups.root(slot)).or_default();
            merge.deps.push(dep);
        }
        for (root, merge) in merges {
            let merged = self
                .limits
                .allow(groups.total(root))
                .then(|| {
                    let parts = merge.clusters.iter().filter_map(|&id| self.cluster(id));
                    Cluster::merged(parts, &merge.deps)
                })
                .and_then(Result::ok);
            match merged {
                Some(merged) => {
                    for id in merge.clusters {
                        self.discard(id);
                    }
                    self.graph.put_new(|_| merged);
                }
                None => self.graph.deps.extend(merge.deps),
            }
        }
    }

    fn settled(&mut self) -> Result<(), Error> {
        self.settle();
        if self.graph.oversized() {
            return Err(Error::Oversized);
        }
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    fn trim(&mut self) -> Result<Vec<TxId>, Error> {
        self.settle();
        let touched: std::collections::BTreeSet<ClusterId> = self
            .graph
            .deps
            .iter()
            .flat_map(|&(parent, child)| [parent, child])
            .chain(self.graph.heavy.iter().copied())
            .filter_map(|id| self.find(id))
            .map(|location| location.cluster)
            .collect();
        let mut txs: Vec<TrimTx> = Vec::new();
        let mut slots = std::collections::BTreeMap::new();
        for id in touched {
            let cluster = self.acceptable(id)?;
            let first = txs.len();
            for &chunk in cluster.cached_chunks() {
                for tx in cluster.chunk_txs(&chunk).txs {
                    slots.insert(tx, txs.len());
                    txs.push(TrimTx {
                        id: tx,
                        chunk,
                        parents: Vec::new(),
                        children: Vec::new(),
                        waits_for: 0,
                        group: None,
                        weight: i64::from(cluster.fee_rate(txs.len() - first).size),
                    });
                }
            }
            for child in first + 1..txs.len() {
                link(&mut txs, child - 1, child);
            }
        }
        for (parent, child) in &self.graph.deps {
            if let (Some(&parent), Some(&child)) = (slots.get(parent), slots.get(child)) {
                link(&mut txs, parent, child);
            }
        }
        let removed = trim_txs(&mut txs, &self.limits);
        for &id in &removed {
            self.remove(id);
        }
        self.settle();
        Ok(removed)
    }
}

#[derive(Default)]
struct Merge {
    clusters: Vec<ClusterId>,
    deps: Vec<(TxId, TxId)>,
}

#[derive(Default)]
struct Groups {
    above: Vec<usize>,
    totals: Vec<Total>,
}

impl Groups {
    fn add(&mut self, total: Option<Total>) -> usize {
        let slot = self.above.len();
        self.above.push(slot);
        self.totals.push(total.unwrap_or_default());
        slot
    }

    fn root(&mut self, slot: usize) -> usize {
        let mut root = slot;
        while self.above[root] != root {
            root = self.above[root];
        }
        let mut at = slot;
        while at != root {
            at = std::mem::replace(&mut self.above[at], root);
        }
        root
    }

    fn total(&self, root: usize) -> Total {
        self.totals.get(root).copied().unwrap_or_default()
    }

    fn join(&mut self, a: usize, b: usize) {
        let (a, b) = (self.root(a), self.root(b));
        if a != b {
            self.totals[a] = self.totals[a] + self.totals[b];
            self.above[b] = a;
        }
    }
}

#[cfg(any(test, fuzzing))]
struct TrimTx {
    id: TxId,
    chunk: Chunk,
    weight: i64,
    parents: Vec<usize>,
    children: Vec<usize>,
    waits_for: usize,
    group: Option<usize>,
}

#[cfg(any(test, fuzzing))]
fn link(txs: &mut [TrimTx], parent: usize, child: usize) {
    txs[parent].children.push(child);
    txs[child].parents.push(parent);
    txs[child].waits_for += 1;
}

#[cfg(any(test, fuzzing))]
fn trim_txs(txs: &mut [TrimTx], limits: &Limits) -> Vec<TxId> {
    let mut groups = Groups::default();
    let mut ready: std::collections::BTreeSet<(Chunk, usize)> = txs
        .iter()
        .enumerate()
        .filter(|(_, tx)| tx.waits_for == 0)
        .map(|(slot, tx)| (tx.chunk, slot))
        .collect();
    while let Some((_, slot)) = ready.pop_first() {
        let depends_on: std::collections::BTreeSet<usize> = txs[slot]
            .parents
            .iter()
            .filter_map(|&parent| txs[parent].group)
            .map(|group| groups.root(group))
            .collect();
        let own = Total {
            tx_count: 1,
            weight: txs[slot].weight,
        };
        let total = depends_on
            .iter()
            .fold(own, |total, &group| total + groups.total(group));
        if !limits.allow(total) {
            continue;
        }
        let kept = groups.add(Some(own));
        for group in depends_on {
            groups.join(kept, group);
        }
        txs[slot].group = Some(kept);
        for child in std::mem::take(&mut txs[slot].children) {
            txs[child].waits_for -= 1;
            if txs[child].waits_for == 0 {
                ready.insert((txs[child].chunk, child));
            }
        }
    }
    txs.iter()
        .filter(|tx| tx.group.is_none())
        .map(|tx| tx.id)
        .collect()
}

#[derive(Clone, Debug)]
pub(crate) struct TxGraph {
    limits: Limits,
    rng: crate::cluster_linearize::Rng,
    next_tx: u64,
    last_improved: ClusterId,
    main: Graph,
    staging: Option<Staging>,
}

impl TxGraph {
    pub(crate) fn new(limits: Limits, seed: u64) -> TxGraph {
        assert!((1..=crate::cluster_linearize::CLUSTER_COUNT_MAX).contains(&limits.tx_count));
        TxGraph {
            limits,
            rng: crate::cluster_linearize::Rng::new(seed),
            next_tx: 0,
            last_improved: ClusterId::default(),
            main: Graph::default(),
            staging: None,
        }
    }

    fn scope(&mut self, level: Level) -> Scope<'_> {
        let (below, graph) = match (level, &mut self.staging) {
            (Level::Top, Some(staging)) => (
                Some(Below {
                    main: &self.main,
                    hidden: &mut staging.hidden,
                }),
                &mut staging.graph,
            ),
            _ => (None, &mut self.main),
        };
        Scope {
            below,
            graph,
            limits: self.limits,
            rng: &mut self.rng,
        }
    }

    fn view(&self, level: Level) -> View<'_> {
        match (level, &self.staging) {
            (Level::Top, Some(staging)) => View {
                graph: &staging.graph,
                below: Some((&self.main, &staging.hidden)),
            },
            _ => View {
                graph: &self.main,
                below: None,
            },
        }
    }

    pub(crate) fn add_transaction(
        &mut self,
        order: [u8; 32],
        feerate: crate::cluster_linearize::FeeFrac,
    ) -> Result<TxId, Error> {
        let id = TxId(self.next_tx);
        self.scope(Level::Top).add(Member { id, order }, feerate)?;
        self.next_tx += 1;
        Ok(id)
    }

    pub(crate) fn remove_transaction(&mut self, id: TxId) {
        self.scope(Level::Top).remove(id);
    }

    pub(crate) fn add_dependency(&mut self, parent: TxId, child: TxId) {
        let graph = self.scope(Level::Top).graph;
        graph.deps.insert((parent, child));
        graph.settled = false;
    }

    pub(crate) fn set_fee(&mut self, id: TxId, fee: i64) -> Result<(), Error> {
        self.main.set_fee(id, fee)?;
        if let Some(staging) = &mut self.staging {
            staging.graph.set_fee(id, fee)?;
        }
        Ok(())
    }

    pub(crate) fn do_work(&mut self, cost_max: u64) -> Result<bool, Error> {
        let mut spent = 0;
        for quality in [Quality::Stale, Quality::Acceptable] {
            for level in [Level::Top, Level::Main] {
                if self.scope(level).settled().is_err() {
                    continue;
                }
                while let Some(id) = {
                    let after = self.last_improved;
                    self.scope(level).graph.improvable_after(quality, after)
                } {
                    if spent >= cost_max {
                        return Ok(false);
                    }
                    let left = match quality {
                        Quality::Stale => (cost_max - spent).min(self.limits.acceptable_cost),
                        _ => cost_max - spent,
                    };
                    self.last_improved = id;
                    let (cost, reached) = self.scope(level).improve(id, left)?;
                    spent += cost;
                    if reached == quality {
                        return Ok(false);
                    }
                }
            }
        }
        Ok(true)
    }

    pub(crate) fn start_staging(&mut self) -> Result<(), Error> {
        if self.staging.is_some() {
            return Err(Error::StagingExists);
        }
        self.scope(Level::Main).settle();
        self.staging = Some(Staging {
            graph: Graph {
                heavy: self.main.heavy.clone(),
                deps: self.main.deps.clone(),
                settled: self.main.settled,
                next_cluster: self.main.next_cluster,
                ..Graph::default()
            },
            hidden: std::collections::BTreeSet::new(),
        });
        Ok(())
    }

    pub(crate) fn abort_staging(&mut self) -> Result<(), Error> {
        self.staging.take().map(drop).ok_or(Error::NoStaging)
    }

    pub(crate) fn commit_staging(&mut self) -> Result<(), Error> {
        let Staging { graph, hidden } = self.staging.take().ok_or(Error::NoStaging)?;
        for id in hidden {
            for member in self.main.take(id).into_iter().flat_map(|old| old.members) {
                self.main.txs.remove(&member.id);
            }
        }
        for (id, cluster) in graph.clusters {
            self.main.put(id, cluster);
        }
        self.main.heavy = graph.heavy;
        self.main.deps = graph.deps;
        self.main.settled = graph.settled;
        self.main.next_cluster = graph.next_cluster;
        Ok(())
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn has_staging(&self) -> bool {
        self.staging.is_some()
    }

    pub(crate) fn is_oversized(&mut self, level: Level) -> bool {
        self.scope(level).settled().is_err()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn contains(&self, id: TxId, level: Level) -> bool {
        self.view(level).find(id).is_some()
    }

    pub(crate) fn tx_count(&self, level: Level) -> usize {
        self.view(level).tx_count()
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn fee_rate(&self, id: TxId) -> Option<crate::cluster_linearize::FeeFrac> {
        [Level::Main, Level::Top].into_iter().find_map(|level| {
            let view = self.view(level);
            let location = view.find(id)?;
            let cluster = view.cluster(location.cluster)?;
            Some(cluster.depgraph.fee_rate(location.position))
        })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn cluster(&mut self, id: TxId, level: Level) -> Result<Vec<TxId>, Error> {
        let mut scope = self.scope(level);
        scope.settled()?;
        let Some(location) = scope.find(id) else {
            return Ok(Vec::new());
        };
        let cluster = scope.acceptable(location.cluster)?;
        Ok(cluster.members().iter().map(|member| member.id).collect())
    }

    pub(crate) fn main_cluster_chunks(&mut self, id: TxId) -> Result<Option<Vec<ChunkTxs>>, Error> {
        let tx_count_max = self.limits.tx_count;
        let mut scope = self.scope(Level::Main);
        scope.settled()?;
        let Some(location) = scope.find(id) else {
            return Ok(None);
        };
        let cluster = scope.acceptable(location.cluster)?;
        assert!(cluster.members().len() <= tx_count_max);
        let chunks = cluster.cached_chunks();
        assert!(!chunks.is_empty());
        assert!(chunks.len() <= tx_count_max);
        let mut result = Vec::with_capacity(chunks.len());
        let mut tx_count = 0usize;
        for chunk in chunks {
            let chunk_txs = cluster.chunk_txs(chunk);
            assert!(!chunk_txs.txs.is_empty());
            assert!(chunk_txs.feerate.size > 0);
            tx_count += chunk_txs.txs.len();
            result.push(chunk_txs);
        }
        assert_eq!(tx_count, cluster.members().len());
        assert_eq!(result.len(), chunks.len());
        Ok(Some(result))
    }

    fn relatives(
        &mut self,
        ids: &[TxId],
        level: Level,
        relatives_of: impl Fn(
            &crate::cluster_linearize::DepGraph,
            usize,
        ) -> crate::cluster_linearize::TxSet,
    ) -> Result<std::collections::BTreeSet<TxId>, Error> {
        let mut scope = self.scope(level);
        scope.settled()?;
        let mut relatives = std::collections::BTreeSet::new();
        for location in ids.iter().filter_map(|&id| scope.find(id)) {
            let Some(cluster) = scope.cluster(location.cluster) else {
                continue;
            };
            let positions = relatives_of(&cluster.depgraph, location.position);
            relatives.extend(
                positions
                    .into_iter()
                    .filter_map(|position| cluster.members.get(position))
                    .map(|member| member.id),
            );
        }
        Ok(relatives)
    }

    pub(crate) fn ancestors(
        &mut self,
        ids: &[TxId],
        level: Level,
    ) -> Result<std::collections::BTreeSet<TxId>, Error> {
        self.relatives(ids, level, crate::cluster_linearize::DepGraph::ancestors)
    }

    fn relatives_bounded(
        &mut self,
        ids: &[TxId],
        level: Level,
        limit: usize,
        relatives_of: impl Fn(
            &crate::cluster_linearize::DepGraph,
            usize,
        ) -> crate::cluster_linearize::TxSet,
    ) -> Result<Option<std::collections::BTreeSet<TxId>>, Error> {
        let mut scope = self.scope(level);
        scope.settled()?;
        let mut relatives = std::collections::BTreeSet::new();
        for location in ids.iter().filter_map(|&id| scope.find(id)) {
            let Some(cluster) = scope.cluster(location.cluster) else {
                continue;
            };
            let positions = relatives_of(&cluster.depgraph, location.position);
            for position in positions {
                if let Some(member) = cluster.members.get(position) {
                    relatives.insert(member.id);
                    if relatives.len() > limit {
                        return Ok(None);
                    }
                }
            }
        }
        assert!(relatives.len() <= limit);
        Ok(Some(relatives))
    }

    pub(crate) fn descendants(
        &mut self,
        ids: &[TxId],
        level: Level,
    ) -> Result<std::collections::BTreeSet<TxId>, Error> {
        self.relatives(ids, level, crate::cluster_linearize::DepGraph::descendants)
    }

    pub(crate) fn descendants_bounded(
        &mut self,
        ids: &[TxId],
        level: Level,
        limit: usize,
    ) -> Result<Option<std::collections::BTreeSet<TxId>>, Error> {
        self.relatives_bounded(
            ids,
            level,
            limit,
            crate::cluster_linearize::DepGraph::descendants,
        )
    }

    pub(crate) fn distinct_cluster_count(
        &mut self,
        ids: &[TxId],
        level: Level,
    ) -> Result<usize, Error> {
        let mut scope = self.scope(level);
        scope.settled()?;
        let clusters: std::collections::BTreeSet<ClusterId> = ids
            .iter()
            .filter_map(|&id| scope.find(id))
            .map(|location| location.cluster)
            .collect();
        Ok(clusters.len())
    }

    fn main_place(&mut self, id: TxId) -> Result<(Chunk, usize), Error> {
        let mut scope = self.scope(Level::Main);
        scope.settled()?;
        let location = scope.find(id).ok_or(Error::UnknownTransaction)?;
        let cluster = scope.acceptable(location.cluster)?;
        let position = cluster.position(id).ok_or(Error::UnknownTransaction)?;
        let chunk = cluster
            .chunk_at(position)
            .ok_or(Error::UnknownTransaction)?;
        assert_eq!(chunk.cluster, location.cluster);
        Ok((chunk, position))
    }

    pub(crate) fn main_chunk_fee_rate(
        &mut self,
        id: TxId,
    ) -> Result<crate::cluster_linearize::FeeFrac, Error> {
        self.main_place(id).map(|(chunk, _)| chunk.feerate)
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn compare_main_order(
        &mut self,
        a: TxId,
        b: TxId,
    ) -> Result<std::cmp::Ordering, Error> {
        Ok(self.main_place(a)?.cmp(&self.main_place(b)?))
    }

    pub(crate) fn diagrams(&mut self) -> Result<Diagrams, Error> {
        let mut scope = self.scope(Level::Top);
        scope.settled()?;
        scope.all_acceptable()?;
        let Staging { graph, hidden } = self.staging.as_ref().ok_or(Error::NoStaging)?;
        let staging = graph
            .chunks
            .iter()
            .filter(|chunk| !hidden.contains(&chunk.cluster))
            .map(|chunk| chunk.feerate)
            .collect();
        let replaced: Vec<ClusterId> = hidden
            .iter()
            .filter(|id| !graph.clusters.contains_key(id))
            .copied()
            .collect();
        let mut scope = self.scope(Level::Main);
        scope.settled()?;
        let mut chunks = std::collections::BTreeSet::new();
        for id in replaced {
            chunks.extend(scope.acceptable(id)?.cached_chunks().iter().copied());
        }
        Ok(Diagrams {
            main: chunks.into_iter().map(|chunk| chunk.feerate).collect(),
            staging,
        })
    }

    #[cfg(any(test, fuzzing))]
    pub(crate) fn trim(&mut self) -> Result<Vec<TxId>, Error> {
        self.scope(Level::Top).trim()
    }

    pub(crate) fn block_builder(&mut self) -> Result<BlockBuilder<'_>, Error> {
        let mut scope = self.scope(Level::Main);
        scope.settled()?;
        scope.all_acceptable()?;
        let mut rest = self.main.chunks.iter();
        Ok(BlockBuilder {
            main: &self.main,
            chunk: rest.next(),
            rest,
            skipped: std::collections::BTreeSet::new(),
        })
    }

    pub(crate) fn worst_main_chunk(&mut self) -> Result<Option<ChunkTxs>, Error> {
        let mut scope = self.scope(Level::Main);
        scope.settled()?;
        scope.all_acceptable()?;
        Ok(self.main.chunks.last().and_then(|chunk| {
            let cluster = self.main.clusters.get(&chunk.cluster)?;
            let mut worst = cluster.chunk_txs(chunk);
            worst.txs.reverse();
            Some(worst)
        }))
    }

    pub(crate) fn main_memory_bytes(&mut self) -> usize {
        self.scope(Level::Main).settle();
        self.main.clusters.len() * CLUSTER_BYTES + self.main.txs.len() * TX_BYTES
    }
}

pub(crate) struct BlockBuilder<'a> {
    main: &'a Graph,
    chunk: Option<&'a Chunk>,
    rest: std::collections::btree_set::Iter<'a, Chunk>,
    skipped: std::collections::BTreeSet<ClusterId>,
}

impl BlockBuilder<'_> {
    pub(crate) fn current(&self) -> Option<ChunkTxs> {
        let chunk = self.chunk?;
        let cluster = self.main.clusters.get(&chunk.cluster)?;
        Some(cluster.chunk_txs(chunk))
    }

    pub(crate) fn include(&mut self) {
        let skipped = &self.skipped;
        self.chunk = self.rest.find(|chunk| !skipped.contains(&chunk.cluster));
    }

    pub(crate) fn skip(&mut self) {
        if let Some(chunk) = self.chunk {
            self.skipped.insert(chunk.cluster);
        }
        self.include();
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
mod support {
    use super::{Error, Graph, Level, Limits, Quality, TxGraph, TxId};

    type FeeFrac = crate::cluster_linearize::FeeFrac;

    const MODEL_TX_MAX: usize = 128;

    const STEPS_MAX: usize = 200;

    const CHAIN_TX_MAX: u8 = 24;

    const FOREIGN: TxId = TxId(u64::MAX);

    const _: () = assert!(MODEL_TX_MAX == u128::BITS as usize);

    pub(super) fn order_key(value: u64) -> [u8; 32] {
        let mut key = [0; 32];
        if let Some(prefix) = key.first_chunk_mut::<8>() {
            *prefix = value.to_be_bytes();
        }
        key
    }

    fn bits(mut set: u128) -> impl Iterator<Item = usize> {
        std::iter::from_fn(move || {
            let index = usize::try_from(set.trailing_zeros()).ok()?;
            set &= set.checked_sub(1)?;
            Some(index)
        })
    }

    fn bit(index: usize) -> u128 {
        1 << index
    }

    #[derive(Clone, Copy, Debug)]
    struct ModelTx {
        id: TxId,
        order: [u8; 32],
        feerate: FeeFrac,
        ancestors: u128,
        descendants: u128,
    }

    #[derive(Clone, Debug)]
    struct Model {
        limits: Limits,
        txs: [Option<ModelTx>; MODEL_TX_MAX],
        touched: u128,
    }

    impl Model {
        fn new(limits: Limits) -> Model {
            Model {
                limits,
                txs: [None; MODEL_TX_MAX],
                touched: 0,
            }
        }

        fn used(&self) -> u128 {
            let mut used = 0;
            for (index, tx) in self.txs.iter().enumerate() {
                if tx.is_some() {
                    used |= bit(index);
                }
            }
            used
        }

        fn count(&self) -> usize {
            self.txs.iter().flatten().count()
        }

        fn find(&self, id: TxId) -> Option<usize> {
            self.txs
                .iter()
                .position(|tx| tx.is_some_and(|tx| tx.id == id))
        }

        fn at(&self, index: usize) -> ModelTx {
            self.txs[index].unwrap()
        }

        fn ids(&self, set: u128) -> std::collections::BTreeSet<TxId> {
            bits(set).map(|index| self.at(index).id).collect()
        }

        fn total(&self, set: u128) -> (i64, i64) {
            bits(set).fold((0, 0), |(fee, size), index| {
                let feerate = self.at(index).feerate;
                (fee + feerate.fee, size + i64::from(feerate.size))
            })
        }

        fn component(&self, index: usize, within: u128) -> u128 {
            let mut component = bit(index);
            loop {
                let grown = bits(component).fold(component, |set, index| {
                    let tx = self.at(index);
                    set | (tx.ancestors | tx.descendants) & within
                });
                if grown == component {
                    return component;
                }
                component = grown;
            }
        }

        fn components(&self) -> Vec<u128> {
            let mut todo = self.used();
            let mut components = Vec::new();
            while let Some(index) = bits(todo).next() {
                let component = self.component(index, u128::MAX);
                todo &= !component;
                components.push(component);
            }
            components
        }

        fn component_oversized(&self, component: u128) -> bool {
            let (_, weight) = self.total(component);
            bits(component).count() > self.limits.tx_count || weight > self.limits.weight
        }

        fn oversized(&self) -> bool {
            self.components()
                .into_iter()
                .any(|component| self.component_oversized(component))
        }

        fn touch(&mut self, index: usize) {
            self.touched |= self.component(index, u128::MAX);
        }

        fn add(&mut self, id: TxId, order: [u8; 32], feerate: FeeFrac) {
            let index = self.txs.iter().position(Option::is_none).unwrap();
            self.txs[index] = Some(ModelTx {
                id,
                order,
                feerate,
                ancestors: bit(index),
                descendants: bit(index),
            });
            self.touch(index);
        }

        fn depend(&mut self, parent: TxId, child: TxId) -> bool {
            let (Some(parent), Some(child)) = (self.find(parent), self.find(child)) else {
                return true;
            };
            if self.at(parent).ancestors & bit(child) != 0 {
                return parent == child;
            }
            let ancestors = self.at(parent).ancestors;
            let descendants = self.at(child).descendants;
            for (index, tx) in self.txs.iter_mut().enumerate() {
                if let Some(tx) = tx {
                    if ancestors & bit(index) != 0 {
                        tx.descendants |= descendants;
                    }
                    if descendants & bit(index) != 0 {
                        tx.ancestors |= ancestors;
                    }
                }
            }
            self.touch(parent);
            true
        }

        fn remove(&mut self, id: TxId) {
            let Some(index) = self.find(id) else {
                return;
            };
            self.touch(index);
            self.txs[index] = None;
            self.touched &= !bit(index);
            for tx in self.txs.iter_mut().flatten() {
                tx.ancestors &= !bit(index);
                tx.descendants &= !bit(index);
            }
        }

        fn set_fee(&mut self, id: TxId, fee: i64) {
            if let Some(index) = self.find(id)
                && let Some(tx) = &mut self.txs[index]
            {
                tx.feerate.fee = fee;
            }
        }

        fn chunks(&self, order: &[TxId]) -> Vec<(Vec<TxId>, FeeFrac)> {
            let mut chunks = Vec::new();
            let mut rest = order;
            while !rest.is_empty() {
                let mut sum = FeeFrac::EMPTY;
                let mut best = (0, FeeFrac::EMPTY);
                for (at, &id) in rest.iter().enumerate() {
                    sum += self.at(self.find(id).unwrap()).feerate;
                    if best.0 == 0 || sum.higher(best.1) {
                        best = (at + 1, sum);
                    }
                }
                let (chunk, after) = rest.split_at(best.0);
                chunks.push((chunk.to_vec(), best.1));
                rest = after;
            }
            chunks
        }

        fn assert_topological(&self, order: &[TxId]) {
            let mut done = 0;
            for &id in order {
                let index = self.find(id).unwrap();
                assert_eq!(done & bit(index), 0);
                done |= bit(index);
                assert_eq!(self.at(index).ancestors & !done, 0);
            }
        }
    }

    fn assert_graph(graph: &Graph) {
        let mut chunks = std::collections::BTreeSet::new();
        let mut improvable = std::collections::BTreeSet::new();
        let mut txs = std::collections::BTreeMap::new();
        for (&id, cluster) in &graph.clusters {
            let tx_count = cluster.members.len();
            let quality = cluster.quality();
            assert!(id < graph.next_cluster);
            assert!(tx_count > 0);
            assert!(tx_count > 1 || quality == Quality::Optimal);
            assert_eq!(
                cluster.depgraph.positions(),
                crate::cluster_linearize::TxSet::fill(tx_count)
            );
            assert_eq!(
                cluster
                    .depgraph
                    .connected_component(cluster.depgraph.positions()),
                cluster.depgraph.positions()
            );
            for (position, member) in cluster.members.iter().enumerate() {
                let location = super::Location {
                    cluster: id,
                    position,
                };
                assert_eq!(txs.insert(member.id, location), None);
            }
            match &cluster.state {
                super::ClusterState::Linearized { chunks: cached, .. } => {
                    let order: Vec<usize> = (0..tx_count).collect();
                    assert!(cluster.depgraph.is_topological(&order));
                    let computed = super::compute_chunks(&cluster.depgraph, &cluster.members, id);
                    assert_eq!(cached.len(), computed.len());
                    for (cached_chunk, expected_chunk) in cached.iter().zip(computed.iter()) {
                        assert_eq!(cached_chunk.feerate, expected_chunk.feerate);
                        assert_eq!(
                            cached_chunk.equal_feerate_size,
                            expected_chunk.equal_feerate_size
                        );
                        assert_eq!(cached_chunk.order_max, expected_chunk.order_max);
                        assert_eq!(cached_chunk.cluster, expected_chunk.cluster);
                        assert_eq!(cached_chunk.start, expected_chunk.start);
                        assert_eq!(cached_chunk.tx_count, expected_chunk.tx_count);
                    }
                    chunks.extend(computed.iter().copied());
                }
                super::ClusterState::Stale => {
                    assert!(tx_count > 1);
                }
            }
            if quality != Quality::Optimal {
                improvable.insert((quality, id));
            }
        }
        assert_eq!(graph.txs, txs);
        assert_eq!(graph.chunks, chunks);
        assert_eq!(graph.improvable, improvable);
    }

    fn assert_structure(graph: &TxGraph) {
        assert_graph(&graph.main);
        if let Some(staging) = &graph.staging {
            assert_graph(&staging.graph);
            assert!(staging.graph.next_cluster >= graph.main.next_cluster);
            for id in &staging.hidden {
                assert!(graph.main.clusters.contains_key(id));
            }
            for id in staging.graph.clusters.keys() {
                assert_eq!(
                    graph.main.clusters.contains_key(id),
                    staging.hidden.contains(id)
                );
            }
        }
    }

    fn assert_settled(graph: &TxGraph) {
        let mut again = graph.clone();
        for level in [Level::Main, Level::Top] {
            let scope = again.scope(level);
            if std::mem::replace(&mut scope.graph.settled, false) {
                let before = scope.graph.clone();
                let mut scope = again.scope(level);
                scope.settle();
                assert_eq!(scope.graph.clusters, before.clusters);
                assert_eq!(scope.graph.deps, before.deps);
            }
        }
    }

    fn assert_level(graph: &mut TxGraph, level: Level, model: &Model, known: &[TxId]) {
        assert_eq!(graph.tx_count(level), model.count());
        for &id in known.iter().chain(&[FOREIGN]) {
            assert_eq!(graph.contains(id, level), model.find(id).is_some());
        }
        let oversized = model.oversized();
        assert_eq!(graph.is_oversized(level), oversized);
        if oversized {
            for &id in known {
                assert_eq!(graph.cluster(id, level), Err(Error::Oversized));
            }
            return;
        }
        let components = model.components();
        let everything: Vec<TxId> = model.ids(model.used()).into_iter().collect();
        assert_eq!(
            graph.distinct_cluster_count(&everything, level),
            Ok(components.len())
        );
        for component in components {
            for index in bits(component) {
                let tx = model.at(index);
                assert_eq!(
                    graph.ancestors(&[tx.id], level),
                    Ok(model.ids(tx.ancestors))
                );
                assert_eq!(
                    graph.descendants(&[tx.id], level),
                    Ok(model.ids(tx.descendants))
                );
            }
            let first = model.at(bits(component).next().unwrap()).id;
            let cluster = graph.cluster(first, level).unwrap();
            assert_eq!(cluster.len(), bits(component).count());
            assert_eq!(
                cluster
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<TxId>>(),
                model.ids(component)
            );
            model.assert_topological(&cluster);
        }
    }

    fn mined(graph: &mut TxGraph) -> Vec<super::ChunkTxs> {
        let mut builder = graph.block_builder().unwrap();
        let mut chunks = Vec::new();
        while let Some(chunk) = builder.current() {
            assert_eq!(builder.current(), Some(chunk.clone()));
            builder.include();
            chunks.push(chunk);
        }
        chunks
    }

    fn assert_main_order(graph: &mut TxGraph, model: &Model) {
        if model.oversized() {
            assert_eq!(graph.worst_main_chunk(), Err(Error::Oversized));
            assert!(graph.block_builder().is_err());
            return;
        }
        let chunks = mined(graph);
        let order: Vec<TxId> = chunks.iter().flat_map(|chunk| chunk.txs.clone()).collect();
        assert_eq!(order.len(), model.count());
        model.assert_topological(&order);
        for chunk in &chunks {
            let mut set = 0;
            for &id in &chunk.txs {
                set |= bit(model.find(id).unwrap());
            }
            let first = model.find(chunk.txs[0]).unwrap();
            assert_eq!(model.component(first, set), set);
            let (fee, size) = model.total(set);
            assert_eq!(chunk.feerate.fee, fee);
            assert_eq!(i64::from(chunk.feerate.size), size);
        }
        assert!(chunks.is_sorted_by(|a, b| !b.feerate.higher(a.feerate)));
        let worst = graph.worst_main_chunk().unwrap();
        assert_eq!(
            worst.map(|mut worst| {
                worst.txs.reverse();
                worst
            }),
            chunks.last().cloned()
        );
    }

    fn assert_full_main_order(graph: &mut TxGraph, model: &Model) {
        if model.oversized() {
            return;
        }
        let chunks = mined(graph);
        let order: Vec<TxId> = chunks.iter().flat_map(|chunk| chunk.txs.clone()).collect();
        for &[a, b] in order.array_windows() {
            assert_eq!(graph.compare_main_order(a, b), Ok(std::cmp::Ordering::Less));
        }
        for chunk in &chunks {
            for &id in &chunk.txs {
                assert_eq!(graph.main_chunk_fee_rate(id), Ok(chunk.feerate));
                let cluster = graph.cluster(id, Level::Main).unwrap();
                assert!(
                    model
                        .chunks(&cluster)
                        .contains(&(chunk.txs.clone(), chunk.feerate))
                );
            }
        }
        let mut sizes = std::collections::BTreeMap::new();
        let mut last = FeeFrac::EMPTY;
        let mut last_place = (0, [0; 32]);
        for chunk in &chunks {
            if chunk.feerate.feerate_cmp(last).is_ne() || last.is_empty() {
                sizes.clear();
                last_place = (0, [0; 32]);
            }
            last = chunk.feerate;
            let index = model.find(chunk.txs[0]).unwrap();
            let component = model.component(index, u128::MAX);
            let size = sizes.entry(component).or_insert(0);
            *size += chunk.feerate.size;
            let order_max = chunk
                .txs
                .iter()
                .map(|&id| model.at(model.find(id).unwrap()).order)
                .max()
                .unwrap();
            assert!((*size, order_max) > last_place);
            last_place = (*size, order_max);
        }
    }

    fn diagram(graph: &mut TxGraph, level: Level, model: &Model) -> Vec<FeeFrac> {
        let mut chunks = Vec::new();
        for component in model.components() {
            let first = model.at(bits(component).next().unwrap()).id;
            let cluster = graph.cluster(first, level).unwrap();
            chunks.extend(
                model
                    .chunks(&cluster)
                    .into_iter()
                    .map(|(_, feerate)| feerate),
            );
        }
        chunks
    }

    fn leftover(all: &[FeeFrac], part: &[FeeFrac]) -> Vec<FeeFrac> {
        let mut rest = all.to_vec();
        for chunk in part {
            let at = rest.iter().position(|other| other == chunk).unwrap();
            rest.swap_remove(at);
        }
        rest.sort_by_key(|chunk| (chunk.fee, chunk.size));
        rest
    }

    fn assert_diagrams(graph: &mut TxGraph, main: &Model, top: &Model) {
        if main.oversized() || top.oversized() {
            assert_eq!(graph.diagrams(), Err(Error::Oversized));
            return;
        }
        let diagrams = graph.diagrams().unwrap();
        for side in [&diagrams.main, &diagrams.staging] {
            assert!(side.is_sorted_by(|a, b| !b.higher(*a)));
        }
        let shared = leftover(&diagram(graph, Level::Main, main), &diagrams.main);
        assert_eq!(
            shared,
            leftover(&diagram(graph, Level::Top, top), &diagrams.staging)
        );
        let shared_weight: i64 = shared.iter().map(|chunk| i64::from(chunk.size)).sum();
        let (_, untouched) = top.total(top.used() & !top.touched);
        assert!(shared_weight >= untouched);
    }

    fn assert_agrees(graph: &TxGraph, models: &[Model], known: &[TxId], full: bool) {
        assert_structure(graph);
        assert_settled(graph);
        let [main, top] = [models.first().unwrap(), models.last().unwrap()];
        assert_eq!(graph.has_staging(), models.len() > 1);
        let mut graph = graph.clone();
        for &id in known {
            let feerate = [main, top]
                .into_iter()
                .find_map(|model| Some(model.at(model.find(id)?).feerate));
            assert_eq!(graph.fee_rate(id), feerate);
        }
        assert_eq!(graph.fee_rate(FOREIGN), None);
        let memory = graph.main_memory_bytes();
        assert_eq!(memory == 0, main.count() == 0);
        assert_level(&mut graph, Level::Top, top, known);
        assert_level(&mut graph, Level::Main, main, known);
        assert_main_order(&mut graph, main);
        if models.len() > 1 {
            assert_diagrams(&mut graph, main, top);
        } else if !main.oversized() {
            assert_eq!(graph.diagrams(), Err(Error::NoStaging));
        }
        if full {
            assert_full_main_order(&mut graph, main);
        }
        assert_eq!(graph.main_memory_bytes(), memory);
        assert_structure(&graph);
        assert_settled(&graph);
    }

    fn optimal_order(
        graph: &mut TxGraph,
        orders: &std::collections::BTreeMap<TxId, [u8; 32]>,
    ) -> Vec<[u8; 32]> {
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        mined(graph)
            .into_iter()
            .flat_map(|chunk| chunk.txs)
            .map(|id| orders[&id])
            .collect()
    }

    fn assert_order_is_canonical(graph: &TxGraph, model: &Model) {
        if model.oversized() {
            return;
        }
        let orders = model
            .txs
            .iter()
            .flatten()
            .map(|tx| (tx.id, tx.order))
            .collect();
        let expected = optimal_order(&mut graph.clone(), &orders);
        let mut redo = TxGraph::new(model.limits, 0x1337);
        let mut redo_orders = std::collections::BTreeMap::new();
        let mut redo_ids = std::collections::BTreeMap::new();
        for tx in model.txs.iter().rev().flatten() {
            let id = redo.add_transaction(tx.order, tx.feerate).unwrap();
            redo_orders.insert(id, tx.order);
            redo_ids.insert(tx.id, id);
        }
        for tx in model.txs.iter().flatten() {
            for ancestor in model.ids(tx.ancestors) {
                redo.add_dependency(redo_ids[&ancestor], redo_ids[&tx.id]);
            }
        }
        assert_eq!(optimal_order(&mut redo, &redo_orders), expected);
    }

    struct Input<'a>(&'a [u8]);

    impl Input<'_> {
        fn bytes<const N: usize>(&mut self) -> [u8; N] {
            let mut bytes = [0; N];
            for byte in &mut bytes {
                if let Some((&first, rest)) = self.0.split_first() {
                    *byte = first;
                    self.0 = rest;
                }
            }
            bytes
        }

        fn u8(&mut self) -> u8 {
            let [byte] = self.bytes();
            byte
        }

        fn pick(&mut self, known: &[TxId]) -> TxId {
            let at = usize::from(self.u8());
            match known.len() {
                0 => FOREIGN,
                _ if at == 255 => FOREIGN,
                count => known[count - 1 - at % count],
            }
        }

        fn fee(&mut self, wide: bool) -> i64 {
            if wide {
                i64::from_le_bytes(self.bytes()) % (crate::cluster_linearize::FEE_MAX + 1)
            } else {
                i64::from(self.u8())
            }
        }

        fn size(&mut self, wide: bool) -> i32 {
            if wide {
                let size = u32::from_le_bytes(self.bytes()) % 4_000_000;
                i32::try_from(size).unwrap() + 1
            } else {
                i32::from(self.u8()) + 1
            }
        }

        fn limits(&mut self) -> Limits {
            let [kind, tx_count, low, high] = self.bytes();
            let wide = i64::from(u16::from_le_bytes([low, high]));
            Limits {
                tx_count: usize::from(tx_count % 64) + 1,
                weight: match kind % 4 {
                    0 => super::CLUSTER_WEIGHT_MAX,
                    1 => wide + 1,
                    2 => i64::from(low) * 8 + 1,
                    _ => 64 * 4_000_000,
                },
                acceptable_cost: match kind / 4 % 4 {
                    0 => super::ACCEPTABLE_COST,
                    1 => 0,
                    _ => u64::from(high) * 40,
                },
            }
        }
    }

    struct Run {
        graph: TxGraph,
        models: Vec<Model>,
        known: Vec<TxId>,
        main_at_start: Option<Graph>,
        next_order: crate::cluster_linearize::Rng,
    }

    impl Run {
        fn top(&mut self) -> &mut Model {
            self.models.last_mut().unwrap()
        }

        fn add(&mut self, feerate: FeeFrac) -> Option<TxId> {
            if self.top().count() == MODEL_TX_MAX {
                return None;
            }
            let order = order_key(self.next_order.next());
            let id = self.graph.add_transaction(order, feerate).unwrap();
            self.top().add(id, order, feerate);
            self.known.push(id);
            Some(id)
        }

        fn depend(&mut self, parent: TxId, child: TxId) {
            if self.top().depend(parent, child) {
                self.graph.add_dependency(parent, child);
            }
        }

        fn remove(&mut self, id: TxId, with_descendants: bool) {
            let top = self.top();
            let mut ids = match top.find(id) {
                Some(index) if with_descendants => top.ids(top.at(index).descendants),
                Some(index) => top.ids(top.at(index).ancestors),
                None => std::collections::BTreeSet::from([id]),
            };
            while let Some(id) = ids.pop_first() {
                self.graph.remove_transaction(id);
                self.top().remove(id);
            }
        }

        fn trim(&mut self) {
            let removed = self.graph.trim().unwrap();
            let top = self.top();
            let mut set = 0;
            for &id in &removed {
                let index = top.find(id).unwrap();
                assert_eq!(set & bit(index), 0);
                set |= bit(index);
            }
            for component in top.components() {
                assert_eq!(top.component_oversized(component), component & set != 0);
            }
            for index in bits(set) {
                assert_eq!(top.at(index).descendants & !set, 0);
            }
            for id in removed {
                top.remove(id);
            }
            assert!(!top.oversized());
        }

        fn read(&mut self, choice: u8, ids: &[TxId], level: Level) {
            let [a, b, ..] = ids else {
                return;
            };
            let model = match level {
                Level::Main => self.models.first().unwrap(),
                Level::Top => self.models.last().unwrap(),
            };
            let main = self.models.first().unwrap();
            let graph = &mut self.graph;
            match choice % 8 {
                0 => {
                    let cluster = graph.cluster(*a, level);
                    if model.oversized() {
                        assert_eq!(cluster, Err(Error::Oversized));
                    } else {
                        let expected = model
                            .find(*a)
                            .map_or(0, |index| model.component(index, u128::MAX));
                        let found: std::collections::BTreeSet<TxId> =
                            cluster.unwrap().into_iter().collect();
                        assert_eq!(found, model.ids(expected));
                    }
                }
                1 => {
                    let order = graph.compare_main_order(*a, *b);
                    match (main.oversized(), main.find(*a), main.find(*b)) {
                        (true, _, _) => assert_eq!(order, Err(Error::Oversized)),
                        (false, Some(a), Some(b)) => {
                            let order = order.unwrap();
                            assert_eq!(order.is_eq(), a == b);
                            if a != b && main.at(a).ancestors & bit(b) != 0 {
                                assert!(order.is_gt());
                            }
                            if a != b && main.at(a).descendants & bit(b) != 0 {
                                assert!(order.is_lt());
                            }
                        }
                        _ => assert_eq!(order, Err(Error::UnknownTransaction)),
                    }
                }
                2 => {
                    let feerate = graph.main_chunk_fee_rate(*a);
                    if !main.oversized() {
                        match main.find(*a) {
                            Some(index) => {
                                assert!(feerate.unwrap().size >= main.at(index).feerate.size);
                            }
                            None => assert_eq!(feerate, Err(Error::UnknownTransaction)),
                        }
                    }
                }
                3 => {
                    if !model.oversized() {
                        let mut above = 0;
                        let mut under = 0;
                        for index in ids.iter().filter_map(|&id| model.find(id)) {
                            above |= model.at(index).ancestors;
                            under |= model.at(index).descendants;
                        }
                        assert_eq!(graph.ancestors(ids, level), Ok(model.ids(above)));
                        assert_eq!(graph.descendants(ids, level), Ok(model.ids(under)));
                    }
                }
                4 => {
                    if !model.oversized() {
                        let clusters: std::collections::BTreeSet<u128> = ids
                            .iter()
                            .filter_map(|&id| model.find(id))
                            .map(|index| model.component(index, u128::MAX))
                            .collect();
                        assert_eq!(graph.distinct_cluster_count(ids, level), Ok(clusters.len()));
                    }
                }
                5 => {
                    let diagrams = graph.diagrams();
                    if self.models.len() > 1 && !main.oversized() && !self.models[1].oversized() {
                        let diagrams = diagrams.unwrap();
                        let sum = |side: &[FeeFrac]| {
                            side.iter().fold((0, 0), |(fee, size), chunk| {
                                (fee + chunk.fee, size + i64::from(chunk.size))
                            })
                        };
                        let (main_fee, main_size) = sum(&diagrams.main);
                        let (top_fee, top_size) = sum(&diagrams.staging);
                        let top = &self.models[1];
                        let (old_fee, old_size) = main.total(main.used());
                        let (new_fee, new_size) = top.total(top.used());
                        assert_eq!(top_fee - main_fee, new_fee - old_fee);
                        assert_eq!(top_size - main_size, new_size - old_size);
                    }
                }
                6 => assert_main_order(graph, main),
                _ => {
                    if !main.oversized() {
                        let mut skip = choice / 8;
                        let mut builder = graph.block_builder().unwrap();
                        let mut included = 0;
                        let mut skipped = 0;
                        while let Some(chunk) = builder.current() {
                            let mut set = 0;
                            for id in &chunk.txs {
                                set |= bit(main.find(*id).unwrap());
                            }
                            assert_eq!(set & (included | skipped), 0);
                            if skip & 1 == 1 {
                                let first = bits(set).next().unwrap();
                                skipped |= main.component(first, u128::MAX) & !included;
                                builder.skip();
                            } else {
                                included |= set;
                                for index in bits(set) {
                                    assert_eq!(main.at(index).ancestors & !included, 0);
                                }
                                builder.include();
                            }
                            skip >>= 1;
                        }
                        assert_eq!(included | skipped, main.used());
                    }
                }
            }
        }

        fn step(&mut self, input: &mut Input<'_>) {
            let command = input.u8();
            let alt = command & 1 == 1;
            let level = if command & 2 == 2 {
                Level::Main
            } else {
                Level::Top
            };
            let main_before = self.staging().then(|| self.graph.main.clone());
            let mut main_may_change = false;
            match command / 4 % 16 {
                0 | 1 => {
                    let wide = command & 3 == 3;
                    let feerate = FeeFrac::new(input.fee(wide), input.size(wide));
                    let added = self.add(feerate);
                    if let Some(id) = added
                        && alt
                        && !wide
                    {
                        let parent = input.pick(&self.known);
                        self.depend(parent, id);
                    }
                }
                2 | 3 => {
                    let parent = input.pick(&self.known);
                    let child = input.pick(&self.known);
                    self.depend(parent, child);
                }
                4 => {
                    let id = input.pick(&self.known);
                    self.remove(id, alt);
                }
                5 => {
                    let mut parent = input.pick(&self.known);
                    for _ in 0..=input.u8() % CHAIN_TX_MAX {
                        let feerate = FeeFrac::new(input.fee(false), input.size(false));
                        let Some(id) = self.add(feerate) else {
                            break;
                        };
                        self.depend(parent, id);
                        if alt {
                            parent = id;
                        }
                    }
                }
                6 => {
                    let id = input.pick(&self.known);
                    let fee = input.fee(alt);
                    assert_eq!(self.graph.set_fee(id, fee), Ok(()));
                    for model in &mut self.models {
                        model.set_fee(id, fee);
                    }
                    main_may_change = true;
                }
                7 | 8 => {
                    let started = self.graph.start_staging();
                    if self.staging() {
                        assert_eq!(started, Err(Error::StagingExists));
                    } else {
                        assert_eq!(started, Ok(()));
                        let mut top = self.models[0].clone();
                        top.touched = 0;
                        self.models.push(top);
                        self.main_at_start = Some(self.graph.main.clone());
                    }
                }
                9 => {
                    let committed = self.graph.commit_staging();
                    if self.staging() {
                        assert_eq!(committed, Ok(()));
                        self.models.remove(0);
                        main_may_change = true;
                    } else {
                        assert_eq!(committed, Err(Error::NoStaging));
                    }
                }
                10 => {
                    let aborted = self.graph.abort_staging();
                    if self.staging() {
                        assert_eq!(aborted, Ok(()));
                        self.models.pop();
                        assert_eq!(Some(&self.graph.main), self.main_at_start.as_ref());
                    } else {
                        assert_eq!(aborted, Err(Error::NoStaging));
                    }
                }
                11 => {
                    let cost = u64::from(u16::from_le_bytes(input.bytes()));
                    let cost = if alt { cost * 64 } else { cost };
                    let done = self.graph.do_work(cost).unwrap();
                    if done {
                        for (level, model) in [Level::Main, Level::Top].iter().zip(&self.models) {
                            if !model.oversized() {
                                assert!(self.graph.scope(*level).graph.improvable.is_empty());
                            }
                        }
                    }
                    main_may_change = true;
                }
                12 => self.trim(),
                _ => {
                    let choice = input.u8();
                    let mut ids = Vec::new();
                    for _ in 0..2 + command % 4 {
                        ids.push(input.pick(&self.known));
                    }
                    self.read(choice, &ids, level);
                    main_may_change = level == Level::Main || matches!(choice % 8, 1 | 2 | 5..);
                }
            }
            if let Some(before) = main_before {
                if main_may_change {
                    self.main_at_start = Some(self.graph.main.clone());
                } else {
                    assert_eq!(self.graph.main, before);
                }
            }
        }

        fn staging(&self) -> bool {
            self.models.len() > 1
        }
    }

    pub(super) fn txgraph(data: &[u8]) {
        let mut input = Input(data);
        let limits = input.limits();
        let seed = u64::from(input.u8());
        let mut run = Run {
            graph: TxGraph::new(limits, seed),
            models: vec![Model::new(limits)],
            known: Vec::new(),
            main_at_start: None,
            next_order: crate::cluster_linearize::Rng::new(seed),
        };
        for _ in 0..STEPS_MAX {
            if input.0.is_empty() {
                break;
            }
            run.step(&mut input);
            assert_agrees(&run.graph, &run.models, &run.known, false);
        }
        assert_agrees(&run.graph, &run.models, &run.known, true);
        assert_order_is_canonical(&run.graph, &run.models[0]);
        if run.staging() {
            assert_eq!(run.graph.commit_staging(), Ok(()));
            run.models.remove(0);
            assert_agrees(&run.graph, &run.models, &run.known, true);
            assert_order_is_canonical(&run.graph, &run.models[0]);
        }
    }
}

#[cfg(any(test, fuzzing))]
#[cfg_attr(false, mutants::skip)]
pub(crate) mod fuzz {
    pub fn txgraph(data: &[u8]) {
        super::support::txgraph(data);
    }
}

#[cfg(test)]
mod tests {
    use super::support::{self, order_key};
    use super::{Error, LIMITS, Level, Limits, TxGraph, TxId};

    const ALWAYS_OPTIMAL: u64 = 100_000_000;

    fn fee(fee: i64, size: i32) -> crate::cluster_linearize::FeeFrac {
        crate::cluster_linearize::FeeFrac::new(fee, size)
    }

    fn graph(tx_count: usize, weight: i64) -> TxGraph {
        let limits = Limits {
            tx_count,
            weight,
            acceptable_cost: ALWAYS_OPTIMAL,
        };
        TxGraph::new(limits, 7)
    }

    fn add(graph: &mut TxGraph, feerates: &[(i64, i32)]) -> Vec<TxId> {
        feerates
            .iter()
            .map(|&(sats, size)| {
                let order = order_key(graph.next_tx);
                graph.add_transaction(order, fee(sats, size)).unwrap()
            })
            .collect()
    }

    fn chain(graph: &mut TxGraph, feerates: &[(i64, i32)]) -> Vec<TxId> {
        let ids = add(graph, feerates);
        for &[a, b] in ids.array_windows() {
            graph.add_dependency(a, b);
        }
        ids
    }

    fn set(ids: &[TxId]) -> std::collections::BTreeSet<TxId> {
        ids.iter().copied().collect()
    }

    fn mined(graph: &mut TxGraph) -> Vec<Vec<TxId>> {
        let mut builder = graph.block_builder().unwrap();
        let mut chunks = Vec::new();
        while let Some(chunk) = builder.current() {
            builder.include();
            chunks.push(chunk);
        }
        let last = chunks.last().cloned();
        let chunks = chunks
            .into_iter()
            .map(|chunk| {
                for &id in &chunk.txs {
                    assert_eq!(graph.main_chunk_fee_rate(id), Ok(chunk.feerate));
                }
                let sum = chunk
                    .txs
                    .iter()
                    .fold(fee(0, 0), |sum, &id| sum + graph.fee_rate(id).unwrap());
                assert_eq!(sum, chunk.feerate);
                chunk.txs
            })
            .collect();
        let worst = graph.worst_main_chunk().unwrap().map(|mut worst| {
            worst.txs.reverse();
            worst
        });
        assert_eq!(worst, last);
        chunks
    }

    #[test]
    fn trim_cuts_a_zigzag_in_the_middle() {
        let mut graph = graph(50, 10_000_000);
        let bottoms: Vec<(i64, i32)> = (0..49).map(|i| (200 - i, 100)).collect();
        let tops: Vec<(i64, i32)> = (0..50).map(|i| (100 - i, 100)).collect();
        let bottoms = add(&mut graph, &bottoms);
        let tops = add(&mut graph, &tops);
        for (i, &bottom) in bottoms.iter().enumerate() {
            graph.add_dependency(tops[i], bottom);
            graph.add_dependency(tops[i + 1], bottom);
        }
        assert_eq!(graph.tx_count(Level::Top), 99);
        assert!(graph.is_oversized(Level::Top));
        assert_eq!(graph.trim(), Ok(vec![bottoms[24]]));
        assert!(!graph.is_oversized(Level::Top));
        assert_eq!(graph.tx_count(Level::Top), 98);
        assert!(!graph.contains(bottoms[24], Level::Top));
        assert_eq!(graph.trim(), Ok(Vec::new()));
    }

    #[test]
    fn trim_removes_the_child_that_joins_a_flower() {
        let mut graph = graph(50, 10_000_000);
        let bottom = add(&mut graph, &[(1, 100)])[0];
        let tops: Vec<(i64, i32)> = (0..100).map(|i| (500 + i, 100)).collect();
        for top in add(&mut graph, &tops) {
            graph.add_dependency(top, bottom);
        }
        assert!(graph.is_oversized(Level::Top));
        assert_eq!(graph.trim(), Ok(vec![bottom]));
        assert!(!graph.is_oversized(Level::Top));
        assert_eq!(graph.tx_count(Level::Top), 100);
    }

    #[test]
    fn trim_keeps_most_chains_of_a_huge_cluster() {
        let mut rng = crate::cluster_linearize::Rng::new(11);
        let mut graph = graph(64, 10_000_000);
        let mut feerate = || (i64::try_from(rng.next() >> 37).unwrap() + 100, 1);
        let mut loose: Vec<TxId> = Vec::new();
        for _ in 0..1000 {
            let feerates: Vec<(i64, i32)> = (0..64).map(|_| feerate()).collect();
            loose.push(chain(&mut graph, &feerates)[63]);
        }
        assert!(!graph.is_oversized(Level::Top));
        let mut bottoms = 0;
        while loose.len() > 1 {
            let bottom = add(&mut graph, &[feerate()])[0];
            let count = loose.len().min(100);
            let parents = loose.split_off(loose.len() - count);
            loose.insert(0, parents[0]);
            for parent in parents {
                graph.add_dependency(parent, bottom);
            }
            bottoms += 1;
        }
        assert_eq!(bottoms, 11);
        assert!(graph.is_oversized(Level::Top));
        assert_eq!(graph.tx_count(Level::Top), 64_011);
        let removed = graph.trim().unwrap();
        assert!(!graph.is_oversized(Level::Top));
        assert_eq!(graph.tx_count(Level::Top), 64_011 - removed.len());
        assert!(graph.tx_count(Level::Top) >= 64_000 * 99 / 100);
    }

    #[test]
    fn trim_removes_each_transaction_above_the_weight_limit() {
        let mut graph = graph(64, 100_000);
        let heavy = |i: i64| i == 88 || i % 20 == 0;
        let feerates: Vec<(i64, i32)> = (0..100)
            .map(|i| (500 + i, if heavy(i) { 100_001 } else { 100 }))
            .collect();
        let ids = add(&mut graph, &feerates);
        assert!(graph.is_oversized(Level::Top));
        let removed = graph.trim().unwrap();
        assert!(!graph.is_oversized(Level::Top));
        assert_eq!(set(&removed), set(&[0, 20, 40, 60, 80, 88].map(|i| ids[i])));
        assert_eq!(graph.tx_count(Level::Top), 94);
    }

    #[test]
    fn chunks_of_a_chain_follow_each_change() {
        let mut graph = graph(50, 1000);
        let a = add(&mut graph, &[(2, 10)])[0];
        assert_eq!(mined(&mut graph), [vec![a]]);
        let b = add(&mut graph, &[(1, 10)])[0];
        graph.add_dependency(a, b);
        assert_eq!(mined(&mut graph), [vec![a], vec![b]]);
        let c = add(&mut graph, &[(2, 10)])[0];
        graph.add_dependency(b, c);
        assert_eq!(mined(&mut graph), [vec![a], vec![b, c]]);
        let d = add(&mut graph, &[(4, 10)])[0];
        graph.add_dependency(c, d);
        assert_eq!(graph.tx_count(Level::Top), 4);
        assert_eq!(mined(&mut graph), [vec![a, b, c, d]]);
        graph.remove_transaction(b);
        assert_eq!(graph.tx_count(Level::Top), 3);
        assert_eq!(graph.ancestors(&[d], Level::Top), Ok(set(&[a, c, d])));
        graph.remove_transaction(c);
        graph.remove_transaction(d);
        graph.remove_transaction(d);
        assert_eq!(graph.tx_count(Level::Top), 1);
        assert_eq!(mined(&mut graph), [vec![a]]);
        graph.remove_transaction(a);
        assert_eq!(graph.worst_main_chunk(), Ok(None));
        assert!(mined(&mut graph).is_empty());
    }

    #[test]
    fn staging_commits_an_addition_and_a_removal() {
        let mut graph = graph(10, 1000);
        let a = add(&mut graph, &[(2, 10)])[0];
        assert!(!graph.has_staging());
        assert_eq!(graph.start_staging(), Ok(()));
        assert!(graph.has_staging());
        assert_eq!(graph.start_staging(), Err(Error::StagingExists));
        assert_eq!(graph.tx_count(Level::Top), 1);
        let b = add(&mut graph, &[(1, 10)])[0];
        graph.add_dependency(a, b);
        assert_eq!(graph.tx_count(Level::Main), 1);
        assert_eq!(graph.tx_count(Level::Top), 2);
        assert!(graph.contains(a, Level::Top) && graph.contains(b, Level::Top));
        assert!(!graph.contains(b, Level::Main));
        assert_eq!(graph.cluster(b, Level::Top), Ok(vec![a, b]));
        assert_eq!(graph.cluster(b, Level::Main), Ok(Vec::new()));
        assert_eq!(graph.commit_staging(), Ok(()));
        assert!(!graph.has_staging());
        assert_eq!(graph.tx_count(Level::Main), 2);
        assert_eq!(graph.cluster(b, Level::Main), Ok(vec![a, b]));
        assert_eq!(graph.start_staging(), Ok(()));
        graph.remove_transaction(b);
        assert_eq!(graph.tx_count(Level::Main), 2);
        assert_eq!(graph.tx_count(Level::Top), 1);
        assert!(graph.contains(b, Level::Main));
        assert!(!graph.contains(b, Level::Top));
        assert_eq!(graph.commit_staging(), Ok(()));
        assert_eq!(graph.tx_count(Level::Main), 1);
        assert!(!graph.contains(b, Level::Main));
        assert_eq!(graph.commit_staging(), Err(Error::NoStaging));
        assert_eq!(graph.abort_staging(), Err(Error::NoStaging));
        assert_eq!(graph.diagrams(), Err(Error::NoStaging));
    }

    #[test]
    fn abort_puts_main_back() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let kept = chain(&mut graph, &[(5, 10), (1, 10), (9, 10)]);
        let other = chain(&mut graph, &[(5, 10), (6, 10)]);
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        graph.start_staging().unwrap();
        let main = graph.main.clone();
        let bytes = graph.main_memory_bytes();
        let added = chain(&mut graph, &[(50, 10), (60, 10)]);
        graph.add_dependency(kept[2], added[0]);
        graph.add_dependency(other[1], added[1]);
        graph.remove_transaction(kept[1]);
        assert_eq!(
            graph.ancestors(&[added[1]], Level::Top),
            Ok(set(&[
                kept[0], kept[2], other[0], other[1], added[0], added[1]
            ]))
        );
        assert_eq!(graph.trim(), Ok(Vec::new()));
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        assert!(graph.diagrams().is_ok());
        assert_eq!(graph.main, main);
        assert_eq!(graph.abort_staging(), Ok(()));
        assert_eq!(graph.main, main);
        assert_eq!(graph.main_memory_bytes(), bytes);
        assert_eq!(graph.fee_rate(added[0]), None);
        let next = add(&mut graph, &[(1, 1)])[0];
        assert!(!added.contains(&next));
    }

    #[test]
    fn a_cluster_stops_at_64_transactions() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let ids = chain(&mut graph, &[(1, 10); 65]);
        assert!(graph.is_oversized(Level::Main));
        assert_eq!(graph.cluster(ids[0], Level::Main), Err(Error::Oversized));
        assert_eq!(graph.main_chunk_fee_rate(ids[0]), Err(Error::Oversized));
        assert_eq!(
            graph.compare_main_order(ids[0], ids[1]),
            Err(Error::Oversized)
        );
        assert_eq!(graph.worst_main_chunk(), Err(Error::Oversized));
        assert!(graph.block_builder().is_err());
        assert_eq!(graph.trim(), Ok(vec![ids[64]]));
        assert!(!graph.is_oversized(Level::Main));
        assert_eq!(graph.cluster(ids[0], Level::Main), Ok(ids[..64].to_vec()));
    }

    #[test]
    fn a_cluster_stops_at_101_kvb() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let fits = chain(&mut graph, &[(1, 200_000), (1, 204_000)]);
        assert!(!graph.is_oversized(Level::Main));
        assert_eq!(graph.cluster(fits[0], Level::Main), Ok(fits));
        let heavy = chain(&mut graph, &[(1, 200_000), (1, 204_001)]);
        assert!(graph.is_oversized(Level::Main));
        assert_eq!(graph.trim(), Ok(vec![heavy[1]]));
        add(&mut graph, &[(1, 404_000)]);
        assert!(!graph.is_oversized(Level::Main));
        let single = add(&mut graph, &[(1, 404_001)])[0];
        assert!(graph.is_oversized(Level::Main));
        graph.remove_transaction(single);
        assert!(!graph.is_oversized(Level::Main));
    }

    #[test]
    fn a_removal_lets_a_waiting_dependency_in() {
        let mut graph = graph(3, 1000);
        let ids = chain(&mut graph, &[(1, 10), (2, 10), (3, 10)]);
        let child = add(&mut graph, &[(4, 10)])[0];
        graph.add_dependency(ids[0], child);
        assert!(graph.is_oversized(Level::Main));
        graph.remove_transaction(ids[2]);
        assert!(!graph.is_oversized(Level::Main));
        assert_eq!(
            graph.descendants(&[ids[0]], Level::Main),
            Ok(set(&[ids[0], ids[1], child]))
        );
    }

    #[test]
    fn a_commit_brings_a_waiting_dependency_to_main() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let ids = add(&mut graph, &[(1, 10), (2, 10)]);
        graph.start_staging().unwrap();
        graph.add_dependency(ids[0], ids[1]);
        graph.commit_staging().unwrap();
        assert_eq!(graph.cluster(ids[0], Level::Main), Ok(ids));
    }

    #[test]
    fn reads_group_the_dependencies_of_an_oversized_level_once() {
        let mut graph = graph(2, 1000);
        let ids = chain(&mut graph, &[(1, 10), (2, 10), (3, 10)]);
        assert!(!graph.main.settled);
        assert!(graph.is_oversized(Level::Main));
        assert!(graph.main.settled);
        assert!(graph.is_oversized(Level::Main));
        graph.set_fee(ids[0], 9).unwrap();
        assert!(graph.main.settled);
        graph.start_staging().unwrap();
        assert!(graph.staging.as_ref().unwrap().graph.settled);
        graph.abort_staging().unwrap();
        graph.remove_transaction(ids[2]);
        assert!(!graph.main.settled);
        assert_eq!(graph.cluster(ids[0], Level::Main), Ok(ids[..2].to_vec()));
    }

    #[test]
    fn staging_can_repair_an_oversized_main() {
        let mut graph = graph(2, 1000);
        let ids = chain(&mut graph, &[(1, 10), (2, 10), (3, 10)]);
        let heavy = add(&mut graph, &[(1, 1001)])[0];
        graph.start_staging().unwrap();
        let main = graph.main.clone();
        assert!(graph.is_oversized(Level::Top));
        assert_eq!(graph.diagrams(), Err(Error::Oversized));
        assert_eq!(graph.trim(), Ok(vec![ids[2], heavy]));
        assert!(!graph.is_oversized(Level::Top));
        assert!(graph.is_oversized(Level::Main));
        assert_eq!(graph.main, main);
        assert_eq!(graph.diagrams(), Err(Error::Oversized));
        assert_eq!(graph.cluster(ids[1], Level::Top), Ok(ids[..2].to_vec()));
        graph.commit_staging().unwrap();
        assert!(!graph.is_oversized(Level::Main));
        assert_eq!(mined(&mut graph), [ids[..2].to_vec()]);
    }

    #[test]
    fn trim_drops_a_dependency_cycle() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let ids = add(&mut graph, &[(1, 10), (2, 10), (3, 10)]);
        graph.add_dependency(ids[0], ids[1]);
        graph.add_dependency(ids[1], ids[0]);
        graph.add_dependency(ids[2], ids[2]);
        assert!(graph.is_oversized(Level::Main));
        assert_eq!(graph.trim(), Ok(ids[..2].to_vec()));
        assert!(!graph.is_oversized(Level::Main));
        assert_eq!(mined(&mut graph), [vec![ids[2]]]);
    }

    #[test]
    fn a_fee_change_reaches_both_levels() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let ids = chain(&mut graph, &[(1, 10), (5, 10), (3, 10)]);
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        graph.start_staging().unwrap();
        let extra = add(&mut graph, &[(1, 10)])[0];
        graph.add_dependency(ids[2], extra);
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        assert_eq!(graph.set_fee(ids[2], 3), Ok(()));
        assert_eq!(graph.do_work(0), Ok(true));
        assert_eq!(graph.set_fee(ids[2], 30), Ok(()));
        assert_eq!(graph.do_work(0), Ok(false));
        assert_eq!(graph.fee_rate(ids[2]), Some(fee(30, 10)));
        assert_eq!(graph.main_chunk_fee_rate(ids[0]), Ok(fee(36, 30)));
        assert_eq!(graph.set_fee(extra, 90), Ok(()));
        assert_eq!(graph.fee_rate(extra), Some(fee(90, 10)));
        assert!(
            graph
                .set_fee(ids[0], crate::cluster_linearize::FEE_MAX + 1)
                .is_err()
        );
        graph.commit_staging().unwrap();
        assert_eq!(graph.main_chunk_fee_rate(ids[0]), Ok(fee(126, 40)));
        assert_eq!(graph.set_fee(extra, 1), Ok(()));
        assert_eq!(graph.main_chunk_fee_rate(extra), Ok(fee(1, 10)));
        let single = add(&mut graph, &[(1, 10)])[0];
        graph.do_work(u64::MAX).unwrap();
        assert_eq!(graph.set_fee(single, 8), Ok(()));
        assert_eq!(graph.do_work(0), Ok(true));
        assert_eq!(graph.main_chunk_fee_rate(single), Ok(fee(8, 10)));
    }

    fn qualities(graph: &TxGraph) -> Vec<super::Quality> {
        let clusters = graph.main.clusters.values();
        clusters.map(super::Cluster::quality).collect()
    }

    #[test]
    fn do_work_makes_the_order_better_step_by_step() {
        let mut graph = TxGraph::new(LIMITS, 1);
        for _ in 0..3 {
            let feerates: Vec<(i64, i32)> = (0..20).map(|i| (i * 7 % 11, 10)).collect();
            chain(&mut graph, &feerates);
        }
        let stale = super::Quality::Stale;
        let optimal = super::Quality::Optimal;
        assert_eq!(graph.do_work(0), Ok(false));
        assert_eq!(qualities(&graph), [stale; 3]);
        for last in [0, 1, 2, 0] {
            assert_eq!(graph.do_work(1), Ok(false));
            assert_eq!(qualities(&graph), [stale; 3]);
            let ids: Vec<_> = graph.main.clusters.keys().collect();
            assert_eq!(graph.last_improved, *ids[last]);
        }
        let mut calls = 0;
        while graph.do_work(40_000) == Ok(false) {
            calls += 1;
            assert!(calls < 10);
        }
        assert_eq!(qualities(&graph), [optimal; 3]);
        assert_eq!(graph.do_work(0), Ok(true));
    }

    #[test]
    fn do_work_makes_all_acceptable_before_one_optimal() {
        let limits = Limits {
            acceptable_cost: 0,
            ..LIMITS
        };
        let mut graph = TxGraph::new(limits, 1);
        for _ in 0..2 {
            chain(&mut graph, &[(1, 10), (5, 10), (3, 10)]);
        }
        let acceptable = super::Quality::Acceptable;
        let optimal = super::Quality::Optimal;
        assert_eq!(graph.do_work(1), Ok(false));
        assert_eq!(qualities(&graph), [acceptable, super::Quality::Stale]);
        assert_eq!(graph.do_work(1), Ok(false));
        assert_eq!(qualities(&graph), [acceptable; 2]);
        assert_eq!(graph.do_work(1), Ok(false));
        assert_eq!(qualities(&graph), [acceptable; 2]);
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        assert_eq!(qualities(&graph), [optimal; 2]);
    }

    #[test]
    fn do_work_caps_the_cost_of_a_stale_cluster() {
        let limits = Limits {
            acceptable_cost: 0,
            ..LIMITS
        };
        let mut graph = TxGraph::new(limits, 1);
        for _ in 0..2 {
            let feerates: Vec<(i64, i32)> = (0..20).map(|i| (i * 7 % 11, 10)).collect();
            chain(&mut graph, &feerates);
        }
        let mut alone = graph.clone();
        alone.is_oversized(Level::Main);
        let (&id, cluster) = alone.main.clusters.iter().next().unwrap();
        let (_, cost) = cluster.linearized(id, 0, &limits, 1).unwrap();
        assert_eq!(graph.do_work(cost + 1), Ok(false));
        assert_eq!(qualities(&graph), [super::Quality::Acceptable; 2]);
    }

    #[test]
    fn diagrams_leave_out_clusters_that_staging_did_not_change() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let untouched = chain(&mut graph, &[(1, 10), (5, 10)]);
        let replaced = chain(&mut graph, &[(4, 10), (2, 10)]);
        let parent = add(&mut graph, &[(3, 10)])[0];
        graph.start_staging().unwrap();
        assert_eq!(graph.cluster(untouched[0], Level::Top), Ok(untouched));
        for id in replaced {
            graph.remove_transaction(id);
        }
        let child = add(&mut graph, &[(9, 20)])[0];
        graph.add_dependency(parent, child);
        let diagrams = graph.diagrams().unwrap();
        assert_eq!(diagrams.main, [fee(4, 10), fee(3, 10), fee(2, 10)]);
        assert_eq!(diagrams.staging, [fee(12, 30)]);
    }

    #[test]
    fn equal_feerate_chunks_order_by_size_then_by_key() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let keys = [5, 3, 9, 1];
        let ids = keys.map(|key| {
            let feerate = if key == 9 { fee(1, 10) } else { fee(2, 20) };
            graph.add_transaction(order_key(key), feerate).unwrap()
        });
        let better = add(&mut graph, &[(3, 10)])[0];
        assert_eq!(
            mined(&mut graph),
            [better, ids[2], ids[3], ids[1], ids[0]].map(|id| vec![id])
        );
        graph.remove_transaction(better);
        graph.add_dependency(ids[2], ids[3]);
        assert_eq!(
            mined(&mut graph),
            [ids[2], ids[1], ids[0], ids[3]].map(|id| vec![id])
        );
        let less = std::cmp::Ordering::Less;
        assert_eq!(graph.compare_main_order(ids[2], ids[1]), Ok(less));
        assert_eq!(graph.compare_main_order(ids[0], ids[3]), Ok(less));
        assert_eq!(
            graph.compare_main_order(ids[0], ids[0]),
            Ok(std::cmp::Ordering::Equal)
        );
        assert_eq!(
            graph.compare_main_order(ids[0], better),
            Err(Error::UnknownTransaction)
        );
    }

    #[test]
    fn chunks_of_one_cluster_compare_in_mining_order() {
        let mut graph = TxGraph::new(LIMITS, 1);
        chain(&mut graph, &[(9, 10), (7, 10), (7, 10), (1, 10)]);
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        let chunks: Vec<super::Chunk> = graph.main.chunks.iter().copied().collect();
        assert_eq!(chunks.len(), 4);
        for &[a, b] in chunks.array_windows() {
            assert!(a < b);
            assert_ne!(a, b);
        }
        let later = super::Chunk {
            cluster: chunks[0].cluster.next(),
            ..chunks[0]
        };
        assert!(chunks[0] < later);
        assert_ne!(chunks[0], later);
    }

    #[test]
    fn block_builder_skips_the_rest_of_a_cluster() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let first = chain(&mut graph, &[(9, 10), (7, 10), (1, 10)]);
        let second = chain(&mut graph, &[(8, 10), (2, 10)]);
        let mut builder = graph.block_builder().unwrap();
        assert_eq!(builder.current().unwrap().txs, [first[0]]);
        assert_eq!(builder.current().unwrap().txs, [first[0]]);
        builder.include();
        assert_eq!(builder.current().unwrap().txs, [second[0]]);
        builder.include();
        assert_eq!(builder.current().unwrap().txs, [first[1]]);
        builder.skip();
        assert_eq!(builder.current().unwrap().txs, [second[1]]);
        builder.skip();
        assert_eq!(builder.current(), None);
        builder.skip();
        assert_eq!(builder.current(), None);
    }

    #[test]
    fn block_builder_steps_over_a_skipped_cluster_without_a_read() {
        let mut graph = TxGraph::new(LIMITS, 1);
        chain(&mut graph, &[(9, 10), (8, 10)]);
        chain(&mut graph, &[(7, 10), (6, 10)]);
        let last = add(&mut graph, &[(5, 10)])[0];
        let mut builder = graph.block_builder().unwrap();
        builder.skip();
        builder.skip();
        assert_eq!(builder.current().unwrap().txs, [last]);
        let mut builder = graph.block_builder().unwrap();
        builder.skip();
        builder.include();
        builder.include();
        assert_eq!(builder.current().unwrap().txs, [last]);
    }

    #[test]
    #[should_panic(expected = "limits.tx_count")]
    fn a_cluster_limit_of_zero_transactions_is_refused() {
        graph(0, 1000);
    }

    #[test]
    fn distinct_clusters_count_each_cluster_once() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let a = chain(&mut graph, &[(9, 10), (7, 10), (1, 10)]);
        let b = chain(&mut graph, &[(8, 10), (2, 10)]);
        let count = |graph: &mut TxGraph, ids: &[TxId], level| {
            graph.distinct_cluster_count(ids, level).unwrap()
        };
        assert_eq!(count(&mut graph, &[], Level::Top), 0);
        assert_eq!(count(&mut graph, &[a[0], a[2]], Level::Top), 1);
        assert_eq!(count(&mut graph, &[a[0], b[1], a[1]], Level::Top), 2);
        graph.start_staging().unwrap();
        graph.remove_transaction(a[1]);
        graph.remove_transaction(a[2]);
        graph.add_dependency(a[0], b[0]);
        assert_eq!(count(&mut graph, &[a[0], a[2], b[1]], Level::Top), 1);
        assert_eq!(count(&mut graph, &[a[0], a[2], b[1]], Level::Main), 2);
    }

    #[test]
    fn memory_counts_transactions_and_clusters_of_main() {
        let mut graph = TxGraph::new(LIMITS, 1);
        assert_eq!(graph.main_memory_bytes(), 0);
        let ids = add(&mut graph, &[(1, 10), (2, 10), (3, 10)]);
        let separate = graph.main_memory_bytes();
        assert_eq!(separate, 3 * (super::CLUSTER_BYTES + super::TX_BYTES));
        graph.add_dependency(ids[0], ids[1]);
        let merged = graph.main_memory_bytes();
        assert_eq!(merged, 2 * super::CLUSTER_BYTES + 3 * super::TX_BYTES);
        graph.do_work(u64::MAX).unwrap();
        assert_eq!(graph.main_memory_bytes(), merged);
        graph.start_staging().unwrap();
        add(&mut graph, &[(1, 10)]);
        assert_eq!(graph.main_memory_bytes(), merged);
        graph.abort_staging().unwrap();
        for id in ids {
            graph.remove_transaction(id);
        }
        assert_eq!(graph.main_memory_bytes(), 0);
        assert_eq!([super::CLUSTER_BYTES, super::TX_BYTES], [256, 360]);
    }

    #[test]
    fn a_rejected_transaction_changes_nothing() {
        let mut graph = TxGraph::new(LIMITS, 1);
        add(&mut graph, &[(1, 10)]);
        let main = graph.main.clone();
        assert_eq!(
            graph.add_transaction(order_key(1), fee(1, 0)),
            Err(Error::Cluster(
                crate::cluster_linearize::Error::SizeOutOfRange
            ))
        );
        assert_eq!(graph.main, main);
    }

    #[test]
    fn random_operations_agree_with_the_model() {
        let mut rng = crate::cluster_linearize::Rng::new(3);
        for run in 0..200 {
            let mut data = Vec::new();
            for _ in 0..30 {
                data.extend(rng.next().to_le_bytes());
            }
            if run % 2 == 0 {
                data[0] = 0;
                data[1] = u8::try_from(run % 64).unwrap();
            }
            support::txgraph(&data);
        }
    }

    #[test]
    fn main_cluster_chunks_returns_mining_order_chunks() {
        let mut graph = TxGraph::new(LIMITS, 1);
        assert_eq!(graph.main_cluster_chunks(TxId(99)).unwrap(), None);

        let chain_split = chain(&mut graph, &[(50, 10), (10, 10)]);
        let split_chunks = graph.main_cluster_chunks(chain_split[0]).unwrap().unwrap();
        assert_eq!(split_chunks.len(), 2);
        assert_eq!(split_chunks[0].txs, vec![chain_split[0]]);
        assert_eq!(split_chunks[0].feerate, fee(50, 10));
        assert_eq!(split_chunks[1].txs, vec![chain_split[1]]);
        assert_eq!(split_chunks[1].feerate, fee(10, 10));
        assert_eq!(
            graph.main_cluster_chunks(chain_split[1]).unwrap(),
            Some(split_chunks)
        );

        let chain_merged = chain(&mut graph, &[(10, 10), (50, 10)]);
        let merged_chunks = graph.main_cluster_chunks(chain_merged[0]).unwrap().unwrap();
        assert_eq!(merged_chunks.len(), 1);
        assert_eq!(merged_chunks[0].txs, vec![chain_merged[0], chain_merged[1]]);
        assert_eq!(merged_chunks[0].feerate, fee(60, 20));
    }

    #[test]
    fn chunk_at_bounds_and_set_fee_preserve_cluster_chunk_cache() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let single = add(&mut graph, &[(10, 10)])[0];
        let single_loc = graph.view(Level::Main).find(single).unwrap();
        let single_cluster = graph.main.clusters.get(&single_loc.cluster).unwrap();
        let single_view = single_cluster.linearized_view().unwrap();
        assert_eq!(single_view.cached_chunks().len(), 1);
        assert_eq!(single_view.chunk_at(0).unwrap().feerate, fee(10, 10));
        assert_eq!(single_view.chunk_at(1), None);

        assert_eq!(graph.set_fee(single, 10), Ok(()));
        assert_eq!(
            graph.set_fee(single, crate::cluster_linearize::FEE_MAX + 1),
            Err(Error::Cluster(
                crate::cluster_linearize::Error::FeeOutOfRange
            ))
        );
        assert_eq!(graph.main_chunk_fee_rate(single), Ok(fee(10, 10)));

        assert_eq!(graph.set_fee(single, 25), Ok(()));
        assert_eq!(graph.main_chunk_fee_rate(single), Ok(fee(25, 10)));

        let ids = chain(&mut graph, &[(30, 10), (10, 10), (50, 10)]);
        graph.scope(Level::Main).settle();
        let loc = graph.view(Level::Main).find(ids[0]).unwrap();
        assert!(
            graph
                .main
                .clusters
                .get(&loc.cluster)
                .unwrap()
                .linearized_view()
                .is_none()
        );

        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        let before = graph.main.clusters.get(&loc.cluster).unwrap().clone();
        assert_eq!(graph.set_fee(ids[0], 30), Ok(()));
        assert_eq!(graph.main.clusters.get(&loc.cluster).unwrap(), &before);

        let view = before.linearized_view().unwrap();
        assert_eq!(view.cached_chunks().len(), 2);
        assert_eq!(view.chunk_at(0).unwrap().start, 0);
        assert_eq!(view.chunk_at(0).unwrap().feerate, fee(30, 10));
        assert_eq!(view.chunk_at(1).unwrap().start, 1);
        assert_eq!(view.chunk_at(1).unwrap().feerate, fee(60, 20));
        assert_eq!(view.chunk_at(2).unwrap().start, 1);
        assert_eq!(view.chunk_at(2).unwrap().feerate, fee(60, 20));
        assert_eq!(view.chunk_at(3), None);
        assert_eq!(view.chunk_at(4), None);

        assert_eq!(graph.set_fee(ids[2], 5), Ok(()));
        assert!(
            graph
                .main
                .clusters
                .get(&loc.cluster)
                .unwrap()
                .linearized_view()
                .is_none()
        );
        assert_eq!(graph.do_work(u64::MAX), Ok(true));
        let split = graph
            .main
            .clusters
            .get(&loc.cluster)
            .unwrap()
            .linearized_view()
            .unwrap();
        assert_eq!(split.cached_chunks().len(), 3);
        assert_eq!(split.chunk_at(0).unwrap().feerate, fee(30, 10));
        assert_eq!(split.chunk_at(1).unwrap().feerate, fee(10, 10));
        assert_eq!(split.chunk_at(2).unwrap().feerate, fee(5, 10));
        assert_eq!(split.chunk_at(3), None);
    }

    #[test]
    fn fuzz_seeds_agree_with_the_model() {
        let directory = concat!(env!("CARGO_MANIFEST_DIR"), "/fuzz/corpus/txgraph");
        let mut seeds = 0;
        for entry in std::fs::read_dir(directory).unwrap() {
            support::txgraph(&std::fs::read(entry.unwrap().path()).unwrap());
            seeds += 1;
        }
        assert!(seeds >= 8, "{seeds}");
    }

    #[test]
    fn descendants_bounded_stops_above_limit() {
        let mut graph = TxGraph::new(LIMITS, 1);
        let chain_a = chain(&mut graph, &[(10, 10); 60]);
        let chain_b = chain(&mut graph, &[(10, 10); 50]);

        let exact = graph
            .descendants_bounded(&[chain_a[0], chain_b[0]], Level::Main, 110)
            .unwrap()
            .unwrap();
        assert_eq!(exact.len(), 110);
        assert_eq!(
            graph.descendants_bounded(&[chain_a[0], chain_b[0]], Level::Main, 109),
            Ok(None)
        );

        let overlapping = graph
            .descendants_bounded(&[chain_a[0], chain_a[10]], Level::Main, 60)
            .unwrap()
            .unwrap();
        assert_eq!(overlapping.len(), 60);
        assert_eq!(
            graph.descendants_bounded(&[chain_a[0], chain_a[10]], Level::Main, 59),
            Ok(None)
        );
    }
}
