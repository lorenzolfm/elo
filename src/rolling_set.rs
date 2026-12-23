#[derive(Clone, Debug)]
pub(crate) struct RollingSet<T, const COUNT_MAX: usize> {
    order: std::collections::VecDeque<T>,
    items: std::collections::HashSet<T>,
}

impl<T, const COUNT_MAX: usize> Default for RollingSet<T, COUNT_MAX> {
    fn default() -> Self {
        const { assert!(COUNT_MAX >= 1) };
        RollingSet {
            order: std::collections::VecDeque::new(),
            items: std::collections::HashSet::new(),
        }
    }
}

impl<T: Copy + Eq + std::hash::Hash, const COUNT_MAX: usize> RollingSet<T, COUNT_MAX> {
    pub(crate) fn contains(&self, item: &T) -> bool {
        self.items.contains(item)
    }

    pub(crate) fn insert(&mut self, item: T) -> bool {
        if !self.items.insert(item) {
            return false;
        }
        self.order.push_back(item);
        if self.order.len() > COUNT_MAX
            && let Some(oldest) = self.order.pop_front()
        {
            assert!(self.items.remove(&oldest));
        }
        assert_eq!(self.order.len(), self.items.len());
        assert!(self.order.len() <= COUNT_MAX);
        true
    }

    pub(crate) fn clear(&mut self) {
        self.order.clear();
        self.items.clear();
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_full_set_forgets_its_oldest_item() {
        let mut set = super::RollingSet::<u8, 3>::default();
        assert!([1, 2, 3].into_iter().all(|item| set.insert(item)));
        assert!(!set.insert(1));
        assert!(set.insert(4));
        assert_eq!(
            [1, 2, 3, 4].map(|item| set.contains(&item)),
            [false, true, true, true]
        );
        set.clear();
        assert!(!set.contains(&4));
        assert!(set.insert(4));
    }
}
