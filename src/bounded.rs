//! A set with a hard entry budget, for verification caches.
//!
//! Two generations: new entries go into `hot`; when `hot` is full the
//! generations rotate (`hot` becomes `warm`, the old `warm` is dropped,
//! its allocation reused) and the entry goes into the now-empty `hot`. A
//! hit in `warm` is promoted to `hot`, so an entry in use (a transaction
//! waiting in the mempool, then confirmed) survives rotations while the
//! rest ages out. Memory is bounded at all times, eviction drops a
//! generation at a time rather than everything at once, and steady state
//! allocates nothing.

use std::collections::HashSet;
use std::hash::Hash;

#[derive(Clone, Debug)]
pub struct BoundedSet<T> {
    hot: HashSet<T>,
    warm: HashSet<T>,
    /// Entries per generation; 0 disables the set.
    gen_cap: usize,
}

impl<T: Eq + Hash + Clone> BoundedSet<T> {
    /// A set holding at most `cap` entries (rounded up to an even number;
    /// `0` holds nothing).
    pub fn new(cap: usize) -> Self {
        BoundedSet {
            hot: HashSet::new(),
            warm: HashSet::new(),
            gen_cap: cap.div_ceil(2),
        }
    }

    /// The most entries it can hold.
    pub fn capacity(&self) -> usize {
        self.gen_cap.saturating_mul(2)
    }

    pub fn len(&self) -> usize {
        self.hot.len() + self.warm.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether `k` is held, without changing anything.
    pub fn contains(&self, k: &T) -> bool {
        self.hot.contains(k) || self.warm.contains(k)
    }

    /// Whether `k` is held; a hit in the older generation is promoted, so
    /// it outlives the next rotation.
    pub fn check(&mut self, k: &T) -> bool {
        if self.hot.contains(k) {
            return true;
        }
        if self.warm.remove(k) {
            self.put(k.clone());
            return true;
        }
        false
    }

    pub fn insert(&mut self, k: T) {
        if self.gen_cap == 0 || self.hot.contains(&k) {
            return;
        }
        self.warm.remove(&k);
        self.put(k);
    }

    /// Remove `k`; whether it was held.
    pub fn remove(&mut self, k: &T) -> bool {
        self.hot.remove(k) | self.warm.remove(k)
    }

    fn put(&mut self, k: T) {
        if self.hot.len() >= self.gen_cap {
            std::mem::swap(&mut self.hot, &mut self.warm);
            self.hot.clear();
        }
        self.hot.insert(k);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn holds_at_most_its_capacity() {
        let mut s = BoundedSet::new(4);
        for i in 0..100u32 {
            s.insert(i);
            assert!(s.len() <= 4, "{}", s.len());
        }
        // The newest generation and the one before it remain.
        assert!(s.contains(&99) && s.contains(&98) && s.contains(&97) && s.contains(&96));
        assert!(!s.contains(&95));
    }

    #[test]
    fn a_hit_survives_rotations() {
        let mut s = BoundedSet::new(4);
        s.insert(0u32);
        for i in 1..50u32 {
            assert!(s.check(&0), "lost at {i}");
            s.insert(i);
        }
    }

    #[test]
    fn without_hits_entries_age_out() {
        let mut s = BoundedSet::new(4);
        s.insert(0u32);
        for i in 1..5u32 {
            s.insert(i);
        }
        assert!(!s.contains(&0));
    }

    #[test]
    fn zero_holds_nothing_and_one_still_works() {
        let mut s = BoundedSet::new(0);
        s.insert(1u32);
        assert!(!s.check(&1) && s.is_empty());
        let mut s = BoundedSet::new(1);
        for i in 0..10u32 {
            s.insert(i);
            assert!(s.contains(&i) && s.len() <= 2);
        }
    }

    /// A hit in `warm` while `hot` is full: the generations rotate, the
    /// hit survives in the new `hot`, and the budget holds.
    #[test]
    fn a_hit_while_hot_is_full_survives_the_rotation() {
        let mut s = BoundedSet::new(4);
        for i in 0..4u32 {
            s.insert(i); // warm {0, 1}, hot {2, 3}
        }
        assert!(s.check(&0)); // promotion rotates: warm {2, 3}, hot {0}
        assert!(s.contains(&0) && s.len() <= 4);
        assert!(s.contains(&2) && s.contains(&3) && !s.contains(&1));
    }

    #[test]
    fn the_largest_budget_doesnt_overflow() {
        let s = BoundedSet::<u32>::new(usize::MAX);
        assert_eq!(s.capacity(), usize::MAX);
    }

    #[test]
    fn insert_and_remove_dont_double_count() {
        let mut s = BoundedSet::new(4);
        s.insert(1u32);
        s.insert(2);
        s.insert(3); // rotates: 1, 2 warm
        s.insert(1); // moved back to hot, not duplicated
        assert_eq!(s.len(), 3);
        assert!(s.remove(&1) && !s.contains(&1));
        assert!(!s.remove(&1));
    }
}
