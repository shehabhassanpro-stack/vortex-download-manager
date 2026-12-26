//! Zero-`unsafe`, `O(1)` access-ordered slab-indexed [`BoundedLruMap`] and FQDN normalization
//! eliminating `.clear()` wipe-alls and trailing-dot DNS-rebinding bypasses (`C3-022` / `TH-26`).

use std::hash::Hash;

use rustc_hash::{FxBuildHasher, FxHashMap};

/// Maximum public-pinned hosts retained in `O(1)` LRU (`C3-022` / `BP01 §2.5`).
pub const MAX_PUBLIC_PINNED_HOSTS: usize = 4_096;

/// Maximum quarantined slow/failing peer IPs retained (`C3-022` / `BP01 §2.5`).
pub const MAX_QUARANTINED_IPS: usize = 2_048;

/// Maximum per-host round-robin IP striping cursors retained (`C3-022`).
pub const MAX_HOST_RR_CURSORS: usize = 2_048;

/// Maximum per-origin RTT `WindowedMinFilter` entries retained (`C3-025`).
pub const MAX_HOST_MIN_FILTERS: usize = 1_024;

/// Maximum per-origin `EPSV`/`CWD` capability cache entries retained (`C3-023`).
pub const MAX_ORIGIN_CAPABILITIES: usize = 1_024;

/// Maximum distinct authenticated FTP origins held in `FtpControlPool` (`C3-025`).
pub const MAX_POOL_ORIGINS: usize = 128;

/// Normalizes a hostname / FQDN by trimming outer whitespace, stripping IPv6 brackets `[`/`]`,
/// stripping all trailing DNS root dots (`.`), and folding ASCII to lowercase (`C3-022`).
#[must_use]
pub fn normalize_fqdn(host: &str) -> String {
    host.trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase()
}

#[derive(Debug)]
struct LruSlot<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe `O(1)` access-ordered bounded LRU map backed by `FxHashMap` and a slab-allocated
/// doubly-linked list (zero `unsafe`, zero `.clear()` wipe-alls — `C3-022`).
#[derive(Debug)]
pub struct BoundedLruMap<K, V> {
    capacity: usize,
    nodes: Vec<Option<LruSlot<K, V>>>,
    free_slots: Vec<usize>,
    index: FxHashMap<K, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> BoundedLruMap<K, V> {
    /// Creates an empty [`BoundedLruMap`] with strict maximum `capacity` (floored at `1`).
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            nodes: Vec::new(),
            free_slots: Vec::new(),
            index: FxHashMap::with_capacity_and_hasher(cap.min(64), FxBuildHasher),
            head: None,
            tail: None,
        }
    }

    /// Current number of live entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.index.len()
    }

    /// Returns `true` when the map holds zero entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.index.is_empty()
    }

    /// Configured maximum capacity.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }

    /// Returns `true` if `key` is currently present without altering recency order.
    #[must_use]
    pub fn contains_key(&self, key: &K) -> bool {
        self.index.contains_key(key)
    }

    /// Iterates over all live values without altering recency order.
    pub fn values(&self) -> impl Iterator<Item = &V> {
        self.nodes
            .iter()
            .filter_map(|slot| slot.as_ref().map(|n| &n.value))
    }

    /// Looks up `key` without modifying recency order.
    #[must_use]
    pub fn peek(&self, key: &K) -> Option<&V> {
        let idx = *self.index.get(key)?;
        self.nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|n| &n.value)
    }

    /// Looks up `key` in `O(1)` and promotes it to MRU (`head`).
    pub fn get(&mut self, key: &K) -> Option<&V> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|n| &n.value)
    }

    /// Mutably looks up `key` in `O(1)` and promotes it to MRU (`head`).
    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|n| &mut n.value)
    }

    /// Inserts or updates `key` at MRU (`head`), evicting LRU (`tail`) in `O(1)` when at capacity.
    /// Returns the evicted `(key, value)` pair if a distinct entry was evicted, or `None`.
    pub fn insert(&mut self, key: K, value: V) -> Option<(K, V)> {
        if let Some(&idx) = self.index.get(&key) {
            if let Some(Some(node)) = self.nodes.get_mut(idx) {
                node.value = value;
            }
            self.move_to_front(idx);
            return None;
        }
        let evicted = if self.index.len() >= self.capacity {
            self.evict_tail()
        } else {
            None
        };
        let slot = self.alloc_slot(LruSlot {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        });
        self.index.insert(key, slot);
        self.push_front(slot);
        evicted
    }

    /// Removes `key` in `O(1)` and recycles its slab slot.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.index.remove(key)?;
        self.unlink(idx);
        let removed = self.nodes.get_mut(idx).and_then(Option::take)?;
        self.free_slots.push(idx);
        Some(removed.value)
    }

    /// Drains every live value in MRU-to-LRU order, leaving the map empty.
    pub fn drain_values(&mut self) -> Vec<V> {
        let mut out = Vec::with_capacity(self.index.len());
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let next_idx = self
                .nodes
                .get(idx)
                .and_then(Option::as_ref)
                .and_then(|n| n.next);
            if let Some(Some(removed)) = self.nodes.get_mut(idx).map(Option::take) {
                self.index.remove(&removed.key);
                self.free_slots.push(idx);
                out.push(removed.value);
            }
            cursor = next_idx;
        }
        self.head = None;
        self.tail = None;
        out
    }

    /// Retains only entries satisfying `predicate`, unlinking and recycling removed slots cleanly.
    pub fn retain<F>(&mut self, mut predicate: F)
    where
        F: FnMut(&K, &mut V) -> bool,
    {
        let mut cursor = self.head;
        while let Some(idx) = cursor {
            let (next_idx, keep) = match self.nodes.get_mut(idx).and_then(Option::as_mut) {
                Some(node) => (node.next, predicate(&node.key, &mut node.value)),
                None => (None, true),
            };
            if !keep {
                self.unlink(idx);
                if let Some(Some(removed)) = self.nodes.get_mut(idx).map(Option::take) {
                    self.index.remove(&removed.key);
                    self.free_slots.push(idx);
                }
            }
            cursor = next_idx;
        }
    }

    fn alloc_slot(&mut self, node: LruSlot<K, V>) -> usize {
        if let Some(slot) = self.free_slots.pop()
            && let Some(cell) = self.nodes.get_mut(slot)
        {
            *cell = Some(node);
            return slot;
        }
        let idx = self.nodes.len();
        self.nodes.push(Some(node));
        idx
    }

    fn evict_tail(&mut self) -> Option<(K, V)> {
        let tail_idx = self.tail?;
        self.unlink(tail_idx);
        let node = self.nodes.get_mut(tail_idx).and_then(Option::take)?;
        self.index.remove(&node.key);
        self.free_slots.push(tail_idx);
        Some((node.key, node.value))
    }

    fn move_to_front(&mut self, idx: usize) {
        if self.head == Some(idx) {
            return;
        }
        self.unlink(idx);
        self.push_front(idx);
    }

    fn push_front(&mut self, idx: usize) {
        let old_head = self.head;
        if let Some(Some(node)) = self.nodes.get_mut(idx) {
            node.prev = None;
            node.next = old_head;
        }
        if let Some(h) = old_head
            && let Some(Some(head_node)) = self.nodes.get_mut(h)
        {
            head_node.prev = Some(idx);
        }
        self.head = Some(idx);
        if self.tail.is_none() {
            self.tail = Some(idx);
        }
    }

    fn unlink(&mut self, idx: usize) {
        let Some((prev, next)) = self
            .nodes
            .get(idx)
            .and_then(Option::as_ref)
            .map(|n| (n.prev, n.next))
        else {
            return;
        };
        if let Some(p) = prev {
            if let Some(Some(pn)) = self.nodes.get_mut(p) {
                pn.next = next;
            }
        } else {
            self.head = next;
        }
        if let Some(n) = next {
            if let Some(Some(nn)) = self.nodes.get_mut(n) {
                nn.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(Some(node)) = self.nodes.get_mut(idx) {
            node.prev = None;
            node.next = None;
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn bounded_lru_evicts_tail_and_normalizes_fqdn() {
        let mut lru = BoundedLruMap::with_capacity(2);
        assert!(lru.insert("a".to_owned(), 1_u8).is_none());
        assert!(lru.insert("b".to_owned(), 2).is_none());
        assert_eq!(lru.get(&"a".to_owned()), Some(&1));
        assert_eq!(lru.insert("c".to_owned(), 3), Some(("b".to_owned(), 2)));
        assert!(lru.contains_key(&"a".to_owned()));
        assert!(!lru.contains_key(&"b".to_owned()));
        assert_eq!(lru.drain_values(), vec![3, 1]);
        assert!(lru.is_empty());
        assert_eq!(normalize_fqdn(" Files.Example.Org.. "), "files.example.org");
        assert_eq!(normalize_fqdn("[::1]"), "::1");
    }
}
