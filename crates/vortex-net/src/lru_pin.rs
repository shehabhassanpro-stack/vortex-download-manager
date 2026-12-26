//! Zero-`unsafe`, `O(1)` access-ordered slab-indexed [`BoundedLruMap`] and FQDN normalization
//! eliminating `.clear()` wipe-alls and trailing-dot DNS-rebinding bypasses (`C3-008` / `TH-26`).

use std::hash::Hash;

use rustc_hash::{FxBuildHasher, FxHashMap};

/// Maximum public-pinned hosts retained in `O(1)` LRU (`C3-008` / `BP01 §4.3`).
pub const MAX_PUBLIC_PINNED_HOSTS: usize = 4_096;

/// Maximum quarantined slow/failing CDN edge IPs retained (`C3-008` / `BP01 §4.3`).
pub const MAX_QUARANTINED_IPS: usize = 2_048;

/// Maximum per-host round-robin IP striping cursors retained (`C3-008`).
pub const MAX_HOST_RR_CURSORS: usize = 2_048;

/// Maximum per-host RTT `WindowedMinFilter` entries retained (`C3-008`).
pub const MAX_HOST_MIN_FILTERS: usize = 1_024;

/// Maximum distinct origins held in the idle HTTP/1.1 Keep-Alive pool (`C3-008`).
pub const MAX_IDLE_HTTP1_ORIGINS: usize = 512;

/// Maximum distinct origins held in the active HTTP/2 pool (`C3-008`).
pub const MAX_ACTIVE_HTTP2_ORIGINS: usize = 512;

/// Maximum per-host entries tracked by [`crate::HostCircuitBreaker`] (`C3-008`).
pub const MAX_CIRCUIT_BREAKER_HOSTS: usize = 1_024;

/// Normalizes a hostname / FQDN by trimming outer whitespace, stripping IPv6 brackets `[`/`]`,
/// stripping all trailing DNS root dots (`.`), and folding ASCII to lowercase (`C3-008`).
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

/// Safe `O(1)` access-ordered bounded LRU map backed by `FxHashMap`
/// and a slab-allocated doubly-linked list (zero `unsafe`, zero `.clear()` wipe-alls — `C3-008`).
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
    /// Returns the previous value if `key` was already present.
    pub fn insert(&mut self, key: K, value: V) -> Option<V> {
        if let Some(&idx) = self.index.get(&key) {
            let prev = self
                .nodes
                .get_mut(idx)
                .and_then(Option::as_mut)
                .map(|node| std::mem::replace(&mut node.value, value));
            self.move_to_front(idx);
            return prev;
        }
        if self.index.len() >= self.capacity {
            self.evict_tail();
        }
        let slot = self.alloc_slot(LruSlot {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        });
        self.index.insert(key, slot);
        self.push_front(slot);
        None
    }

    /// Removes `key` in `O(1)` and recycles its slab slot.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.index.remove(key)?;
        self.unlink(idx);
        let removed = self.nodes.get_mut(idx).and_then(Option::take)?;
        self.free_slots.push(idx);
        Some(removed.value)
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

    fn evict_tail(&mut self) {
        let Some(tail_idx) = self.tail else {
            return;
        };
        self.unlink(tail_idx);
        if let Some(Some(node)) = self.nodes.get_mut(tail_idx).map(Option::take) {
            self.index.remove(&node.key);
            self.free_slots.push(tail_idx);
        }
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
    fn bounded_lru_evicts_tail_and_preserves_promoted_entries() {
        let mut lru = BoundedLruMap::with_capacity(3);
        lru.insert("a".to_owned(), 1_u32);
        lru.insert("b".to_owned(), 2);
        lru.insert("c".to_owned(), 3);
        assert_eq!(lru.get(&"a".to_owned()), Some(&1));

        lru.insert("d".to_owned(), 4);
        assert_eq!(lru.len(), 3);
        assert!(lru.contains_key(&"a".to_owned()));
        assert!(!lru.contains_key(&"b".to_owned()));
        assert!(lru.contains_key(&"c".to_owned()));
        assert!(lru.contains_key(&"d".to_owned()));

        lru.retain(|_, v| *v % 2 == 1);
        assert_eq!(lru.len(), 2);
        assert_eq!(lru.remove(&"a".to_owned()), Some(1));
        assert_eq!(lru.len(), 1);
    }

    #[test]
    fn normalize_fqdn_strips_brackets_trailing_dots_and_case() {
        assert_eq!(
            normalize_fqdn(" Rebind-Target.Example... "),
            "rebind-target.example"
        );
        assert_eq!(normalize_fqdn("[::1]"), "::1");
        assert_eq!(normalize_fqdn("LOCALHOST."), "localhost");
    }
}
