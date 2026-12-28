//! Safe (`#![forbid(unsafe_code)]`) `O(1)` access-ordered slab-indexed [`BoundedLruMap`] backed
//! exclusively by `std::collections::HashMap` (zero extra external crates — `C3-043`).

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug)]
struct LruSlot<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Safe `O(1)` access-ordered bounded LRU map eliminating unbounded map growth and `.clear()`
/// wipe-alls (`C3-043`, `BP01 §2.3` / `§2.5`).
#[derive(Debug)]
pub struct BoundedLruMap<K, V> {
    capacity: usize,
    nodes: Vec<Option<LruSlot<K, V>>>,
    free_slots: Vec<usize>,
    index: HashMap<K, usize>,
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
            index: HashMap::with_capacity(cap.min(64)),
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

    /// Inserts or updates `key` at MRU (`head`), evicting LRU (`tail`) in `O(1)` when at capacity.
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
    fn bounded_lru_evicts_least_recently_used_entry() {
        let mut map = BoundedLruMap::with_capacity(2);
        map.insert("k1".to_owned(), 1_u32);
        map.insert("k2".to_owned(), 2);
        assert_eq!(map.get(&"k1".to_owned()), Some(&1));
        map.insert("k3".to_owned(), 3);
        assert_eq!(map.len(), 2);
        assert_eq!(map.peek(&"k2".to_owned()), None);
        assert_eq!(map.peek(&"k1".to_owned()), Some(&1));
        assert_eq!(map.peek(&"k3".to_owned()), Some(&3));
    }
}
