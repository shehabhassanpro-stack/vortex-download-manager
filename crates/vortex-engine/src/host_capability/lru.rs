//! Zero-`unsafe`, `O(1)` access-ordered slab-indexed doubly-linked [`BoundedLruMap`] (`C2-010`).

use std::collections::HashMap;
use std::hash::Hash;

#[derive(Debug)]
struct LruNode<K, V> {
    key: K,
    value: V,
    prev: Option<usize>,
    next: Option<usize>,
}

/// Fixed-capacity `O(1)` access-ordered LRU map built strictly in safe Rust (`#![forbid(unsafe_code)]`).
#[derive(Debug)]
pub(super) struct BoundedLruMap<K, V> {
    capacity: usize,
    nodes: Vec<Option<LruNode<K, V>>>,
    free_slots: Vec<usize>,
    index: HashMap<K, usize>,
    head: Option<usize>,
    tail: Option<usize>,
}

impl<K: Eq + Hash + Clone, V> BoundedLruMap<K, V> {
    pub(super) fn with_capacity(capacity: usize) -> Self {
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

    #[cfg(any(test, feature = "test-utils"))]
    pub(super) fn len(&self) -> usize {
        self.index.len()
    }

    /// Looks up `key` in `O(1)` and promotes it to MRU (`head`).
    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = *self.index.get(key)?;
        self.move_to_front(idx);
        self.nodes
            .get_mut(idx)
            .and_then(Option::as_mut)
            .map(|n| &mut n.value)
    }

    /// Inserts or updates `key` at MRU (`head`), evicting LRU (`tail`) in `O(1)` when at capacity.
    pub(super) fn insert(&mut self, key: K, value: V) {
        if let Some(&idx) = self.index.get(&key) {
            if let Some(Some(node)) = self.nodes.get_mut(idx) {
                node.value = value;
            }
            self.move_to_front(idx);
            return;
        }
        if self.index.len() >= self.capacity {
            self.evict_tail();
        }
        let slot = self.alloc_slot(LruNode {
            key: key.clone(),
            value,
            prev: None,
            next: None,
        });
        self.index.insert(key, slot);
        self.push_front(slot);
    }

    /// Removes `key` in `O(1)` and recycles its slab slot.
    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.index.remove(key)?;
        self.unlink(idx);
        let removed = self.nodes.get_mut(idx).and_then(Option::take)?;
        self.free_slots.push(idx);
        Some(removed.value)
    }

    fn alloc_slot(&mut self, node: LruNode<K, V>) -> usize {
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
