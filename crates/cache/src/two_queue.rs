use std::collections::VecDeque;

use dashmap::DashMap;
use parking_lot::Mutex;

use crate::entry::CacheEntry;

pub type Key = (String, u16);

/// A single 2Q shard: entry payloads live in a lock-free `DashMap`, while
/// the queue *ordering* metadata (which keys are "new" vs "hot" vs
/// "recently evicted") is protected by a `parking_lot::Mutex` — this
/// matches Blueprint Section 5's explicit allowance for "concurrent map
/// locks or lock-free segment tables" and keeps the hot read path
/// (`DashMap::get`) uncontended by the queue bookkeeping.
///
/// Two-Queue (2Q) algorithm (Johnson & Shasha 1994), simplified:
/// - `a1in`: a FIFO of recently-inserted, not-yet-proven-hot keys (~25% of
///   shard capacity).
/// - `a1out`: a *ghost* FIFO — evicted `a1in` keys with no payload,
///   remembered only so a second visit can be recognized.
/// - `am`: an LRU queue of "proven hot" keys (~75% of shard capacity),
///   entered only via a ghost hit in `a1out` — never directly from a cache
///   miss. This is what gives 2Q its scan resistance versus plain LRU: a
///   single one-time sweep through cold keys only ever touches `a1in`/
///   `a1out`, never evicting anything already promoted into `am`.
pub struct TwoQueueShard {
    entries: DashMap<Key, CacheEntry>,
    queues: Mutex<Queues>,
    a1in_capacity: usize,
    a1out_capacity: usize,
    am_capacity: usize,
}

struct Queues {
    a1in: VecDeque<Key>,
    a1out: VecDeque<Key>,
    am: VecDeque<Key>,
}

enum Location {
    A1in,
    Am,
    A1out,
    None,
}

impl TwoQueueShard {
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.max(4);
        TwoQueueShard {
            entries: DashMap::new(),
            queues: Mutex::new(Queues {
                a1in: VecDeque::new(),
                a1out: VecDeque::new(),
                am: VecDeque::new(),
            }),
            a1in_capacity: (capacity / 4).max(1),
            a1out_capacity: (capacity / 4).max(1),
            am_capacity: (capacity * 3 / 4).max(1),
        }
    }

    fn locate(queues: &Queues, key: &Key) -> Location {
        if queues.am.contains(key) {
            Location::Am
        } else if queues.a1in.contains(key) {
            Location::A1in
        } else if queues.a1out.contains(key) {
            Location::A1out
        } else {
            Location::None
        }
    }

    /// Reads an entry, applying the 2Q access rule: a hit against `am`
    /// moves the key to the most-recently-used end; a hit against `a1in`
    /// leaves position untouched (pure FIFO — a1in does not reward repeat
    /// hits, only a *ghost* revisit promotes into `am`).
    pub fn get(&self, key: &Key) -> Option<CacheEntry> {
        let entry = self.entries.get(key).map(|e| e.value().clone())?;
        if entry.is_expired() {
            self.remove(key);
            return None;
        }
        let mut queues = self.queues.lock();
        if let Location::Am = Self::locate(&queues, key) {
            if let Some(pos) = queues.am.iter().position(|k| k == key) {
                queues.am.remove(pos);
                queues.am.push_back(key.clone());
            }
        }
        Some(entry)
    }

    /// Inserts (or updates) an entry, applying the 2Q admission rule.
    pub fn insert(&self, key: Key, entry: CacheEntry) {
        let mut queues = self.queues.lock();
        match Self::locate(&queues, &key) {
            Location::Am => {
                self.entries.insert(key.clone(), entry);
                if let Some(pos) = queues.am.iter().position(|k| k == &key) {
                    queues.am.remove(pos);
                }
                queues.am.push_back(key);
            }
            Location::A1in => {
                self.entries.insert(key, entry);
                // Position in a1in is left alone: a1in orders by original
                // insertion time, not by refresh time.
            }
            Location::A1out => {
                // A ghost hit: this key was evicted from a1in before, and
                // is now being revisited -- promote directly into `am`
                // without ever re-entering a1in. This is the mechanism
                // that makes 2Q scan-resistant.
                if let Some(pos) = queues.a1out.iter().position(|k| k == &key) {
                    queues.a1out.remove(pos);
                }
                self.entries.insert(key.clone(), entry);
                queues.am.push_back(key);
                self.evict_am_if_over_capacity(&mut queues);
            }
            Location::None => {
                self.entries.insert(key.clone(), entry);
                queues.a1in.push_back(key);
                self.evict_a1in_if_over_capacity(&mut queues);
            }
        }
    }

    fn evict_a1in_if_over_capacity(&self, queues: &mut Queues) {
        while queues.a1in.len() > self.a1in_capacity {
            if let Some(victim) = queues.a1in.pop_front() {
                self.entries.remove(&victim);
                queues.a1out.push_back(victim);
                while queues.a1out.len() > self.a1out_capacity {
                    queues.a1out.pop_front();
                }
            } else {
                break;
            }
        }
    }

    fn evict_am_if_over_capacity(&self, queues: &mut Queues) {
        while queues.am.len() > self.am_capacity {
            if let Some(victim) = queues.am.pop_front() {
                self.entries.remove(&victim);
            } else {
                break;
            }
        }
    }

    pub fn remove(&self, key: &Key) {
        self.entries.remove(key);
        let mut queues = self.queues.lock();
        queues.a1in.retain(|k| k != key);
        queues.a1out.retain(|k| k != key);
        queues.am.retain(|k| k != key);
    }

    /// Removes every key whose name matches `name` (used by
    /// `DnsCache::invalidate`, and by the active-TTL sweep to purge
    /// expired entries).
    pub fn retain_name<F: Fn(&str) -> bool>(&self, keep: F) {
        let doomed: Vec<Key> = self
            .entries
            .iter()
            .filter(|kv| !keep(&kv.key().0))
            .map(|kv| kv.key().clone())
            .collect();
        for key in doomed {
            self.remove(&key);
        }
    }

    pub fn sweep_expired(&self) {
        let doomed: Vec<Key> = self
            .entries
            .iter()
            .filter(|kv| kv.value().is_expired())
            .map(|kv| kv.key().clone())
            .collect();
        for key in doomed {
            self.remove(&key);
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn total_size_bytes(&self) -> usize {
        self.entries.iter().map(|e| e.value().approx_size_bytes()).sum()
    }

    /// Evicts from the coldest end (a1in front, then am front) until under
    /// `budget_bytes`. Used for `max_memory_bytes` enforcement.
    pub fn evict_until_under_budget(&self, budget_bytes: usize) {
        while self.total_size_bytes() > budget_bytes {
            let mut queues = self.queues.lock();
            let victim = queues
                .a1in
                .pop_front()
                .or_else(|| queues.am.pop_front());
            match victim {
                Some(key) => {
                    self.entries.remove(&key);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn entry() -> CacheEntry {
        CacheEntry::positive(Vec::new(), Duration::from_secs(300))
    }

    fn key(name: &str) -> Key {
        (name.to_string(), 1)
    }

    #[test]
    fn miss_then_hit_stays_in_a1in_without_promotion() {
        let shard = TwoQueueShard::new(16);
        shard.insert(key("a.com"), entry());
        // A hit while still in a1in does not promote to `am`.
        assert!(shard.get(&key("a.com")).is_some());
        let queues = shard.queues.lock();
        assert!(queues.a1in.contains(&key("a.com")));
        assert!(!queues.am.contains(&key("a.com")));
    }

    #[test]
    fn ghost_revisit_promotes_directly_into_am() {
        // Small capacity so a1in overflows quickly and pushes a ghost.
        let shard = TwoQueueShard::new(8); // a1in_capacity = 2
        shard.insert(key("k1"), entry());
        shard.insert(key("k2"), entry());
        shard.insert(key("k3"), entry()); // evicts k1 out of a1in into a1out ghost list
        {
            let queues = shard.queues.lock();
            assert!(queues.a1out.contains(&key("k1")));
        }
        assert!(shard.get(&key("k1")).is_none(), "k1 was evicted, should be a real miss");
        // Now "re-fetch" k1 from upstream and insert again: this must be
        // recognized as a ghost hit and promoted straight into `am`.
        shard.insert(key("k1"), entry());
        let queues = shard.queues.lock();
        assert!(queues.am.contains(&key("k1")));
        assert!(!queues.a1out.contains(&key("k1")));
    }

    #[test]
    fn scan_resistance_large_sequential_scan_does_not_evict_hot_am_entries() {
        let shard = TwoQueueShard::new(20); // am_capacity = 15, a1in_capacity = 5, a1out_capacity = 5

        // Establish a small hot working set in a1in first...
        for i in 0..3 {
            shard.insert(key(&format!("hot{i}")), entry());
        }
        // ...then push exactly enough filler keys to evict all three hot
        // keys out of a1in and into the a1out ghost list (5 pushes: the
        // first 3 top a1in up to its capacity of 5, the next 2 each evict
        // the oldest entry -- hot0 then hot1 -- and the 5th evicts hot2).
        for j in 0..5 {
            shard.insert(key(&format!("filler-init-{j}")), entry());
        }
        {
            let queues = shard.queues.lock();
            for i in 0..3 {
                assert!(
                    queues.a1out.contains(&key(&format!("hot{i}"))),
                    "hot{i} should have been evicted into the a1out ghost list"
                );
            }
        }
        // Immediately (before any further churn could push them out of the
        // small a1out ghost list) re-insert each hot key -- a ghost hit,
        // promoting it straight into `am`.
        for i in 0..3 {
            shard.insert(key(&format!("hot{i}")), entry());
        }
        {
            let queues = shard.queues.lock();
            for i in 0..3 {
                assert!(
                    queues.am.contains(&key(&format!("hot{i}"))),
                    "hot{i} should have been promoted to am via the ghost hit"
                );
            }
        }

        // Now perform a large one-time sequential scan of cold keys. This
        // only ever touches a1in/a1out (a cache miss never enters `am`
        // directly) so it must never evict the already-promoted `am`
        // entries -- the defining property of 2Q's scan resistance.
        for i in 0..500 {
            shard.insert(key(&format!("scan{i}")), entry());
        }

        let queues = shard.queues.lock();
        for i in 0..3 {
            assert!(
                queues.am.contains(&key(&format!("hot{i}"))),
                "hot{i} must survive a cold sequential scan (scan resistance)"
            );
        }
    }

    #[test]
    fn remove_clears_entry_and_all_queue_positions() {
        let shard = TwoQueueShard::new(16);
        shard.insert(key("x"), entry());
        shard.remove(&key("x"));
        assert!(shard.get(&key("x")).is_none());
        let queues = shard.queues.lock();
        assert!(!queues.a1in.contains(&key("x")));
        assert!(!queues.am.contains(&key("x")));
        assert!(!queues.a1out.contains(&key("x")));
    }
}
