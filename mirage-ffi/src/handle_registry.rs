//! Opaque handle registry for the JNI layer.
//!
//! Kotlin only ever sees a monotonic `u64` id, never a Rust pointer. Entries
//! are `Arc<Mutex<T>>`: a lookup clones the `Arc` before the registry lock is
//! released, so a poll racing `destroy` either obtains a live runtime or an
//! error - never freed memory. `remove` is the destroy operation: it is
//! idempotent at the map level, and the second removal is reported as an
//! error to the caller instead of double-freeing anything.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

pub(crate) struct HandleRegistry<T> {
    next: AtomicU64,
    entries: Mutex<HashMap<u64, Arc<Mutex<T>>>>,
}

impl<T> HandleRegistry<T> {
    pub(crate) fn new() -> Self {
        Self {
            next: AtomicU64::new(1),
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// Stores `value` and returns its opaque id (never 0).
    pub(crate) fn insert(&self, value: T) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .insert(id, Arc::new(Mutex::new(value)));
        id
    }

    /// Returns a live clone for `id`, or `None` for an unknown/destroyed one.
    pub(crate) fn get(&self, id: u64) -> Option<Arc<Mutex<T>>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(&id)
            .cloned()
    }

    /// Removes `id`; `None` means it was already destroyed (or never existed).
    pub(crate) fn remove(&self, id: u64) -> Option<Arc<Mutex<T>>> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&id)
    }
}

#[cfg(test)]
mod tests {
    use super::HandleRegistry;

    #[test]
    fn ids_are_unique_and_never_zero() {
        let registry = HandleRegistry::<u32>::new();
        let first = registry.insert(1);
        let second = registry.insert(2);
        assert_ne!(first, 0);
        assert_ne!(second, 0);
        assert_ne!(first, second);
    }

    #[test]
    fn double_destroy_is_reported() {
        let registry = HandleRegistry::<u32>::new();
        let id = registry.insert(7);

        assert!(registry.remove(id).is_some(), "first destroy succeeds");
        assert!(
            registry.remove(id).is_none(),
            "second destroy must be an error, not a double free"
        );
    }

    #[test]
    fn stale_handle_is_rejected() {
        let registry = HandleRegistry::<u32>::new();
        let id = registry.insert(7);
        registry.remove(id);

        assert!(registry.get(id).is_none(), "stale handle must not resolve");
        assert!(
            registry.get(id + 10).is_none(),
            "unknown handle must not resolve"
        );
    }

    #[test]
    fn poll_racing_destroy_keeps_a_live_value() {
        let registry = HandleRegistry::<u32>::new();
        let id = registry.insert(41);

        // A poll clones the entry before destroy removes it from the map.
        let polled = registry.get(id).expect("poll before destroy");
        assert!(registry.remove(id).is_some());

        // The poll's clone is still valid and safe to lock; the id itself is
        // gone for every later caller.
        assert_eq!(*polled.lock().unwrap(), 41);
        assert!(registry.get(id).is_none());
    }
}
