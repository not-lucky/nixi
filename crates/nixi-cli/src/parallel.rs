//! Bounded worker-pool helper built on `std::thread::scope`.

use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Maximum number of concurrent worker threads spawned by [`map_bounded`].
pub const MAX_WORKERS: usize = 4;

/// Computes the bounded worker count for `item_count` items:
/// `0` when `item_count == 0`, otherwise `min(item_count, available_parallelism.min(4))`.
#[must_use]
pub fn worker_count(item_count: usize) -> usize {
    if item_count == 0 {
        return 0;
    }
    let avail = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    item_count.min(avail.min(MAX_WORKERS)).max(1)
}

/// Applies `f` to every element of `items` using at most [`worker_count`] scoped worker threads,
/// returning results in the exact input order of `items`.
///
/// All worker threads are joined before this function returns.
pub fn map_bounded<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let workers = worker_count(items.len());
    if workers == 0 {
        return Vec::new();
    }
    if workers == 1 {
        return items.iter().map(f).collect();
    }

    let next_idx = AtomicUsize::new(0);
    let results: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(items.len()));

    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| {
                let mut local = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = items.get(idx) else {
                        break;
                    };
                    local.push((idx, f(item)));
                }
                if !local.is_empty() {
                    let mut guard = match results.lock() {
                        Ok(g) => g,
                        Err(poisoned) => poisoned.into_inner(),
                    };
                    guard.extend(local);
                }
            });
        }
    });

    let mut collected = results
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    collected.sort_by_key(|(idx, _)| *idx);
    collected.into_iter().map(|(_, r)| r).collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Barrier;
    use std::time::Duration;

    use super::*;

    #[test]
    fn worker_count_is_bounded_to_items_and_max_workers() {
        assert_eq!(worker_count(0), 0);
        assert_eq!(worker_count(1), 1);
        assert!(worker_count(2) >= 1 && worker_count(2) <= 2);
        assert!(worker_count(16) >= 1 && worker_count(16) <= MAX_WORKERS);
    }

    #[test]
    fn map_bounded_handles_empty_single_and_preserves_order() {
        let empty: Vec<usize> = map_bounded(&[] as &[usize], |x| x * 2);
        assert!(empty.is_empty());

        let single = map_bounded(&[21usize], |x| x * 2);
        assert_eq!(single, vec![42]);

        // Earlier items sleep longer than later items; output order must still match input order.
        let inputs = [30u64, 5, 20, 1, 15, 0];
        let outputs = map_bounded(&inputs, |&ms| {
            if ms > 0 {
                std::thread::sleep(Duration::from_millis(ms));
            }
            ms * 10
        });
        assert_eq!(outputs, vec![300, 50, 200, 10, 150, 0]);
    }

    #[test]
    fn map_bounded_runs_concurrently_when_multiple_workers_available() {
        if worker_count(2) < 2 {
            return;
        }
        let barrier = Barrier::new(2);
        let outputs = map_bounded(&[1usize, 2usize], |&v| {
            barrier.wait();
            v + 10
        });
        assert_eq!(outputs, vec![11, 12]);
    }
}
