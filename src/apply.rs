//! Coalesced activation for targets whose "apply" step is expensive.
//!
//! OPNsense's Unbound `reconfigure` restarts the resolver daemon. On
//! 2026-12-07 the router logged 27 Unbound restarts in 12 h and every one of
//! them was a fleet-dns `POST /api/unbound/service/reconfigure`, because
//! `reconcile_unbound` reconfigured once per pass that changed a single record
//! — a preview alias appearing, or a `-direct` macvlan override flapping.
//!
//! Record writes are durable the moment they return, so activation does not
//! have to happen inline: it can wait for the change stream to go quiet and
//! then run once. [`DebouncedApply`] implements that wait, and is deliberately
//! free of I/O so the timing is unit-testable with tokio's paused clock.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

/// A debounced, coalescing trigger for an expensive apply step.
///
/// Every change that needs activating calls [`Self::touch`]; the applying
/// task awaits [`Self::wait_for_quiescence`], which only returns after the
/// caller has been quiet for the configured window, so a burst of `n` changes
/// costs one apply instead of `n`.
#[derive(Debug)]
pub struct DebouncedApply {
    quiesce: Duration,
    /// True while at least one change awaits activation.
    pending: AtomicBool,
    /// Bumped by every `touch`. A flush compares it against the value it
    /// observed, so a change that lands *during* the apply is not swallowed.
    version: AtomicU64,
    notify: Notify,
}

impl DebouncedApply {
    /// Create a debouncer with a `quiesce` window. A zero window applies
    /// immediately, which is how the behaviour degrades to inline.
    #[must_use]
    pub fn new(quiesce: Duration) -> Self {
        Self {
            quiesce,
            pending: AtomicBool::new(false),
            version: AtomicU64::new(0),
            notify: Notify::new(),
        }
    }

    /// The quiet window this debouncer waits for.
    #[must_use]
    pub fn quiesce(&self) -> Duration {
        self.quiesce
    }

    /// Record that a change has been applied and needs activation.
    pub fn touch(&self) {
        self.version.fetch_add(1, Ordering::SeqCst);
        self.pending.store(true, Ordering::SeqCst);
        // A permit survives until the applying task polls, so a touch that
        // arrives while the task is applying is never lost.
        self.notify.notify_one();
    }

    /// Whether a change is still waiting to be activated.
    #[must_use]
    pub fn is_pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst)
    }

    /// Wait until something needs activating **and** no new change has arrived
    /// for [`Self::quiesce`]; returns the version observed when the window
    /// closed. Pass it to [`Self::finish`] once the apply succeeds.
    pub async fn wait_for_quiescence(&self) -> u64 {
        loop {
            while !self.is_pending() {
                self.notify.notified().await;
            }

            // Every new change restarts the quiet window, so the apply covers
            // the whole burst.
            loop {
                tokio::select! {
                    () = tokio::time::sleep(self.quiesce) => break,
                    () = self.notify.notified() => {}
                }
            }

            if self.is_pending() {
                return self.version.load(Ordering::SeqCst);
            }
        }
    }

    /// Mark the apply covering `version` as done.
    ///
    /// A change that arrived while the apply was running bumped the version,
    /// so the flag stays set and the next quiet window flushes it — the apply
    /// that just ran did not cover that change.
    pub fn finish(&self, version: u64) {
        if self.version.load(Ordering::SeqCst) == version {
            self.pending.store(false, Ordering::SeqCst);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    /// Acceptance for the reconfigure coalescing: five changes inside the
    /// window produce exactly one apply, and it lands one window after the
    /// last change rather than one window after the first.
    #[tokio::test(start_paused = true)]
    async fn five_touches_inside_the_window_produce_one_apply() {
        let apply = Arc::new(DebouncedApply::new(Duration::from_secs(60)));
        let applied = Arc::new(AtomicUsize::new(0));

        let waiter = {
            let apply = apply.clone();
            let applied = applied.clone();
            tokio::spawn(async move {
                // Two iterations: proves the burst is not applied twice.
                for _ in 0..2 {
                    let version = apply.wait_for_quiescence().await;
                    applied.fetch_add(1, Ordering::SeqCst);
                    apply.finish(version);
                }
            })
        };

        // t=0,10,20,30,40 — five route changes inside 60 s.
        for _ in 0..5 {
            apply.touch();
            tokio::time::sleep(Duration::from_secs(10)).await;
        }

        // t=99: the loop left us at t=50, and the last change was at t=40, so
        // the window (which closes at t=100) has not closed yet.
        tokio::time::sleep(Duration::from_secs(49)).await;
        assert_eq!(
            applied.load(Ordering::SeqCst),
            0,
            "must wait for the full quiet window after the last change"
        );

        // t=101: 61 s of quiet — one apply, covering all five changes.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(applied.load(Ordering::SeqCst), 1);

        waiter.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_during_the_apply_is_flushed_again() {
        let apply = DebouncedApply::new(Duration::from_secs(60));

        apply.touch();
        let version = apply.wait_for_quiescence().await;

        // The apply is in flight when a new change lands.
        apply.touch();
        apply.finish(version);

        assert!(
            apply.is_pending(),
            "a change that arrived during the apply must still be pending"
        );
    }

    /// Drive one debounce round to completion and return the version it applied.
    async fn apply_once(apply: &DebouncedApply) -> u64 {
        let version = apply.wait_for_quiescence().await;
        apply.finish(version);
        version
    }

    #[tokio::test(start_paused = true)]
    async fn finish_clears_pending_when_nothing_else_arrived() {
        let apply = DebouncedApply::new(Duration::from_secs(60));

        assert!(!apply.is_pending());
        apply.touch();
        apply_once(&apply).await;
        assert!(!apply.is_pending());
    }

    #[tokio::test(start_paused = true)]
    async fn zero_window_applies_without_debouncing() {
        let apply = DebouncedApply::new(Duration::ZERO);
        let start = tokio::time::Instant::now();

        apply.touch();
        apply_once(&apply).await;

        assert_eq!(tokio::time::Instant::now(), start);
        assert!(!apply.is_pending());
    }
}
