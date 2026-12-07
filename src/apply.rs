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
//!
//! The quiet window is a liability on shutdown, though: a pod terminated
//! inside it dies with the activation still pending, so the record stays in
//! the router's `config.xml` without ever being loaded by the daemon.
//! [`flush_pending`] is the shutdown path — it runs the activation *now*
//! instead of waiting out the window, bounded by a budget that fits inside the
//! pod's termination grace period.

use std::future::Future;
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

    /// The current change version: the number of `touch` calls so far.
    ///
    /// A flush takes this *before* it applies, so a change that lands while the
    /// apply is in flight bumps the version and stays pending.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version.load(Ordering::SeqCst)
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

/// What a [`flush_pending`] call did.
#[derive(Debug)]
pub enum FlushOutcome<E> {
    /// Nothing was waiting for activation; no apply was attempted.
    Idle,
    /// The pending activation ran and the transport call succeeded.
    Applied {
        /// Change version the apply covered.
        version: u64,
    },
    /// The pending activation ran and the transport call failed. It stays
    /// pending, so a later quiet window (or the next process) retries it.
    Failed {
        /// Change version the failed apply was for.
        version: u64,
        /// Transport error, for the caller to log.
        error: E,
    },
    /// The transport call did not return inside the budget. It stays pending.
    TimedOut {
        /// Change version that is still waiting.
        version: u64,
    },
    /// Another task (the apply loop) was applying at the deadline, so no
    /// second, redundant `reconfigure` was issued.
    Busy,
}

/// Run a pending activation immediately instead of waiting out the quiet
/// window.
///
/// This is the shutdown counterpart to [`DebouncedApply::wait_for_quiescence`]:
/// the write that made activation necessary is already durable, so the only
/// thing between the record and the resolver is the debounce timer — and a pod
/// that is being terminated does not have `quiesce` (60 s by default) left.
///
/// `budget` bounds the transport call and must sit well inside the pod's
/// `terminationGracePeriodSeconds`, so the process exits before kubelet
/// escalates to SIGKILL. Nothing is attempted when no activation is pending:
/// flushing an idle debouncer would restart the resolver for no reason.
pub async fn flush_pending<A, F, E>(
    apply: &DebouncedApply,
    budget: Duration,
    apply_fn: F,
) -> FlushOutcome<E>
where
    F: FnOnce() -> A,
    A: Future<Output = Result<(), E>>,
{
    if !apply.is_pending() {
        return FlushOutcome::Idle;
    }

    // Observed before the call: `finish` only clears the flag when no newer
    // change arrived, so one that lands during the apply is not swallowed.
    let version = apply.version();

    match tokio::time::timeout(budget, apply_fn()).await {
        Ok(Ok(())) => {
            apply.finish(version);
            FlushOutcome::Applied { version }
        }
        Ok(Err(error)) => FlushOutcome::Failed { version, error },
        Err(_) => FlushOutcome::TimedOut { version },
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

    /// What the fake transport should do when the flush calls it.
    #[derive(Clone, Copy)]
    enum Behaviour {
        Succeed,
        Fail(&'static str),
        /// Never answer, so only the shutdown budget can end the call.
        Hang,
    }

    /// Fake transport for the shutdown-flush tests: counts the applies it is
    /// asked to perform, so a test can assert on exactly how many of them
    /// reached the router.
    #[derive(Default)]
    struct FakeTransport {
        calls: AtomicUsize,
    }

    impl FakeTransport {
        /// One apply as the shutdown flush performs it: count it, then behave
        /// as the test asked.
        async fn apply(&self, behaviour: Behaviour) -> Result<(), &'static str> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            match behaviour {
                Behaviour::Succeed => Ok(()),
                Behaviour::Fail(error) => Err(error),
                Behaviour::Hang => {
                    tokio::time::sleep(Duration::from_secs(600)).await;
                    Ok(())
                }
            }
        }

        fn count(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    /// The budget a shutdown flush gets — `SHUTDOWN_FLUSH_BUDGET` in main.rs,
    /// which must sit well inside the pod's termination grace period.
    const TEST_BUDGET: Duration = Duration::from_secs(30);

    /// Flush `apply` against the fake transport and report what the flush did.
    async fn flush_with(
        apply: &DebouncedApply,
        transport: &Arc<FakeTransport>,
        behaviour: Behaviour,
    ) -> FlushOutcome<&'static str> {
        let transport = transport.clone();
        flush_pending(apply, TEST_BUDGET, move || async move {
            transport.apply(behaviour).await
        })
        .await
    }

    /// Acceptance for the SIGTERM flush: a touch and a shutdown request inside
    /// the quiet window still produce exactly one apply, and the flush does not
    /// wait out the window it is cutting short.
    #[tokio::test(start_paused = true)]
    async fn flush_applies_a_pending_change_without_waiting_out_the_window() {
        let apply = DebouncedApply::new(Duration::from_secs(60));
        let transport = Arc::new(FakeTransport::default());
        let start = tokio::time::Instant::now();

        // A pass wrote a record; its activation is still inside the window.
        apply.touch();
        tokio::time::sleep(Duration::from_secs(5)).await;

        let outcome = flush_with(&apply, &transport, Behaviour::Succeed).await;

        assert!(
            matches!(outcome, FlushOutcome::Applied { version: 1 }),
            "the pending activation is applied at once"
        );
        assert_eq!(
            transport.count(),
            1,
            "a pending change is applied exactly once"
        );
        assert!(
            !apply.is_pending(),
            "the flushed activation is no longer pending"
        );
        assert_eq!(
            tokio::time::Instant::now(),
            start + Duration::from_secs(5),
            "the flush must not wait out the 60 s quiet window"
        );
    }

    /// Acceptance for the SIGTERM flush: nothing pending, nothing applied —
    /// a shutdown must not restart the resolver for no reason.
    #[tokio::test(start_paused = true)]
    async fn flush_of_an_idle_debouncer_does_not_apply() {
        let apply = DebouncedApply::new(Duration::from_secs(60));
        let transport = Arc::new(FakeTransport::default());

        let outcome = flush_with(&apply, &transport, Behaviour::Succeed).await;

        assert!(matches!(outcome, FlushOutcome::Idle));
        assert_eq!(
            transport.count(),
            0,
            "no pending activation, no reconfigure"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn flush_keeps_the_change_pending_when_the_transport_fails() {
        let apply = DebouncedApply::new(Duration::from_secs(60));
        let transport = Arc::new(FakeTransport::default());
        apply.touch();

        let outcome = flush_with(&apply, &transport, Behaviour::Fail("router down")).await;

        match outcome {
            FlushOutcome::Failed { version, error } => {
                assert_eq!(version, 1);
                assert_eq!(error, "router down");
            }
            other => panic!("expected Failed, got {other:?}"),
        }
        assert_eq!(transport.count(), 1);
        assert!(
            apply.is_pending(),
            "a failed flush stays pending so the change is retried, not lost"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn flush_gives_up_at_the_budget_and_keeps_the_change_pending() {
        let apply = DebouncedApply::new(Duration::from_secs(60));
        let transport = Arc::new(FakeTransport::default());
        apply.touch();
        let start = tokio::time::Instant::now();

        let outcome = flush_with(&apply, &transport, Behaviour::Hang).await;

        assert!(matches!(outcome, FlushOutcome::TimedOut { version: 1 }));
        assert_eq!(transport.count(), 1);
        assert_eq!(
            tokio::time::Instant::now(),
            start + TEST_BUDGET,
            "the flush is bounded by its budget"
        );
        assert!(
            apply.is_pending(),
            "an abandoned flush stays pending for the next process to pick up"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_change_landing_during_the_flush_stays_pending() {
        let apply = Arc::new(DebouncedApply::new(Duration::from_secs(60)));
        apply.touch();
        let (entered, flush_running) = tokio::sync::oneshot::channel::<()>();
        let (release, wait) = tokio::sync::oneshot::channel::<()>();

        let flush = {
            let apply = apply.clone();
            tokio::spawn(async move {
                flush_pending(
                    apply.as_ref(),
                    Duration::from_secs(30),
                    move || async move {
                        entered.send(()).ok();
                        wait.await.ok();
                        Ok::<(), ()>(())
                    },
                )
                .await
            })
        };

        // The transport call is in flight when another record is written.
        flush_running.await.unwrap();
        apply.touch();
        release.send(()).ok();

        assert!(matches!(
            flush.await.unwrap(),
            FlushOutcome::Applied { version: 1 }
        ));
        assert!(
            apply.is_pending(),
            "the change that arrived during the flush was not covered by it"
        );
    }
}
