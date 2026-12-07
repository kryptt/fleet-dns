//! Signal handling for the process lifetime.
//!
//! Kubernetes terminates a pod with **SIGTERM**; only handling SIGINT
//! (`tokio::signal::ctrl_c`) meant the default disposition killed the process
//! outright, so the shutdown branch never ran and a debounced Unbound
//! activation stayed pending — a record written to the router's `config.xml`
//! that the resolver never loaded.

use tracing::{info, warn};

/// Resolve when the process is asked to stop.
///
/// Waits for SIGTERM (Kubernetes: rolling update, `Recreate` rollout,
/// rebalance, node drain) and for SIGINT (Ctrl-C on a local run). If the
/// SIGTERM handler cannot be installed, SIGINT is handled alone rather than
/// leaving the process with no shutdown path at all.
pub async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};

        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = sigterm.recv() => info!("received shutdown signal (SIGTERM)"),
                    _ = tokio::signal::ctrl_c() => info!("received shutdown signal (SIGINT)"),
                }
            }
            Err(e) => {
                warn!(error = %e, "could not install a SIGTERM handler; handling SIGINT only");
                tokio::signal::ctrl_c().await.ok();
                info!("received shutdown signal (SIGINT)");
            }
        }
    }
    #[cfg(not(unix))]
    {
        tokio::signal::ctrl_c().await.ok();
        info!("received shutdown signal (SIGINT)");
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::time::Duration;

    use super::*;

    /// The defect this module exists for: the shutdown future must resolve on
    /// SIGTERM, not only on SIGINT.
    #[tokio::test]
    async fn sigterm_resolves_the_shutdown_signal() {
        // Install the process-wide handler *before* raising, so the signal can
        // never reach the default disposition and kill the test harness.
        let _observer = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler");

        let shutdown = tokio::spawn(shutdown_signal());
        tokio::task::yield_now().await;

        // SAFETY: `raise(3)` with a valid signal number is always sound; the
        // handler it dispatches to was installed above.
        unsafe { libc::raise(libc::SIGTERM) };

        let resolved = tokio::time::timeout(Duration::from_secs(5), shutdown).await;
        assert!(
            resolved.is_ok(),
            "SIGTERM must resolve the shutdown future (SIGINT-only handling is the bug)"
        );
    }
}
