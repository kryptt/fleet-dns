#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use prometheus_client::encoding::text::encode;
use prometheus_client::registry::Registry;
use tokio::sync::Notify;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use fleet_dns::apply::FlushOutcome;
use fleet_dns::config::Config;
use fleet_dns::discovery;
use fleet_dns::error::Error;
use fleet_dns::metrics::Metrics;
use fleet_dns::reconciler::Reconciler;
use fleet_dns::shutdown::shutdown_signal;
use fleet_dns::targets::cloudflare::CloudflareClient;
use fleet_dns::targets::opnsense::OpnSenseClient;

/// Budget for flushing a pending Unbound activation on shutdown.
///
/// Kubernetes' default `terminationGracePeriodSeconds` (30 s) is too tight for
/// this, so the hr-home deployment raises it to 90 s (hr-fleet,
/// `fleet/system/fleet-dns.yaml`). The flush must finish well inside that so
/// the process still exits before kubelet escalates to SIGKILL.
const SHUTDOWN_FLUSH_BUDGET: Duration = Duration::from_secs(30);

/// Build Cloudflare and OPNsense clients from the shared configuration.
///
/// Both clients are organization-agnostic: the zone, CNAME target and Unbound
/// anchor travel with each call, so one client serves every organization.
fn build_clients(config: &Config) -> Result<(CloudflareClient, OpnSenseClient), Error> {
    let cloudflare = CloudflareClient::new(&config.cloudflare_api_token)?;
    let opnsense = OpnSenseClient::new(
        &config.opnsense_url,
        &config.opnsense_api_key,
        &config.opnsense_api_secret,
    )?;
    Ok((cloudflare, opnsense))
}

/// Spawn a watch-driver future, treating its completion as fatal.
///
/// The driver futures from `discovery::*::start_watcher` are expected to run
/// for the life of the process. If one ever returns, the reflector Store behind
/// it is frozen with stale data, so we crash and let Kubernetes restart the pod
/// with a fresh list rather than silently reconcile against a dead watch.
fn spawn_critical(name: &'static str, fut: impl std::future::Future<Output = ()> + Send + 'static) {
    tokio::spawn(async move {
        fut.await;
        error!(
            watcher = name,
            "watch driver exited; terminating process so Kubernetes restarts with a fresh resync"
        );
        std::process::exit(1);
    });
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 1. Init tracing.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    info!("fleet-dns starting");

    // 2. Load config.
    let config = Config::from_env()?;

    // 3. Check for "cleanup" subcommand.
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).is_some_and(|a| a == "cleanup") {
        return run_cleanup(&config).await;
    }

    // 4. Create kube client.
    let kube_client = kube::Client::try_default().await?;

    // 5. Verify coredns-custom ConfigMap exists.
    verify_coredns_configmap(kube_client.clone()).await?;

    // 6. Create metrics registry.
    let mut registry = Registry::default();
    let metrics = Metrics::new(&mut registry);
    let registry = Arc::new(registry);

    // 7. Start watchers.
    let (ingress_store, ingress_handle) = discovery::start_watcher::<
        fleet_dns::traefik::IngressRoute,
    >(kube_client.clone(), "ingressroute");
    let (pod_store, pod_handle) =
        discovery::start_watcher::<k8s_openapi::api::core::v1::Pod>(kube_client.clone(), "pod");
    let (service_store, service_handle) = discovery::start_watcher::<
        k8s_openapi::api::core::v1::Service,
    >(kube_client.clone(), "service");
    let (policy_store, policy_handle) = discovery::start_watcher::<fleet_dns::crd::CoreDnsPolicy>(
        kube_client.clone(),
        "corednspolicy",
    );
    let (reservation_store, reservation_handle) = discovery::start_watcher::<
        fleet_dns::crd::DhcpReservation,
    >(kube_client.clone(), "dhcpreservation");
    let (dhcp_config_store, dhcp_config_handle) =
        discovery::start_watcher::<fleet_dns::crd::DhcpConfig>(kube_client.clone(), "dhcpconfig");

    spawn_critical("ingressroute", ingress_handle);
    spawn_critical("pod", pod_handle);
    spawn_critical("service", service_handle);
    spawn_critical("corednspolicy", policy_handle);
    spawn_critical("dhcpreservation", reservation_handle);
    spawn_critical("dhcpconfig", dhcp_config_handle);

    let (org_store, org_handle) = discovery::start_watcher::<fleet_dns::crd::Organization>(
        kube_client.clone(),
        "organization",
    );
    spawn_critical("organization", org_handle);

    // 8. Build target clients.
    let (cloudflare, opnsense) = build_clients(&config)?;

    let reconcile_interval = config.default_reconcile_interval;
    let dry_run = config.dry_run;

    // 8b. Optionally build Zitadel client + OidcApplication watcher.
    let (zitadel, oidc_store) = match (
        &config.zitadel_url,
        &config.zitadel_key_id,
        &config.zitadel_user_id,
        &config.zitadel_private_key,
    ) {
        (Some(url), Some(key_id), Some(user_id), Some(private_key)) => {
            info!("OIDC management enabled (Zitadel at {url})");
            let client =
                fleet_dns::targets::zitadel::ZitadelClient::new(url, key_id, user_id, private_key)?;
            let (store, handle) = discovery::start_watcher::<fleet_dns::crd::OidcApplication>(
                kube_client.clone(),
                "oidcapplication",
            );
            spawn_critical("oidcapplication", handle);
            (Some(client), Some(store))
        }
        _ => {
            info!("OIDC management disabled (ZITADEL_URL not configured)");
            (None, None)
        }
    };

    // 8c. Optionally build the MailAccount reconciler.
    let mail = match fleet_dns::mail::MailConfig::from_env()? {
        Some(mail_config) => {
            info!(domains = ?mail_config.domains, "mail account management enabled");
            let (store, handle) = discovery::start_watcher::<fleet_dns::crd::MailAccount>(
                kube_client.clone(),
                "mailaccount",
            );
            spawn_critical("mailaccount", handle);
            Some(fleet_dns::mail::MailReconciler::new(
                mail_config,
                store,
                kube_client.clone(),
                dry_run,
            ))
        }
        None => {
            info!("mail account management disabled (MAIL_DOMAINS not configured)");
            None
        }
    };

    // 9. Build reconciler.

    let reconciler = Arc::new(Reconciler::new(
        config,
        kube_client,
        cloudflare,
        opnsense,
        zitadel,
        metrics.clone(),
        service_store.clone(),
        pod_store.clone(),
        ingress_store.clone(),
        dhcp_config_store.clone(),
        reservation_store.clone(),
        policy_store.clone(),
        oidc_store,
        org_store.clone(),
    ));

    // 10. Start HTTP server.
    let ready = Arc::new(AtomicBool::new(false));
    let app = build_router(registry, metrics.clone(), ready.clone());

    let listener = tokio::net::TcpListener::bind("0.0.0.0:9090").await?;
    info!("HTTP server listening on :9090");
    let http_handle = tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });

    // 11. Wait for initial store sync (simple heuristic: poll until stores are non-empty).
    wait_for_sync(&ingress_store, &pod_store, &service_store).await;
    ready.store(true, Ordering::Release);
    info!("all reflector stores synced; ready");

    // 11b. Coalesced Unbound activation. Record writes happen inline in each
    //      pass; the daemon-restarting `reconfigure` fires once the change
    //      stream has been quiet for UNBOUND_APPLY_DELAY.
    tokio::spawn(reconciler.clone().run_unbound_apply_loop());

    // 12. Reconcile loop with Notify-based signaling.
    let notify = Arc::new(Notify::new());

    // Periodic timer.
    let notify_timer = notify.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(reconcile_interval).await;
            notify_timer.notify_one();
        }
    });

    // Trigger first reconcile immediately.
    notify.notify_one();

    // 13. Graceful shutdown: SIGTERM from Kubernetes, SIGINT from a local run.
    let shutdown = shutdown_signal();

    if dry_run {
        info!("running in DRY-RUN mode");
    }

    tokio::select! {
        _ = run_reconcile_loop(reconciler.clone(), mail, notify) => {}
        _ = shutdown => {
            // A change whose activation is still inside the debounce window
            // would die with the process, and the next pod — diffing against
            // the router's already-written records — would never re-trigger
            // it. Flush it now, bounded by the pod's grace period.
            flush_pending_unbound_activation(&reconciler).await;
            info!("shutting down");
        }
    }

    http_handle.abort();
    Ok(())
}

/// Load a pending Unbound activation before the process exits.
///
/// The record write that made the activation necessary is already durable in
/// the router's `config.xml`; only the `reconfigure` that loads it is missing,
/// and waiting out `UNBOUND_APPLY_DELAY` (60 s) is not an option during pod
/// termination. Nothing is sent when no activation is pending — a shutdown must
/// not restart the resolver for no reason.
async fn flush_pending_unbound_activation(reconciler: &Reconciler) {
    if !reconciler.unbound_apply_pending() {
        info!("no Unbound activation pending; nothing to flush on shutdown");
        return;
    }

    match reconciler
        .flush_pending_unbound(SHUTDOWN_FLUSH_BUDGET)
        .await
    {
        FlushOutcome::Applied { version } => info!(
            version,
            budget_s = SHUTDOWN_FLUSH_BUDGET.as_secs(),
            "Unbound reconfigured before exit (flushed pending activation)"
        ),
        FlushOutcome::Failed { version, error } => warn!(
            version,
            error = %error,
            "could not flush the pending Unbound activation; the record stays written but unloaded"
        ),
        FlushOutcome::TimedOut { version } => warn!(
            version,
            budget_s = SHUTDOWN_FLUSH_BUDGET.as_secs(),
            "timed out flushing the pending Unbound activation"
        ),
        FlushOutcome::Busy => {
            warn!("the Unbound apply loop was mid-reconfigure at shutdown; not flushing again")
        }
        FlushOutcome::Idle => info!("no Unbound activation pending; nothing to flush on shutdown"),
    }
}

/// Run the reconcile loop, waking on each `Notify` signal.
///
/// At most one reconciliation is in flight at a time -- if a notification
/// arrives while a pass is running, it is coalesced into the next pass.
async fn run_reconcile_loop(
    reconciler: Arc<Reconciler>,
    mail: Option<fleet_dns::mail::MailReconciler>,
    notify: Arc<Notify>,
) {
    loop {
        notify.notified().await;

        if let Err(e) = reconciler.run_once().await {
            error!(error = %e, "reconciliation pass failed");
        }
        // Independent of DNS: a DNS failure must not block mail, nor vice versa.
        if let Some(mail) = &mail
            && let Err(e) = mail.run_once().await
        {
            error!(error = %e, "mail account reconciliation failed");
        }
    }
}

/// Wait until at least the ingress and pod stores have received their initial
/// listing. Services and policies may legitimately be empty.
async fn wait_for_sync(
    ingress_store: &kube::runtime::reflector::Store<fleet_dns::traefik::IngressRoute>,
    pod_store: &kube::runtime::reflector::Store<k8s_openapi::api::core::v1::Pod>,
    _service_store: &kube::runtime::reflector::Store<k8s_openapi::api::core::v1::Service>,
) {
    // The reflector populates the store after the initial LIST completes.
    // We poll until the pod store has at least one entry (there is always at
    // least one pod in a running cluster).
    let mut attempts = 0;
    loop {
        let pods_populated = !pod_store.state().is_empty();
        // IngressRoutes might legitimately be zero if none are deployed yet,
        // but we wait for pods as a proxy for "the API server is reachable
        // and the reflector has completed its initial list".
        if pods_populated {
            break;
        }
        attempts += 1;
        if attempts % 20 == 0 {
            warn!(
                attempts,
                ingress_count = ingress_store.state().len(),
                pod_count = pod_store.state().len(),
                "still waiting for reflector stores to sync"
            );
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// Verify that the `coredns-custom` ConfigMap exists in `kube-system`.
async fn verify_coredns_configmap(client: kube::Client) -> Result<(), Box<dyn std::error::Error>> {
    use k8s_openapi::api::core::v1::ConfigMap;
    use kube::Api;

    let api: Api<ConfigMap> = Api::namespaced(client, "kube-system");
    match api.get("coredns-custom").await {
        Ok(_) => {
            info!("coredns-custom ConfigMap exists");
            Ok(())
        }
        Err(kube::Error::Api(resp)) if resp.code == 404 => {
            error!("coredns-custom ConfigMap not found in kube-system; create it first");
            Err("coredns-custom ConfigMap not found".into())
        }
        Err(e) => Err(e.into()),
    }
}

/// Build the axum router with health and metrics endpoints.
fn build_router(registry: Arc<Registry>, metrics: Metrics, ready: Arc<AtomicBool>) -> Router {
    Router::new()
        .route("/healthz", get(|| async { StatusCode::OK }))
        .route(
            "/readyz",
            get(move || {
                let ready = ready.clone();
                async move {
                    if ready.load(Ordering::Acquire) {
                        StatusCode::OK
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }),
        )
        .route(
            "/metrics",
            get(move || {
                let registry = registry.clone();
                let metrics = metrics.clone();
                async move { metrics_handler(registry, metrics).await }
            }),
        )
}

async fn metrics_handler(registry: Arc<Registry>, metrics: Metrics) -> impl IntoResponse {
    metrics.update_process_rss();
    let mut buf = String::new();
    match encode(&mut buf, &registry) {
        Ok(()) => (
            StatusCode::OK,
            [("content-type", "text/plain; version=0.0.4; charset=utf-8")],
            buf,
        )
            .into_response(),
        Err(e) => {
            error!(error = %e, "failed to encode metrics");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Run cleanup: delete all fleet-dns-managed entries from OPNsense and Cloudflare, then exit.
async fn run_cleanup(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    info!("running cleanup");

    let (cloudflare, opnsense) = build_clients(config)?;

    // Clean up OPNsense Unbound host overrides.
    let overrides = opnsense.search_host_overrides().await?;
    let managed_overrides: Vec<_> = overrides
        .iter()
        .filter(|o| fleet_dns::targets::opnsense::is_fleet_dns_managed(&o.description))
        .collect();

    info!(
        count = managed_overrides.len(),
        "found fleet-dns Unbound overrides"
    );
    for o in &managed_overrides {
        if config.dry_run {
            info!(uuid = %o.uuid, desc = %o.description, "[dry-run] would delete Unbound override");
        } else {
            opnsense.del_host_override(&o.uuid).await?;
            info!(uuid = %o.uuid, desc = %o.description, "deleted Unbound override");
        }
    }

    if !managed_overrides.is_empty() && !config.dry_run {
        opnsense.unbound_reconfigure().await?;
    }

    // Clean up OPNsense DNAT rules.
    let dnat_rules = opnsense.search_dnat_rules().await?;
    let managed_dnat: Vec<_> = dnat_rules
        .iter()
        .filter(|r| fleet_dns::targets::opnsense::is_fleet_dns_managed(&r.descr))
        .collect();

    info!(count = managed_dnat.len(), "found fleet-dns DNAT rules");
    for r in &managed_dnat {
        if config.dry_run {
            info!(uuid = %r.uuid, desc = %r.descr, "[dry-run] would delete DNAT rule");
        } else {
            opnsense.del_dnat_rule(&r.uuid).await?;
            info!(uuid = %r.uuid, desc = %r.descr, "deleted DNAT rule");
        }
    }

    // Clean up OPNsense filter rules.
    let filter_rules = opnsense.search_filter_rules().await?;
    let managed_filter: Vec<_> = filter_rules
        .iter()
        .filter(|r| fleet_dns::targets::opnsense::is_fleet_dns_managed(&r.description))
        .collect();

    info!(count = managed_filter.len(), "found fleet-dns filter rules");
    for r in &managed_filter {
        if config.dry_run {
            info!(uuid = %r.uuid, desc = %r.description, "[dry-run] would delete filter rule");
        } else {
            opnsense.del_filter_rule(&r.uuid).await?;
            info!(uuid = %r.uuid, desc = %r.description, "deleted filter rule");
        }
    }

    let firewall_mutated = !managed_dnat.is_empty() || !managed_filter.is_empty();
    if firewall_mutated && !config.dry_run {
        opnsense.firewall_apply().await?;
    }

    // Clean up Cloudflare: reconcile with empty desired state removes all managed records.
    // The WAN IP only matters for A-record content; with no desired entries it is
    // unused, so the unspecified address (0.0.0.0) is a safe, infallible placeholder.
    info!("cleaning up Cloudflare records");
    for org in config.orgs.iter() {
        cloudflare
            .reconcile(
                org,
                &[],
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                config.dry_run,
            )
            .await?;
    }

    info!("cleanup complete");
    Ok(())
}
