use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::{Pod, Service};
use kube::api::{DeleteParams, ListParams, Patch, PatchParams};
use kube::core::object::HasSpec;
use kube::runtime::reflector::Store;
use kube::{Api, Client};
use tracing::{debug, error, info, warn};

use crate::ReconcileStats;
use crate::apply::{DebouncedApply, FlushOutcome, flush_pending};
use crate::config::{Config, OrgBuild, UnresolvedZones};
use crate::crd::{CoreDnsPolicy, DhcpConfig, DhcpReservation, OidcApplication, Organization};
use crate::discovery::wait_until_synced;
use crate::error::Error;
use crate::metrics::{Metrics, error_label, error_source, target_label};
use crate::oidc_state::{OidcAppDesired, build_oidc_desired};
use crate::state::{
    DirectGrace, DnsEntry, DnsState, build_desired_state, carry_forward_unresolved, diff,
    merge_dhcp_reservations,
};
use crate::targets::cloudflare::CloudflareClient;
use crate::targets::coredns;
use crate::targets::opnsense::{
    DhcpHostEntry, OpnSenseClient, router_orphans, validate_ip_allocation,
};
use crate::targets::zitadel::ZitadelClient;
use crate::traefik::IngressRoute;

/// Backoff before retrying a failed Unbound reconfigure.
const APPLY_RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// The main reconciliation orchestrator.
///
/// Holds references to all stores and target clients. The reconcile loop
/// calls [`Reconciler::run_once`] on each trigger.
pub struct Reconciler {
    // Target clients for external APIs.
    zitadel: Option<ZitadelClient>,
    cloudflare: CloudflareClient,
    opnsense: OpnSenseClient,
    // Reflector stores (one per watched resource kind).
    service_store: Store<Service>,
    ingress_store: Store<IngressRoute>,
    pod_store: Store<Pod>,
    policy_store: Store<CoreDnsPolicy>,
    reservation_store: Store<DhcpReservation>,
    dhcp_config_store: Store<DhcpConfig>,
    /// `None` when Zitadel OIDC management is disabled.
    oidc_store: Option<Store<OidcApplication>>,
    org_store: Store<Organization>,
    // Infrastructure.
    config: Config,
    kube_client: Client,
    metrics: Metrics,
    current_state: Mutex<DnsState>,
    /// CRD specs the targets last accepted (see [`spec_fingerprint`]). `None`
    /// until a pass succeeds on every target, and again after one that did not.
    applied_specs: Mutex<Option<BTreeSet<String>>>,
    wan_ip: Mutex<Option<IpAddr>>,
    /// Coalesced Unbound activation: record writes land immediately, but the
    /// `reconfigure` that restarts the daemon waits for the stream to go quiet
    /// (see [`DebouncedApply`] and [`Self::run_unbound_apply_loop`]).
    unbound_apply: DebouncedApply,
    /// Held while a `reconfigure` is in flight, so the apply loop and the
    /// shutdown flush never restart the resolver twice for one change.
    unbound_apply_gate: tokio::sync::Mutex<()>,
    /// Grace bookkeeping for `-direct` records whose macvlan IP vanished from
    /// one pass (see [`DirectGrace`]).
    direct_grace: Mutex<DirectGrace>,
}

impl Reconciler {
    /// Create a new reconciler from pre-constructed stores and clients.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        config: Config,
        kube_client: Client,
        cloudflare: CloudflareClient,
        opnsense: OpnSenseClient,
        zitadel: Option<ZitadelClient>,
        metrics: Metrics,
        service_store: Store<Service>,
        pod_store: Store<Pod>,
        ingress_store: Store<IngressRoute>,
        dhcp_config_store: Store<DhcpConfig>,
        reservation_store: Store<DhcpReservation>,
        policy_store: Store<CoreDnsPolicy>,
        oidc_store: Option<Store<OidcApplication>>,
        org_store: Store<Organization>,
    ) -> Self {
        let unbound_apply = DebouncedApply::new(config.unbound_apply_delay);
        Self {
            cloudflare,
            opnsense,
            zitadel,
            ingress_store,
            service_store,
            pod_store,
            dhcp_config_store,
            policy_store,
            reservation_store,
            oidc_store,
            org_store,
            config,
            kube_client,
            metrics,
            current_state: Mutex::new(DnsState::new()),
            applied_specs: Mutex::new(None),
            wan_ip: Mutex::new(None),
            unbound_apply,
            unbound_apply_gate: tokio::sync::Mutex::new(()),
            direct_grace: Mutex::new(DirectGrace::default()),
        }
    }

    /// Lock `current_state`, recovering from a poisoned mutex.
    fn lock_state(&self) -> std::sync::MutexGuard<'_, DnsState> {
        Self::lock_or_recover(&self.current_state)
    }

    /// Lock any `Mutex`, recovering transparently from poison.
    fn lock_or_recover<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Record the outcome of a target reconciliation: update the managed-records
    /// gauge on success, or increment the error counter and warn on failure.
    ///
    /// `include_deleted` controls whether `stats.deleted` is counted in the
    /// managed total (NAT and Dnsmasq count deletions; Unbound and Cloudflare
    /// do not).
    fn record_target_result(
        &self,
        target: &str,
        error_source: &str,
        result: &Result<ReconcileStats, Error>,
        include_deleted: bool,
    ) {
        match result {
            Ok(stats) => {
                let total =
                    stats.created + stats.updated + if include_deleted { stats.deleted } else { 0 };
                self.metrics
                    .records_managed
                    .get_or_create(&target_label(target))
                    .set(total.into());
            }
            Err(e) => {
                warn!(error = %e, target, "reconciliation failed");
                self.metrics
                    .errors_total
                    .get_or_create(&error_label(error_source))
                    .inc();
            }
        }
    }

    /// Count the records a target kept because their zone could not be resolved.
    fn record_held(&self, target: &str, result: &Result<ReconcileStats, Error>) {
        let held = result.as_ref().map_or(0, |stats| stats.held);
        if held > 0 {
            self.metrics
                .records_carried_forward_total
                .inc_by(u64::from(held));
            warn!(
                target,
                records = held,
                "kept published records of a zone this pass could not resolve"
            );
        }
    }

    /// Retain the published CoreDNS server block of every unresolved zone.
    ///
    /// `None` means the published ConfigMap could not be read: the caller then
    /// leaves the ConfigMap alone rather than apply a render that drops a zone.
    async fn hold_unresolved_blocks(
        &self,
        rendered: BTreeMap<String, String>,
        unresolved: &UnresolvedZones,
    ) -> Option<BTreeMap<String, String>> {
        if unresolved.is_empty() {
            return Some(rendered);
        }

        match coredns::published_configmap_data(&self.kube_client).await {
            Ok(published) => {
                let (data, held) =
                    coredns::hold_unresolved_blocks(rendered, &published, unresolved);
                if !held.is_empty() {
                    error!(
                        zones = ?held,
                        "keeping the published CoreDNS server block of a zone this pass could not resolve"
                    );
                }
                Some(data)
            }
            Err(e) => {
                error!(
                    error = %e,
                    zones = ?unresolved.iter().collect::<Vec<_>>(),
                    "cannot read the published coredns-custom ConfigMap; not overwriting it this pass"
                );
                None
            }
        }
    }

    /// Refuse the pass when the records it would delete *from the router*
    /// exceed the blast-radius limits.
    ///
    /// The cache-derived guard in the pass cannot see this: `current_state` is
    /// `DnsState::new()` on every process start, so a cold start reports zero
    /// removals while the Unbound cleanup, which reads the router, deletes every
    /// record whose zone failed to resolve (kryptt/fleet-dns#2). This decides
    /// against the router, i.e. the same state the delete would remove, and
    /// runs before any target is written.
    async fn guard_router_deletions(
        &self,
        all_entries: &[DnsEntry],
        unresolved: &UnresolvedZones,
    ) -> Result<(), Error> {
        // Unreadable is not empty: without this list the deletions cannot be
        // counted, and the target's own read of it may well succeed.
        let published = self.opnsense.published_records().await?;

        if published.is_empty() {
            return Ok(());
        }

        let accounted: HashSet<String> = all_entries
            .iter()
            .filter(|entry| entry.managed)
            .map(|entry| entry.hostname.clone())
            .collect();

        let orphans = router_orphans(&published, &accounted, unresolved);

        if let Err(refused) = self
            .config
            .delete_guard
            .check(orphans.len(), published.len())
        {
            self.metrics.mass_delete_refused_total.inc();
            error!(
                deletes = refused.deletes,
                published = refused.published,
                limit = %refused.limit,
                sample = ?orphans.iter().take(5).collect::<Vec<_>>(),
                "refusing reconciliation pass: it would delete that many records the router publishes; nothing was written"
            );
            return Err(Error::Policy(format!(
                "{refused} (measured against the router); set ALLOW_MASS_DELETE=true to override"
            )));
        }

        if !orphans.is_empty() {
            info!(
                deletes = orphans.len(),
                published = published.len(),
                hostnames = ?orphans,
                "records the router publishes but this pass does not desire will be removed"
            );
        }

        Ok(())
    }

    /// Wait until every store this reconciler reads holds a complete listing.
    ///
    /// Any one of them being empty by accident removes something: leases,
    /// CoreDNS fragments, records, OIDC Middlewares.
    pub async fn wait_until_synced(&self) -> Result<(), Error> {
        tokio::try_join!(
            wait_until_synced("service", &self.service_store),
            wait_until_synced("ingressroute", &self.ingress_store),
            wait_until_synced("pod", &self.pod_store),
            wait_until_synced("corednspolicy", &self.policy_store),
            wait_until_synced("dhcpreservation", &self.reservation_store),
            wait_until_synced("dhcpconfig", &self.dhcp_config_store),
            wait_until_synced("organization", &self.org_store),
            async {
                match &self.oidc_store {
                    Some(store) => wait_until_synced("oidcapplication", store).await,
                    None => Ok(()),
                }
            },
        )?;
        Ok(())
    }

    /// Execute a single reconciliation pass.
    ///
    /// Ordering: NAT -> Unbound -> CoreDNS -> Cloudflare -> Dnsmasq.
    /// - CoreDNS and Unbound always run (internal targets).
    /// - If NAT fails, Cloudflare is skipped (prevents exposing records
    ///   without matching port forwards).
    /// - Dnsmasq always runs (DHCP is independent of DNS/NAT success).
    pub async fn run_once(&self) -> Result<(), Error> {
        // Immediate once synced; here so that no caller can skip it.
        self.wait_until_synced().await?;

        let start = Instant::now();
        self.metrics.reconciliations_total.inc();

        let result = self.reconcile_inner().await;

        let elapsed = start.elapsed().as_secs_f64();
        self.metrics.reconcile_duration_seconds.observe(elapsed);

        if let Err(ref e) = result {
            self.metrics
                .errors_total
                .get_or_create(&error_label(e.metric_label()))
                .inc();
            error!(error = %e, elapsed_s = elapsed, "reconciliation failed");
        } else {
            info!(elapsed_s = elapsed, "reconciliation complete");
        }

        result
    }

    /// Build the organization registry for this pass from the Organization
    /// CRDs, on top of the env-configured default organization.
    ///
    /// This repo is the source of truth: an organization in Zitadel that no
    /// Organization resource declares is not in the registry and is never
    /// touched. Each declared organization is resolved to its Zitadel ID, is
    /// created when absent and `spec.create` allows it, and has its `dnsZone`
    /// metadata kept in step with `spec.zone`.
    ///
    /// Runs every pass rather than at startup, so adding an organization takes
    /// effect on the next reconcile instead of needing a restart.
    ///
    /// **Fails closed.** Any organization this pass cannot resolve — because
    /// Zitadel could not be listed, because creation failed, or because the
    /// resource names an organization that does not exist — has its zone
    /// returned in [`OrgBuild::unresolved`]. The caller carries that zone's
    /// published records forward instead of deleting them (see
    /// [`carry_forward_unresolved`]): on 2026-12-07 a single failed
    /// `list_orgs()` call removed 29 records from `quota.fitness` and
    /// blackholed the zone for four minutes.
    async fn build_orgs(&self) -> OrgBuild {
        let mut build = OrgBuild {
            orgs: self.config.orgs.clone(),
            unresolved: crate::config::UnresolvedZones::default(),
        };
        let declared = self.org_store.state();

        if declared.is_empty() {
            return build;
        }

        let Some(zitadel) = &self.zitadel else {
            warn!(
                count = declared.len(),
                "Organization resources declared but Zitadel is not configured; ignoring them"
            );
            for decl in &declared {
                build.unresolved.insert(&decl.spec.zone);
            }
            return build;
        };

        // One listing per pass, shared by every declared organization.
        let existing = match zitadel.list_orgs().await {
            Ok(existing) => existing,
            Err(e) => {
                error!(
                    error = %e,
                    organizations = declared.len(),
                    "could not list Zitadel organizations; refusing to remove records from every declared zone this pass"
                );
                return OrgBuild::without_zitadel_listing(
                    build.orgs,
                    declared.iter().map(|decl| decl.spec.zone.clone()),
                );
            }
        };

        let mut resolved = Vec::new();

        for decl in &declared {
            let res_name = decl.metadata.name.as_deref().unwrap_or_default();
            let org_name = decl.spec.org_name.as_deref().unwrap_or(res_name);
            if org_name.is_empty() {
                warn!("Organization resource has no name; skipping");
                build.unresolved.insert(&decl.spec.zone);
                continue;
            }

            let zitadel_id = match existing.iter().find(|o| o.name == org_name) {
                Some(found) => Some(found.id.clone()),
                None if decl.spec.create && !self.config.dry_run => {
                    match zitadel.create_org(org_name).await {
                        Ok(id) => {
                            info!(org = org_name, id = %id, "created Zitadel organization");
                            Some(id)
                        }
                        Err(e) => {
                            warn!(org = org_name, error = %e, "failed to create Zitadel organization; skipping");
                            build.unresolved.insert(&decl.spec.zone);
                            continue;
                        }
                    }
                }
                None if decl.spec.create => {
                    info!(
                        org = org_name,
                        "[dry-run] would create Zitadel organization"
                    );
                    None
                }
                None => {
                    warn!(
                        org = org_name,
                        zone = %decl.spec.zone,
                        "Zitadel organization does not exist and spec.create is false; skipping and keeping its published records"
                    );
                    build.unresolved.insert(&decl.spec.zone);
                    continue;
                }
            };

            let mut org = crate::Org::new(org_name, &decl.spec.zone);
            org.zitadel_org_id = zitadel_id.clone();
            org.manage_dns = decl.spec.manage_dns;
            org.issuer = decl.spec.issuer.clone();
            if let Some(ref anchor) = decl.spec.unbound_anchor {
                org.unbound_anchor = anchor.clone();
            }
            if let Some(ref target) = decl.spec.cloudflare_cname_target {
                org.cloudflare_cname_target = target.clone();
            }

            // Cloudflare zone: explicit override, else resolved by name, and
            // only needed when this organization's DNS is managed.
            org.cloudflare_zone_id = match decl.spec.cloudflare_zone_id.clone() {
                Some(id) => Some(id),
                None if decl.spec.manage_dns => {
                    match self.cloudflare.find_zone_id(&decl.spec.zone).await {
                        Ok(id) => id,
                        Err(e) => {
                            warn!(org = org_name, zone = %decl.spec.zone, error = %e, "Cloudflare zone lookup failed");
                            None
                        }
                    }
                }
                None => None,
            };

            // Keep the organization's declared zone visible in Zitadel, so the
            // two systems agree on which zone belongs to which tenant.
            if let Some(ref id) = zitadel_id
                && !self.config.dry_run
            {
                match zitadel.org_metadata(id, "dnsZone").await {
                    Ok(current) if current.as_deref() == Some(decl.spec.zone.as_str()) => {}
                    Ok(_) => {
                        if let Err(e) = zitadel
                            .set_org_metadata(id, "dnsZone", &decl.spec.zone)
                            .await
                        {
                            warn!(org = org_name, error = %e, "failed to set dnsZone org metadata");
                        } else {
                            info!(org = org_name, zone = %decl.spec.zone, "set dnsZone org metadata");
                        }
                    }
                    Err(e) => {
                        warn!(org = org_name, error = %e, "could not read dnsZone org metadata")
                    }
                }
            }

            info!(
                org = org_name,
                zone = %decl.spec.zone,
                manage_dns = decl.spec.manage_dns,
                cloudflare = org.cloudflare_zone_id.is_some(),
                "registered organization"
            );
            resolved.push(org);
        }

        build.orgs.extend(resolved);
        build
    }

    async fn reconcile_inner(&self) -> Result<(), Error> {
        // Taken before `build_orgs` reads the same store: an edit landing in
        // between is then seen as a change by the next pass, never lost.
        let organizations = self.org_store.state();

        // 0. Organization registry for this pass, from the CRDs. Zones it could
        //    not resolve are quarantined: their records are never removed.
        let build = self.build_orgs().await;
        let orgs = &build.orgs;
        let unresolved = &build.unresolved;

        // 1. Snapshot stores.
        let ingresses = self.ingress_store.state();
        let pods = self.pod_store.state();
        let services = self.service_store.state();
        let policies = self.policy_store.state();
        // The previously reconciled state, cloned once: both the fail-closed
        // carry-forwards below and the diff need it.
        let current = self.lock_state().clone();

        // 2. Find Traefik pod IP.
        let traefik_ip = find_traefik_ip(&pods)?;

        // 3. Build desired state.
        let mut desired = build_desired_state(&ingresses, &pods, &services, traefik_ip, orgs);

        // 3a. Fail closed on an incomplete organization registry: a zone whose
        //     organization is missing this pass keeps its published records
        //     instead of having them deleted as orphans.
        let carried_zones = carry_forward_unresolved(&mut desired, &current, unresolved);
        if carried_zones > 0 {
            warn!(
                records = carried_zones,
                zones = unresolved.len(),
                unresolved = ?unresolved.iter().collect::<Vec<_>>(),
                "organization registry incomplete; keeping existing records for unresolved zones"
            );
            self.metrics
                .records_carried_forward_total
                .inc_by(carried_zones as u64);
        }

        // 3b. Merge DHCP reservations into DNS state.
        let reservations: Vec<_> = self.reservation_store.state();
        let all_reservations = merge_dhcp_reservations(&mut desired, &reservations, orgs);
        let dhcp_configs: Vec<_> = self.dhcp_config_store.state();
        let specs: BTreeSet<String> = spec_fingerprint(&reservations)
            .chain(spec_fingerprint(&dhcp_configs))
            .chain(spec_fingerprint(&policies))
            .chain(spec_fingerprint(&organizations))
            .collect();

        // 3c. A `-direct` record whose workload is asleep keeps its name: a
        //     scale-to-zero backing pod (sablier) is not a lost macvlan IP, and
        //     the pod's LAN address is the same on every session. Those records
        //     caused 18 of 27 Unbound restarts on 2026-12-07 by flapping in and
        //     out with their workload.
        //
        //     The candidate set is what the *router* publishes, not `current`:
        //     the cache above is empty on every pod start and the deletion runs
        //     in the targets against the router, so a cache-only view deleted
        //     every sleeping workload's name on the first pass after a deploy.
        let published_overrides = self.opnsense.published_override_ips().await?;
        let direct = Self::lock_or_recover(&self.direct_grace).carry_forward(
            &mut desired,
            &current,
            &published_overrides,
            Instant::now(),
            self.config.direct_record_grace,
        );
        if !direct.carried.is_empty() || !direct.expired.is_empty() {
            self.metrics
                .direct_records_carried_total
                .inc_by(direct.carried.len() as u64);
        }
        if !direct.newly_held.is_empty() || !direct.expired.is_empty() {
            info!(
                held = direct.held.len(),
                expired = direct.expired.len(),
                newly_held = ?direct.newly_held,
                expired_names = ?direct.expired,
                grace_s = self.config.direct_record_grace.as_secs(),
                "macvlan IP not discoverable: -direct records whose route still exists are held (workload asleep); only records whose route is gone can expire"
            );
        } else if !direct.held.is_empty() {
            debug!(
                held = direct.held.len(),
                held_names = ?direct.held,
                "holding -direct records for sleeping workloads"
            );
        }

        // 4. Get current WAN IP from OPNsense.
        let wan_ip = self.opnsense.get_wan_ip(&self.config.wan_interface).await?;

        // Detect WAN IP changes.
        {
            let mut prev = Self::lock_or_recover(&self.wan_ip);
            if let Some(old) = *prev
                && old != wan_ip
            {
                info!(old = %old, new = %wan_ip, "WAN IP changed");
                self.metrics.wan_ip_changes_total.inc();
            }
            *prev = Some(wan_ip);
        }

        // 5. Diff against cached current state.
        let changes = diff(&desired, &current);

        // Collect all desired entries as a flat vec for target reconcilers (and
        // for the router-side deletion check below).
        let all_entries: Vec<_> = desired.values().cloned().collect();

        // 5a. Blast-radius guard. One bad pass must never be able to empty a
        //     zone: refuse the whole pass (no target is written, the cached
        //     state is untouched) and say so at ERROR.
        if let Err(refused) = self
            .config
            .delete_guard
            .check(changes.remove.len(), current.len())
        {
            self.metrics.mass_delete_refused_total.inc();
            error!(
                deletes = refused.deletes,
                published = refused.published,
                add = changes.add.len(),
                update = changes.update.len(),
                limit = %refused.limit,
                sample = ?changes.remove.iter().take(5).collect::<Vec<_>>(),
                "refusing reconciliation pass: deletion blast radius exceeded; nothing was written"
            );
            return Err(Error::Policy(format!(
                "{refused}; set ALLOW_MASS_DELETE=true to override"
            )));
        }

        let has_changes =
            !changes.add.is_empty() || !changes.update.is_empty() || !changes.remove.is_empty();

        // OIDC reconciliation runs every pass — `OidcApplication` redirect
        // URIs (and the IngressRoutes that feed them) can change without
        // any DNS-state change, so we can't gate OIDC on `has_changes`.
        // `reconcile_oidc` itself queries Zitadel and only writes on diff,
        // so this is cheap when nothing has changed.
        if let (Some(zitadel), Some(oidc_store)) = (&self.zitadel, &self.oidc_store) {
            let oidc_apps: Vec<_> = oidc_store.state();
            let oidc_desired = build_oidc_desired(&oidc_apps, &ingresses);

            let zitadel_url = self.config.zitadel_url.as_deref().unwrap_or_default();
            let oidc_result = reconcile_oidc(
                zitadel,
                self.kube_client.clone(),
                &oidc_desired,
                zitadel_url,
                orgs,
                self.config.dry_run,
            )
            .await;
            self.record_target_result("oidc", error_source::ZITADEL, &oidc_result, true);
        }

        // The DNS diff cannot see a spec edit that leaves every record as it
        // was: a reservation's MAC, the DHCP range, a CoreDNS fragment.
        let specs_changed = Self::lock_or_recover(&self.applied_specs).as_ref() != Some(&specs);

        if !has_changes && !specs_changed {
            return Ok(());
        }
        // Reservations of an unresolved organization are missing from
        // `all_reservations`, so Dnsmasq would delete their leases. Do not
        // start such a pass for a spec edit alone; it stays pending.
        if !has_changes && !unresolved.is_empty() {
            warn!("CRD specs changed; not applied until every organization resolves");
            return Ok(());
        }

        info!(
            add = changes.add.len(),
            update = changes.update.len(),
            remove = changes.remove.len(),
            specs_changed,
            "state diff computed"
        );

        // 5b. Nothing above can see the deletions a cold start would perform,
        //     so the guard runs once more against the router, before any target
        //     is written.
        self.guard_router_deletions(&all_entries, unresolved)
            .await?;

        // 6. Reconcile targets.
        //    NAT failure prevents Cloudflare, but Unbound and CoreDNS always run.
        let mut nat_ok = true;
        // Cleared when any target fails, so the next pass retries.
        let mut all_applied = true;

        // -- NAT (external, managed-only entries with WAN expose) --
        let nat_result = self
            .opnsense
            .reconcile_nat(&all_entries, unresolved, self.config.dry_run)
            .await;
        if nat_result.is_err() {
            nat_ok = false;
            all_applied = false;
        }
        self.record_held("nat", &nat_result);
        self.record_target_result("nat", error_source::OPNSENSE_NAT, &nat_result, true);

        // -- Unbound (internal, managed-only entries) --
        // Record writes are applied inline; activation (the `reconfigure` that
        // restarts the resolver) is coalesced by `run_unbound_apply_loop`.
        let unbound_result = self
            .opnsense
            .reconcile_unbound(&all_entries, unresolved, self.config.dry_run)
            .await;
        let unbound_mutated = unbound_result
            .as_ref()
            .is_ok_and(|stats| stats.created > 0 || stats.updated > 0 || stats.deleted > 0);
        all_applied &= unbound_result.is_ok();
        self.record_held("unbound", &unbound_result);
        self.record_target_result(
            "unbound",
            error_source::OPNSENSE_UNBOUND,
            &unbound_result,
            false,
        );
        if unbound_mutated && !self.config.dry_run {
            self.unbound_apply.touch();
        }

        // -- CoreDNS (internal, ALL entries unconditionally) --
        // A zone this pass could not resolve renders no records; the block the
        // cluster already runs for it is retained rather than dropped.
        let configmap_data = coredns::render_configmap_data(&all_entries, &policies, orgs);
        if let Some(configmap_data) = self
            .hold_unresolved_blocks(configmap_data, unresolved)
            .await
        {
            if let Err(e) = coredns::apply_configmap(
                self.kube_client.clone(),
                configmap_data,
                self.config.dry_run,
            )
            .await
            {
                all_applied = false;
                warn!(error = %e, "CoreDNS reconciliation failed");
                self.metrics
                    .errors_total
                    .get_or_create(&error_label(error_source::COREDNS))
                    .inc();
            } else {
                self.metrics
                    .records_managed
                    .get_or_create(&target_label("coredns"))
                    .set(all_entries.len() as i64);
            }
        } else {
            // The published ConfigMap could not be read, so the render cannot be
            // proven not to drop an unresolved zone: leave it alone this pass.
            all_applied = false;
            self.metrics
                .errors_total
                .get_or_create(&error_label(error_source::COREDNS))
                .inc();
        }

        // -- Cloudflare (external, managed-only entries; skip if NAT failed) --
        // One pass per organization: each writes only into its own zone, so a
        // failure in one organization cannot delete another's records.
        if nat_ok {
            for org in orgs.dns_managed() {
                let org_entries: Vec<_> = all_entries
                    .iter()
                    .filter(|e| e.org == org.name)
                    .cloned()
                    .collect();
                if org_entries.is_empty() {
                    continue;
                }
                let cf_result = self
                    .cloudflare
                    .reconcile(org, &org_entries, wan_ip, self.config.dry_run)
                    .await;
                all_applied &= cf_result.is_ok();
                self.record_target_result(
                    "cloudflare",
                    error_source::CLOUDFLARE,
                    &cf_result,
                    false,
                );
            }
        }

        // -- Dnsmasq (DHCP host reservations + range) --
        let host_entries: Vec<DhcpHostEntry> = all_reservations
            .iter()
            .map(|(r, org_name)| DhcpHostEntry {
                hostname: r.spec.hostname.clone(),
                ip: r.spec.ip.clone(),
                mac: r.spec.mac.clone(),
                zone: orgs
                    .by_name(org_name)
                    .unwrap_or_else(|| orgs.default_org())
                    .zone
                    .clone(),
            })
            .collect();

        let declared: HashSet<&str> = reservations
            .iter()
            .map(|r| r.spec.hostname.as_str())
            .collect();
        let dnsmasq_result = self
            .opnsense
            .reconcile_dnsmasq_hosts(
                &host_entries,
                &declared,
                &self.config.delete_guard,
                self.config.dry_run,
            )
            .await;
        if matches!(dnsmasq_result, Err(Error::Policy(_))) {
            self.metrics.mass_delete_refused_total.inc();
        }
        all_applied &= dnsmasq_result.is_ok();
        self.record_target_result(
            "dnsmasq",
            error_source::DNSMASQ_HOSTS,
            &dnsmasq_result,
            true,
        );

        if let Some(dhcp_config) = dhcp_configs.first() {
            let reservation_ips: Vec<String> =
                reservations.iter().map(|r| r.spec.ip.clone()).collect();
            let conflicts = validate_ip_allocation(
                &dhcp_config.spec.reserved_ranges,
                &reservation_ips,
                &dhcp_config.spec.range_start,
                &dhcp_config.spec.range_end,
            );

            if !conflicts.is_empty() {
                for conflict in &conflicts {
                    error!(conflict = %conflict, "IP allocation conflict detected");
                }
                self.metrics
                    .ip_conflicts_total
                    .inc_by(conflicts.len() as u64);
            } else if let Some(range_org) = orgs.resolve(dhcp_config.spec.org.as_deref()) {
                if specs_changed {
                    warn!(
                        "DhcpConfig gateway and dns_servers are not written to the router; set them as DHCP options in OPNsense"
                    );
                }
                let range_result = self
                    .opnsense
                    .reconcile_dnsmasq_range(
                        &dhcp_config.spec,
                        &range_org.zone,
                        self.config.dry_run,
                    )
                    .await;
                if let Err(e) = range_result {
                    all_applied = false;
                    warn!(error = %e, "Dnsmasq range reconciliation failed");
                    self.metrics
                        .errors_total
                        .get_or_create(&error_label(error_source::DNSMASQ_RANGE))
                        .inc();
                }
            } else {
                // The default organization's zone would replace the right one.
                all_applied = false;
                warn!(org = ?dhcp_config.spec.org, "DhcpConfig organization not resolved; range left as it is");
            }

            // Update pool size metric (range_end - range_start + 1).
            if let (Some(start), Some(end)) = (
                crate::targets::opnsense::parse_ipv4_octets(&dhcp_config.spec.range_start),
                crate::targets::opnsense::parse_ipv4_octets(&dhcp_config.spec.range_end),
            ) {
                let s = crate::targets::opnsense::octets_to_u32(start);
                let e = crate::targets::opnsense::octets_to_u32(end);
                if e >= s {
                    self.metrics.dhcp_pool_size.set((e - s + 1) as i64);
                }
            }
        }

        // Update DHCP reservations gauge.
        self.metrics
            .dhcp_reservations_total
            .set(all_reservations.len() as i64);

        // 7. Update cached current state.
        *self.lock_state() = desired;
        if !all_applied {
            *Self::lock_or_recover(&self.applied_specs) = None;
        } else if unresolved.is_empty() {
            *Self::lock_or_recover(&self.applied_specs) = Some(specs);
        }

        Ok(())
    }

    /// Coalesced Unbound activation loop.
    ///
    /// Runs for the life of the process. Every pass that changed an Unbound
    /// record calls [`DebouncedApply::touch`]; this waits for the change stream
    /// to be quiet for `UNBOUND_APPLY_DELAY` (60 s by default) and then issues
    /// one `reconfigure`. A burst of route changes therefore costs one daemon
    /// restart instead of one per change — 27 restarts in 12 h on 2026-12-07
    /// were the whole of the intraday DNS instability.
    pub async fn run_unbound_apply_loop(self: Arc<Self>) {
        loop {
            let version = self.unbound_apply.wait_for_quiescence().await;

            // One `reconfigure` at a time: the shutdown flush takes the same
            // gate, so a flush that fires while the loop is applying waits for
            // it instead of restarting the resolver a second time.
            let _gate = self.unbound_apply_gate.lock().await;
            match self.opnsense.unbound_reconfigure().await {
                Ok(()) => {
                    self.unbound_apply.finish(version);
                    self.metrics.unbound_reconfigures_total.inc();
                    info!(
                        quiet_window_s = self.unbound_apply.quiesce().as_secs(),
                        "Unbound reconfigured"
                    );
                }
                Err(e) => {
                    // Stay pending: the next quiet window retries the apply, so
                    // a transient OPNsense error delays activation instead of
                    // losing it.
                    warn!(error = %e, "Unbound reconfigure failed; will retry");
                    self.metrics
                        .errors_total
                        .get_or_create(&error_label(error_source::OPNSENSE_UNBOUND_APPLY))
                        .inc();
                    tokio::time::sleep(APPLY_RETRY_BACKOFF).await;
                }
            }
        }
    }

    /// Whether a written record is still waiting for its Unbound activation.
    #[must_use]
    pub fn unbound_apply_pending(&self) -> bool {
        self.unbound_apply.is_pending()
    }

    /// Flush a pending Unbound activation without waiting for the quiet
    /// window, bounded by `budget`.
    ///
    /// Called on shutdown: the record write is already durable in the router's
    /// `config.xml`, so the only thing missing is the `reconfigure` that loads
    /// it. Waiting out `UNBOUND_APPLY_DELAY` is not possible when the pod is
    /// being terminated — the activation would die with the process and, since
    /// the next pod diffs against the router's already-written records, nothing
    /// would re-trigger it.
    pub async fn flush_pending_unbound(&self, budget: Duration) -> FlushOutcome<Error> {
        if self.config.dry_run {
            return FlushOutcome::Idle;
        }

        let deadline = tokio::time::Instant::now() + budget;
        // Serialise with the apply loop. If it is mid-apply we simply wait for
        // it: that apply already reads the config we wrote, so the pending
        // change is covered by it.
        let Ok(_gate) = tokio::time::timeout_at(deadline, self.unbound_apply_gate.lock()).await
        else {
            return FlushOutcome::Busy;
        };

        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        flush_pending(&self.unbound_apply, remaining, || {
            self.opnsense.unbound_reconfigure()
        })
        .await
    }
}

/// One comparable line per object spec.
///
/// Metadata is left out on purpose: status patches and label edits change it
/// without changing anything a target renders.
fn spec_fingerprint<K>(objects: &[Arc<K>]) -> impl Iterator<Item = String>
where
    K: HasSpec,
    K::Spec: std::fmt::Debug,
{
    objects.iter().map(|object| format!("{:?}", object.spec()))
}

/// Find the Traefik pod's macvlan IP from the pod store.
///
/// Looks for a running pod with the label `app=traefik` (or
/// `app.kubernetes.io/name=traefik`) and reads its Multus macvlan IP.
/// Falls back to podIP if no macvlan annotation is found.
fn find_traefik_ip(pods: &[std::sync::Arc<Pod>]) -> Result<IpAddr, Error> {
    use crate::discovery::parse_multus_ip;

    for pod in pods {
        let labels = match pod.metadata.labels.as_ref() {
            Some(l) => l,
            None => continue,
        };

        let is_traefik = labels.get("app").is_some_and(|v| v == "traefik")
            || labels
                .get("app.kubernetes.io/name")
                .is_some_and(|v| v == "traefik");

        if !is_traefik {
            continue;
        }

        // Prefer macvlan IP from Multus annotation (this is the LAN IP
        // that all CoreDNS entries should resolve to).
        // Try network-status first (runtime), then networks (request).
        let annotations = pod.metadata.annotations.as_ref();
        for key in [
            "k8s.v1.cni.cncf.io/network-status",
            "k8s.v1.cni.cncf.io/networks",
        ] {
            if let Some(annotation) = annotations.and_then(|a| a.get(key))
                && let Some(ip) = parse_multus_ip(annotation, "lan-macvlan")
            {
                return Ok(ip);
            }
        }

        // Fall back to podIP if no macvlan annotation.
        let ip_str = pod
            .status
            .as_ref()
            .and_then(|s| s.pod_ips.as_ref())
            .and_then(|ips| ips.first())
            .map(|pip| pip.ip.as_str())
            .or_else(|| pod.status.as_ref().and_then(|s| s.pod_ip.as_deref()));

        if let Some(ip) = ip_str {
            match ip.parse::<IpAddr>() {
                Ok(addr) => return Ok(addr),
                Err(e) => {
                    warn!(ip, error = %e, "failed to parse Traefik pod IP");
                    continue;
                }
            }
        }
    }

    Err(Error::Config(
        "no running Traefik pod found with label app=traefik".to_owned(),
    ))
}

// ---------------------------------------------------------------------------
// OIDC reconciliation
// ---------------------------------------------------------------------------

/// Reconcile OIDC applications: ensure each `OidcAppDesired` has a
/// corresponding Zitadel app and Traefik Middleware, with up-to-date
/// redirect URIs.
///
/// `zitadel_url` (env `ZITADEL_URL`) is the issuer embedded in generated
/// Middlewares unless the app's organization declares its own `issuer`.
async fn reconcile_oidc(
    zitadel: &ZitadelClient,
    kube: Client,
    desired: &BTreeMap<String, OidcAppDesired>,
    zitadel_url: &str,
    orgs: &crate::Orgs,
    dry_run: bool,
) -> Result<ReconcileStats, Error> {
    // Accumulate create/update/delete counts across all OIDC apps.
    let mut stats = ReconcileStats::default();

    for (name, app) in desired {
        // Resolve the organization holding the project. An app naming an
        // unknown organization is skipped rather than written to the default
        // one, so a typo can never create an app in the wrong tenant.
        let Some(org) = orgs.resolve(app.spec.org.as_deref()) else {
            warn!(
                crd = name,
                org = app.spec.org.as_deref().unwrap_or("<default>"),
                "OidcApplication names an unknown organization, skipping"
            );
            stats.skipped += 1;
            continue;
        };
        let org_id = org.zitadel_org_id.as_deref();
        let provider = OidcProvider::for_org(org, zitadel_url);

        // Resolve project ID from name, within that organization, creating
        // the project when absent. A typo in `projectName` therefore makes a
        // new project rather than failing, the same trade `Organization`'s
        // `spec.create` makes.
        let project_id = match zitadel
            .find_project_by_name(&app.spec.project_name, org_id)
            .await?
        {
            Some(id) => id,
            None if dry_run => {
                // No project ID to create an app under, so stop here.
                info!(
                    crd = name,
                    project = app.spec.project_name,
                    org = %org.name,
                    "OIDC [dry-run] would create Zitadel project"
                );
                stats.created += 1;
                continue;
            }
            None => {
                let id = zitadel
                    .create_project(&app.spec.project_name, org_id)
                    .await?;
                stats.created += 1;
                id
            }
        };

        let redirect_uris: Vec<String> = app.redirect_uris.iter().cloned().collect();

        // Check if the app already exists in Zitadel.
        let existing = zitadel.list_apps(&project_id, org_id).await?;
        let found = existing.iter().find(|a| a.name == app.spec.app_name);

        match found {
            Some(existing_app) => {
                // App exists — check if redirect URIs need updating.
                let current_uris: BTreeSet<String> =
                    existing_app.redirect_uris().iter().cloned().collect();
                if current_uris != app.redirect_uris {
                    // Zitadel rejects PUT /oidc_config with empty redirectUris
                    // (an OIDC app must have ≥1 callback URL). When desired is
                    // empty, that's almost always a misconfigured CRD — no
                    // IngressRoutes labeled `hr-home.xyz/oidc: "<crd>"` matched.
                    // Don't try to wipe Zitadel's existing URIs; warn instead.
                    if app.redirect_uris.is_empty() {
                        warn!(
                            crd = name,
                            app = app.spec.app_name,
                            current_uris = current_uris.len(),
                            "OidcApplication has no IngressRoutes contributing redirect URIs; \
                             leaving Zitadel app's existing URIs in place. Add \
                             `hr-home.xyz/oidc: \"{name}\"` to at least one IngressRoute, or \
                             populate spec.extraRedirectUris."
                        );
                        stats.skipped += 1;
                    } else if dry_run {
                        info!(
                            app = app.spec.app_name,
                            added = ?(app.redirect_uris.difference(&current_uris).collect::<Vec<_>>()),
                            "OIDC [dry-run] would update redirect URIs"
                        );
                        stats.updated += 1;
                    } else {
                        zitadel
                            .update_oidc_config(
                                &project_id,
                                &existing_app.id,
                                &redirect_uris,
                                org_id,
                            )
                            .await?;
                        info!(
                            app = app.spec.app_name,
                            uris = redirect_uris.len(),
                            "updated OIDC redirect URIs"
                        );
                        stats.updated += 1;
                    }
                } else {
                    stats.skipped += 1;
                }

                // Ensure Middleware exists (requires a valid client_id).
                if let Some(client_id) = existing_app.client_id() {
                    ensure_middleware(
                        &kube,
                        &app.spec,
                        client_id,
                        &project_id,
                        org_id,
                        dry_run,
                        &provider,
                    )
                    .await?;
                } else {
                    warn!(
                        app = app.spec.app_name,
                        "Zitadel app has no OIDC config; skipping Middleware"
                    );
                }
            }
            None => {
                // App doesn't exist — create it.
                if dry_run {
                    info!(
                        project = app.spec.project_name,
                        app = app.spec.app_name,
                        "OIDC [dry-run] would create app"
                    );
                } else {
                    let (app_id, client_id) = zitadel
                        .create_oidc_app(&project_id, &app.spec.app_name, &redirect_uris, org_id)
                        .await?;
                    ensure_middleware(
                        &kube,
                        &app.spec,
                        &client_id,
                        &project_id,
                        org_id,
                        dry_run,
                        &provider,
                    )
                    .await?;
                    info!(
                        app = app.spec.app_name,
                        project = app.spec.project_name,
                        ids = %format_args!("{app_id}/{client_id}"),
                        uris = redirect_uris.len(),
                        "created OIDC app in Zitadel"
                    );
                }
                stats.created += 1;
            }
        }
    }

    // -- Cleanup: delete orphaned managed Middlewares --
    //
    // List all Middlewares with the `fleet-dns.hr-home.xyz/managed` label.
    // Any that don't match a desired OidcApplication are orphaned: clear their
    // Zitadel redirect URIs and delete the Middleware resource.
    let mw_api: Api<kube::core::DynamicObject> =
        Api::all_with(kube.clone(), &middleware_api_resource());
    let managed_list = mw_api
        .list(&ListParams::default().labels("fleet-dns.hr-home.xyz/managed=true"))
        .await?;

    // Build a set of desired middleware keys (namespace/name).
    let desired_mw_keys: BTreeSet<String> = desired
        .values()
        .map(|app| {
            format!(
                "{}/{}",
                app.spec.middleware.namespace, app.spec.middleware.name
            )
        })
        .collect();

    for mw_obj in &managed_list {
        let mw_name = mw_obj.metadata.name.as_deref().unwrap_or_default();
        let mw_ns = mw_obj.metadata.namespace.as_deref().unwrap_or_default();
        let key = format!("{mw_ns}/{mw_name}");

        if desired_mw_keys.contains(&key) {
            continue;
        }

        let labels = mw_obj.metadata.labels.as_ref();
        let label_val = |key: &str| -> &str {
            labels
                .and_then(|l| l.get(key))
                .map(String::as_str)
                .unwrap_or_default()
        };
        let app_name = label_val("fleet-dns.hr-home.xyz/oidc-app");
        let project_id = label_val("fleet-dns.hr-home.xyz/project-id");
        // Empty label (or none at all, on Middlewares written before
        // organizations existed) means the service account's default org.
        let org_id = Some(label_val("fleet-dns.hr-home.xyz/org-id")).filter(|v| !v.is_empty());

        if dry_run {
            info!(
                middleware = %key,
                app = app_name,
                "OIDC [dry-run] would delete orphaned Middleware and clear redirect URIs"
            );
        } else {
            // Clear redirect URIs in Zitadel (keep the app itself).
            if !project_id.is_empty()
                && !app_name.is_empty()
                && let Ok(apps) = zitadel.list_apps(project_id, org_id).await
                && let Some(found) = apps.iter().find(|a| a.name == app_name)
                && !found.redirect_uris().is_empty()
            {
                if let Err(e) = zitadel
                    .update_oidc_config(project_id, &found.id, &[], org_id)
                    .await
                {
                    warn!(
                        app = app_name,
                        error = %e,
                        "failed to clear Zitadel redirect URIs for orphaned app"
                    );
                } else {
                    info!(
                        app = app_name,
                        "cleared Zitadel redirect URIs for orphaned OIDC app"
                    );
                }
            }

            // Delete the orphaned Middleware.
            let ar = middleware_api_resource();
            let ns_api: Api<kube::core::DynamicObject> =
                Api::namespaced_with(kube.clone(), mw_ns, &ar);
            ns_api.delete(mw_name, &DeleteParams::default()).await?;
            info!(middleware = %key, "deleted orphaned Traefik Middleware");
        }
        stats.deleted += 1;
    }

    Ok(stats)
}

/// Issuer and organization scope for one organization's generated Middlewares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OidcProvider {
    /// `Provider.Url` written into the Middleware.
    pub url: String,
    /// `urn:zitadel:iam:org:id:<id>`, requested in addition to the spec's
    /// scopes so Zitadel shows this organization's login.
    pub org_scope: Option<String>,
}

impl OidcProvider {
    /// An organization with its own `issuer` gets that issuer plus its
    /// organization scope; every other organization keeps the global
    /// `ZITADEL_URL` and no extra scope, so existing Middlewares are unchanged.
    pub(crate) fn for_org(org: &crate::Org, zitadel_url: &str) -> Self {
        match org.issuer.as_deref() {
            Some(issuer) => Self {
                url: issuer.trim_end_matches('/').to_owned(),
                org_scope: org
                    .zitadel_org_id
                    .as_deref()
                    .map(|id| format!("urn:zitadel:iam:org:id:{id}")),
            },
            None => Self {
                url: zitadel_url.to_owned(),
                org_scope: None,
            },
        }
    }

    /// The spec's scopes with the organization scope appended once.
    pub(crate) fn scopes(&self, base: &[String]) -> Vec<String> {
        let mut out = base.to_vec();
        if let Some(scope) = &self.org_scope
            && !out.iter().any(|s| s == scope)
        {
            out.push(scope.clone());
        }
        out
    }
}

/// Create or update a Traefik Middleware resource for an OIDC application.
///
/// Uses server-side apply so that fleet-dns owns the resource without
/// conflicting with other controllers.
async fn ensure_middleware(
    kube: &Client,
    spec: &crate::crd::OidcApplicationSpec,
    client_id: &str,
    project_id: &str,
    org_id: Option<&str>,
    dry_run: bool,
    provider: &OidcProvider,
) -> Result<(), Error> {
    let mw = &spec.middleware;
    let mw_name = &mw.name;
    let mw_ns = &mw.namespace;

    if dry_run {
        info!(
            middleware = %format!("{mw_ns}/{mw_name}"),
            "OIDC [dry-run] would ensure Middleware"
        );
        return Ok(());
    }

    // Generate a deterministic session secret from the middleware name.
    // This is NOT a security credential — it's used for cookie encryption
    // by the Traefik OIDC plugin. Deterministic so restarts don't invalidate
    // sessions.
    let secret = format!(
        "{:x}",
        fnv1a_128(format!("fleet-dns-oidc-{mw_name}-{client_id}").as_bytes())
    );

    // Assemble the OIDC config into a `serde_json::Map` directly so the
    // optional `Headers` key can be inserted without a post-hoc
    // `as_object_mut().unwrap()` on a `Value`. `Headers` stays absent (not
    // null) when empty, matching the Traefik plugin's expectations.
    let mut oidc_fields = serde_json::Map::new();
    oidc_fields.insert("Secret".to_owned(), serde_json::json!(secret));
    oidc_fields.insert(
        "Provider".to_owned(),
        serde_json::json!({
            "Url": provider.url,
            "ClientId": client_id,
            "UsePkce": true,
            "ValidAudience": project_id,
        }),
    );
    oidc_fields.insert(
        "Scopes".to_owned(),
        serde_json::json!(provider.scopes(&mw.scopes)),
    );
    if mw.authorization_header {
        oidc_fields.insert(
            "AuthorizationHeader".to_owned(),
            serde_json::json!({ "Name": "Authorization" }),
        );
    }

    let mut all_headers: Vec<serde_json::Value> = Vec::new();
    if mw.default_headers {
        for (name, value) in [
            ("X-Oidc-Name", "{{ .claims.name }}"),
            ("X-Oidc-Email", "{{ .claims.email }}"),
            ("X-Oidc-Username", "{{ .claims.preferred_username }}"),
            ("X-Oidc-Subject", "{{ .claims.sub }}"),
            ("Authorization", "Bearer {{ .accessToken }}"),
        ] {
            all_headers.push(serde_json::json!({"Name": name, "Value": value}));
        }
    }
    for h in &mw.headers {
        all_headers.push(serde_json::json!({"Name": &h.name, "Value": &h.value}));
    }
    if !all_headers.is_empty() {
        oidc_fields.insert("Headers".to_owned(), serde_json::json!(all_headers));
    }

    let oidc_auth = serde_json::Value::Object(oidc_fields);

    let middleware_json = serde_json::json!({
        "apiVersion": "traefik.io/v1alpha1",
        "kind": "Middleware",
        "metadata": {
            "name": mw_name,
            "namespace": mw_ns,
            "labels": {
                "fleet-dns.hr-home.xyz/managed": "true",
                "fleet-dns.hr-home.xyz/oidc-app": spec.app_name,
                "fleet-dns.hr-home.xyz/project-id": project_id,
                "fleet-dns.hr-home.xyz/org-id": org_id.unwrap_or_default(),
            }
        },
        "spec": {
            "plugin": {
                "oidc-auth": oidc_auth
            }
        }
    });

    let api: Api<kube::core::DynamicObject> =
        Api::namespaced_with(kube.clone(), mw_ns, &middleware_api_resource());

    let patch_params = PatchParams::apply("fleet-dns").force();
    api.patch(mw_name, &patch_params, &Patch::Apply(middleware_json))
        .await?;

    info!(middleware = %format!("{mw_ns}/{mw_name}"), "ensured Traefik Middleware");
    Ok(())
}

/// [`ApiResource`](kube::discovery::ApiResource) for Traefik Middleware CRDs.
fn middleware_api_resource() -> kube::discovery::ApiResource {
    kube::discovery::ApiResource {
        group: "traefik.io".into(),
        version: "v1alpha1".into(),
        kind: "Middleware".into(),
        api_version: "traefik.io/v1alpha1".into(),
        plural: "middlewares".into(),
    }
}

/// Deterministic FNV-1a 128-bit hash for generating session secrets.
///
/// This is NOT a cryptographic hash. It provides uniqueness and determinism
/// for Traefik OIDC plugin cookie encryption keys, where the only requirement
/// is that different inputs produce different outputs and the result is stable
/// across restarts.
fn fnv1a_128(data: &[u8]) -> u128 {
    // FNV-1a 128-bit offset basis and prime.
    // See: <https://www.isthe.com/chongo/tech/comp/fnv/>
    let mut h: u128 = 0x6c62_272e_07bb_0142_62b8_2175_6295_c58d;
    for &b in data {
        h ^= b as u128;
        h = h.wrapping_mul(0x0000_0000_0100_0000_0000_0000_0000_013B);
    }
    h
}

#[cfg(test)]
mod oidc_provider_tests {
    use super::OidcProvider;

    fn org(issuer: Option<&str>, id: Option<&str>) -> crate::Org {
        let mut o = crate::Org::new("quota-fitness", "quota.fitness");
        o.issuer = issuer.map(str::to_owned);
        o.zitadel_org_id = id.map(str::to_owned);
        o
    }

    #[test]
    fn org_without_issuer_keeps_global_url_and_scopes() {
        let p = OidcProvider::for_org(&org(None, Some("42")), "https://zitadel.example");
        assert_eq!(p.url, "https://zitadel.example");
        assert_eq!(p.org_scope, None);
        let base = vec!["openid".to_owned(), "email".to_owned()];
        assert_eq!(p.scopes(&base), base);
    }

    #[test]
    fn org_issuer_sets_url_and_appends_org_scope_once() {
        let p = OidcProvider::for_org(
            &org(Some("https://sso.quota.fitness/"), Some("42")),
            "https://zitadel.example",
        );
        assert_eq!(p.url, "https://sso.quota.fitness");
        let scopes = p.scopes(&["openid".to_owned()]);
        assert_eq!(scopes, ["openid", "urn:zitadel:iam:org:id:42"]);
        // Already present: not duplicated.
        assert_eq!(p.scopes(&scopes), scopes);
    }

    #[test]
    fn org_issuer_without_known_org_id_adds_no_scope() {
        let p = OidcProvider::for_org(&org(Some("https://sso.quota.fitness"), None), "https://z");
        assert_eq!(p.url, "https://sso.quota.fitness");
        assert_eq!(p.scopes(&["openid".to_owned()]), ["openid"]);
    }
}

#[cfg(test)]
mod pass_tests {
    use super::*;
    use crate::crd::{CoreDnsPolicySpec, DhcpReservationSpec, OrganizationSpec};
    use axum::Json;
    use axum::http::{StatusCode, Uri};
    use kube::runtime::reflector::{Lookup, store::Writer};
    use kube::runtime::watcher::Event;
    use serde_json::{Value, json};

    /// One fake server standing in for both OPNsense and the Kubernetes API.
    #[derive(Default)]
    struct Fake {
        /// MAC the router holds for the one reservation.
        router_mac: String,
        /// Marker hostnames of further leases on the router.
        extra_leases: Vec<String>,
        fail_set_host: bool,
        set_host_calls: usize,
        configmap_applies: usize,
        deleted_leases: Vec<String>,
        /// The managed DHCP range as the router returns it.
        range: Option<Value>,
        reject_range: bool,
        set_range_calls: usize,
        override_reads: usize,
        /// Which read of the host overrides fails, counted from 1.
        fail_override_read: usize,
    }

    fn respond(fake: &Mutex<Fake>, path: &str, body: &str) -> (StatusCode, Json<Value>) {
        let mut fake = fake.lock().unwrap();
        let reply = match path {
            "/api/interfaces/overview/interfaces_info" => {
                json!({"rows": [{"identifier": "wan", "addr4": "203.0.113.1/32"}]})
            }
            "/api/dnsmasq/settings/searchHost" => {
                let lease = |uuid: &str, name: &str| {
                    json!({
                        "uuid": uuid, "host": name, "domain": "hr-home.xyz", "ip": "192.168.2.108",
                        "hwaddr": fake.router_mac, "descr": format!("[fleet-dns:dhcp:{name}]"),
                    })
                };
                let extra = fake.extra_leases.iter().map(|name| lease(name, name));
                let rows: Vec<Value> = std::iter::once(lease("u1", "battery"))
                    .chain(extra)
                    .collect();
                json!({ "rows": rows })
            }
            "/api/unbound/settings/search_host_override" => {
                fake.override_reads += 1;
                if fake.override_reads == fake.fail_override_read {
                    return (StatusCode::GATEWAY_TIMEOUT, Json(json!({})));
                }
                json!({"rows": []})
            }
            "/api/dnsmasq/settings/searchRange" => {
                json!({"rows": fake.range.iter().collect::<Vec<_>>()})
            }
            "/api/dnsmasq/settings/setRange/r1" => {
                fake.set_range_calls += 1;
                if fake.reject_range {
                    return (StatusCode::OK, Json(json!({"result": "failed"})));
                }
                let sent: Value = serde_json::from_str(body).unwrap();
                fake.range = Some(sent["range"].clone());
                fake.range.as_mut().unwrap()["uuid"] = json!("r1");
                json!({"result": "saved"})
            }
            _ if path.starts_with("/api/dnsmasq/settings/delHost/") => {
                fake.deleted_leases.push(path.to_owned());
                json!({"result": "deleted"})
            }
            "/api/dnsmasq/settings/setHost/u1" => {
                fake.set_host_calls += 1;
                if fake.fail_set_host {
                    return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({})));
                }
                let sent: Value = serde_json::from_str(body).unwrap();
                fake.router_mac = sent["host"]["hwaddr"].as_str().unwrap().to_owned();
                json!({"result": "saved"})
            }
            "/api/v1/namespaces/kube-system/configmaps/coredns-custom" => {
                fake.configmap_applies += 1;
                json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"name": "coredns-custom"}})
            }
            _ => json!({"rows": [], "result": "saved", "status": "ok"}),
        };
        (StatusCode::OK, Json(reply))
    }

    async fn serve(fake: Arc<Mutex<Fake>>) -> String {
        let app = axum::Router::new().fallback(move |uri: Uri, body: String| {
            let reply = respond(&fake, uri.path(), &body);
            async move { reply }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        url
    }

    fn config(url: &str) -> Config {
        Config {
            cloudflare_api_token: "t".to_owned(),
            opnsense_url: url.to_owned(),
            opnsense_api_key: "k".to_owned(),
            opnsense_api_secret: "s".to_owned(),
            default_reconcile_interval: Duration::from_secs(300),
            default_dns_ttl: Duration::from_secs(300),
            wan_interface: "wan".to_owned(),
            dry_run: false,
            orgs: crate::Orgs::single(crate::Org::new("hr-home", "hr-home.xyz")),
            default_org: "hr-home".to_owned(),
            delete_guard: crate::config::DeleteGuard::default(),
            unbound_apply_delay: Duration::from_secs(60),
            direct_record_grace: Duration::from_secs(300),
            zitadel_url: None,
            zitadel_key_id: None,
            zitadel_user_id: None,
            zitadel_private_key: None,
        }
    }

    fn reservation(mac: &str) -> DhcpReservation {
        let spec = DhcpReservationSpec {
            mac: mac.to_owned(),
            ip: "192.168.2.108".to_owned(),
            hostname: "battery".to_owned(),
            org: None,
            description: None,
        };
        DhcpReservation::new("battery", spec)
    }

    fn policy(content: &str) -> CoreDnsPolicy {
        let spec = CoreDnsPolicySpec {
            policy_type: "template".to_owned(),
            zone: None,
            org: None,
            key: "extra.server".to_owned(),
            content: content.to_owned(),
        };
        CoreDnsPolicy::new("extra", spec)
    }

    /// A store that finished listing with no objects.
    fn synced<K>() -> Writer<K>
    where
        K: Lookup + Clone + 'static,
        K::DynamicType: Default + Eq + std::hash::Hash + Clone,
    {
        let mut writer = Writer::default();
        writer.apply_watcher_event(&Event::Init);
        writer.apply_watcher_event(&Event::InitDone);
        writer
    }

    struct Harness {
        fake: Arc<Mutex<Fake>>,
        reconciler: Reconciler,
        /// Not listed yet: each test decides when it is.
        reservations: Writer<DhcpReservation>,
        policies: Writer<CoreDnsPolicy>,
        dhcp_configs: Writer<DhcpConfig>,
        orgs: Writer<Organization>,
    }

    async fn harness() -> Harness {
        let fake = Arc::new(Mutex::new(Fake {
            router_mac: "aa".to_owned(),
            ..Fake::default()
        }));
        let url = serve(fake.clone()).await;

        let traefik: Pod = serde_json::from_value(json!({
            "metadata": {"name": "traefik", "namespace": "ingress", "labels": {"app": "traefik"}},
            "status": {"podIP": "192.168.2.1"},
        }))
        .unwrap();
        let mut pods = synced::<Pod>();
        pods.apply_watcher_event(&Event::Apply(traefik));
        let reservations = Writer::<DhcpReservation>::default();
        let policies = synced::<CoreDnsPolicy>();
        let dhcp_configs = synced::<DhcpConfig>();
        let orgs = synced::<Organization>();

        let kube = Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap();
        let reconciler = Reconciler::new(
            config(&url),
            kube,
            CloudflareClient::new("t").unwrap(),
            OpnSenseClient::new(&url, "k", "s").unwrap(),
            None,
            Metrics::new(&mut Default::default()),
            synced().as_reader(),
            pods.as_reader(),
            synced().as_reader(),
            dhcp_configs.as_reader(),
            reservations.as_reader(),
            policies.as_reader(),
            None,
            orgs.as_reader(),
        );
        Harness {
            fake,
            reconciler,
            reservations,
            policies,
            dhcp_configs,
            orgs,
        }
    }

    /// The first pass after a start used to run as soon as the *pod* store was
    /// filled; a reservation list still in flight read as "no reservations".
    #[tokio::test]
    async fn no_pass_runs_before_every_store_is_listed() {
        let mut h = harness().await;
        // Listing in progress: objects seen, but not complete.
        h.reservations.apply_watcher_event(&Event::Init);
        let early = tokio::time::timeout(Duration::from_millis(300), h.reconciler.run_once());
        assert!(early.await.is_err(), "a pass ran on an unlisted store");
        assert!(h.fake.lock().unwrap().deleted_leases.is_empty());

        h.reservations
            .apply_watcher_event(&Event::InitApply(reservation("aa")));
        h.reservations.apply_watcher_event(&Event::InitDone);
        h.reconciler.run_once().await.unwrap();
        assert!(h.fake.lock().unwrap().deleted_leases.is_empty());
    }

    #[tokio::test]
    async fn lease_deletions_are_guarded() {
        let mut h = harness().await;
        h.reservations.apply_watcher_event(&Event::InitDone);
        h.reservations
            .apply_watcher_event(&Event::Apply(reservation("aa")));
        let leases = |n: usize| (0..n).map(|i| format!("lease-{i}")).collect::<Vec<_>>();

        h.fake.lock().unwrap().extra_leases = leases(11);
        h.reconciler.run_once().await.unwrap();
        assert!(
            h.fake.lock().unwrap().deleted_leases.is_empty(),
            "11 lease deletions in one pass must be refused"
        );

        // A declared reservation that could not be resolved is not an orphan.
        let mut skipped = reservation("cc");
        skipped.metadata.name = Some("skipped".to_owned());
        skipped.spec.hostname = "lease-0".to_owned();
        skipped.spec.org = Some("unknown".to_owned());
        h.reservations.apply_watcher_event(&Event::Apply(skipped));
        h.fake.lock().unwrap().extra_leases = leases(2);
        h.reconciler.run_once().await.unwrap();
        assert_eq!(
            h.fake.lock().unwrap().deleted_leases,
            ["/api/dnsmasq/settings/delHost/lease-1"]
        );
    }

    #[tokio::test]
    async fn an_unanswered_router_read_is_a_failure_not_an_empty_answer() {
        let mut h = harness().await;
        h.reservations.apply_watcher_event(&Event::InitDone);
        h.reservations
            .apply_watcher_event(&Event::Apply(reservation("bb")));
        let applies = |h: &Harness| h.fake.lock().unwrap().configmap_applies;
        let fail_read = |h: &Harness, n: usize| {
            let mut fake = h.fake.lock().unwrap();
            fake.override_reads = 0;
            fake.fail_override_read = n;
        };

        // The -direct grace window, then the deletion guard.
        for read in [1, 2] {
            fail_read(&h, read);
            assert!(h.reconciler.run_once().await.is_err(), "read {read}");
            assert_eq!(h.fake.lock().unwrap().set_host_calls, 0);
            assert_eq!(applies(&h), 0);
        }

        // The Unbound target itself: the others go on, and the pass is retried.
        fail_read(&h, 3);
        h.reconciler.run_once().await.unwrap();
        assert_eq!(applies(&h), 1);
        h.reconciler.run_once().await.unwrap();
        assert_eq!(applies(&h), 2, "a failed target must be retried");
        h.reconciler.run_once().await.unwrap();
        assert_eq!(applies(&h), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn kubernetes_requests_are_bounded() {
        use crate::targets::tests::{assert_gives_up, silent_server};
        let url = format!("http://{}", silent_server().await);
        let config = kube::Config::new(url.parse().unwrap());
        let client = crate::discovery::request_client(config).unwrap();
        assert_gives_up(client.apiserver_version()).await;
    }

    #[tokio::test]
    async fn dhcp_config_edits_reach_the_router_once() {
        let mut h = harness().await;
        h.reservations.apply_watcher_event(&Event::InitDone);
        h.reservations
            .apply_watcher_event(&Event::Apply(reservation("aa")));
        let dhcp_config = |lease_time: u32, org: Option<&str>| {
            let spec = serde_json::from_value(json!({
                "org": org, "range_start": "192.168.2.110", "range_end": "192.168.2.245",
                "gateway": "192.168.2.254", "dns_servers": ["192.168.2.254"],
                "lease_time": lease_time, "reserved_ranges": [],
            }))
            .unwrap();
            Event::Apply(DhcpConfig::new("lan", spec))
        };
        h.fake.lock().unwrap().range = Some(json!({
            "uuid": "r1", "start_addr": "192.168.2.110", "end_addr": "192.168.2.245",
            "lease_time": "86400", "domain": "hr-home.xyz", "description": "[fleet-dns:dhcp-range]",
        }));
        let set_calls = |h: &Harness| h.fake.lock().unwrap().set_range_calls;

        h.dhcp_configs
            .apply_watcher_event(&dhcp_config(86400, None));
        h.reconciler.run_once().await.unwrap();
        assert_eq!(set_calls(&h), 0, "an identical range must not be rewritten");

        // A rejected value is a failure, which the next pass retries.
        h.dhcp_configs.apply_watcher_event(&dhcp_config(7200, None));
        h.fake.lock().unwrap().reject_range = true;
        h.reconciler.run_once().await.unwrap();
        assert_eq!(set_calls(&h), 1, "lease_time edit ignored");
        h.fake.lock().unwrap().reject_range = false;
        h.reconciler.run_once().await.unwrap();
        assert_eq!(set_calls(&h), 2, "rejected edit forgotten");
        assert_eq!(
            h.fake.lock().unwrap().range.as_ref().unwrap()["lease_time"],
            "7200"
        );

        // The target runs again for another edit, and finds nothing to write.
        h.reservations
            .apply_watcher_event(&Event::Apply(reservation("bb")));
        h.reconciler.run_once().await.unwrap();
        assert_eq!(set_calls(&h), 2);

        // An unknown organization must not advertise the default zone instead.
        h.dhcp_configs
            .apply_watcher_event(&dhcp_config(3600, Some("unknown")));
        h.reconciler.run_once().await.unwrap();
        assert_eq!(set_calls(&h), 2);
    }

    /// Edits that leave every DNS record unchanged must still reach their
    /// target. On 2026-10-29 and 2026-12-24 a new `spec.mac` was in the store
    /// but every pass returned early because the *DNS* diff was empty; only a
    /// restart (empty cache, so everything differs) applied it.
    #[tokio::test]
    async fn spec_edits_without_a_dns_change_are_applied() {
        let Harness {
            fake,
            reconciler,
            mut reservations,
            mut policies,
            mut orgs,
            ..
        } = harness().await;
        reservations.apply_watcher_event(&Event::InitDone);
        reservations.apply_watcher_event(&Event::Apply(reservation("aa")));

        reconciler.run_once().await.unwrap();
        reconciler.run_once().await.unwrap();
        assert_eq!(fake.lock().unwrap().set_host_calls, 0);
        assert_eq!(
            fake.lock().unwrap().configmap_applies,
            1,
            "a pass with nothing to do must not touch the targets"
        );

        // A failed write is retried by the next pass, not forgotten.
        reservations.apply_watcher_event(&Event::Apply(reservation("bb")));
        fake.lock().unwrap().fail_set_host = true;
        reconciler.run_once().await.unwrap();
        assert_eq!(fake.lock().unwrap().set_host_calls, 1, "MAC edit ignored");
        fake.lock().unwrap().fail_set_host = false;
        reconciler.run_once().await.unwrap();
        assert_eq!(fake.lock().unwrap().router_mac, "bb");

        let applies = fake.lock().unwrap().configmap_applies;
        policies.apply_watcher_event(&Event::Apply(policy("log")));
        reconciler.run_once().await.unwrap();
        assert_eq!(
            fake.lock().unwrap().configmap_applies,
            applies + 1,
            "CoreDnsPolicy edit ignored"
        );

        // An organization that cannot be resolved (here: no Zitadel) defers the
        // edit, because its reservations are missing from the desired leases.
        let spec: OrganizationSpec = serde_json::from_value(json!({"zone": "x.test"})).unwrap();
        let org = Organization::new("x", spec);
        orgs.apply_watcher_event(&Event::Apply(org.clone()));
        reservations.apply_watcher_event(&Event::Apply(reservation("cc")));
        reconciler.run_once().await.unwrap();
        assert_eq!(fake.lock().unwrap().router_mac, "bb");
        orgs.apply_watcher_event(&Event::Delete(org));
        reconciler.run_once().await.unwrap();
        assert_eq!(fake.lock().unwrap().router_mac, "cc");
    }
}
