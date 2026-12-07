use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::{Pod, Service};
use tracing::{info, warn};

use crate::config::UnresolvedZones;
use crate::crd::DhcpReservation;
use crate::discovery::parse_multus_ip;
use crate::traefik::{IngressRoute, extract_hostnames};
use crate::{Org, Orgs};

/// The Multus network attachment name used for LAN macvlan interfaces.
const MACVLAN_NETWORK: &str = "lan-macvlan";

/// The annotation key for Multus network status.
const MULTUS_STATUS_ANNOTATION: &str = "k8s.v1.cni.cncf.io/network-status";

/// Label prefix for fleet-dns annotations on IngressRoutes.
const LABEL_PREFIX: &str = "hr-home.xyz/";

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudflareMode {
    Proxied,
    DnsOnly,
    /// Create an A record pointing directly to the WAN IP instead of a CNAME.
    Address,
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WanExpose {
    Expose { ports: Vec<PortForward> },
    Skip,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortForward {
    pub port: u16,
    pub protocol: Protocol,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protocol {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DnsEntry {
    pub hostname: String,
    /// Name of the organization (tenant) owning this record. Derived from the
    /// hostname's DNS zone, or from `spec.org` for DHCP reservations.
    pub org: String,
    pub lan_ip: IpAddr,
    pub macvlan_ip: Option<IpAddr>,
    pub cloudflare_mode: CloudflareMode,
    pub wan_expose: WanExpose,
    pub dns_ttl: Duration,
    pub reconcile_interval: Duration,
    pub managed: bool,
    pub source: String,
    /// When set, this entry becomes an Unbound host alias pointing to the given
    /// anchor hostname (e.g., "ha.hr-home.xyz") instead of a direct A record.
    pub unbound_alias_target: Option<String>,
}

/// Per-target change sets produced by [`diff`].
#[derive(Debug, Default)]
pub struct DnsChanges {
    pub add: Vec<DnsEntry>,
    pub update: Vec<DnsEntry>,
    pub remove: Vec<String>,
}

pub type DnsState = HashMap<String, DnsEntry>;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Read a label value from a `BTreeMap`, stripping the common prefix.
fn get_label<'a>(labels: &'a BTreeMap<String, String>, suffix: &str) -> Option<&'a str> {
    let key = format!("{LABEL_PREFIX}{suffix}");
    labels.get(&key).map(String::as_str)
}

/// Parse a human-friendly duration string.
///
/// Accepted formats: `"5m"`, `"1h"`, `"30s"`, or bare seconds `"300"`.
/// Returns `None` on invalid input.
#[must_use]
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    let (digits, suffix) = match s.find(|c: char| !c.is_ascii_digit()) {
        Some(pos) => (&s[..pos], &s[pos..]),
        None => (s, ""),
    };

    let value: u64 = digits.parse().ok()?;

    let multiplier = match suffix {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        _ => return None,
    };

    Some(Duration::from_secs(value * multiplier))
}

/// Parse a port-forward specification like `"32400/tcp,32469/udp"`.
#[must_use]
pub fn parse_wan_ports(s: &str) -> Vec<PortForward> {
    s.split(',')
        .filter_map(|entry| {
            let entry = entry.trim();
            let (port_str, proto_str) = entry.split_once('/')?;
            let port: u16 = port_str.trim().parse().ok()?;
            let protocol = match proto_str.trim().to_lowercase().as_str() {
                "tcp" => Protocol::Tcp,
                "udp" => Protocol::Udp,
                other => {
                    warn!(protocol = other, "unknown protocol in wan-ports, skipping");
                    return None;
                }
            };
            Some(PortForward { port, protocol })
        })
        .collect()
}

/// Format `namespace/name` from K8s metadata, falling back to `"unknown"`.
fn source_key(meta: &kube::api::ObjectMeta) -> String {
    let ns = meta.namespace.as_deref().unwrap_or("unknown");
    let name = meta.name.as_deref().unwrap_or("unknown");
    format!("{ns}/{name}")
}

// ---------------------------------------------------------------------------
// Service / Pod lookup helpers
// ---------------------------------------------------------------------------

/// Find the K8s Service referenced by an IngressRoute's first route's first service entry.
fn find_backing_service<'a>(
    ir: &IngressRoute,
    service_store: &'a [Arc<Service>],
) -> Option<&'a Service> {
    let ir_ns = ir.metadata.namespace.as_deref().unwrap_or("default");

    ir.spec.routes.iter().find_map(|route| {
        route.services.as_ref()?.iter().find_map(|svc_ref| {
            let svc_ns = svc_ref.namespace.as_deref().unwrap_or(ir_ns);
            let svc_name = &svc_ref.name;
            service_store
                .iter()
                .find(|s| {
                    let meta = &s.metadata;
                    meta.namespace.as_deref().unwrap_or("default") == svc_ns
                        && meta.name.as_deref() == Some(svc_name.as_str())
                })
                .map(|s| s.as_ref())
        })
    })
}

/// Find Pods matching a Service's selector in the given namespace.
fn find_matching_pods<'a>(svc: &Service, pod_store: &'a [Arc<Pod>]) -> Vec<&'a Pod> {
    let svc_ns = svc.metadata.namespace.as_deref().unwrap_or("default");

    let selector = match svc.spec.as_ref().and_then(|s| s.selector.as_ref()) {
        Some(sel) => sel,
        None => return Vec::new(),
    };

    pod_store
        .iter()
        .filter(|pod| {
            let pod_ns = pod.metadata.namespace.as_deref().unwrap_or("default");
            if pod_ns != svc_ns {
                return false;
            }
            let pod_labels = match pod.metadata.labels.as_ref() {
                Some(l) => l,
                None => return false,
            };
            // All selector labels must be present and matching in the pod.
            selector.iter().all(|(k, v)| pod_labels.get(k) == Some(v))
        })
        .map(|p| p.as_ref())
        .collect()
}

/// Check if any of the given pods has a Multus macvlan IP.
fn find_macvlan_ip(pods: &[&Pod]) -> Option<IpAddr> {
    pods.iter().find_map(|pod| {
        let annotations = pod.metadata.annotations.as_ref()?;
        let status = annotations.get(MULTUS_STATUS_ANNOTATION)?;
        parse_multus_ip(status, MACVLAN_NETWORK)
    })
}

/// Infer port forwards from a K8s Service, excluding ports 80 and 443.
fn infer_ports_from_service(svc: &Service) -> Vec<PortForward> {
    let ports = match svc.spec.as_ref().and_then(|s| s.ports.as_ref()) {
        Some(p) => p,
        None => return Vec::new(),
    };

    ports
        .iter()
        .filter_map(|sp| {
            let port = sp.port.try_into().ok()?;
            if port == 80 || port == 443 {
                return None;
            }
            let protocol = match sp.protocol.as_deref() {
                Some("UDP") => Protocol::Udp,
                _ => Protocol::Tcp,
            };
            Some(PortForward { port, protocol })
        })
        .collect()
}

// ---------------------------------------------------------------------------
// build_desired_state
// ---------------------------------------------------------------------------

/// Build the desired DNS state from live K8s stores.
///
/// Iterates all IngressRoutes, extracts `*.hr-home.xyz` hostnames, and
/// enriches each with macvlan IP, labels, and port information.
#[must_use]
pub fn build_desired_state(
    ingress_store: &[Arc<IngressRoute>],
    pod_store: &[Arc<Pod>],
    service_store: &[Arc<Service>],
    traefik_ip: IpAddr,
    orgs: &Orgs,
) -> DnsState {
    // Collect all (hostname, source_key, IngressRoute) tuples, then deduplicate.
    // A route carrying `hr-home.xyz/dns: "true"` beats an unlabelled one for the
    // same host (path-split routes rarely repeat the labels); otherwise the
    // lower source wins, so the choice is stable.
    let mut candidates: HashMap<String, (String, &IngressRoute, &Org)> = HashMap::new();
    let rank = |ir: &IngressRoute, source: &str| {
        let managed = ir
            .metadata
            .labels
            .as_ref()
            .is_some_and(|l| get_label(l, "dns") == Some("true"));
        (!managed, source.to_owned())
    };

    for ir in ingress_store {
        let source = source_key(&ir.metadata);

        for route in &ir.spec.routes {
            for hostname in extract_hostnames(&route.match_rule) {
                // The hostname's DNS zone picks the organization. A hostname in
                // no managed zone is not ours to manage.
                let Some(org) = orgs.for_hostname(&hostname) else {
                    continue;
                };

                match candidates.get(&hostname) {
                    Some((existing_source, existing_ir, _))
                        if rank(existing_ir, existing_source) <= rank(ir, &source) =>
                    {
                        warn!(
                            hostname,
                            existing = %existing_source,
                            duplicate = %source,
                            "duplicate hostname across IngressRoutes, keeping existing"
                        );
                    }
                    Some((existing_source, _, _)) => {
                        warn!(
                            hostname,
                            existing = %existing_source,
                            duplicate = %source,
                            "duplicate hostname across IngressRoutes, replacing existing"
                        );
                        candidates.insert(hostname, (source.clone(), ir.as_ref(), org));
                    }
                    None => {
                        candidates.insert(hostname, (source.clone(), ir.as_ref(), org));
                    }
                }
            }
        }
    }

    // Build DnsEntry for each candidate.
    let mut state = DnsState::with_capacity(candidates.len());

    for (hostname, (source, ir, org)) in candidates {
        let labels = ir.metadata.labels.as_ref().cloned().unwrap_or_default();
        let annotations = ir
            .metadata
            .annotations
            .as_ref()
            .cloned()
            .unwrap_or_default();

        let managed = get_label(&labels, "dns") == Some("true");

        let cloudflare_mode = match get_label(&labels, "cloudflare") {
            Some("dns-only") => CloudflareMode::DnsOnly,
            Some("address") => CloudflareMode::Address,
            Some("skip") => CloudflareMode::Skip,
            _ => CloudflareMode::Proxied,
        };

        let dns_ttl = get_label(&labels, "dns-ttl")
            .and_then(parse_duration)
            .unwrap_or(Duration::from_secs(300));

        let reconcile_interval = get_label(&labels, "reconcile-interval")
            .and_then(parse_duration)
            .unwrap_or(Duration::from_secs(300));

        // Look up backing service and pods for macvlan + port inference.
        let backing_svc = find_backing_service(ir, service_store);
        let matching_pods: Vec<&Pod> = backing_svc
            .map(|svc| find_matching_pods(svc, pod_store))
            .unwrap_or_default();

        let macvlan_ip = find_macvlan_ip(&matching_pods);

        let wan_expose = match get_label(&labels, "wan-expose") {
            Some("true") => {
                // Explicit opt-in: expose WAN if there is a macvlan IP.
                match macvlan_ip {
                    Some(_) => {
                        let ports = match get_label(&annotations, "wan-ports")
                            .or_else(|| get_label(&labels, "wan-ports"))
                        {
                            Some(p) => parse_wan_ports(p),
                            None => backing_svc
                                .map(infer_ports_from_service)
                                .unwrap_or_default(),
                        };
                        if ports.is_empty() {
                            WanExpose::Skip
                        } else {
                            WanExpose::Expose { ports }
                        }
                    }
                    None => {
                        warn!(
                            hostname = %hostname,
                            "wan-expose=true but no macvlan IP; skipping"
                        );
                        WanExpose::Skip
                    }
                }
            }
            _ => WanExpose::Skip,
        };

        state.insert(
            hostname.clone(),
            DnsEntry {
                hostname,
                org: org.name.clone(),
                lan_ip: traefik_ip,
                macvlan_ip,
                cloudflare_mode,
                wan_expose,
                dns_ttl,
                reconcile_interval,
                managed,
                source,
                unbound_alias_target: None,
            },
        );
    }

    // Post-process: make all IngressRoute entries into Unbound aliases
    // pointing to their organization's anchor, except the anchors themselves.
    // For entries with macvlan IPs, emit additional `{name}-direct` A records.
    if state.is_empty() {
        return state;
    }

    // Only organizations that actually have entries get an anchor, so a
    // single-organization deployment produces exactly one anchor as before.
    let orgs_present: BTreeMap<String, &Org> = state
        .values()
        .filter_map(|e| orgs.by_name(&e.org).map(|o| (o.name.clone(), o)))
        .collect();

    // Ensure each present organization's anchor exists as an A record.
    for org in orgs_present.values() {
        let anchor = org.unbound_anchor.clone();
        if !state.contains_key(&anchor) {
            state.insert(
                anchor.clone(),
                DnsEntry {
                    hostname: anchor,
                    org: org.name.clone(),
                    lan_ip: traefik_ip,
                    macvlan_ip: None,
                    cloudflare_mode: CloudflareMode::Skip,
                    wan_expose: WanExpose::Skip,
                    dns_ttl: Duration::from_secs(300),
                    reconcile_interval: Duration::from_secs(300),
                    managed: true,
                    source: "synthetic/unbound-anchor".to_owned(),
                    unbound_alias_target: None,
                },
            );
        }
    }

    // Collect direct entries to add (can't mutate state while iterating).
    let mut direct_entries: Vec<DnsEntry> = Vec::new();

    for entry in state.values_mut() {
        // An entry whose organization vanished from the registry keeps its
        // current shape rather than being silently rewritten.
        let Some(org) = orgs_present.get(&entry.org) else {
            continue;
        };

        if entry.hostname == org.unbound_anchor {
            // The anchor stays as an A record pointing to traefik_ip.
            // Drop the macvlan_ip — the anchor's purpose is to hold
            // traefik_ip; no -direct needed since both resolve the same way.
            entry.macvlan_ip = None;
            continue;
        }

        // All other IngressRoute entries become aliases of their own anchor.
        entry.unbound_alias_target = Some(org.unbound_anchor.clone());

        // Only emit -direct when the macvlan IP differs from lan_ip
        // (traefik_ip). If they're the same there's no conflict.
        if let Some(mvip) = entry.macvlan_ip.filter(|&ip| ip != entry.lan_ip) {
            let direct_host = format!(
                "{}-direct.{}",
                entry
                    .hostname
                    .strip_suffix(&format!(".{}", org.zone))
                    .unwrap_or(&entry.hostname),
                org.zone
            );
            direct_entries.push(DnsEntry {
                hostname: direct_host,
                org: entry.org.clone(),
                lan_ip: mvip,
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Skip,
                wan_expose: WanExpose::Skip,
                dns_ttl: entry.dns_ttl,
                reconcile_interval: entry.reconcile_interval,
                managed: true,
                source: format!("{}/direct", entry.source),
                unbound_alias_target: None,
            });
        }
    }

    for de in direct_entries {
        state.insert(de.hostname.clone(), de);
    }

    state
}

// ---------------------------------------------------------------------------
// diff
// ---------------------------------------------------------------------------

/// Compute the change set between desired and current DNS states.
#[must_use]
pub fn diff(desired: &DnsState, current: &DnsState) -> DnsChanges {
    let mut changes = DnsChanges::default();

    for (hostname, desired_entry) in desired {
        match current.get(hostname) {
            None => changes.add.push(desired_entry.clone()),
            Some(current_entry) if current_entry != desired_entry => {
                changes.update.push(desired_entry.clone());
            }
            Some(_) => {} // unchanged
        }
    }

    for hostname in current.keys() {
        if !desired.contains_key(hostname) {
            changes.remove.push(hostname.clone());
        }
    }

    // Sort for deterministic output.
    changes.add.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    changes.update.sort_by(|a, b| a.hostname.cmp(&b.hostname));
    changes.remove.sort();

    changes
}

// ---------------------------------------------------------------------------
// Fail-closed carry-forward
// ---------------------------------------------------------------------------

/// Suffix marking a [`DnsEntry`] as a derived `-direct` macvlan record
/// (see [`build_desired_state`]).
const DIRECT_SOURCE_SUFFIX: &str = "/direct";

/// Keep every published record whose zone's organization could not be resolved
/// in this pass.
///
/// A hostname in a zone with no resolvable organization never reaches
/// `desired`, so [`diff`] reports it as an orphan and the targets delete it.
/// That is how one failed `list_orgs()` call deleted 29 records and blackholed
/// `*.quota.fitness` on 2026-12-07. Carrying the existing entry forward makes
/// the pass a no-op for that zone instead: a transient upstream error can no
/// longer remove anything. Returns how many records were kept.
pub fn carry_forward_unresolved(
    desired: &mut DnsState,
    current: &DnsState,
    unresolved: &UnresolvedZones,
) -> usize {
    let mut carried = 0;

    for (hostname, entry) in current {
        if desired.contains_key(hostname) || !unresolved.contains_hostname(hostname) {
            continue;
        }
        desired.insert(hostname.clone(), entry.clone());
        carried += 1;
    }

    carried
}

/// Parent hostname of a derived `-direct` record, i.e. the IngressRoute
/// hostname the LAN convenience name was built from.
///
/// `ipfs-relay-direct.hr-home.xyz` → `ipfs-relay.hr-home.xyz`. Returns `None`
/// for a hostname that carries no `-direct` label, so a malformed name can
/// never make [`DirectGrace`] hold a record whose owner cannot be identified.
#[must_use]
fn direct_parent(hostname: &str) -> Option<String> {
    // The marker sits on the label right before the zone, and
    // `build_desired_state` appends it to the *whole* host, so a dotted
    // subdomain keeps its dots: `a.b-direct.hr-home.xyz` -> `a.b.hr-home.xyz`.
    let marker = "-direct.";
    let idx = hostname.rfind(marker)?;
    if idx == 0 {
        // A bare `-direct.<zone>` derives from nothing.
        return None;
    }
    Some(format!(
        "{}{}",
        &hostname[..idx],
        &hostname[idx + "-direct".len()..]
    ))
}

/// Outcome of [`DirectGrace::carry_forward`], for logging.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct DirectCarry {
    /// `-direct` records kept alive this pass.
    pub carried: Vec<String>,
    /// Subset of `carried` held because their owning route is still declared:
    /// the workload is asleep (scale-to-zero), not gone.
    pub held: Vec<String>,
    /// Records whose hold started this pass, so a steady state logs once
    /// instead of every pass.
    pub newly_held: Vec<String>,
    /// `-direct` records whose grace expired; they will be deleted.
    pub expired: Vec<String>,
}

/// Grace period for `-direct` records whose macvlan IP was not discovered.
///
/// `build_desired_state` emits a `{name}-direct.{zone}` A record only while the
/// backing pod's macvlan IP is discoverable *and* differs from the Traefik IP.
///
/// Most disappearances are not failures at all. Sablier scales whole workloads
/// to zero between sessions (the `sablier` middleware on the IngressRoute), so
/// for `ipfs` (15 min sessions) and `unifi` (30 min) the pod genuinely does not
/// exist for most of the day and its `-direct` record followed it in and out —
/// 18 of the 27 Unbound restarts on 2026-12-07 were exactly that. The pod's
/// macvlan address is the same on every session (192.168.2.59 and 192.168.2.6
/// across every recorded incarnation), so a `-direct` record whose **owning
/// route is still declared** is held for as long as that route exists: asleep
/// is not gone.
///
/// A record is only dropped when its owning route disappeared from the desired
/// state too (IngressRoute deleted, or the zone failed to resolve), which
/// starts the `max_age` clock — a route removal is an operator action, and a
/// short grace is enough to ride out a transient one.
#[derive(Debug, Default)]
pub struct DirectGrace {
    /// First pass, per hostname, at which discovery stopped producing it.
    missing_since: BTreeMap<String, Instant>,
}

/// Build the `-direct` entry [`DirectGrace`] holds: exactly what
/// [`build_desired_state`] would emit for the same pod, but pointed at the IP
/// the router currently publishes.
fn direct_entry_from(owner: &DnsEntry, hostname: &str, ip: IpAddr) -> DnsEntry {
    DnsEntry {
        hostname: hostname.to_owned(),
        org: owner.org.clone(),
        lan_ip: ip,
        macvlan_ip: None,
        cloudflare_mode: CloudflareMode::Skip,
        wan_expose: WanExpose::Skip,
        dns_ttl: owner.dns_ttl,
        reconcile_interval: owner.reconcile_interval,
        managed: true,
        source: format!("{}{}", owner.source, DIRECT_SOURCE_SUFFIX),
        unbound_alias_target: None,
    }
}

impl DirectGrace {
    /// Keep `-direct` records that discovery dropped in this pass.
    ///
    /// `now` is passed in rather than read from the clock so the grace window is
    /// testable. Records present in `desired` again forget their history.
    ///
    /// `published` is what the **router** serves right now (`(hostname, ip)`), and
    /// it is the candidate set: the deletion runs in the targets against the router,
    /// so a record that is absent from `desired` is deleted on the same pass, and
    /// the in-memory cache is empty after every restart (i.e. after every deploy).
    /// A cache-only view would therefore delete every sleeping workload's name on
    /// the first pass after a rollout — measured on 0.13.0 at 2026-12-07 13:26Z.
    pub fn carry_forward(
        &mut self,
        desired: &mut DnsState,
        current: &DnsState,
        published: &[(String, IpAddr)],
        now: Instant,
        max_age: Duration,
    ) -> DirectCarry {
        let mut published_ips: BTreeMap<&str, IpAddr> = BTreeMap::new();
        for (hostname, ip) in published {
            if direct_parent(hostname).is_some() {
                published_ips.insert(hostname.as_str(), *ip);
            }
        }

        // Forget records discovery produced again, and records neither the router
        // nor the cache knows about, so their next disappearance starts a fresh
        // window.
        self.missing_since.retain(|hostname, _| {
            !desired.contains_key(hostname)
                && (published_ips.contains_key(hostname.as_str()) || current.contains_key(hostname))
        });

        // The router's view first (cold-start safe), then anything the cache still
        // remembers that the router already stopped serving.
        let mut candidates: Vec<&str> = published_ips.keys().copied().collect();
        candidates.extend(
            current
                .keys()
                .filter(|hostname| {
                    direct_parent(hostname).is_some()
                        && !published_ips.contains_key(hostname.as_str())
                })
                .map(String::as_str),
        );

        let mut outcome = DirectCarry::default();

        for hostname in candidates {
            if desired.contains_key(hostname) {
                continue;
            }

            let first_missing = !self.missing_since.contains_key(hostname);
            let since = *self.missing_since.entry(hostname.to_owned()).or_insert(now);

            // The record's owner is the IngressRoute hostname it derives from.
            // While that hostname is still declared, the name is asleep, not gone:
            // hold it with the last IP the router served, with no expiry.
            let owner = direct_parent(hostname).and_then(|parent| desired.get(&parent).cloned());
            // Prefer what the router publishes; fall back to the cached entry's
            // address when the router already stopped serving this name.
            let last_ip = published_ips
                .get(hostname)
                .copied()
                .or_else(|| current.get(hostname).map(|entry| entry.lan_ip));

            if let (Some(owner), Some(ip)) = (owner, last_ip) {
                desired.insert(hostname.to_owned(), direct_entry_from(&owner, hostname, ip));
                outcome.carried.push(hostname.to_owned());
                outcome.held.push(hostname.to_owned());
                if first_missing {
                    outcome.newly_held.push(hostname.to_owned());
                }
                continue;
            }

            // No owner: the route itself is gone (deleted, or its zone failed to
            // resolve), which is an operator action — a short window rides out a
            // transient one, then the name goes.
            match current.get(hostname) {
                Some(entry) if now.saturating_duration_since(since) <= max_age => {
                    desired.insert(hostname.to_owned(), entry.clone());
                    outcome.carried.push(hostname.to_owned());
                }
                _ => outcome.expired.push(hostname.to_owned()),
            }
        }

        outcome.carried.sort();
        outcome.held.sort();
        outcome.newly_held.sort();
        outcome.expired.sort();
        outcome
    }
}

// ---------------------------------------------------------------------------
// merge_dhcp_reservations
// ---------------------------------------------------------------------------

/// Merge DHCP reservations into the DNS state.
///
/// For each reservation whose hostname does NOT already exist in `state`
/// (i.e. no IngressRoute claims it), a new [`DnsEntry`] is inserted pointing
/// directly at the device's IP. Reservations whose hostname collides with an
/// existing IngressRoute entry are skipped for DNS purposes — Traefik wins —
/// but are still included in the returned `Vec` so Dnsmasq can process all
/// static leases.
///
/// A reservation's `spec.org` selects the DNS zone its bare hostname is
/// qualified into; without one it lands in the default organization's zone.
/// Returns `(reservations, hostnames)` where `hostnames` maps each kept
/// reservation's `spec.hostname` to the organization that owns it, so Dnsmasq
/// can qualify the lease into the same zone.
pub fn merge_dhcp_reservations(
    state: &mut DnsState,
    reservations: &[Arc<DhcpReservation>],
    orgs: &Orgs,
) -> Vec<(Arc<DhcpReservation>, String)> {
    let mut result: Vec<(Arc<DhcpReservation>, String)> = Vec::with_capacity(reservations.len());

    for reservation in reservations {
        let Some(org) = orgs.resolve(reservation.spec.org.as_deref()) else {
            warn!(
                hostname = %reservation.spec.hostname,
                org = reservation.spec.org.as_deref().unwrap_or("<default>"),
                "DHCP reservation names an unknown organization, skipping"
            );
            continue;
        };
        let hostname = format!("{}.{}", reservation.spec.hostname, org.zone);

        if let Some(existing) = state.get(&hostname) {
            // IngressRoute already owns this hostname — skip DNS, keep for Dnsmasq.
            info!(
                hostname = %hostname,
                winning_ip = %existing.lan_ip,
                dhcp_ip = %reservation.spec.ip,
                winner = %existing.source,
                "DHCP reservation hostname already managed by IngressRoute; DNS points to Traefik, DHCP lease still created"
            );
            result.push((Arc::clone(reservation), org.name.clone()));
            continue;
        }

        let lan_ip = match reservation.spec.ip.parse::<IpAddr>() {
            Ok(ip) => ip,
            Err(err) => {
                warn!(
                    hostname = %hostname,
                    ip = %reservation.spec.ip,
                    error = %err,
                    "DHCP reservation has invalid IP, skipping"
                );
                continue;
            }
        };

        state.insert(
            hostname.clone(),
            DnsEntry {
                hostname: hostname.clone(),
                org: org.name.clone(),
                lan_ip,
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Skip,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true,
                source: format!("dhcp/{}", reservation.spec.hostname),
                unbound_alias_target: None,
            },
        );

        result.push((Arc::clone(reservation), org.name.clone()));
    }

    result
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use k8s_openapi::api::core::v1::{PodSpec, PodStatus, ServicePort, ServiceSpec};
    use kube::api::ObjectMeta;

    // ---- Test fixture builders ----

    fn make_ingress_route(
        namespace: &str,
        name: &str,
        match_rule: &str,
        svc_name: &str,
        labels: BTreeMap<String, String>,
    ) -> Arc<IngressRoute> {
        make_ingress_route_with_annotations(
            namespace,
            name,
            match_rule,
            svc_name,
            labels,
            BTreeMap::new(),
        )
    }

    fn make_ingress_route_with_annotations(
        namespace: &str,
        name: &str,
        match_rule: &str,
        svc_name: &str,
        labels: BTreeMap<String, String>,
        annotations: BTreeMap<String, String>,
    ) -> Arc<IngressRoute> {
        let annotations_opt = if annotations.is_empty() {
            None
        } else {
            Some(annotations)
        };
        Arc::new(IngressRoute {
            metadata: ObjectMeta {
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                labels: Some(labels),
                annotations: annotations_opt,
                ..Default::default()
            },
            spec: crate::traefik::IngressRouteSpec {
                entry_points: None,
                routes: vec![crate::traefik::IngressRouteRoute {
                    match_rule: match_rule.to_owned(),
                    services: Some(vec![crate::traefik::IngressRouteService {
                        name: svc_name.to_owned(),
                        namespace: Some(namespace.to_owned()),
                    }]),
                    middlewares: None,
                }],
            },
        })
    }

    fn make_service(
        namespace: &str,
        name: &str,
        selector: BTreeMap<String, String>,
        ports: Vec<(i32, &str)>,
    ) -> Arc<Service> {
        Arc::new(Service {
            metadata: ObjectMeta {
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                ..Default::default()
            },
            spec: Some(ServiceSpec {
                selector: Some(selector),
                ports: Some(
                    ports
                        .into_iter()
                        .map(|(port, proto)| ServicePort {
                            port,
                            protocol: Some(proto.to_owned()),
                            ..Default::default()
                        })
                        .collect(),
                ),
                ..Default::default()
            }),
            ..Default::default()
        })
    }

    fn make_pod(
        namespace: &str,
        name: &str,
        labels: BTreeMap<String, String>,
        multus_annotation: Option<&str>,
    ) -> Arc<Pod> {
        let annotations = multus_annotation.map(|a| {
            let mut m = BTreeMap::new();
            m.insert(MULTUS_STATUS_ANNOTATION.to_owned(), a.to_owned());
            m
        });

        Arc::new(Pod {
            metadata: ObjectMeta {
                namespace: Some(namespace.to_owned()),
                name: Some(name.to_owned()),
                labels: Some(labels),
                annotations,
                ..Default::default()
            },
            spec: Some(PodSpec::default()),
            status: Some(PodStatus::default()),
        })
    }

    fn labels(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn make_dhcp_reservation(hostname: &str, mac: &str, ip: &str) -> Arc<DhcpReservation> {
        Arc::new(DhcpReservation {
            metadata: ObjectMeta {
                namespace: Some("system".to_owned()),
                name: Some(hostname.to_owned()),
                ..Default::default()
            },
            spec: crate::crd::DhcpReservationSpec {
                hostname: hostname.to_owned(),
                org: None,
                mac: mac.to_owned(),
                ip: ip.to_owned(),
                description: None,
            },
        })
    }

    fn traefik_ip() -> IpAddr {
        "10.43.0.100".parse().unwrap()
    }

    /// Single-organization registry mirroring the historical defaults, so
    /// every pre-existing fixture keeps its hostnames and anchor.
    fn orgs() -> Orgs {
        Orgs::single(Org::test())
    }

    /// The one organization those fixtures live in.
    fn zones() -> Org {
        Org::test()
    }

    // ---- Tests ----

    #[test]
    fn macvlan_pod_gets_alias_and_direct_entry() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "home",
            "hass-svc",
            labels(&[("app", "hass")]),
            vec![(8123, "TCP")],
        );
        let pod = make_pod(
            "home",
            "hass-pod",
            labels(&[("app", "hass")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.51/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        // Main entry becomes an alias to the anchor.
        let entry = state.get("hass.hr-home.xyz").expect("entry must exist");
        assert_eq!(entry.lan_ip, traefik_ip());
        assert_eq!(entry.macvlan_ip, Some("192.168.2.51".parse().unwrap()));
        assert!(entry.managed);
        assert_eq!(entry.unbound_alias_target, Some(zones().unbound_anchor));

        // Direct entry is emitted for the macvlan IP.
        let direct = state
            .get("hass-direct.hr-home.xyz")
            .expect("direct entry must exist");
        assert_eq!(direct.lan_ip, "192.168.2.51".parse::<IpAddr>().unwrap());
        assert_eq!(direct.macvlan_ip, None);
        assert!(direct.managed);
        assert_eq!(direct.unbound_alias_target, None);

        // Anchor entry is synthesized.
        let anchor = state
            .get(zones().unbound_anchor.as_str())
            .expect("anchor must exist");
        assert_eq!(anchor.lan_ip, traefik_ip());
        assert_eq!(anchor.unbound_alias_target, None);
        assert!(anchor.managed);
    }

    #[test]
    fn no_macvlan_pod_gets_alias_no_direct() {
        let ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "media",
            "plex-svc",
            labels(&[("app", "plex")]),
            vec![(32400, "TCP")],
        );
        let pod = make_pod("media", "plex-pod", labels(&[("app", "plex")]), None);

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("plex.hr-home.xyz").unwrap();
        assert_eq!(entry.lan_ip, traefik_ip());
        assert_eq!(entry.macvlan_ip, None);
        assert_eq!(entry.unbound_alias_target, Some(zones().unbound_anchor));
        // No -direct entry since no macvlan IP.
        assert!(!state.contains_key("plex-direct.hr-home.xyz"));
    }

    #[test]
    fn no_dns_label_sets_managed_false() {
        let ir = make_ingress_route(
            "system",
            "registry",
            "Host(`registry.hr-home.xyz`)",
            "registry-svc",
            BTreeMap::new(), // no labels
        );
        let svc = make_service(
            "system",
            "registry-svc",
            labels(&[("app", "registry")]),
            vec![(5000, "TCP")],
        );

        let state = build_desired_state(&[ir], &[], &[svc], traefik_ip(), &orgs());

        let entry = state.get("registry.hr-home.xyz").unwrap();
        assert!(!entry.managed);
    }

    #[test]
    fn dns_true_label_sets_managed_true() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let entry = state.get("hass.hr-home.xyz").unwrap();
        assert!(entry.managed);
    }

    #[test]
    fn cloudflare_dns_only_label() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/cloudflare", "dns-only")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let entry = state.get("hass.hr-home.xyz").unwrap();
        assert_eq!(entry.cloudflare_mode, CloudflareMode::DnsOnly);
    }

    #[test]
    fn cloudflare_address_label() {
        let ir = make_ingress_route(
            "system",
            "stalwart",
            "Host(`mail.hr-home.xyz`)",
            "stalwart-svc",
            labels(&[("hr-home.xyz/cloudflare", "address")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let entry = state.get("mail.hr-home.xyz").unwrap();
        assert_eq!(entry.cloudflare_mode, CloudflareMode::Address);
    }

    #[test]
    fn service_ports_exclude_80_443() {
        let ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex-svc",
            labels(&[
                ("hr-home.xyz/dns", "true"),
                ("hr-home.xyz/wan-expose", "true"),
            ]),
        );
        let svc = make_service(
            "media",
            "plex-svc",
            labels(&[("app", "plex")]),
            vec![(80, "TCP"), (443, "TCP"), (32400, "TCP")],
        );
        let pod = make_pod(
            "media",
            "plex-pod",
            labels(&[("app", "plex")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.52/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("plex.hr-home.xyz").unwrap();
        match &entry.wan_expose {
            WanExpose::Expose { ports } => {
                assert_eq!(ports.len(), 1);
                assert_eq!(ports[0].port, 32400);
                assert_eq!(ports[0].protocol, Protocol::Tcp);
            }
            WanExpose::Skip => panic!("expected Expose, got Skip"),
        }
    }

    #[test]
    fn wan_ports_label_overrides_service_ports() {
        let ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex-svc",
            labels(&[
                ("hr-home.xyz/dns", "true"),
                ("hr-home.xyz/wan-expose", "true"),
                ("hr-home.xyz/wan-ports", "32400/tcp,32469/tcp"),
            ]),
        );
        let svc = make_service(
            "media",
            "plex-svc",
            labels(&[("app", "plex")]),
            vec![(80, "TCP"), (9090, "TCP")],
        );
        let pod = make_pod(
            "media",
            "plex-pod",
            labels(&[("app", "plex")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.52/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("plex.hr-home.xyz").unwrap();
        match &entry.wan_expose {
            WanExpose::Expose { ports } => {
                assert_eq!(ports.len(), 2);
                assert_eq!(ports[0].port, 32400);
                assert_eq!(ports[1].port, 32469);
            }
            WanExpose::Skip => panic!("expected Expose, got Skip"),
        }
    }

    #[test]
    fn wan_ports_annotation_overrides_service_ports() {
        let ir = make_ingress_route_with_annotations(
            "system",
            "stalwart",
            "Host(`mail.hr-home.xyz`)",
            "stalwart-svc",
            labels(&[
                ("hr-home.xyz/dns", "true"),
                ("hr-home.xyz/wan-expose", "true"),
            ]),
            labels(&[("hr-home.xyz/wan-ports", "25/tcp,587/tcp,993/tcp")]),
        );
        let svc = make_service(
            "system",
            "stalwart-svc",
            labels(&[("app", "stalwart")]),
            vec![(8080, "TCP")],
        );
        let pod = make_pod(
            "system",
            "stalwart-pod",
            labels(&[("app", "stalwart")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.3/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("mail.hr-home.xyz").unwrap();
        match &entry.wan_expose {
            WanExpose::Expose { ports } => {
                assert_eq!(ports.len(), 3);
                assert_eq!(ports[0].port, 25);
                assert_eq!(ports[1].port, 587);
                assert_eq!(ports[2].port, 993);
            }
            WanExpose::Skip => panic!("expected Expose, got Skip"),
        }
    }

    #[test]
    fn wan_expose_skip_label() {
        let ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex-svc",
            labels(&[("hr-home.xyz/wan-expose", "skip")]),
        );
        let svc = make_service(
            "media",
            "plex-svc",
            labels(&[("app", "plex")]),
            vec![(32400, "TCP")],
        );
        let pod = make_pod(
            "media",
            "plex-pod",
            labels(&[("app", "plex")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.52/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("plex.hr-home.xyz").unwrap();
        assert_eq!(entry.wan_expose, WanExpose::Skip);
    }

    #[test]
    fn diff_detects_add_update_remove() {
        let mut current = DnsState::new();
        current.insert(
            "old.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "old.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true,
                source: "system/old".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );
        current.insert(
            "same.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "same.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true,
                source: "system/same".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );
        current.insert(
            "changed.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "changed.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: false, // was false
                source: "system/changed".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );

        let mut desired = DnsState::new();
        // "old" is gone -> remove
        // "same" is identical -> no change
        desired.insert(
            "same.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "same.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true,
                source: "system/same".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );
        // "changed" has managed flipped -> update
        desired.insert(
            "changed.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "changed.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true, // changed to true
                source: "system/changed".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );
        // "new" is added
        desired.insert(
            "new.hr-home.xyz".to_owned(),
            DnsEntry {
                hostname: "new.hr-home.xyz".to_owned(),
                lan_ip: traefik_ip(),
                macvlan_ip: None,
                cloudflare_mode: CloudflareMode::Proxied,
                wan_expose: WanExpose::Skip,
                dns_ttl: Duration::from_secs(300),
                reconcile_interval: Duration::from_secs(300),
                managed: true,
                source: "system/new".to_owned(),
                unbound_alias_target: None,
                org: "hr-home".to_owned(),
            },
        );

        let changes = diff(&desired, &current);

        assert_eq!(changes.add.len(), 1);
        assert_eq!(changes.add[0].hostname, "new.hr-home.xyz");

        assert_eq!(changes.update.len(), 1);
        assert_eq!(changes.update[0].hostname, "changed.hr-home.xyz");

        assert_eq!(changes.remove.len(), 1);
        assert_eq!(changes.remove[0], "old.hr-home.xyz");
    }

    #[test]
    fn fida_services_hostname_skipped() {
        let ir = make_ingress_route(
            "fida",
            "rfc",
            "Host(`rfc.fida.services`)",
            "rfc-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        assert!(state.is_empty());
    }

    #[test]
    fn sablier_zero_pod_still_creates_entry() {
        let ir = make_ingress_route(
            "media",
            "calibre",
            "Host(`calibre.hr-home.xyz`)",
            "calibre-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "media",
            "calibre-svc",
            labels(&[("app", "calibre")]),
            vec![(8083, "TCP")],
        );
        // No pods at all (Sablier scaled to zero).

        let state = build_desired_state(&[ir], &[], &[svc], traefik_ip(), &orgs());

        let entry = state.get("calibre.hr-home.xyz").unwrap();
        assert_eq!(entry.lan_ip, traefik_ip());
        assert_eq!(entry.macvlan_ip, None);
        assert!(entry.managed);
    }

    #[test]
    fn duplicate_hostname_lower_source_wins() {
        let ir_a = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let ir_b = make_ingress_route(
            "ingress",
            "hass-redirect",
            "Host(`hass.hr-home.xyz`)",
            "hass-redirect-svc",
            BTreeMap::new(),
        );

        let state = build_desired_state(&[ir_a, ir_b], &[], &[], traefik_ip(), &orgs());

        let entry = state.get("hass.hr-home.xyz").unwrap();
        // "home/hass" < "ingress/hass-redirect" lexicographically
        assert_eq!(entry.source, "home/hass");
        assert!(entry.managed);
    }

    #[test]
    fn duplicate_hostname_labelled_route_wins() {
        // quota/api (path route, no labels) sorts before quota/web (labelled).
        let api = make_ingress_route(
            "quota",
            "api",
            "Host(`staging.hr-home.xyz`) && PathPrefix(`/api`)",
            "api-svc",
            BTreeMap::new(),
        );
        let web = make_ingress_route(
            "quota",
            "web",
            "Host(`staging.hr-home.xyz`)",
            "web-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );

        for order in [[api.clone(), web.clone()], [web.clone(), api.clone()]] {
            let state = build_desired_state(&order, &[], &[], traefik_ip(), &orgs());
            let entry = state.get("staging.hr-home.xyz").unwrap();
            assert_eq!(entry.source, "quota/web");
            assert!(entry.managed);
        }
    }

    #[test]
    fn parse_duration_variants() {
        assert_eq!(parse_duration("5m"), Some(Duration::from_secs(300)));
        assert_eq!(parse_duration("1h"), Some(Duration::from_secs(3600)));
        assert_eq!(parse_duration("300"), Some(Duration::from_secs(300)));
        assert_eq!(parse_duration("30s"), Some(Duration::from_secs(30)));
        assert_eq!(parse_duration(""), None);
        assert_eq!(parse_duration("5x"), None);
    }

    #[test]
    fn invalid_reconcile_interval_uses_default() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/reconcile-interval", "bogus")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let entry = state.get("hass.hr-home.xyz").unwrap();
        assert_eq!(entry.reconcile_interval, Duration::from_secs(300));
    }

    #[test]
    fn parse_wan_ports_valid() {
        let ports = parse_wan_ports("32400/tcp,32469/tcp");
        assert_eq!(ports.len(), 2);
        assert_eq!(
            ports[0],
            PortForward {
                port: 32400,
                protocol: Protocol::Tcp
            }
        );
        assert_eq!(
            ports[1],
            PortForward {
                port: 32469,
                protocol: Protocol::Tcp
            }
        );
    }

    #[test]
    fn parse_wan_ports_mixed_protocols() {
        let ports = parse_wan_ports("8080/tcp,9090/udp");
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].protocol, Protocol::Tcp);
        assert_eq!(ports[1].protocol, Protocol::Udp);
    }

    #[test]
    fn bare_zone_hostname_is_included() {
        let ir = make_ingress_route(
            "ingress",
            "root",
            "Host(`hr-home.xyz`)",
            "root-svc",
            BTreeMap::new(),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        assert!(state.contains_key("hr-home.xyz"));
    }

    #[test]
    fn no_macvlan_means_wan_expose_skip_even_without_label() {
        let ir = make_ingress_route(
            "system",
            "registry",
            "Host(`registry.hr-home.xyz`)",
            "registry-svc",
            BTreeMap::new(),
        );
        let svc = make_service(
            "system",
            "registry-svc",
            labels(&[("app", "registry")]),
            vec![(5000, "TCP")],
        );
        let pod = make_pod(
            "system",
            "registry-pod",
            labels(&[("app", "registry")]),
            None, // no macvlan
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        let entry = state.get("registry.hr-home.xyz").unwrap();
        assert_eq!(entry.wan_expose, WanExpose::Skip);
    }

    #[test]
    fn anchor_ingressroute_stays_as_a_record_no_direct() {
        // When the anchor hostname (ha.hr-home.xyz) is a real IngressRoute
        // with a macvlan IP, it stays as an A record pointing to traefik_ip.
        // No -direct entry needed — the anchor IS the traefik_ip record.
        let ir = make_ingress_route(
            "home",
            "ha",
            &format!("Host(`{}`)", zones().unbound_anchor),
            "ha-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "home",
            "ha-svc",
            labels(&[("app", "ha")]),
            vec![(8123, "TCP")],
        );
        let pod = make_pod(
            "home",
            "ha-pod",
            labels(&[("app", "ha")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.50/24"]}]"#),
        );

        let state = build_desired_state(&[ir], &[pod], &[svc], traefik_ip(), &orgs());

        // Anchor is an A record (no alias target), pointing to traefik_ip.
        let anchor = state
            .get(zones().unbound_anchor.as_str())
            .expect("anchor must exist");
        assert_eq!(anchor.lan_ip, traefik_ip());
        assert_eq!(anchor.macvlan_ip, None);
        assert_eq!(anchor.unbound_alias_target, None);
        assert!(anchor.managed);

        // No -direct entry for the anchor itself.
        assert!(!state.contains_key("ha-direct.hr-home.xyz"));
    }

    #[test]
    fn synthetic_anchor_created_when_no_ha_ingressroute() {
        let ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );

        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        // Anchor is injected synthetically.
        let anchor = state
            .get(zones().unbound_anchor.as_str())
            .expect("anchor must exist");
        assert_eq!(anchor.lan_ip, traefik_ip());
        assert_eq!(anchor.unbound_alias_target, None);
        assert!(anchor.managed);
        assert_eq!(anchor.source, "synthetic/unbound-anchor");

        // Plex entry is an alias.
        let entry = state.get("plex.hr-home.xyz").unwrap();
        assert_eq!(entry.unbound_alias_target, Some(zones().unbound_anchor));
    }

    // ---- DHCP reservation merge tests ----

    #[test]
    fn dhcp_reservation_merged_into_empty_state() {
        let mut state = DnsState::new();
        let reservation = make_dhcp_reservation("printer", "aa:bb:cc:dd:ee:ff", "192.168.2.100");

        let returned = merge_dhcp_reservations(&mut state, &[reservation], &orgs());

        assert_eq!(returned.len(), 1);
        let entry = state.get("printer.hr-home.xyz").expect("entry must exist");
        assert_eq!(entry.hostname, "printer.hr-home.xyz");
        assert_eq!(entry.lan_ip, "192.168.2.100".parse::<IpAddr>().unwrap());
        assert_eq!(entry.macvlan_ip, None);
        assert_eq!(entry.cloudflare_mode, CloudflareMode::Skip);
        assert_eq!(entry.wan_expose, WanExpose::Skip);
        assert_eq!(entry.dns_ttl, Duration::from_secs(300));
        assert_eq!(entry.reconcile_interval, Duration::from_secs(300));
        assert!(entry.managed);
        assert_eq!(entry.source, "dhcp/printer");
    }

    #[test]
    fn dhcp_reservation_conflict_preserves_ingress_entry() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let mut state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let reservation = make_dhcp_reservation("hass", "aa:bb:cc:dd:ee:ff", "192.168.2.50");
        merge_dhcp_reservations(&mut state, &[reservation], &orgs());

        // IngressRoute entry must be preserved, not overwritten.
        let entry = state.get("hass.hr-home.xyz").unwrap();
        assert_eq!(entry.lan_ip, traefik_ip());
        assert_eq!(entry.source, "home/hass");
    }

    #[test]
    fn conflicting_reservation_still_returned() {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let mut state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs());

        let reservation = make_dhcp_reservation("hass", "aa:bb:cc:dd:ee:ff", "192.168.2.50");
        let returned =
            merge_dhcp_reservations(&mut state, std::slice::from_ref(&reservation), &orgs());

        // Conflicting reservation must still appear in the returned Vec for Dnsmasq.
        assert_eq!(returned.len(), 1);
        assert_eq!(returned[0].0.spec.hostname, "hass");
    }

    #[test]
    fn multiple_non_conflicting_reservations_all_merged() {
        let mut state = DnsState::new();
        let reservations = vec![
            make_dhcp_reservation("printer", "aa:bb:cc:00:00:01", "192.168.2.100"),
            make_dhcp_reservation("camera", "aa:bb:cc:00:00:02", "192.168.2.101"),
            make_dhcp_reservation("thermostat", "aa:bb:cc:00:00:03", "192.168.2.102"),
        ];

        let returned = merge_dhcp_reservations(&mut state, &reservations, &orgs());

        assert_eq!(returned.len(), 3);
        assert_eq!(state.len(), 3);
        assert!(state.contains_key("printer.hr-home.xyz"));
        assert!(state.contains_key("camera.hr-home.xyz"));
        assert!(state.contains_key("thermostat.hr-home.xyz"));

        assert_eq!(
            state["camera.hr-home.xyz"].lan_ip,
            "192.168.2.101".parse::<IpAddr>().unwrap()
        );
    }

    #[test]
    fn dhcp_reservation_invalid_ip_skipped() {
        let mut state = DnsState::new();
        let reservation = make_dhcp_reservation("broken", "aa:bb:cc:dd:ee:ff", "not-an-ip");

        let returned = merge_dhcp_reservations(&mut state, &[reservation], &orgs());

        // Invalid IP reservation is not added to state or returned Vec.
        assert!(state.is_empty());
        assert!(returned.is_empty());
    }
    // -----------------------------------------------------------------------
    // Golden snapshot — behavioural baseline for the multi-org refactor.
    //
    // This locks the exact desired-state output for a representative fixture
    // that uses NO org annotations anywhere. It must keep producing identical
    // output after org support lands: that is the proof the change cannot
    // alter what fleet-dns writes to the cluster or to OPNsense/Cloudflare.
    // -----------------------------------------------------------------------

    /// Render a `DnsState` as a stable, sorted, human-diffable snapshot.
    fn snapshot(state: &DnsState) -> String {
        let mut names: Vec<&String> = state.keys().collect();
        names.sort();
        let mut out = String::new();
        for name in names {
            let e = &state[name];
            out.push_str(&format!(
                "{host} lan={lan} mv={mv:?} cf={cf:?} wan={wan:?} ttl={ttl} iv={iv} managed={m} alias={alias:?} src={src}\n",
                host = e.hostname,
                lan = e.lan_ip,
                mv = e.macvlan_ip.map(|i| i.to_string()),
                cf = e.cloudflare_mode,
                wan = e.wan_expose,
                ttl = e.dns_ttl.as_secs(),
                iv = e.reconcile_interval.as_secs(),
                m = e.managed,
                alias = e.unbound_alias_target,
                src = e.source,
            ));
        }
        out
    }

    /// The fixture every golden assertion shares: one plain service, one
    /// macvlan service with WAN exposure, one Cloudflare-skipped service,
    /// and a DHCP reservation merged in.
    fn golden_state() -> DnsState {
        let plex_ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex",
            labels(&[
                ("hr-home.xyz/dns", "true"),
                ("hr-home.xyz/wan-expose", "true"),
            ]),
        );
        let plex_svc = make_service(
            "media",
            "plex",
            labels(&[("app", "plex")]),
            vec![(32400, "TCP")],
        );
        let plex_pod = make_pod(
            "media",
            "plex-pod",
            labels(&[("app", "plex")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.40/24"]}]"#),
        );

        let wiki_ir = make_ingress_route(
            "fida",
            "wiki",
            "Host(`wiki.hr-home.xyz`)",
            "wiki",
            labels(&[
                ("hr-home.xyz/dns", "true"),
                ("hr-home.xyz/cloudflare", "skip"),
            ]),
        );

        let internal_ir = make_ingress_route(
            "ai",
            "internal",
            "Host(`internal.hr-home.xyz`)",
            "internal",
            labels(&[]),
        );

        let mut state = build_desired_state(
            &[plex_ir, wiki_ir, internal_ir],
            &[plex_pod],
            &[plex_svc],
            traefik_ip(),
            &orgs(),
        );

        let reservations = vec![make_dhcp_reservation(
            "kitchen-sensor",
            "aa:bb:cc:dd:ee:ff",
            "192.168.2.100",
        )];
        let _ = merge_dhcp_reservations(&mut state, &reservations, &orgs());

        state
    }

    #[test]
    fn golden_desired_state_without_orgs() {
        let expected = "\
ha.hr-home.xyz lan=10.43.0.100 mv=None cf=Skip wan=Skip ttl=300 iv=300 managed=true alias=None src=synthetic/unbound-anchor
internal.hr-home.xyz lan=10.43.0.100 mv=None cf=Proxied wan=Skip ttl=300 iv=300 managed=false alias=Some(\"ha.hr-home.xyz\") src=ai/internal
kitchen-sensor.hr-home.xyz lan=192.168.2.100 mv=None cf=Skip wan=Skip ttl=300 iv=300 managed=true alias=None src=dhcp/kitchen-sensor
plex-direct.hr-home.xyz lan=192.168.2.40 mv=None cf=Skip wan=Skip ttl=300 iv=300 managed=true alias=None src=media/plex/direct
plex.hr-home.xyz lan=10.43.0.100 mv=Some(\"192.168.2.40\") cf=Proxied wan=Expose { ports: [PortForward { port: 32400, protocol: Tcp }] } ttl=300 iv=300 managed=true alias=Some(\"ha.hr-home.xyz\") src=media/plex
wiki.hr-home.xyz lan=10.43.0.100 mv=None cf=Skip wan=Skip ttl=300 iv=300 managed=true alias=Some(\"ha.hr-home.xyz\") src=fida/wiki
";
        assert_eq!(snapshot(&golden_state()), expected);
    }
    // -----------------------------------------------------------------------
    // Multi-organization behaviour
    // -----------------------------------------------------------------------

    /// A registry holding hr-home (default) plus a DNS-managing quota-fitness.
    fn two_orgs() -> Orgs {
        let mut orgs = Orgs::single(Org::test());
        let mut quota = Org::new("quota-fitness", "quota.fitness");
        quota.cloudflare_zone_id = Some("zone-quota".to_owned());
        quota.zitadel_org_id = Some("398686617688080562".to_owned());
        quota.manage_dns = true;
        orgs.extend([quota]);
        orgs
    }

    #[test]
    fn hostname_picks_its_organization_by_zone() {
        let orgs = two_orgs();
        assert_eq!(
            orgs.for_hostname("lists.quota.fitness").map(|o| &*o.name),
            Some("quota-fitness")
        );
        assert_eq!(
            orgs.for_hostname("plex.hr-home.xyz").map(|o| &*o.name),
            Some("hr-home")
        );
        // A hostname in no managed zone belongs to no organization.
        assert!(orgs.for_hostname("example.org").is_none());
    }

    #[test]
    fn nested_zone_resolves_to_the_most_specific_organization() {
        let mut orgs = Orgs::single(Org::test());
        let mut sub = Org::new("sub", "sub.hr-home.xyz");
        sub.manage_dns = true;
        orgs.extend([sub]);
        assert_eq!(
            orgs.for_hostname("a.sub.hr-home.xyz").map(|o| &*o.name),
            Some("sub")
        );
        assert_eq!(
            orgs.for_hostname("a.hr-home.xyz").map(|o| &*o.name),
            Some("hr-home")
        );
    }

    #[test]
    fn unknown_organization_name_does_not_fall_back_to_default() {
        let orgs = two_orgs();
        assert!(orgs.resolve(Some("nope")).is_none());
        assert_eq!(orgs.resolve(None).map(|o| &*o.name), Some("hr-home"));
    }

    #[test]
    fn each_organization_gets_its_own_anchor_and_direct_records() {
        let orgs = two_orgs();

        let lists_ir = make_ingress_route(
            "quota",
            "listmonk",
            "Host(`lists.quota.fitness`)",
            "listmonk",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let plex_ir = make_ingress_route(
            "media",
            "plex",
            "Host(`plex.hr-home.xyz`)",
            "plex",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service("quota", "listmonk", labels(&[("app", "listmonk")]), vec![]);
        let pod = make_pod(
            "quota",
            "listmonk-pod",
            labels(&[("app", "listmonk")]),
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.60/24"]}]"#),
        );

        let state = build_desired_state(&[lists_ir, plex_ir], &[pod], &[svc], traefik_ip(), &orgs);

        // Both anchors exist, each owned by its own organization.
        assert_eq!(state["ha.quota.fitness"].org, "quota-fitness");
        assert_eq!(state["ha.hr-home.xyz"].org, "hr-home");

        // Each hostname aliases its own organization's anchor, never the other's.
        assert_eq!(
            state["lists.quota.fitness"].unbound_alias_target.as_deref(),
            Some("ha.quota.fitness")
        );
        assert_eq!(
            state["plex.hr-home.xyz"].unbound_alias_target.as_deref(),
            Some("ha.hr-home.xyz")
        );

        // The -direct record lands in its own organization's zone.
        let direct = &state["lists-direct.quota.fitness"];
        assert_eq!(direct.org, "quota-fitness");
        assert_eq!(direct.lan_ip.to_string(), "192.168.2.60");
    }

    #[test]
    fn dhcp_reservation_is_qualified_into_its_organizations_zone() {
        let orgs = two_orgs();
        let mut state = DnsState::new();

        let mut scale = make_dhcp_reservation("scale", "aa:bb:cc:dd:ee:01", "192.168.2.101");
        Arc::get_mut(&mut scale).unwrap().spec.org = Some("quota-fitness".to_owned());
        let sensor = make_dhcp_reservation("kitchen-sensor", "aa:bb:cc:dd:ee:02", "192.168.2.102");

        let kept = merge_dhcp_reservations(&mut state, &[scale, sensor], &orgs);

        assert!(state.contains_key("scale.quota.fitness"));
        assert_eq!(state["scale.quota.fitness"].org, "quota-fitness");
        assert!(state.contains_key("kitchen-sensor.hr-home.xyz"));
        assert_eq!(state["kitchen-sensor.hr-home.xyz"].org, "hr-home");

        // Each kept reservation reports the organization Dnsmasq should use.
        let by_host: BTreeMap<&str, &str> = kept
            .iter()
            .map(|(r, org)| (r.spec.hostname.as_str(), org.as_str()))
            .collect();
        assert_eq!(by_host["scale"], "quota-fitness");
        assert_eq!(by_host["kitchen-sensor"], "hr-home");
    }

    #[test]
    fn dhcp_reservation_naming_an_unknown_organization_is_skipped() {
        let orgs = two_orgs();
        let mut state = DnsState::new();

        let mut bogus = make_dhcp_reservation("ghost", "aa:bb:cc:dd:ee:03", "192.168.2.103");
        Arc::get_mut(&mut bogus).unwrap().spec.org = Some("does-not-exist".to_owned());

        let kept = merge_dhcp_reservations(&mut state, &[bogus], &orgs);

        assert!(
            state.is_empty(),
            "no DNS record for an unknown organization"
        );
        assert!(kept.is_empty(), "and no DHCP lease either");
    }

    #[test]
    fn hostname_outside_every_managed_zone_is_ignored() {
        let ir = make_ingress_route(
            "media",
            "external",
            "Host(`service.example.org`)",
            "external",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &two_orgs());
        assert!(state.is_empty());
    }
    #[test]
    fn registered_but_unmanaged_zone_is_invisible_to_dns() {
        // The 2026-11-08 incident: organizations discovered from Zitadel were
        // managed immediately, so IngressRoutes for fida.finance,
        // constructive.dev and quota.fitness — zones whose records are
        // hand-managed — were suddenly in scope. fleet-dns wrote 16 Unbound
        // overrides and 3 Cloudflare records before erroring, and every
        // uncommented record in those zones became a deletion candidate.
        //
        // An organization registered with manage_dns == false must be treated
        // exactly like an unknown zone by every DNS path.
        let mut orgs = Orgs::single(Org::test());
        orgs.extend([Org::new("fida-finance", "fida.finance")]);

        assert!(
            orgs.for_hostname("mta-sts.fida.finance").is_none(),
            "an unmanaged zone must not resolve to an organization"
        );

        let ir = make_ingress_route(
            "system",
            "stalwart",
            "Host(`mta-sts.hr-home.xyz`) || Host(`mta-sts.fida.finance`)",
            "stalwart",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let state = build_desired_state(&[ir], &[], &[], traefik_ip(), &orgs);

        // Only the managed zone's hostname produced a record.
        assert!(state.contains_key("mta-sts.hr-home.xyz"));
        assert!(!state.contains_key("mta-sts.fida.finance"));
        assert!(!state.contains_key("ha.fida.finance"), "no anchor either");

        // And the organization is still usable for everything that is not DNS.
        assert_eq!(
            orgs.resolve(Some("fida-finance")).map(|o| &*o.name),
            Some("fida-finance")
        );
    }

    #[test]
    fn dns_managed_always_includes_the_default_organization() {
        let mut orgs = Orgs::single(Org::test());
        orgs.extend([Org::new("fida-finance", "fida.finance")]);
        let managed: Vec<&str> = orgs.dns_managed().map(|o| o.name.as_str()).collect();
        assert_eq!(managed, vec!["hr-home"]);
    }

    // ---- Fail closed: an unresolved organization must not delete records ----

    /// A registry holding `quota-fitness` alongside the default organization.
    fn orgs_with_quota_fitness() -> Orgs {
        let mut orgs = Orgs::single(Org::test());
        let mut quota = Org::new("quota-fitness", "quota.fitness");
        quota.manage_dns = true;
        orgs.extend([quota]);
        orgs
    }

    /// One `quota.fitness` IngressRoute: the record the 09:37Z pass deleted.
    fn quota_route() -> (Arc<IngressRoute>, Arc<Service>) {
        let ir = make_ingress_route(
            "quota",
            "app",
            "Host(`app.quota.fitness`)",
            "app-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "quota",
            "app-svc",
            labels(&[("app", "app")]),
            vec![(8080, "TCP")],
        );
        (ir, svc)
    }

    /// One route's desired state, with no pods.
    fn desired_without_macvlan(
        ir: &Arc<IngressRoute>,
        svc: &Arc<Service>,
        orgs: &Orgs,
    ) -> DnsState {
        build_desired_state(
            std::slice::from_ref(ir),
            &[],
            std::slice::from_ref(svc),
            traefik_ip(),
            orgs,
        )
    }

    /// Acceptance item 1: a failing `list_orgs()` (any target-list error that
    /// leaves the registry incomplete) produces **no** delete calls.
    #[test]
    fn a_failed_org_lookup_deletes_nothing_from_the_zone() {
        let (ir, svc) = quota_route();

        // A healthy pass publishes the zone: anchor, alias, and the record.
        let current = desired_without_macvlan(&ir, &svc, &orgs_with_quota_fitness());
        assert!(current.contains_key("app.quota.fitness"));
        assert!(current.contains_key("ha.quota.fitness"));

        // The failing pass. `list_orgs()` errored, so `build_orgs` returns the
        // default organization only and marks quota.fitness unresolved — the
        // exact state at 2026-12-07T09:37:19Z.
        let broken = crate::config::OrgBuild::without_zitadel_listing(
            Orgs::single(Org::test()),
            ["quota.fitness".to_owned()],
        );
        let mut desired = desired_without_macvlan(&ir, &svc, &broken.orgs);
        assert!(
            desired.is_empty(),
            "an unresolved zone contributes nothing to desired state"
        );

        // Without the carry-forward this is a 29-record delete.
        let naive = diff(&desired, &current);
        assert_eq!(naive.remove.len(), current.len());

        // With it, the pass is a no-op for the quarantined zone.
        let carried = carry_forward_unresolved(&mut desired, &current, &broken.unresolved);
        assert_eq!(carried, current.len());

        let changes = diff(&desired, &current);
        assert!(
            changes.remove.is_empty(),
            "a failed org listing must not delete records, got {:?}",
            changes.remove
        );
        assert!(changes.add.is_empty());
        assert!(changes.update.is_empty());
    }

    /// A zone that resolved normally is still reconciled: the carry-forward is
    /// scoped to the quarantined zones, not the whole state.
    #[test]
    fn a_resolved_zone_is_still_reconciled() {
        let (ir, svc) = quota_route();
        let current = desired_without_macvlan(&ir, &svc, &orgs_with_quota_fitness());

        let mut unresolved = crate::config::UnresolvedZones::default();
        unresolved.insert("fida.finance");

        let mut desired = desired_without_macvlan(&ir, &svc, &orgs_with_quota_fitness());
        let carried = carry_forward_unresolved(&mut desired, &current, &unresolved);

        assert_eq!(carried, 0);
        assert!(diff(&desired, &current).remove.is_empty());
    }

    /// A healthy pass over an unchanged cluster produces no changes at all.
    #[test]
    fn a_healthy_pass_is_idempotent() {
        let (ir, svc) = quota_route();
        let current = desired_without_macvlan(&ir, &svc, &orgs_with_quota_fitness());

        let mut desired = current.clone();
        let carried = carry_forward_unresolved(&mut desired, &current, &Default::default());
        assert_eq!(carried, 0);

        let changes = diff(&desired, &current);
        assert!(changes.add.is_empty() && changes.update.is_empty() && changes.remove.is_empty());
    }

    // ---- Fail closed: unstable macvlan discovery must not flap -direct ----

    /// A `hass` route whose pod does (or does not) expose a macvlan IP.
    fn macvlan_route_state(with_macvlan: bool) -> (DnsState, Arc<IngressRoute>, Arc<Service>) {
        let ir = make_ingress_route(
            "home",
            "hass",
            "Host(`hass.hr-home.xyz`)",
            "hass-svc",
            labels(&[("hr-home.xyz/dns", "true")]),
        );
        let svc = make_service(
            "home",
            "hass-svc",
            labels(&[("app", "hass")]),
            vec![(8123, "TCP")],
        );
        let multus = if with_macvlan {
            Some(r#"[{"name":"default/lan-macvlan","ips":["192.168.2.51/24"]}]"#)
        } else {
            // The pod is still there; only its macvlan annotation is missing.
            None
        };
        let pods = vec![make_pod(
            "home",
            "hass-pod",
            labels(&[("app", "hass")]),
            multus,
        )];

        let state = build_desired_state(
            std::slice::from_ref(&ir),
            &pods,
            std::slice::from_ref(&svc),
            traefik_ip(),
            &orgs(),
        );
        (state, ir, svc)
    }

    /// The `(hostname, ip)` pairs the router would publish for `state`: the
    /// hold's candidate set, which must not come from the (post-restart empty)
    /// cache.
    fn published_from(state: &DnsState) -> Vec<(String, IpAddr)> {
        state
            .iter()
            .filter(|(hostname, _)| direct_parent(hostname).is_some())
            .map(|(hostname, entry)| (hostname.clone(), entry.lan_ip))
            .collect()
    }

    #[test]
    fn a_lost_macvlan_ip_does_not_delete_the_direct_record() {
        let (current, ir, svc) = macvlan_route_state(true);
        let direct = "hass-direct.hr-home.xyz";
        assert!(current.contains_key(direct));
        assert!(current[direct].source.ends_with("/direct"));
        let published = published_from(&current);

        // Next pass: discovery produced no macvlan IP, so `-direct` is absent
        // from desired state — this is the flap that restarted Unbound 18 times.
        let mut desired = desired_without_macvlan(&ir, &svc, &orgs());
        assert!(!desired.contains_key(direct));

        let now = Instant::now();
        let mut grace = DirectGrace::default();
        let outcome = grace.carry_forward(
            &mut desired,
            &current,
            &published,
            now,
            Duration::from_secs(3600),
        );

        assert_eq!(outcome.carried, vec![direct.to_owned()]);
        assert!(outcome.expired.is_empty());
        assert!(desired.contains_key(direct));

        let changes = diff(&desired, &current);
        assert!(
            !changes.remove.contains(&direct.to_owned()),
            "the -direct record must survive a single failed discovery"
        );
    }

    #[test]
    fn a_direct_record_is_held_while_its_workload_is_scaled_to_zero() {
        let (current, ir, svc) = macvlan_route_state(true);
        let direct = "hass-direct.hr-home.xyz";

        // Sablier scaled the deployment to 0: the pod is gone, but the route
        // that owns the name is still declared, and the pod's macvlan address
        // is the same one on every session.
        let mut desired = desired_without_macvlan(&ir, &svc, &orgs());
        assert!(!desired.contains_key(direct));
        assert!(desired.contains_key("hass.hr-home.xyz"));

        // A **cold start**: `missing_since` is empty and the cache is empty
        // (everything the reconciler knows is what the router publishes), which
        // is the state after every deploy.
        let published = published_from(&current);
        let now = Instant::now();
        let mut grace = DirectGrace::default();

        let outcome = grace.carry_forward(
            &mut desired,
            &DnsState::default(),
            &published,
            now,
            Duration::from_secs(3600),
        );
        assert_eq!(outcome.carried, vec![direct.to_owned()]);
        assert_eq!(outcome.held, vec![direct.to_owned()]);
        assert_eq!(outcome.newly_held, vec![direct.to_owned()]);
        assert!(outcome.expired.is_empty());

        // The held entry is the one `build_desired_state` would have emitted.
        let held = &desired[direct];
        assert_eq!(held.lan_ip, "192.168.2.51".parse::<IpAddr>().unwrap());
        assert!(held.source.ends_with("/direct"));
        assert_eq!(held.org, "hr-home");
        assert!(held.managed);
        assert_eq!(held.unbound_alias_target, None);

        // Ten hours of sleep later it is still the same answer: no expiry while
        // the route exists, and no diff for the target to act on.
        for hours in [1, 5, 10] {
            let mut later = desired_without_macvlan(&ir, &svc, &orgs());
            let outcome = grace.carry_forward(
                &mut later,
                &DnsState::default(),
                &published,
                now + Duration::from_secs(hours * 3600),
                Duration::from_secs(3600),
            );
            assert_eq!(outcome.carried, vec![direct.to_owned()]);
            assert!(outcome.expired.is_empty());
            assert!(
                outcome.newly_held.is_empty(),
                "a steady hold must not re-log as new"
            );
            assert!(
                diff(&later, &current).remove.is_empty(),
                "a sleeping workload must not delete its -direct record"
            );
        }
    }

    #[test]
    fn a_direct_record_goes_when_its_owning_route_is_deleted() {
        let (current, _ir, _svc) = macvlan_route_state(true);
        let direct = "hass-direct.hr-home.xyz";
        let published = published_from(&current);

        let now = Instant::now();
        let mut grace = DirectGrace::default();

        // The IngressRoute itself is gone, so nothing in desired names either
        // the parent or the -direct record, while the router still publishes
        // the record. The window opens...
        let mut first = DnsState::default();
        let outcome = grace.carry_forward(
            &mut first,
            &current,
            &published,
            now,
            Duration::from_secs(3600),
        );
        assert_eq!(outcome.carried, vec![direct.to_owned()]);
        assert!(outcome.held.is_empty(), "no owner, so this is plain grace");

        // ...and closes, because a deleted route is an operator action.
        let mut later = DnsState::default();
        let outcome = grace.carry_forward(
            &mut later,
            &current,
            &published,
            now + Duration::from_secs(3601),
            Duration::from_secs(3600),
        );
        assert!(outcome.carried.is_empty());
        assert_eq!(outcome.expired, vec![direct.to_owned()]);
        assert!(!later.contains_key(direct));
    }

    #[test]
    fn a_direct_record_knows_the_route_it_belongs_to() {
        assert_eq!(
            direct_parent("hass-direct.hr-home.xyz").as_deref(),
            Some("hass.hr-home.xyz")
        );
        assert_eq!(
            direct_parent("ipfs-relay-direct.hr-home.xyz").as_deref(),
            Some("ipfs-relay.hr-home.xyz")
        );
        assert_eq!(direct_parent("hass.hr-home.xyz"), None);
        assert_eq!(direct_parent("condirect.hr-home.xyz"), None);
        // The emitter appends the marker to the whole host, so a dotted
        // subdomain keeps its dots (`a.b-direct.<zone>` derives from
        // `a.b.<zone>`, not from `a.<zone>`); 0.13.0 split on the first dot.
        assert_eq!(
            direct_parent("a.b-direct.hr-home.xyz").as_deref(),
            Some("a.b.hr-home.xyz")
        );
        assert_eq!(direct_parent("-direct.hr-home.xyz"), None);
    }

    #[test]
    fn a_recovered_direct_record_restarts_its_grace_window() {
        let (current, _ir, _svc) = macvlan_route_state(true);
        let direct = "hass-direct.hr-home.xyz";
        let published = published_from(&current);
        let now = Instant::now();
        let mut grace = DirectGrace::default();

        // Route gone: the window opens at `now`.
        let mut gone = DnsState::default();
        let outcome = grace.carry_forward(
            &mut gone,
            &current,
            &published,
            now,
            Duration::from_secs(3600),
        );
        assert_eq!(outcome.carried, vec![direct.to_owned()]);

        // Discovery produces it again (the pod is back) two hours later, so the
        // stale window is forgotten even though it is long closed.
        let mut recovered = current.clone();
        let outcome = grace.carry_forward(
            &mut recovered,
            &current,
            &published,
            now + Duration::from_secs(7200),
            Duration::from_secs(3600),
        );
        assert!(outcome.carried.is_empty());

        // The route is deleted again: the window restarts here, not at `now`.
        let mut gone_again = DnsState::default();
        let outcome = grace.carry_forward(
            &mut gone_again,
            &current,
            &published,
            now + Duration::from_secs(7201),
            Duration::from_secs(3600),
        );
        assert_eq!(outcome.carried, vec![direct.to_owned()]);
        assert!(outcome.expired.is_empty());
    }
}
