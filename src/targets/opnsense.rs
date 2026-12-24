use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::Duration;

use reqwest::Client;
use serde::{Deserialize, Serialize};
use tracing::{debug, info, warn};

use crate::ReconcileStats;
use crate::config::{DeleteGuard, UnresolvedZones};
use crate::crd::DhcpConfigSpec;
use crate::error::Error;
use crate::state::{DnsEntry, Protocol, WanExpose};

/// Marker prefix embedded in OPNsense descriptions to identify fleet-dns-managed entries.
const MARKER_PREFIX: &str = "[fleet-dns:";

// ---------------------------------------------------------------------------
// Pure helpers
// ---------------------------------------------------------------------------

/// Split an FQDN into `(host, domain)`.
///
/// Examples:
/// - `"plex.hr-home.xyz"` -> `("plex", "hr-home.xyz")`
/// - `"hr-home.xyz"` -> `("", "hr-home.xyz")`
/// - `"deep.sub.hr-home.xyz"` -> `("deep", "sub.hr-home.xyz")`
#[must_use]
pub fn split_hostname(fqdn: &str) -> (&str, &str) {
    match fqdn.find('.') {
        Some(pos) => (&fqdn[..pos], &fqdn[pos + 1..]),
        None => ("", fqdn),
    }
}

/// Check whether a description string was created by fleet-dns.
#[must_use]
pub fn is_fleet_dns_managed(description: &str) -> bool {
    description.starts_with(MARKER_PREFIX)
}

/// Extract the payload from a fleet-dns marker description.
///
/// `"[fleet-dns:plex.hr-home.xyz]"` -> `Some("plex.hr-home.xyz")`
/// `"[fleet-dns:plex.hr-home.xyz:32400/tcp]"` -> `Some("plex.hr-home.xyz:32400/tcp")`
/// `"manual entry"` -> `None`
#[must_use]
pub fn extract_marker_payload(description: &str) -> Option<&str> {
    let rest = description.strip_prefix(MARKER_PREFIX)?;
    let payload = rest.strip_suffix(']')?;
    if payload.is_empty() {
        None
    } else {
        Some(payload)
    }
}

/// Build the Unbound description marker for a hostname.
fn unbound_marker(hostname: &str) -> String {
    format!("{MARKER_PREFIX}{hostname}]")
}

/// Build the Dnsmasq DHCP host description marker for a hostname.
fn dnsmasq_host_marker(hostname: &str) -> String {
    format!("{MARKER_PREFIX}dhcp:{hostname}]")
}

/// Pick the `(host, domain)` pair to send to OPNsense for a DHCP reservation.
///
/// DhcpReservation CRDs typically carry bare hostnames (e.g. `"kitchen-sensor"`),
/// which would otherwise be misrouted by `split_hostname` into the domain
/// field with an empty host. When the input is bare we keep the whole string
/// as the host and fall back to `zone` for the domain.
#[must_use]
pub fn dhcp_host_domain<'a>(hostname: &'a str, zone: &'a str) -> (&'a str, &'a str) {
    if hostname.contains('.') {
        split_hostname(hostname)
    } else {
        (hostname, zone)
    }
}

/// Extract the hostname from a `[fleet-dns:dhcp:{hostname}]` marker.
///
/// Returns `None` if the string is not a valid DHCP host marker.
fn extract_dhcp_hostname(descr: &str) -> Option<&str> {
    let rest = descr.strip_prefix("[fleet-dns:dhcp:")?;
    let hostname = rest.strip_suffix(']')?;
    if hostname.is_empty() {
        None
    } else {
        Some(hostname)
    }
}

/// Build the Dnsmasq DHCP range description marker.
fn dnsmasq_range_marker() -> String {
    format!("{MARKER_PREFIX}dhcp-range]")
}

/// Build the NAT/firewall description marker for a port forward rule.
fn nat_marker(hostname: &str, port: u16, protocol: &Protocol) -> String {
    let proto = match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    };
    format!("{MARKER_PREFIX}{hostname}:{port}/{proto}]")
}

/// The hostname inside a `[fleet-dns:{hostname}:{port}/{proto}]` marker payload.
///
/// Used to hold a rule whose zone could not be resolved this pass: the payload
/// carries `hostname:port/proto`, so the hostname is everything before the last
/// colon.
fn nat_marker_hostname(payload: &str) -> &str {
    payload
        .rsplit_once(':')
        .map_or(payload, |(hostname, _)| hostname)
}

// ---------------------------------------------------------------------------
// Unbound wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UnboundSearchResponse {
    rows: Vec<UnboundHostOverride>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UnboundHostOverride {
    pub uuid: String,
    pub hostname: String,
    pub domain: String,
    pub server: String,
    pub description: String,
    #[allow(dead_code)]
    pub enabled: String,
}

#[derive(Debug, Serialize)]
struct UnboundHostPayload {
    host: UnboundHostData,
}

#[derive(Debug, Serialize)]
struct UnboundHostData {
    enabled: String,
    hostname: String,
    domain: String,
    rr: String,
    server: String,
    description: String,
}

// ---------------------------------------------------------------------------
// Unbound host alias wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct UnboundAliasSearchResponse {
    rows: Vec<UnboundHostAlias>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct UnboundHostAlias {
    pub uuid: String,
    pub hostname: String,
    pub domain: String,
    pub description: String,
    #[allow(dead_code)]
    pub enabled: String,
}

#[derive(Debug, Serialize)]
struct UnboundAliasPayload {
    alias: UnboundAliasData,
}

#[derive(Debug, Serialize)]
struct UnboundAliasData {
    enabled: String,
    host: String, // UUID of parent host override
    hostname: String,
    domain: String,
    description: String,
}

// ---------------------------------------------------------------------------
// Firewall / NAT wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct FirewallSearchResponse {
    rows: Vec<FirewallRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct FirewallRule {
    pub uuid: String,
    /// DNAT rules use `descr`, filter rules use `description`.
    /// Accept either via alias.
    #[serde(alias = "descr")]
    pub description: String,
}

#[derive(Debug, Deserialize)]
struct DnatSearchResponse {
    rows: Vec<DnatRule>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnatRule {
    pub uuid: String,
    pub descr: String,
    #[serde(default)]
    pub target: String,
    #[serde(default, rename = "local-port")]
    pub local_port: String,
}

#[derive(Debug, Serialize)]
struct DnatRulePayload {
    rule: DnatRuleData,
}

#[derive(Debug, Serialize)]
struct DnatRuleData {
    enabled: String,
    interface: String,
    protocol: String,
    source: DnatEndpoint,
    destination: DnatEndpoint,
    target: String,
    #[serde(rename = "local-port")]
    local_port: String,
    descr: String,
}

#[derive(Debug, Serialize)]
struct DnatEndpoint {
    network: String,
    port: String,
    not: String,
}

#[derive(Debug, Serialize)]
struct FilterRulePayload {
    rule: FilterRuleData,
}

#[derive(Debug, Serialize)]
struct FilterRuleData {
    enabled: String,
    action: String,
    interface: String,
    direction: String,
    protocol: String,
    src_net: String,
    dst_net: String,
    dst_port: String,
    description: String,
}

// ---------------------------------------------------------------------------
// Dnsmasq DHCP wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DnsmasqHostSearchResponse {
    rows: Vec<DnsmasqHost>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsmasqHost {
    pub uuid: String,
    pub host: String,
    pub domain: String,
    pub ip: String,
    pub hwaddr: String,
    pub descr: String,
}

#[derive(Debug, Serialize)]
struct DnsmasqHostPayload {
    host: DnsmasqHostData,
}

#[derive(Debug, Serialize)]
struct DnsmasqHostData {
    host: String,
    domain: String,
    ip: String,
    hwaddr: String,
    descr: String,
}

// ---------------------------------------------------------------------------
// Dnsmasq DHCP range wire types
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct DnsmasqRangeSearchResponse {
    rows: Vec<DnsmasqRange>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DnsmasqRange {
    pub uuid: String,
    pub start_addr: String,
    pub end_addr: String,
    pub description: String,
    /// Seconds. `None` when the router's answer lacks the field; it is then
    /// not compared, so that it cannot cause a write on every pass.
    #[serde(default)]
    pub lease_time: Option<String>,
    /// `None` as for `lease_time`.
    #[serde(default)]
    pub domain: Option<String>,
}

#[derive(Debug, Serialize)]
struct DnsmasqRangePayload {
    range: DnsmasqRangeData,
}

/// The DHCP scope fields fleet-dns writes, shared by create and update.
///
/// `zone` is the organization's DNS zone, advertised to clients as the scope's
/// domain.
#[derive(Debug, Clone, Copy)]
pub struct DnsmasqRangeSpec<'a> {
    pub start: &'a str,
    pub end: &'a str,
    pub interface: &'a str,
    pub lease_time: &'a str,
    pub description: &'a str,
    pub zone: &'a str,
}

impl DnsmasqRangeSpec<'_> {
    /// Whether the router already holds every field read back from it.
    /// `interface` is a constant and is not compared.
    fn matches(&self, live: &DnsmasqRange) -> bool {
        live.start_addr == self.start
            && live.end_addr == self.end
            && live
                .lease_time
                .as_deref()
                .is_none_or(|l| l == self.lease_time)
            && live
                .domain
                .as_deref()
                .is_none_or(|d| d.eq_ignore_ascii_case(self.zone))
    }

    /// Build the OPNsense request body for this range.
    fn payload(&self) -> DnsmasqRangePayload {
        DnsmasqRangePayload {
            range: DnsmasqRangeData {
                interface: self.interface.to_owned(),
                start_addr: self.start.to_owned(),
                end_addr: self.end.to_owned(),
                lease_time: self.lease_time.to_owned(),
                domain: self.zone.to_owned(),
                description: self.description.to_owned(),
            },
        }
    }
}

#[derive(Debug, Serialize)]
struct DnsmasqRangeData {
    interface: String,
    start_addr: String,
    end_addr: String,
    lease_time: String,
    domain: String,
    description: String,
}

// ---------------------------------------------------------------------------
// IP validation (pure, testable)
// ---------------------------------------------------------------------------

/// Parse an IPv4 address string into its four octets.
///
/// Returns `None` for anything that is not a valid dotted-quad.
#[must_use]
pub fn parse_ipv4_octets(ip: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = ip.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let a = parts[0].parse::<u8>().ok()?;
    let b = parts[1].parse::<u8>().ok()?;
    let c = parts[2].parse::<u8>().ok()?;
    let d = parts[3].parse::<u8>().ok()?;
    Some([a, b, c, d])
}

/// Convert four octets to a `u32` for range comparisons.
#[must_use]
pub fn octets_to_u32(octets: [u8; 4]) -> u32 {
    u32::from_be_bytes(octets)
}

/// Validate that reserved ranges and static reservation IPs do not overlap
/// with the dynamic DHCP pool.
///
/// Returns a list of human-readable conflict descriptions. An empty vec
/// means no conflicts were found.
#[must_use]
pub fn validate_ip_allocation(
    reserved_ranges: &[String],
    reservation_ips: &[String],
    pool_start: &str,
    pool_end: &str,
) -> Vec<String> {
    let mut conflicts = Vec::new();

    let ps = match parse_ipv4_octets(pool_start) {
        Some(o) => octets_to_u32(o),
        None => {
            conflicts.push(format!("Invalid pool start address: {pool_start}"));
            return conflicts;
        }
    };
    let pe = match parse_ipv4_octets(pool_end) {
        Some(o) => octets_to_u32(o),
        None => {
            conflicts.push(format!("Invalid pool end address: {pool_end}"));
            return conflicts;
        }
    };

    for range_str in reserved_ranges {
        let parts: Vec<&str> = range_str.split('-').collect();
        if parts.len() != 2 {
            conflicts.push(format!("Malformed reserved range: {range_str}"));
            continue;
        }

        let rs = match parse_ipv4_octets(parts[0]) {
            Some(o) => octets_to_u32(o),
            None => {
                conflicts.push(format!("Invalid start IP in reserved range: {}", parts[0]));
                continue;
            }
        };
        let re = match parse_ipv4_octets(parts[1]) {
            Some(o) => octets_to_u32(o),
            None => {
                conflicts.push(format!("Invalid end IP in reserved range: {}", parts[1]));
                continue;
            }
        };

        // Two ranges overlap when neither is entirely before or after the other.
        if rs <= pe && re >= ps {
            conflicts.push(format!(
                "Reserved range {range_str} overlaps with DHCP pool {pool_start}-{pool_end}"
            ));
        }
    }

    for ip_str in reservation_ips {
        let ip = match parse_ipv4_octets(ip_str) {
            Some(o) => octets_to_u32(o),
            None => {
                conflicts.push(format!("Invalid reservation IP: {ip_str}"));
                continue;
            }
        };

        if ip >= ps && ip <= pe {
            conflicts.push(format!(
                "Reservation {ip_str} falls inside DHCP pool {pool_start}-{pool_end}"
            ));
        }
    }

    conflicts
}

/// A desired DHCP host reservation for reconciliation.
pub struct DhcpHostEntry {
    pub hostname: String,
    pub ip: String,
    pub mac: String,
    /// DNS zone of the organization owning this reservation.
    pub zone: String,
}

// ---------------------------------------------------------------------------
// Generic OPNsense response types
// ---------------------------------------------------------------------------

/// Generic OPNsense mutation response: `{"uuid":"..."}`.
#[derive(Debug, Deserialize)]
struct UuidResponse {
    uuid: Option<String>,
}

/// Response from the firewall `apply` endpoints.
///
/// OPNsense answers `{"status":"OK"}` on success and an empty or error-carrying
/// status when the backend reload fails. `result` is accepted as an alias for
/// the same field.
#[derive(Debug, Deserialize)]
struct ApplyResponse {
    #[serde(default)]
    status: Option<String>,
    #[serde(default)]
    result: Option<String>,
    #[serde(default, rename = "errorMessage")]
    error_message: Option<String>,
}

/// Response from /api/interfaces/overview/interfaces_info.
/// Paginated response with `rows` array.
#[derive(Debug, Deserialize)]
struct InterfacesInfoResponse {
    rows: Vec<InterfaceOverview>,
}

#[derive(Debug, Deserialize)]
struct InterfaceOverview {
    identifier: String,
    #[serde(default)]
    addr4: Option<String>,
}

// ---------------------------------------------------------------------------
// Firewall apply response validation (pure, testable)
// ---------------------------------------------------------------------------

/// Validate the body of a firewall `apply` response.
///
/// OPNsense returns `{"status":"OK"}` when configd reloaded the ruleset. When
/// the backend fails or times out, `Backend::configdRun` returns an empty
/// string, which surfaces as an empty `status`; an upstream error arrives as
/// `errorMessage` or a status mentioning error/failure. Every one of those is
/// a failure — the caller must not treat a reload that did not report success
/// as applied.
fn check_apply_response(context: &str, body: &str) -> Result<(), Error> {
    let parsed: ApplyResponse = serde_json::from_str(body)
        .map_err(|e| Error::OpnSense(format!("{context} returned non-JSON response: {e}")))?;

    if let Some(message) = parsed.error_message.as_deref()
        && !message.trim().is_empty()
    {
        return Err(Error::OpnSense(format!("{context} failed: {message}")));
    }

    let status = parsed
        .status
        .or(parsed.result)
        .unwrap_or_default()
        .trim()
        .to_owned();

    if status.is_empty() {
        return Err(Error::OpnSense(format!(
            "{context} gave no backend status (reload failed or timed out)"
        )));
    }
    let lower = status.to_ascii_lowercase();
    if lower.contains("error") || lower.contains("fail") {
        return Err(Error::OpnSense(format!("{context} failed: {status}")));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Deletion policy
// ---------------------------------------------------------------------------

/// The fleet-dns records the router publishes right now.
///
/// This is the only source of truth for a deletion decision. The in-memory
/// state cache is empty on every process start ([`crate::reconciler`] builds it
/// with `DnsState::new()`), so a diff against the cache cannot see what a cold
/// start would delete — but the router cleanup path can.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PublishedRecords {
    /// Hostnames of live fleet-dns host overrides (A records).
    pub overrides: Vec<String>,
    /// Hostnames of live fleet-dns host aliases.
    pub aliases: Vec<String>,
}

impl PublishedRecords {
    /// Total published records — the denominator of the blast-radius ratio.
    #[must_use]
    pub fn len(&self) -> usize {
        self.overrides.len() + self.aliases.len()
    }

    /// True when fleet-dns publishes nothing at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Every published hostname, overrides first.
    pub fn hostnames(&self) -> impl Iterator<Item = &str> {
        self.overrides
            .iter()
            .chain(self.aliases.iter())
            .map(String::as_str)
    }
}

/// Records the router publishes that this pass no longer desires.
///
/// `accounted` is every managed hostname in the desired state. A hostname in a
/// zone that could not be resolved this pass is not an orphan: it is
/// quarantined (see [`crate::config::UnresolvedZones`]) and its records are
/// never deleted, so it is excluded here too — the guard must not refuse a
/// pass for deletions the pass will not perform.
#[must_use]
pub fn router_orphans(
    published: &PublishedRecords,
    accounted: &HashSet<String>,
    unresolved: &UnresolvedZones,
) -> Vec<String> {
    let mut orphans: Vec<String> = published
        .hostnames()
        .filter(|hostname| !accounted.contains(*hostname))
        .filter(|hostname| !unresolved.contains_hostname(hostname))
        .map(str::to_owned)
        .collect();
    orphans.sort();
    orphans.dedup();
    orphans
}

/// What the Unbound target may delete this pass, decided from the router's live
/// state rather than the (possibly cold) in-memory cache.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnboundDeletions {
    /// `(uuid, hostname)` of orphaned host overrides.
    pub overrides: Vec<(String, String)>,
    /// `(uuid, hostname)` of orphaned host aliases.
    pub aliases: Vec<(String, String)>,
    /// Orphaned hostnames that sit in a zone this pass could not resolve.
    pub held: Vec<String>,
}

/// Plan the Unbound deletions for this pass.
///
/// `accounted_overrides` / `accounted_aliases` are the marker payloads the
/// desired state claims. Everything else carrying a fleet-dns marker is an
/// orphan — computed against `overrides`/`aliases`, i.e. the router, never
/// against the cache.
///
/// **Fails closed:** an orphan whose zone could not be resolved this pass is
/// reported in [`UnboundDeletions::held`] and never deleted. The source of
/// truth is the router (`overrides`/`aliases`), not the state cache — on a cold
/// start the cache holds nothing, so a cache-derived plan deletes the whole
/// unresolved zone (kryptt/fleet-dns#2).
#[must_use]
pub fn plan_unbound_deletions(
    overrides: &[UnboundHostOverride],
    aliases: &[UnboundHostAlias],
    accounted_overrides: &HashSet<String>,
    accounted_aliases: &HashSet<String>,
    unresolved: &UnresolvedZones,
) -> UnboundDeletions {
    let mut plan = UnboundDeletions::default();

    for live in overrides {
        let Some(payload) = extract_marker_payload(&live.description) else {
            continue;
        };
        if accounted_overrides.contains(payload) {
            continue;
        }
        if unresolved.contains_hostname(payload) {
            plan.held.push(payload.to_owned());
            continue;
        }
        plan.overrides.push((live.uuid.clone(), payload.to_owned()));
    }

    for live in aliases {
        let Some(payload) = extract_marker_payload(&live.description) else {
            continue;
        };
        if accounted_aliases.contains(payload) {
            continue;
        }
        if unresolved.contains_hostname(payload) {
            plan.held.push(payload.to_owned());
            continue;
        }
        plan.aliases.push((live.uuid.clone(), payload.to_owned()));
    }

    plan.held.sort();
    plan
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// Async client for the OPNsense API (Unbound + NAT/Firewall).
pub struct OpnSenseClient {
    client: Client,
    base_url: String,
    api_key: String,
    api_secret: String,
}

impl OpnSenseClient {
    /// Create a client with HTTP Basic Auth and TLS verification disabled
    /// (OPNsense typically uses a self-signed certificate).
    pub fn new(base_url: &str, api_key: &str, api_secret: &str) -> Result<Self, Error> {
        // Long, because `reconfigure` answers only after the daemon restarted.
        let client = super::http_client_builder(Duration::from_secs(120))
            .danger_accept_invalid_certs(true)
            .build()
            .map_err(Error::Reqwest)?;

        Ok(Self {
            client,
            base_url: base_url.trim_end_matches('/').to_owned(),
            api_key: api_key.to_owned(),
            api_secret: api_secret.to_owned(),
        })
    }

    // -- Request helpers --

    fn get(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .get(format!("{}{path}", self.base_url))
            .basic_auth(&self.api_key, Some(&self.api_secret))
    }

    fn post(&self, path: &str) -> reqwest::RequestBuilder {
        self.client
            .post(format!("{}{path}", self.base_url))
            .basic_auth(&self.api_key, Some(&self.api_secret))
    }

    /// POST JSON to `path`, check for a success status, and deserialize the response.
    ///
    /// `context` is used in the error message on failure (e.g. `"add_host_override"`).
    async fn post_json<B: Serialize, R: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        body: &B,
        context: &str,
    ) -> Result<R, Error> {
        let resp = self.post(path).json(body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::OpnSense(format!("{context} returned {status}")));
        }
        Ok(resp.json().await?)
    }

    /// POST JSON to `path`, check for a success status, and discard the response body.
    ///
    /// `context` is used in the error message on failure.
    async fn post_json_ok<B: Serialize>(
        &self,
        path: &str,
        body: &B,
        context: &str,
    ) -> Result<(), Error> {
        let resp = self.post(path).json(body).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::OpnSense(format!("{context} returned {status}")));
        }
        Ok(())
    }

    // -----------------------------------------------------------------------
    // Unbound host overrides
    // -----------------------------------------------------------------------

    /// Search all host overrides, filtering by the fleet-dns marker prefix.
    pub async fn search_host_overrides(&self) -> Result<Vec<UnboundHostOverride>, Error> {
        let body = serde_json::json!({"searchPhrase": MARKER_PREFIX});
        let parsed: UnboundSearchResponse = self
            .post_json(
                "/api/unbound/settings/search_host_override",
                &body,
                "search_host_override",
            )
            .await?;
        Ok(parsed.rows)
    }

    /// The fleet-dns records the router publishes right now.
    ///
    /// Read for the deletion decision: what is live in Unbound, not what the
    /// in-memory cache remembers. Both searches filter on the fleet-dns marker,
    /// so unrelated overrides an operator added by hand are never returned.
    pub async fn published_records(&self) -> Result<PublishedRecords, Error> {
        let overrides = self.search_host_overrides().await?;
        let aliases = self.search_host_aliases().await?;

        Ok(PublishedRecords {
            overrides: overrides
                .iter()
                .filter_map(|o| extract_marker_payload(&o.description).map(str::to_owned))
                .collect(),
            aliases: aliases
                .iter()
                .filter_map(|a| extract_marker_payload(&a.description).map(str::to_owned))
                .collect(),
        })
    }

    /// The IPs the router currently serves for the fleet-dns host overrides,
    /// as `(fqdn, ip)`.
    ///
    /// [`crate::state::DirectGrace`] needs this, not the in-memory cache: the
    /// cache is empty on every pod start, so a cache-only view of the published
    /// records deletes a sleeping workload's `-direct` name on the first pass
    /// after a deploy (the deletion itself runs against the router).
    pub async fn published_override_ips(&self) -> Result<Vec<(String, IpAddr)>, Error> {
        let rows = self.search_host_overrides().await?;
        Ok(rows
            .iter()
            .filter_map(|row| {
                let ip: IpAddr = row.server.trim().parse().ok()?;
                let fqdn = if row.domain.is_empty() || row.domain == "null" {
                    row.hostname.clone()
                } else {
                    format!("{}.{}", row.hostname, row.domain)
                };
                (!fqdn.is_empty()).then_some((fqdn, ip))
            })
            .collect())
    }

    /// Create a new host override.
    pub async fn add_host_override(
        &self,
        hostname: &str,
        domain: &str,
        ip: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = UnboundHostPayload {
            host: UnboundHostData {
                enabled: "1".to_owned(),
                hostname: hostname.to_owned(),
                domain: domain.to_owned(),
                rr: "A".to_owned(),
                server: ip.to_owned(),
                description: description.to_owned(),
            },
        };
        self.post_json_ok(
            "/api/unbound/settings/add_host_override",
            &body,
            "add_host_override",
        )
        .await
    }

    /// Update an existing host override by UUID.
    pub async fn set_host_override(
        &self,
        uuid: &str,
        hostname: &str,
        domain: &str,
        ip: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = UnboundHostPayload {
            host: UnboundHostData {
                enabled: "1".to_owned(),
                hostname: hostname.to_owned(),
                domain: domain.to_owned(),
                rr: "A".to_owned(),
                server: ip.to_owned(),
                description: description.to_owned(),
            },
        };
        self.post_json_ok(
            &format!("/api/unbound/settings/set_host_override/{uuid}"),
            &body,
            &format!("set_host_override({uuid})"),
        )
        .await
    }

    /// Delete a host override by UUID.
    pub async fn del_host_override(&self, uuid: &str) -> Result<(), Error> {
        self.post_json_ok(
            &format!("/api/unbound/settings/del_host_override/{uuid}"),
            &serde_json::json!({}),
            &format!("del_host_override({uuid})"),
        )
        .await
    }

    /// Apply pending Unbound configuration changes.
    pub async fn unbound_reconfigure(&self) -> Result<(), Error> {
        self.post_json_ok(
            "/api/unbound/service/reconfigure",
            &serde_json::json!({}),
            "unbound reconfigure",
        )
        .await
    }

    // -----------------------------------------------------------------------
    // Unbound host aliases
    // -----------------------------------------------------------------------

    /// Search all host aliases, filtering by the fleet-dns marker prefix.
    pub async fn search_host_aliases(&self) -> Result<Vec<UnboundHostAlias>, Error> {
        let body = serde_json::json!({"searchPhrase": MARKER_PREFIX});
        let parsed: UnboundAliasSearchResponse = self
            .post_json(
                "/api/unbound/settings/searchHostAlias",
                &body,
                "searchHostAlias",
            )
            .await?;
        Ok(parsed.rows)
    }

    /// Create a new host alias attached to a parent host override.
    pub async fn add_host_alias(
        &self,
        parent_uuid: &str,
        hostname: &str,
        domain: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = UnboundAliasPayload {
            alias: UnboundAliasData {
                enabled: "1".to_owned(),
                host: parent_uuid.to_owned(),
                hostname: hostname.to_owned(),
                domain: domain.to_owned(),
                description: description.to_owned(),
            },
        };
        self.post_json_ok("/api/unbound/settings/addHostAlias", &body, "addHostAlias")
            .await
    }

    /// Update an existing host alias by UUID.
    pub async fn set_host_alias(
        &self,
        uuid: &str,
        parent_uuid: &str,
        hostname: &str,
        domain: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = UnboundAliasPayload {
            alias: UnboundAliasData {
                enabled: "1".to_owned(),
                host: parent_uuid.to_owned(),
                hostname: hostname.to_owned(),
                domain: domain.to_owned(),
                description: description.to_owned(),
            },
        };
        self.post_json_ok(
            &format!("/api/unbound/settings/setHostAlias/{uuid}"),
            &body,
            &format!("setHostAlias({uuid})"),
        )
        .await
    }

    /// Delete a host alias by UUID.
    pub async fn del_host_alias(&self, uuid: &str) -> Result<(), Error> {
        self.post_json_ok(
            &format!("/api/unbound/settings/delHostAlias/{uuid}"),
            &serde_json::json!({}),
            &format!("delHostAlias({uuid})"),
        )
        .await
    }

    /// Reconcile Unbound host overrides and host aliases to match desired DNS
    /// entries.
    ///
    /// Two-phase approach:
    /// - **Phase 1 (A records):** entries where `unbound_alias_target` is `None`
    ///   become direct host overrides. This includes the anchor
    ///   (`ha.hr-home.xyz`), DHCP entries, and `-direct` macvlan entries.
    /// - **Phase 2 (aliases):** entries where `unbound_alias_target` is `Some`
    ///   become host aliases linked to the anchor override from Phase 1.
    ///
    /// Orphaned overrides and aliases managed by fleet-dns are deleted, except
    /// those in a zone this pass could not resolve (`unresolved`): a zone whose
    /// organization is missing from the registry keeps every record it has,
    /// whatever the (possibly cold) state cache says.
    pub async fn reconcile_unbound(
        &self,
        entries: &[DnsEntry],
        unresolved: &UnresolvedZones,
        dry_run: bool,
    ) -> Result<ReconcileStats, Error> {
        let existing_overrides = self.search_host_overrides().await?;
        let existing_aliases = self.search_host_aliases().await?;
        let mut stats = ReconcileStats::default();

        // Index existing fleet-dns overrides by their marker payload (the FQDN).
        let existing_by_marker: HashMap<&str, &UnboundHostOverride> = existing_overrides
            .iter()
            .filter_map(|o| extract_marker_payload(&o.description).map(|payload| (payload, o)))
            .collect();

        // Index existing fleet-dns aliases by their marker payload.
        let aliases_by_marker: HashMap<&str, &UnboundHostAlias> = existing_aliases
            .iter()
            .filter_map(|a| extract_marker_payload(&a.description).map(|payload| (payload, a)))
            .collect();

        // Partition entries into A-record and alias groups.
        let (a_record_entries, alias_entries): (Vec<&DnsEntry>, Vec<&DnsEntry>) = entries
            .iter()
            .filter(|e| e.managed)
            .partition(|e| e.unbound_alias_target.is_none());

        let skipped = entries.iter().filter(|e| !e.managed).count() as u32;
        stats.skipped += skipped;

        // Track which markers are desired (for orphan cleanup).
        let mut accounted_overrides: HashSet<String> =
            HashSet::with_capacity(a_record_entries.len());
        let mut accounted_aliases: HashSet<String> = HashSet::with_capacity(alias_entries.len());

        // -- Phase 1: A records --
        for entry in &a_record_entries {
            let ip = entry.lan_ip;
            let (host, domain) = split_hostname(&entry.hostname);
            let marker = unbound_marker(&entry.hostname);

            accounted_overrides.insert(entry.hostname.clone());

            match existing_by_marker.get(entry.hostname.as_str()) {
                Some(override_entry) => {
                    if override_entry.server != ip.to_string() {
                        if dry_run {
                            info!(
                                hostname = %entry.hostname,
                                old_ip = %override_entry.server,
                                new_ip = %ip,
                                "[dry-run] would update Unbound host override"
                            );
                        } else {
                            self.set_host_override(
                                &override_entry.uuid,
                                host,
                                domain,
                                &ip.to_string(),
                                &marker,
                            )
                            .await?;
                            info!(
                                hostname = %entry.hostname,
                                ip = %ip,
                                uuid = %override_entry.uuid,
                                "updated Unbound host override"
                            );
                        }
                        stats.updated += 1;
                    } else {
                        debug!(hostname = %entry.hostname, "Unbound override unchanged");
                    }
                }
                None => {
                    if dry_run {
                        info!(
                            hostname = %entry.hostname,
                            ip = %ip,
                            "[dry-run] would create Unbound host override"
                        );
                    } else {
                        self.add_host_override(host, domain, &ip.to_string(), &marker)
                            .await?;
                        info!(
                            hostname = %entry.hostname,
                            ip = %ip,
                            "created Unbound host override"
                        );
                    }
                    stats.created += 1;
                }
            }
        }

        // -- Phase 2: host aliases --
        // Each alias parents on the anchor named by its own entry, so entries
        // belonging to different organizations attach to different anchors.
        // Re-fetch overrides once if any wanted anchor was created in Phase 1.
        let wanted_anchors: BTreeSet<&str> = alias_entries
            .iter()
            .filter_map(|e| e.unbound_alias_target.as_deref())
            .collect();

        let refreshed = if !dry_run
            && wanted_anchors
                .iter()
                .any(|a| !existing_by_marker.contains_key(*a))
        {
            self.search_host_overrides().await?
        } else {
            Vec::new()
        };

        // anchor hostname -> override UUID the aliases parent on.
        let anchor_uuids: HashMap<&str, String> = wanted_anchors
            .iter()
            .filter_map(|anchor| {
                existing_by_marker
                    .get(*anchor)
                    .map(|o| o.uuid.clone())
                    .or_else(|| {
                        refreshed
                            .iter()
                            .find(|o| extract_marker_payload(&o.description) == Some(*anchor))
                            .map(|o| o.uuid.clone())
                    })
                    .map(|uuid| (*anchor, uuid))
            })
            .collect();

        for entry in &alias_entries {
            let Some(anchor) = entry.unbound_alias_target.as_deref() else {
                continue;
            };
            let Some(parent_uuid) = anchor_uuids.get(anchor) else {
                warn!(
                    hostname = %entry.hostname,
                    anchor,
                    "anchor override not found; skipping alias entry"
                );
                stats.skipped += 1;
                continue;
            };

            let (host, domain) = split_hostname(&entry.hostname);
            let marker = unbound_marker(&entry.hostname);

            accounted_aliases.insert(entry.hostname.clone());

            match aliases_by_marker.get(entry.hostname.as_str()) {
                Some(_existing_alias) => {
                    // Alias exists — host aliases don't have an IP to
                    // compare, so as long as it exists we're good.
                    debug!(hostname = %entry.hostname, "Unbound host alias unchanged");
                }
                None => {
                    if dry_run {
                        info!(
                            hostname = %entry.hostname,
                            anchor,
                            "[dry-run] would create Unbound host alias"
                        );
                    } else {
                        self.add_host_alias(parent_uuid, host, domain, &marker)
                            .await?;
                        info!(
                            hostname = %entry.hostname,
                            anchor,
                            "created Unbound host alias"
                        );
                    }
                    stats.created += 1;
                }
            }
        }

        // -- Cleanup: delete orphaned overrides and aliases --
        // Computed against the router's live state (the searches above), not
        // against the reconciler's cache: on a cold start the cache is empty
        // and would report no deletions at all.
        let deletions = plan_unbound_deletions(
            &existing_overrides,
            &existing_aliases,
            &accounted_overrides,
            &accounted_aliases,
            unresolved,
        );

        if !deletions.held.is_empty() {
            warn!(
                held = ?deletions.held,
                zones = ?unresolved.iter().collect::<Vec<_>>(),
                "keeping overrides of a zone that could not be resolved; nothing in it is deleted"
            );
            stats.held = deletions.held.len() as u32;
        }

        for (uuid, hostname) in &deletions.overrides {
            if dry_run {
                info!(
                    hostname,
                    uuid, "[dry-run] would delete orphaned Unbound host override"
                );
            } else {
                self.del_host_override(uuid).await?;
                info!(hostname, uuid, "deleted orphaned Unbound host override");
            }
            stats.deleted += 1;
        }

        for (uuid, hostname) in &deletions.aliases {
            if dry_run {
                info!(
                    hostname,
                    uuid, "[dry-run] would delete orphaned Unbound host alias"
                );
            } else {
                self.del_host_alias(uuid).await?;
                info!(hostname, uuid, "deleted orphaned Unbound host alias");
            }
            stats.deleted += 1;
        }

        // Activation is the caller's job: `reconfigure` restarts the resolver
        // daemon, so the reconciler coalesces it (see
        // `Reconciler::run_unbound_apply_loop`) instead of paying one restart
        // per changed record.
        let mutated = stats.created > 0 || stats.updated > 0 || stats.deleted > 0;

        if mutated {
            info!(
                created = stats.created,
                updated = stats.updated,
                deleted = stats.deleted,
                skipped = stats.skipped,
                dry_run,
                "Unbound reconciliation complete"
            );
        }

        Ok(stats)
    }

    // -----------------------------------------------------------------------
    // Dnsmasq DHCP host reservations
    // -----------------------------------------------------------------------

    /// Search all Dnsmasq hosts managed by fleet-dns.
    pub async fn search_dnsmasq_hosts(&self) -> Result<Vec<DnsmasqHost>, Error> {
        let body = serde_json::json!({"searchPhrase": "[fleet-dns:dhcp:"});
        let parsed: DnsmasqHostSearchResponse = self
            .post_json("/api/dnsmasq/settings/searchHost", &body, "searchHost")
            .await?;
        Ok(parsed.rows)
    }

    /// Create a new Dnsmasq DHCP host reservation.
    pub async fn add_dnsmasq_host(
        &self,
        hostname: &str,
        domain: &str,
        ip: &str,
        mac: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = DnsmasqHostPayload {
            host: DnsmasqHostData {
                host: hostname.to_owned(),
                domain: domain.to_owned(),
                ip: ip.to_owned(),
                hwaddr: mac.to_owned(),
                descr: description.to_owned(),
            },
        };
        self.post_json_ok("/api/dnsmasq/settings/addHost", &body, "addHost")
            .await
    }

    /// Update an existing Dnsmasq DHCP host reservation by UUID.
    pub async fn set_dnsmasq_host(
        &self,
        uuid: &str,
        hostname: &str,
        domain: &str,
        ip: &str,
        mac: &str,
        description: &str,
    ) -> Result<(), Error> {
        let body = DnsmasqHostPayload {
            host: DnsmasqHostData {
                host: hostname.to_owned(),
                domain: domain.to_owned(),
                ip: ip.to_owned(),
                hwaddr: mac.to_owned(),
                descr: description.to_owned(),
            },
        };
        self.post_json_ok(
            &format!("/api/dnsmasq/settings/setHost/{uuid}"),
            &body,
            &format!("setHost({uuid})"),
        )
        .await
    }

    /// Delete a Dnsmasq DHCP host reservation by UUID.
    pub async fn del_dnsmasq_host(&self, uuid: &str) -> Result<(), Error> {
        self.post_json_ok(
            &format!("/api/dnsmasq/settings/delHost/{uuid}"),
            &serde_json::json!({}),
            &format!("delHost({uuid})"),
        )
        .await
    }

    /// Apply pending Dnsmasq configuration changes.
    pub async fn dnsmasq_reconfigure(&self) -> Result<(), Error> {
        self.post_json_ok(
            "/api/dnsmasq/service/reconfigure",
            &serde_json::json!({}),
            "dnsmasq reconfigure",
        )
        .await
    }

    /// Reconcile Dnsmasq DHCP host reservations to match desired entries.
    ///
    /// Each entry produces a reservation with marker `[fleet-dns:dhcp:{hostname}]`.
    /// A bare hostname is qualified into the zone carried on the entry, which
    /// comes from the reservation's organization.
    ///
    /// A lease is an orphan only when no DhcpReservation declares its hostname:
    /// `declared` also names the ones left out of `reservations` this pass
    /// (organization not resolved, unparseable IP). When `guard` refuses the
    /// number of orphans, nothing is written.
    pub async fn reconcile_dnsmasq_hosts(
        &self,
        reservations: &[DhcpHostEntry],
        declared: &HashSet<&str>,
        guard: &DeleteGuard,
        dry_run: bool,
    ) -> Result<ReconcileStats, Error> {
        let existing = self.search_dnsmasq_hosts().await?;
        let mut stats = ReconcileStats::default();

        // Index existing fleet-dns DHCP hosts by their marker hostname.
        let existing_by_hostname: HashMap<&str, &DnsmasqHost> = existing
            .iter()
            .filter_map(|h| extract_dhcp_hostname(&h.descr).map(|name| (name, h)))
            .collect();

        let orphans: Vec<(&str, &DnsmasqHost)> = existing
            .iter()
            .filter_map(|h| extract_dhcp_hostname(&h.descr).map(|name| (name, h)))
            .filter(|(name, _)| !declared.contains(name))
            .collect();
        guard
            .check(orphans.len(), existing_by_hostname.len())
            .map_err(|refused| {
                Error::Policy(format!(
                    "DHCP leases: {refused}; set ALLOW_MASS_DELETE=true to override"
                ))
            })?;

        for entry in reservations {
            let marker = dnsmasq_host_marker(&entry.hostname);
            let (host, domain) = dhcp_host_domain(&entry.hostname, &entry.zone);

            match existing_by_hostname.get(entry.hostname.as_str()) {
                Some(existing_host) => {
                    let ip_changed = existing_host.ip != entry.ip;
                    let mac_changed = existing_host.hwaddr != entry.mac;
                    let host_changed = existing_host.host != host;
                    let domain_changed = existing_host.domain != domain;

                    if ip_changed || mac_changed || host_changed || domain_changed {
                        if dry_run {
                            info!(
                                hostname = %entry.hostname,
                                old_ip = %existing_host.ip,
                                new_ip = %entry.ip,
                                old_mac = %existing_host.hwaddr,
                                new_mac = %entry.mac,
                                "[dry-run] would update Dnsmasq DHCP host"
                            );
                        } else {
                            self.set_dnsmasq_host(
                                &existing_host.uuid,
                                host,
                                domain,
                                &entry.ip,
                                &entry.mac,
                                &marker,
                            )
                            .await?;
                            info!(
                                hostname = %entry.hostname,
                                ip = %entry.ip,
                                mac = %entry.mac,
                                uuid = %existing_host.uuid,
                                "updated Dnsmasq DHCP host"
                            );
                        }
                        stats.updated += 1;
                    } else {
                        debug!(hostname = %entry.hostname, "Dnsmasq DHCP host unchanged");
                    }
                }
                None => {
                    if dry_run {
                        info!(
                            hostname = %entry.hostname,
                            ip = %entry.ip,
                            mac = %entry.mac,
                            "[dry-run] would create Dnsmasq DHCP host"
                        );
                    } else {
                        self.add_dnsmasq_host(host, domain, &entry.ip, &entry.mac, &marker)
                            .await?;
                        info!(
                            hostname = %entry.hostname,
                            ip = %entry.ip,
                            mac = %entry.mac,
                            "created Dnsmasq DHCP host"
                        );
                    }
                    stats.created += 1;
                }
            }
        }

        // Delete orphaned DHCP hosts that fleet-dns manages but no longer desires.
        for (hostname, host) in orphans {
            if dry_run {
                info!(
                    hostname = hostname,
                    uuid = %host.uuid,
                    "[dry-run] would delete orphaned Dnsmasq DHCP host"
                );
            } else {
                self.del_dnsmasq_host(&host.uuid).await?;
                info!(
                    hostname = hostname,
                    uuid = %host.uuid,
                    "deleted orphaned Dnsmasq DHCP host"
                );
            }
            stats.deleted += 1;
        }

        let mutated = stats.created > 0 || stats.updated > 0 || stats.deleted > 0;

        if mutated && !dry_run {
            self.dnsmasq_reconfigure().await?;
            info!("Dnsmasq reconfigured");
        }

        if mutated {
            info!(
                created = stats.created,
                updated = stats.updated,
                deleted = stats.deleted,
                dry_run,
                "Dnsmasq DHCP reconciliation complete"
            );
        }

        Ok(stats)
    }

    // -----------------------------------------------------------------------
    // Dnsmasq DHCP ranges
    // -----------------------------------------------------------------------

    /// Search all Dnsmasq DHCP ranges.
    pub async fn search_dnsmasq_ranges(&self) -> Result<Vec<DnsmasqRange>, Error> {
        let body = serde_json::json!({"searchPhrase": MARKER_PREFIX});
        let parsed: DnsmasqRangeSearchResponse = self
            .post_json("/api/dnsmasq/settings/searchRange", &body, "searchRange")
            .await?;
        Ok(parsed.rows)
    }

    /// Create a new Dnsmasq DHCP range.
    pub async fn add_dnsmasq_range(&self, range: &DnsmasqRangeSpec<'_>) -> Result<(), Error> {
        self.save_dnsmasq_range("/api/dnsmasq/settings/addRange", range)
            .await
    }

    /// Update an existing Dnsmasq DHCP range by UUID.
    pub async fn set_dnsmasq_range(
        &self,
        uuid: &str,
        range: &DnsmasqRangeSpec<'_>,
    ) -> Result<(), Error> {
        self.save_dnsmasq_range(&format!("/api/dnsmasq/settings/setRange/{uuid}"), range)
            .await
    }

    /// OPNsense reports a rejected value as HTTP 200 with `"result":"failed"`.
    async fn save_dnsmasq_range(
        &self,
        path: &str,
        range: &DnsmasqRangeSpec<'_>,
    ) -> Result<(), Error> {
        let reply: serde_json::Value = self.post_json(path, &range.payload(), path).await?;
        if reply["result"] == "saved" {
            Ok(())
        } else {
            Err(Error::OpnSense(format!("{path} not saved: {reply}")))
        }
    }

    /// Reconcile the Dnsmasq DHCP range to match the desired config.
    ///
    /// Uses marker `[fleet-dns:dhcp-range]` to identify the managed range.
    /// Creates or updates the range from `config` and `zone`.
    /// Calls `dnsmasq_reconfigure()` after any mutation.
    pub async fn reconcile_dnsmasq_range(
        &self,
        config: &DhcpConfigSpec,
        zone: &str,
        dry_run: bool,
    ) -> Result<ReconcileStats, Error> {
        let existing = self.search_dnsmasq_ranges().await?;
        let mut stats = ReconcileStats::default();
        let marker = dnsmasq_range_marker();

        let lease_time = config
            .lease_time
            .map_or_else(|| "3600".to_owned(), |s| s.to_string());

        // Find the existing fleet-dns-managed range, if any.
        let managed = existing.iter().find(|r| r.description == marker);

        // Default interface for the LAN DHCP scope.
        let interface = "lan";

        let range_spec = DnsmasqRangeSpec {
            start: &config.range_start,
            end: &config.range_end,
            interface,
            lease_time: &lease_time,
            description: &marker,
            zone,
        };

        match managed {
            Some(range) => {
                if range_spec.matches(range) {
                    debug!("Dnsmasq DHCP range unchanged");
                } else {
                    if dry_run {
                        info!(old = ?range, new = ?range_spec, "[dry-run] would update Dnsmasq DHCP range");
                    } else {
                        self.set_dnsmasq_range(&range.uuid, &range_spec).await?;
                        info!(old = ?range, new = ?range_spec, "updated Dnsmasq DHCP range");
                    }
                    stats.updated += 1;
                }
            }
            None => {
                if dry_run {
                    info!(
                        start = %config.range_start,
                        end = %config.range_end,
                        "[dry-run] would create Dnsmasq DHCP range"
                    );
                } else {
                    self.add_dnsmasq_range(&range_spec).await?;
                    info!(
                        start = %config.range_start,
                        end = %config.range_end,
                        "created Dnsmasq DHCP range"
                    );
                }
                stats.created += 1;
            }
        }

        let mutated = stats.created > 0 || stats.updated > 0;

        if mutated && !dry_run {
            self.dnsmasq_reconfigure().await?;
            info!("Dnsmasq reconfigured after range update");
        }

        if mutated {
            info!(
                created = stats.created,
                updated = stats.updated,
                dry_run,
                "Dnsmasq DHCP range reconciliation complete"
            );
        }

        Ok(stats)
    }

    // -----------------------------------------------------------------------
    // NAT / Firewall
    // -----------------------------------------------------------------------

    /// Search all DNAT rules.
    pub async fn search_dnat_rules(&self) -> Result<Vec<DnatRule>, Error> {
        let body = serde_json::json!({"searchPhrase": MARKER_PREFIX});
        let parsed: DnatSearchResponse = self
            .post_json("/api/firewall/d_nat/search_rule", &body, "search_dnat_rule")
            .await?;
        Ok(parsed.rows)
    }

    /// Create a DNAT (port forward) rule. Returns the new rule's UUID.
    pub async fn add_dnat_rule(
        &self,
        target_ip: &str,
        port: u16,
        protocol: &str,
        description: &str,
    ) -> Result<String, Error> {
        let body = DnatRulePayload {
            rule: DnatRuleData {
                enabled: "1".to_owned(),
                interface: "wan".to_owned(),
                protocol: protocol.to_owned(),
                source: DnatEndpoint {
                    network: "any".to_owned(),
                    port: "any".to_owned(),
                    not: "0".to_owned(),
                },
                destination: DnatEndpoint {
                    network: "wanip".to_owned(),
                    port: port.to_string(),
                    not: "0".to_owned(),
                },
                target: target_ip.to_owned(),
                local_port: port.to_string(),
                descr: description.to_owned(),
            },
        };
        let parsed: UuidResponse = self
            .post_json("/api/firewall/d_nat/add_rule", &body, "add_dnat_rule")
            .await?;
        parsed
            .uuid
            .ok_or_else(|| Error::OpnSense("add_dnat_rule response missing uuid".to_owned()))
    }

    /// Delete a DNAT rule by UUID.
    pub async fn del_dnat_rule(&self, uuid: &str) -> Result<(), Error> {
        self.post_json_ok(
            &format!("/api/firewall/d_nat/del_rule/{uuid}"),
            &serde_json::json!({}),
            &format!("del_dnat_rule({uuid})"),
        )
        .await
    }

    /// Search all firewall filter rules.
    pub async fn search_filter_rules(&self) -> Result<Vec<FirewallRule>, Error> {
        let body = serde_json::json!({"searchPhrase": MARKER_PREFIX});
        let parsed: FirewallSearchResponse = self
            .post_json(
                "/api/firewall/filter/search_rule",
                &body,
                "search_filter_rule",
            )
            .await?;
        Ok(parsed.rows)
    }

    /// Create a firewall filter (allow) rule. Returns the new rule's UUID.
    pub async fn add_filter_rule(
        &self,
        target_ip: &str,
        port: u16,
        protocol: &str,
        description: &str,
    ) -> Result<String, Error> {
        let body = FilterRulePayload {
            rule: FilterRuleData {
                enabled: "1".to_owned(),
                action: "pass".to_owned(),
                interface: "wan".to_owned(),
                direction: "in".to_owned(),
                protocol: protocol.to_owned(),
                src_net: "any".to_owned(),
                dst_net: target_ip.to_owned(),
                dst_port: port.to_string(),
                description: description.to_owned(),
            },
        };
        let parsed: UuidResponse = self
            .post_json("/api/firewall/filter/add_rule", &body, "add_filter_rule")
            .await?;
        parsed
            .uuid
            .ok_or_else(|| Error::OpnSense("add_filter_rule response missing uuid".to_owned()))
    }

    /// Delete a firewall filter rule by UUID.
    pub async fn del_filter_rule(&self, uuid: &str) -> Result<(), Error> {
        self.post_json_ok(
            &format!("/api/firewall/filter/del_rule/{uuid}"),
            &serde_json::json!({}),
            &format!("del_filter_rule({uuid})"),
        )
        .await
    }

    /// POST an empty JSON body to a firewall `apply` endpoint and require the
    /// router to confirm the reload.
    ///
    /// OPNsense 26.7 removed the firewall savepoint API
    /// (`savepoint`/`revert`/`cancelRollback` and the `apply` rollback revision
    /// — opnsense/core#10235, #10411). A plain `apply` is the only supported
    /// path and works on both pre- and post-26.7 routers: the inherited
    /// `FilterBaseController::applyAction` has always accepted an empty body.
    ///
    /// The reload is fail-closed: a non-2xx status, an explicit `errorMessage`,
    /// an empty backend status, or a status mentioning error/failure is an
    /// error. `configdRun` answers an empty string when the backend fails or
    /// times out, so the body — not just the HTTP status — decides.
    async fn apply_endpoint(&self, path: &str, context: &str) -> Result<(), Error> {
        let resp = self.post(path).json(&serde_json::json!({})).send().await?;
        let status = resp.status();
        if !status.is_success() {
            return Err(Error::OpnSense(format!("{context} returned {status}")));
        }
        let body = resp.text().await?;
        check_apply_response(context, &body)
    }

    /// Apply pending firewall and NAT changes.
    ///
    /// Both controllers are applied: DNAT and filter rules are staged in the
    /// same pass, and each controller's `apply` reloads the ruleset from the
    /// staged configuration.
    pub async fn firewall_apply(&self) -> Result<(), Error> {
        self.apply_endpoint("/api/firewall/filter/apply", "firewall filter apply")
            .await?;
        self.apply_endpoint("/api/firewall/d_nat/apply", "firewall d_nat apply")
            .await
    }

    /// Retrieve the WAN IP address from OPNsense interfaces overview.
    pub async fn get_wan_ip(&self, interface: &str) -> Result<IpAddr, Error> {
        let resp = self
            .get("/api/interfaces/overview/interfaces_info")
            .send()
            .await?;

        let status = resp.status();
        if !status.is_success() {
            return Err(Error::OpnSense(format!(
                "interfaces_info returned {status}"
            )));
        }

        let parsed: InterfacesInfoResponse = resp.json().await?;
        let iface = parsed
            .rows
            .iter()
            .find(|r| r.identifier == interface)
            .ok_or_else(|| {
                Error::OpnSense(format!("interface {interface} not found in overview"))
            })?;

        let addr_str = iface
            .addr4
            .as_deref()
            .ok_or_else(|| Error::OpnSense(format!("interface {interface} has no IPv4 address")))?;

        // Strip CIDR prefix if present (e.g., "188.142.71.248/32" -> "188.142.71.248")
        let bare = addr_str.split('/').next().unwrap_or(addr_str);

        bare.parse()
            .map_err(|e| Error::OpnSense(format!("failed to parse WAN IP '{addr_str}': {e}")))
    }

    /// Reconcile NAT (DNAT + filter) rules for entries with WAN-exposed ports.
    ///
    /// Creates paired DNAT and filter rules for each desired port forward,
    /// applies them with a plain reload, and verifies they exist afterwards.
    /// Fails closed on any apply or verification error.
    pub async fn reconcile_nat(
        &self,
        entries: &[DnsEntry],
        unresolved: &UnresolvedZones,
        dry_run: bool,
    ) -> Result<ReconcileStats, Error> {
        let existing_dnat = self.search_dnat_rules().await?;
        let existing_filter = self.search_filter_rules().await?;
        let mut stats = ReconcileStats::default();

        // Index existing DNAT rules by description, keeping target+port for comparison.
        let dnat_by_desc: HashMap<&str, &DnatRule> = existing_dnat
            .iter()
            .filter(|r| is_fleet_dns_managed(&r.descr))
            .map(|r| (r.descr.as_str(), r))
            .collect();

        let filter_by_desc: HashSet<&str> = existing_filter
            .iter()
            .filter(|r| is_fleet_dns_managed(&r.description))
            .map(|r| r.description.as_str())
            .collect();

        // Collect desired markers.
        let mut desired_markers: HashSet<String> = HashSet::new();

        for entry in entries {
            if !entry.managed {
                stats.skipped += 1;
                continue;
            }

            let ports = match &entry.wan_expose {
                WanExpose::Expose { ports } => ports,
                WanExpose::Skip => {
                    stats.skipped += 1;
                    continue;
                }
            };

            let target_ip = match entry.macvlan_ip {
                Some(ip) => ip,
                None => {
                    warn!(
                        hostname = %entry.hostname,
                        "WAN expose requested but no macvlan IP; skipping NAT rules"
                    );
                    stats.skipped += 1;
                    continue;
                }
            };

            for pf in ports {
                let marker = nat_marker(&entry.hostname, pf.port, &pf.protocol);
                desired_markers.insert(marker.clone());

                let proto_str = match pf.protocol {
                    Protocol::Tcp => "TCP",
                    Protocol::Udp => "UDP",
                };

                let mut dnat_exists = false;
                if let Some(existing) = dnat_by_desc.get(marker.as_str()) {
                    let target_str = target_ip.to_string();
                    let port_str = pf.port.to_string();
                    if existing.target == target_str && existing.local_port == port_str {
                        dnat_exists = true;
                    } else {
                        // Target or port changed — delete stale rule so it gets recreated.
                        warn!(
                            hostname = %entry.hostname,
                            port = pf.port,
                            old_target = %existing.target,
                            new_target = %target_str,
                            "DNAT rule has stale target; replacing"
                        );
                        if !dry_run {
                            self.del_dnat_rule(&existing.uuid).await?;
                        }
                    }
                }
                let filter_exists = filter_by_desc.contains(marker.as_str());

                if dnat_exists && filter_exists {
                    debug!(
                        hostname = %entry.hostname,
                        port = pf.port,
                        protocol = proto_str,
                        "NAT rule pair already exists"
                    );
                    continue;
                }

                if dry_run {
                    info!(
                        hostname = %entry.hostname,
                        port = pf.port,
                        protocol = proto_str,
                        "[dry-run] would create NAT rule pair"
                    );
                } else {
                    if !dnat_exists {
                        let uuid = self
                            .add_dnat_rule(&target_ip.to_string(), pf.port, proto_str, &marker)
                            .await?;
                        info!(
                            hostname = %entry.hostname,
                            port = pf.port,
                            protocol = proto_str,
                            uuid = %uuid,
                            "created DNAT rule"
                        );
                    }

                    if !filter_exists {
                        let uuid = self
                            .add_filter_rule(&target_ip.to_string(), pf.port, proto_str, &marker)
                            .await?;
                        info!(
                            hostname = %entry.hostname,
                            port = pf.port,
                            protocol = proto_str,
                            uuid = %uuid,
                            "created filter rule"
                        );
                    }
                }
                stats.created += 1;
            }
        }

        // Delete orphaned DNAT rules.
        for rule in &existing_dnat {
            if is_fleet_dns_managed(&rule.descr) && !desired_markers.contains(&rule.descr) {
                if let Some(payload) = extract_marker_payload(&rule.descr)
                    && unresolved.contains_hostname(nat_marker_hostname(payload))
                {
                    warn!(
                        description = %rule.descr,
                        "keeping a rule of a zone that could not be resolved; nothing in it is deleted"
                    );
                    stats.held += 1;
                    continue;
                }
                if dry_run {
                    info!(
                        description = %rule.descr,
                        uuid = %rule.uuid,
                        "[dry-run] would delete orphaned DNAT rule"
                    );
                } else {
                    self.del_dnat_rule(&rule.uuid).await?;
                    info!(
                        description = %rule.descr,
                        uuid = %rule.uuid,
                        "deleted orphaned DNAT rule"
                    );
                }
                stats.deleted += 1;
            }
        }

        // Delete orphaned filter rules.
        for rule in &existing_filter {
            if is_fleet_dns_managed(&rule.description)
                && !desired_markers.contains(&rule.description)
            {
                if let Some(payload) = extract_marker_payload(&rule.description)
                    && unresolved.contains_hostname(nat_marker_hostname(payload))
                {
                    warn!(
                        description = %rule.description,
                        "keeping a rule of a zone that could not be resolved; nothing in it is deleted"
                    );
                    stats.held += 1;
                    continue;
                }
                if dry_run {
                    info!(
                        description = %rule.description,
                        uuid = %rule.uuid,
                        "[dry-run] would delete orphaned filter rule"
                    );
                } else {
                    self.del_filter_rule(&rule.uuid).await?;
                    info!(
                        description = %rule.description,
                        uuid = %rule.uuid,
                        "deleted orphaned filter rule"
                    );
                }
                stats.deleted += 1;
            }
        }

        // Apply firewall changes with a plain reload. OPNsense 26.7 removed
        // savepoint/rollback (opnsense/core#10411), so there is no savepoint
        // to arm or confirm: fail closed if the router does not confirm the
        // reload or the rules are not visible afterwards.
        let mutated = stats.created > 0 || stats.deleted > 0;

        if mutated && !dry_run {
            self.firewall_apply().await?;
            info!("firewall changes applied");

            // Verify rules exist by re-searching.
            let verify_dnat = self.search_dnat_rules().await?;
            let verify_filter = self.search_filter_rules().await?;

            let dnat_ok = desired_markers
                .iter()
                .all(|m| verify_dnat.iter().any(|r| r.descr == *m));
            let filter_ok = desired_markers
                .iter()
                .all(|m| verify_filter.iter().any(|r| r.description == *m));

            if !(dnat_ok && filter_ok) {
                warn!("firewall rule verification failed after apply");
                return Err(Error::OpnSense(
                    "firewall rule verification failed after apply".to_owned(),
                ));
            }
        }

        if mutated {
            info!(
                created = stats.created,
                deleted = stats.deleted,
                skipped = stats.skipped,
                dry_run,
                "NAT reconciliation complete"
            );
        }

        Ok(stats)
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Json;
    use axum::extract::{OriginalUri, State};
    use axum::http::StatusCode;

    #[test]
    fn split_hostname_subdomain() {
        assert_eq!(split_hostname("plex.hr-home.xyz"), ("plex", "hr-home.xyz"));
    }

    #[test]
    fn split_hostname_bare_domain() {
        assert_eq!(split_hostname("hr-home.xyz"), ("hr-home", "xyz"));
    }

    #[test]
    fn split_hostname_deep_subdomain() {
        assert_eq!(
            split_hostname("deep.sub.hr-home.xyz"),
            ("deep", "sub.hr-home.xyz")
        );
    }

    #[test]
    fn split_hostname_no_dot() {
        assert_eq!(split_hostname("localhost"), ("", "localhost"));
    }

    #[test]
    fn is_fleet_dns_managed_positive() {
        assert!(is_fleet_dns_managed("[fleet-dns:plex.hr-home.xyz]"));
    }

    #[test]
    fn is_fleet_dns_managed_negative() {
        assert!(!is_fleet_dns_managed("manual entry"));
    }

    #[test]
    fn is_fleet_dns_managed_empty() {
        assert!(!is_fleet_dns_managed(""));
    }

    #[test]
    fn extract_marker_payload_hostname() {
        assert_eq!(
            extract_marker_payload("[fleet-dns:plex.hr-home.xyz]"),
            Some("plex.hr-home.xyz")
        );
    }

    #[test]
    fn extract_marker_payload_port_forward() {
        assert_eq!(
            extract_marker_payload("[fleet-dns:plex.hr-home.xyz:32400/tcp]"),
            Some("plex.hr-home.xyz:32400/tcp")
        );
    }

    #[test]
    fn extract_marker_payload_not_managed() {
        assert_eq!(extract_marker_payload("manual entry"), None);
    }

    #[test]
    fn extract_marker_payload_empty_payload() {
        assert_eq!(extract_marker_payload("[fleet-dns:]"), None);
    }

    #[test]
    fn extract_marker_payload_no_closing_bracket() {
        assert_eq!(extract_marker_payload("[fleet-dns:plex.hr-home.xyz"), None);
    }

    #[test]
    fn unbound_marker_format() {
        assert_eq!(
            unbound_marker("plex.hr-home.xyz"),
            "[fleet-dns:plex.hr-home.xyz]"
        );
    }

    #[test]
    fn nat_marker_tcp() {
        assert_eq!(
            nat_marker("plex.hr-home.xyz", 32400, &Protocol::Tcp),
            "[fleet-dns:plex.hr-home.xyz:32400/tcp]"
        );
    }

    #[test]
    fn nat_marker_udp() {
        assert_eq!(
            nat_marker("hass.hr-home.xyz", 5353, &Protocol::Udp),
            "[fleet-dns:hass.hr-home.xyz:5353/udp]"
        );
    }

    #[test]
    fn reconcile_stats_default_is_all_zeros() {
        let stats = ReconcileStats::default();
        assert_eq!(stats.created, 0);
        assert_eq!(stats.updated, 0);
        assert_eq!(stats.deleted, 0);
        assert_eq!(stats.skipped, 0);
    }

    #[test]
    fn unbound_host_override_deserializes() {
        let json = r#"{
            "uuid": "abc-123",
            "hostname": "plex",
            "domain": "hr-home.xyz",
            "server": "192.168.2.52",
            "description": "[fleet-dns:plex.hr-home.xyz]",
            "enabled": "1"
        }"#;

        let parsed: UnboundHostOverride = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.uuid, "abc-123");
        assert_eq!(parsed.hostname, "plex");
        assert_eq!(parsed.domain, "hr-home.xyz");
        assert_eq!(parsed.server, "192.168.2.52");
        assert!(is_fleet_dns_managed(&parsed.description));
    }

    #[test]
    fn firewall_rule_deserializes() {
        let json = r#"{
            "uuid": "def-456",
            "description": "[fleet-dns:plex.hr-home.xyz:32400/tcp]"
        }"#;

        let parsed: FirewallRule = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.uuid, "def-456");
        assert!(is_fleet_dns_managed(&parsed.description));
    }

    #[test]
    fn unbound_search_response_deserializes() {
        let json = r#"{
            "rows": [
                {
                    "uuid": "abc-123",
                    "hostname": "plex",
                    "domain": "hr-home.xyz",
                    "server": "192.168.2.52",
                    "description": "[fleet-dns:plex.hr-home.xyz]",
                    "enabled": "1"
                }
            ]
        }"#;

        let parsed: UnboundSearchResponse = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.rows.len(), 1);
    }

    #[test]
    fn firewall_search_response_deserializes() {
        let json = r#"{
            "rows": [
                {
                    "uuid": "def-456",
                    "description": "[fleet-dns:plex.hr-home.xyz:32400/tcp]"
                }
            ]
        }"#;

        let parsed: FirewallSearchResponse =
            serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.rows.len(), 1);
    }

    #[test]
    fn dnsmasq_host_marker_format() {
        assert_eq!(
            dnsmasq_host_marker("plex.hr-home.xyz"),
            "[fleet-dns:dhcp:plex.hr-home.xyz]"
        );
    }

    #[test]
    fn dhcp_host_domain_bare_hostname_uses_zone() {
        let z = crate::Org::test();
        assert_eq!(
            dhcp_host_domain("kitchen-sensor", &z.zone),
            ("kitchen-sensor", z.zone.as_str())
        );
    }

    #[test]
    fn dhcp_host_domain_fqdn_splits() {
        let z = crate::Org::test();
        assert_eq!(
            dhcp_host_domain("plex.hr-home.xyz", &z.zone),
            ("plex", "hr-home.xyz")
        );
    }

    #[test]
    fn dnsmasq_host_deserializes() {
        let json = r#"{
            "uuid": "dhcp-001",
            "host": "plex",
            "domain": "hr-home.xyz",
            "ip": "192.168.2.52",
            "hwaddr": "aa:bb:cc:dd:ee:ff",
            "descr": "[fleet-dns:dhcp:plex.hr-home.xyz]"
        }"#;

        let parsed: DnsmasqHost = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.uuid, "dhcp-001");
        assert_eq!(parsed.host, "plex");
        assert_eq!(parsed.domain, "hr-home.xyz");
        assert_eq!(parsed.ip, "192.168.2.52");
        assert_eq!(parsed.hwaddr, "aa:bb:cc:dd:ee:ff");
        assert!(parsed.descr.starts_with("[fleet-dns:dhcp:"));
    }

    #[test]
    fn dnsmasq_host_search_response_deserializes() {
        let json = r#"{
            "rows": [
                {
                    "uuid": "dhcp-001",
                    "host": "plex",
                    "domain": "hr-home.xyz",
                    "ip": "192.168.2.52",
                    "hwaddr": "aa:bb:cc:dd:ee:ff",
                    "descr": "[fleet-dns:dhcp:plex.hr-home.xyz]"
                }
            ]
        }"#;

        let parsed: DnsmasqHostSearchResponse =
            serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.rows.len(), 1);
    }

    // -- DHCP range tests --

    #[test]
    fn dnsmasq_range_marker_format() {
        assert_eq!(dnsmasq_range_marker(), "[fleet-dns:dhcp-range]");
    }

    #[test]
    fn dnsmasq_range_deserializes() {
        let json = r#"{
            "uuid": "range-001",
            "start_addr": "192.168.2.80",
            "end_addr": "192.168.2.245",
            "description": "[fleet-dns:dhcp-range]"
        }"#;

        let parsed: DnsmasqRange = serde_json::from_str(json).expect("should deserialize");
        assert_eq!(parsed.uuid, "range-001");
        assert_eq!(parsed.start_addr, "192.168.2.80");
        assert_eq!(parsed.end_addr, "192.168.2.245");
        assert_eq!(parsed.description, "[fleet-dns:dhcp-range]");
    }

    // -- IP validation tests --

    #[test]
    fn validate_ip_allocation_no_conflicts() {
        let conflicts = validate_ip_allocation(
            &["192.168.2.1-192.168.2.79".to_owned()],
            &["192.168.2.250".to_owned()],
            "192.168.2.80",
            "192.168.2.245",
        );
        assert!(conflicts.is_empty(), "expected no conflicts: {conflicts:?}");
    }

    #[test]
    fn validate_ip_allocation_reservation_inside_pool() {
        let conflicts = validate_ip_allocation(
            &[],
            &["192.168.2.100".to_owned()],
            "192.168.2.80",
            "192.168.2.245",
        );
        assert_eq!(conflicts.len(), 1);
        assert!(
            conflicts[0].contains("192.168.2.100"),
            "should mention the conflicting IP: {}",
            conflicts[0]
        );
        assert!(
            conflicts[0].contains("falls inside DHCP pool"),
            "should describe the conflict: {}",
            conflicts[0]
        );
    }

    #[test]
    fn validate_ip_allocation_reserved_range_overlaps_pool() {
        let conflicts = validate_ip_allocation(
            &["192.168.2.70-192.168.2.90".to_owned()],
            &[],
            "192.168.2.80",
            "192.168.2.245",
        );
        assert_eq!(conflicts.len(), 1);
        assert!(
            conflicts[0].contains("overlaps"),
            "should describe an overlap: {}",
            conflicts[0]
        );
    }

    #[test]
    fn validate_ip_allocation_reservation_outside_pool() {
        let conflicts = validate_ip_allocation(
            &[],
            &["192.168.2.250".to_owned(), "192.168.2.10".to_owned()],
            "192.168.2.80",
            "192.168.2.245",
        );
        assert!(conflicts.is_empty(), "expected no conflicts: {conflicts:?}");
    }

    #[test]
    fn validate_ip_allocation_empty_inputs() {
        let conflicts = validate_ip_allocation(&[], &[], "192.168.2.80", "192.168.2.245");
        assert!(conflicts.is_empty(), "expected no conflicts: {conflicts:?}");
    }

    // -----------------------------------------------------------------------
    // Deletion policy: the router, not the cache, decides what may be deleted.
    // -----------------------------------------------------------------------

    fn override_row(uuid: &str, hostname: &str) -> UnboundHostOverride {
        UnboundHostOverride {
            uuid: uuid.to_owned(),
            hostname: split_hostname(hostname).0.to_owned(),
            domain: split_hostname(hostname).1.to_owned(),
            server: "10.43.0.100".to_owned(),
            description: unbound_marker(hostname),
            enabled: "1".to_owned(),
        }
    }

    fn alias_row(uuid: &str, hostname: &str) -> UnboundHostAlias {
        UnboundHostAlias {
            uuid: uuid.to_owned(),
            hostname: split_hostname(hostname).0.to_owned(),
            domain: split_hostname(hostname).1.to_owned(),
            description: unbound_marker(hostname),
            enabled: "1".to_owned(),
        }
    }

    /// A cold start (empty state cache) must not delete anything in a zone this
    /// pass could not resolve — kryptt/fleet-dns#2.
    ///
    /// 0.12.0 carried a quarantined zone's records forward *from the in-memory
    /// cache*, which is `DnsState::new()` on every process start. With nothing
    /// to carry, the whole zone left the desired state and the router cleanup
    /// deleted every override in it, while `fleet_dns_mass_delete_refused_total`
    /// stayed 0.
    #[test]
    fn cold_start_deletes_nothing_from_an_unresolved_zone() {
        let mut unresolved = UnresolvedZones::default();
        unresolved.insert("quota.fitness");

        // What the router publishes: four records in the unresolved zone plus
        // one the pass still desires.
        let overrides = vec![
            override_row("u1", "sso.quota.fitness"),
            override_row("u2", "ha.quota.fitness"),
            override_row("u3", "app.quota.fitness"),
            override_row("u4", "ha.hr-home.xyz"),
        ];
        let aliases = vec![alias_row("a1", "agent.quota.fitness")];

        // Cold start: only the resolved zone reached the desired state.
        let accounted = HashSet::from(["ha.hr-home.xyz".to_owned()]);

        let plan = plan_unbound_deletions(
            &overrides,
            &aliases,
            &accounted,
            &HashSet::new(),
            &unresolved,
        );

        assert_eq!(
            plan.held,
            vec![
                "agent.quota.fitness",
                "app.quota.fitness",
                "ha.quota.fitness",
                "sso.quota.fitness",
            ],
            "every orphan in the unresolved zone must be reported as held"
        );
        assert!(
            plan.overrides.is_empty(),
            "a cold start would delete these overrides from an unresolved zone: {:?}",
            plan.overrides
        );
        assert!(
            plan.aliases.is_empty(),
            "a cold start would delete these aliases from an unresolved zone: {:?}",
            plan.aliases
        );
    }

    /// The guard must measure deletions against the router: the cache-derived
    /// diff is empty on a cold start, so it can never refuse a cold-start wipe.
    #[test]
    fn deletions_are_counted_against_the_router_not_the_cache() {
        let guard = crate::config::DeleteGuard::default();

        // Cold start: the pass's diff against an empty cache removes nothing,
        // so the guard's inputs are (0 deletions, 0 published) and it allows
        // the pass — the hole in 0.12.0.
        assert!(
            guard.check(0, 0).is_ok(),
            "the cache-derived guard cannot see a cold-start wipe"
        );

        // The same pass read against the router: 60 published records, 38 of
        // them still desired. 22 deletions is the 09:37Z blast radius.
        let published = PublishedRecords {
            overrides: (0..60).map(|n| format!("host{n}.quota.fitness")).collect(),
            aliases: Vec::new(),
        };
        let accounted: HashSet<String> =
            (0..38).map(|n| format!("host{n}.quota.fitness")).collect();

        let orphans = router_orphans(&published, &accounted, &UnresolvedZones::default());
        assert_eq!(orphans.len(), 22);
        assert!(
            guard.check(orphans.len(), published.len()).is_err(),
            "a 22-of-60 cold-start wipe must be refused"
        );

        // ...unless the zone is the one that could not be resolved, in which
        // case nothing is deleted at all and there is nothing to refuse.
        let mut unresolved = UnresolvedZones::default();
        unresolved.insert("quota.fitness");
        assert!(
            router_orphans(&published, &accounted, &unresolved).is_empty(),
            "a quarantined zone contributes no deletions"
        );
    }

    /// The quarantine is scoped to the unresolved zone: another zone's orphans
    /// are still deleted.
    #[test]
    fn an_orphan_outside_the_unresolved_zone_is_still_deleted() {
        let mut unresolved = UnresolvedZones::default();
        unresolved.insert("quota.fitness");

        let overrides = vec![
            override_row("u1", "app.quota.fitness"),
            override_row("u2", "gone.hr-home.xyz"),
        ];

        let plan = plan_unbound_deletions(
            &overrides,
            &[],
            &HashSet::new(),
            &HashSet::new(),
            &unresolved,
        );

        assert_eq!(
            plan.overrides,
            vec![("u2".to_owned(), "gone.hr-home.xyz".to_owned())]
        );
        assert_eq!(plan.held, vec!["app.quota.fitness"]);
    }

    #[test]
    fn nat_marker_hostname_strips_the_port_and_protocol() {
        assert_eq!(
            nat_marker_hostname("plex.hr-home.xyz:443/tcp"),
            "plex.hr-home.xyz"
        );
        // A payload without a port is returned unchanged rather than truncated.
        assert_eq!(nat_marker_hostname("plex.hr-home.xyz"), "plex.hr-home.xyz");
    }

    // -----------------------------------------------------------------------
    // Firewall apply: no savepoint API, plain apply on both controllers,
    // fail-closed on a real reload or verification failure.
    // -----------------------------------------------------------------------

    #[test]
    fn apply_response_accepts_ok_in_any_case() {
        assert!(check_apply_response("apply", r#"{"status":"OK\n"}"#).is_ok());
        assert!(check_apply_response("apply", r#"{"status":"ok"}"#).is_ok());
        assert!(check_apply_response("apply", r#"{"result":"OK"}"#).is_ok());
    }

    #[test]
    fn apply_response_rejects_backend_failures() {
        // configdRun answers an empty string when the backend fails/times out.
        assert!(check_apply_response("apply", r#"{"status":""}"#).is_err());
        assert!(check_apply_response("apply", r#"{"status":"\n"}"#).is_err());
        assert!(check_apply_response("apply", r#"{"status":"Error reloading filter"}"#).is_err());
        assert!(check_apply_response("apply", r#"{"status":"reload failed"}"#).is_err());
        assert!(check_apply_response("apply", r#"{"errorMessage":"Endpoint not found"}"#).is_err());
        assert!(check_apply_response("apply", "not json").is_err());
    }

    #[derive(Default)]
    struct MockFirewall {
        requests: Vec<String>,
        dnat_rows: Vec<serde_json::Value>,
        filter_rows: Vec<serde_json::Value>,
        apply_status: Option<u16>,
        apply_body: Option<serde_json::Value>,
        hide_created_rules: bool,
    }

    #[derive(Clone)]
    struct MockState(std::sync::Arc<std::sync::Mutex<MockFirewall>>);

    async fn mock_search_dnat(State(s): State<MockState>) -> Json<serde_json::Value> {
        let mut g = s.0.lock().unwrap();
        g.requests
            .push("/api/firewall/d_nat/search_rule".to_owned());
        Json(serde_json::json!({ "rows": g.dnat_rows.clone() }))
    }

    async fn mock_search_filter(State(s): State<MockState>) -> Json<serde_json::Value> {
        let mut g = s.0.lock().unwrap();
        g.requests
            .push("/api/firewall/filter/search_rule".to_owned());
        Json(serde_json::json!({ "rows": g.filter_rows.clone() }))
    }

    async fn mock_add_dnat(
        State(s): State<MockState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let mut g = s.0.lock().unwrap();
        g.requests.push("/api/firewall/d_nat/add_rule".to_owned());
        let descr = body["rule"]["descr"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let uuid = format!("dnat-{}", g.dnat_rows.len() + 1);
        if !g.hide_created_rules {
            g.dnat_rows.push(serde_json::json!({
                "uuid": uuid,
                "descr": descr,
                "target": "192.168.2.51",
                "local-port": "32400",
            }));
        }
        Json(serde_json::json!({ "uuid": uuid }))
    }

    async fn mock_add_filter(
        State(s): State<MockState>,
        Json(body): Json<serde_json::Value>,
    ) -> Json<serde_json::Value> {
        let mut g = s.0.lock().unwrap();
        g.requests.push("/api/firewall/filter/add_rule".to_owned());
        let description = body["rule"]["description"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        let uuid = format!("filter-{}", g.filter_rows.len() + 1);
        if !g.hide_created_rules {
            g.filter_rows.push(serde_json::json!({
                "uuid": uuid,
                "description": description,
            }));
        }
        Json(serde_json::json!({ "uuid": uuid }))
    }

    async fn mock_del_rule(State(s): State<MockState>) -> Json<serde_json::Value> {
        let mut g = s.0.lock().unwrap();
        g.requests.push("/api/firewall/del_rule".to_owned());
        Json(serde_json::json!({ "result": "ok" }))
    }

    async fn mock_apply(
        State(s): State<MockState>,
        OriginalUri(uri): OriginalUri,
        Json(_body): Json<serde_json::Value>,
    ) -> (StatusCode, Json<serde_json::Value>) {
        let mut g = s.0.lock().unwrap();
        g.requests.push(uri.path().to_owned());
        let status = StatusCode::from_u16(g.apply_status.unwrap_or(200)).unwrap_or(StatusCode::OK);
        let body = g
            .apply_body
            .clone()
            .unwrap_or_else(|| serde_json::json!({ "status": "OK\n" }));
        (status, Json(body))
    }

    async fn start_mock_firewall(
        state: MockFirewall,
    ) -> (String, std::sync::Arc<std::sync::Mutex<MockFirewall>>) {
        use axum::routing::post;
        let shared = std::sync::Arc::new(std::sync::Mutex::new(state));
        let app = axum::Router::new()
            .route("/api/firewall/d_nat/search_rule", post(mock_search_dnat))
            .route("/api/firewall/filter/search_rule", post(mock_search_filter))
            .route("/api/firewall/d_nat/add_rule", post(mock_add_dnat))
            .route("/api/firewall/filter/add_rule", post(mock_add_filter))
            .route("/api/firewall/d_nat/del_rule/{uuid}", post(mock_del_rule))
            .route("/api/firewall/filter/del_rule/{uuid}", post(mock_del_rule))
            .route("/api/firewall/filter/apply", post(mock_apply))
            .route("/api/firewall/d_nat/apply", post(mock_apply))
            .with_state(MockState(shared.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (format!("http://{addr}"), shared)
    }

    fn plex_wan_entry() -> DnsEntry {
        use crate::state::{CloudflareMode, PortForward};
        DnsEntry {
            hostname: "plex.hr-home.xyz".to_owned(),
            org: "hr-home".to_owned(),
            lan_ip: "192.168.2.51".parse().unwrap(),
            macvlan_ip: Some("192.168.2.51".parse().unwrap()),
            cloudflare_mode: CloudflareMode::Proxied,
            wan_expose: WanExpose::Expose {
                ports: vec![PortForward {
                    port: 32400,
                    protocol: Protocol::Tcp,
                }],
            },
            dns_ttl: std::time::Duration::from_secs(300),
            reconcile_interval: std::time::Duration::from_secs(300),
            managed: true,
            source: "test".to_owned(),
            unbound_alias_target: None,
        }
    }

    #[tokio::test]
    async fn nat_reconcile_uses_plain_apply_and_never_savepoints() {
        let (url, shared) = start_mock_firewall(MockFirewall::default()).await;
        let client = OpnSenseClient::new(&url, "key", "secret").unwrap();

        let stats = client
            .reconcile_nat(&[plex_wan_entry()], &UnresolvedZones::default(), false)
            .await
            .expect("reconcile with plain apply must succeed");

        assert_eq!(stats.created, 1);
        let requests = shared.lock().unwrap().requests.clone();
        assert!(
            requests.contains(&"/api/firewall/filter/apply".to_owned()),
            "filter apply missing: {requests:?}"
        );
        assert!(
            requests.contains(&"/api/firewall/d_nat/apply".to_owned()),
            "d_nat apply missing: {requests:?}"
        );
        for path in &requests {
            assert!(
                !path.contains("savepoint")
                    && !path.contains("revert")
                    && !path.contains("cancel_rollback")
                    && !path.contains("cancelRollback"),
                "removed savepoint API was called: {path}"
            );
        }
    }

    #[tokio::test]
    async fn nat_reconcile_fails_closed_on_apply_http_error() {
        let (url, _shared) = start_mock_firewall(MockFirewall {
            apply_status: Some(500),
            ..MockFirewall::default()
        })
        .await;
        let client = OpnSenseClient::new(&url, "key", "secret").unwrap();

        let err = client
            .reconcile_nat(&[plex_wan_entry()], &UnresolvedZones::default(), false)
            .await
            .expect_err("HTTP 500 from apply must fail the pass");
        assert!(
            format!("{err}").contains("returned 500"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn nat_reconcile_fails_closed_on_backend_apply_error() {
        let (url, _shared) = start_mock_firewall(MockFirewall {
            apply_body: Some(serde_json::json!({ "status": "Error reloading filter" })),
            ..MockFirewall::default()
        })
        .await;
        let client = OpnSenseClient::new(&url, "key", "secret").unwrap();

        let err = client
            .reconcile_nat(&[plex_wan_entry()], &UnresolvedZones::default(), false)
            .await
            .expect_err("a failed backend reload must fail the pass");
        assert!(
            format!("{err}").contains("failed"),
            "unexpected error: {err}"
        );
    }

    #[tokio::test]
    async fn nat_reconcile_fails_closed_when_verification_misses_rules() {
        let (url, _shared) = start_mock_firewall(MockFirewall {
            hide_created_rules: true,
            ..MockFirewall::default()
        })
        .await;
        let client = OpnSenseClient::new(&url, "key", "secret").unwrap();

        let err = client
            .reconcile_nat(&[plex_wan_entry()], &UnresolvedZones::default(), false)
            .await
            .expect_err("missing rules after apply must fail the pass");
        assert!(
            format!("{err}").contains("verification failed"),
            "unexpected error: {err}"
        );
    }
}
