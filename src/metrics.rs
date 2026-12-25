use std::sync::atomic::AtomicI64;

use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::family::Family;
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::Histogram;
use prometheus_client::registry::Registry;

/// Label set for per-target metrics: `vec![("target", "cloudflare")]`.
type Labels = Vec<(String, String)>;

/// Prometheus metrics for the fleet-dns reconciler.
#[derive(Clone)]
pub struct Metrics {
    pub reconciliations_total: Counter,
    pub reconcile_duration_seconds: Histogram,
    pub errors_total: Family<Labels, Counter>,
    pub records_managed: Family<Labels, Gauge>,
    pub wan_ip_changes_total: Counter,
    pub dhcp_reservations_total: Gauge,
    pub dhcp_pool_size: Gauge,
    pub ip_conflicts_total: Counter,
    /// Records kept because their zone's organization could not be resolved.
    pub records_carried_forward_total: Counter,
    /// `-direct` records kept because their macvlan IP was not discovered.
    pub direct_records_carried_total: Counter,
    /// Passes refused by the deletion blast-radius guard.
    pub mass_delete_refused_total: Counter,
    /// Successful Unbound reconfigures (each one restarts the daemon).
    pub unbound_reconfigures_total: Counter,
    pub process_resident_memory_bytes: Gauge<i64, AtomicI64>,
}

impl Metrics {
    /// Create and register all metrics under the `fleet_dns_` prefix.
    pub fn new(registry: &mut Registry) -> Self {
        let sub = registry.sub_registry_with_prefix("fleet_dns");

        let reconciliations_total = Counter::default();
        sub.register(
            "reconciliations_total",
            "Total number of reconciliation passes",
            reconciliations_total.clone(),
        );

        let reconcile_duration_seconds =
            Histogram::new([0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0, 60.0]);
        sub.register(
            "reconcile_duration_seconds",
            "Duration of each reconciliation pass in seconds",
            reconcile_duration_seconds.clone(),
        );

        let errors_total = Family::<Labels, Counter>::default();
        sub.register(
            "errors_total",
            "Total number of errors by source",
            errors_total.clone(),
        );

        // `errors_total` is a `Family`: a label set is only exposed once it has
        // been touched, and the counter created by the first failure starts at
        // 1. That made the first failure after every process start invisible to
        // `increase(fleet_dns_errors_total_total[15m])` (no predecessor sample).
        // Pre-seed every known source at 0 so the series is scraped from
        // startup and the first failure is a real 0 -> 1 delta.
        for source in ErrorSource::ALL {
            let _ = errors_total.get_or_create(&error_label(*source));
        }

        let records_managed = Family::<Labels, Gauge>::default();
        sub.register(
            "records_managed",
            "Number of DNS records managed per target",
            records_managed.clone(),
        );

        let wan_ip_changes_total = Counter::default();
        sub.register(
            "wan_ip_changes_total",
            "Total number of WAN IP address changes detected",
            wan_ip_changes_total.clone(),
        );

        let dhcp_reservations_total = Gauge::default();
        sub.register(
            "dhcp_reservations_total",
            "Number of DHCP reservations managed",
            dhcp_reservations_total.clone(),
        );

        let dhcp_pool_size = Gauge::default();
        sub.register(
            "dhcp_pool_size",
            "Number of addresses in the dynamic DHCP pool",
            dhcp_pool_size.clone(),
        );

        let ip_conflicts_total = Counter::default();
        sub.register(
            "ip_conflicts_total",
            "Total number of IP allocation conflicts detected",
            ip_conflicts_total.clone(),
        );

        let records_carried_forward_total = Counter::default();
        sub.register(
            "records_carried_forward_total",
            "DNS records kept because their zone's organization could not be resolved",
            records_carried_forward_total.clone(),
        );

        let direct_records_carried_total = Counter::default();
        sub.register(
            "direct_records_carried_total",
            "Direct macvlan records kept because their IP was not discovered",
            direct_records_carried_total.clone(),
        );

        let mass_delete_refused_total = Counter::default();
        sub.register(
            "mass_delete_refused_total",
            "Reconciliation passes refused by the deletion blast-radius guard",
            mass_delete_refused_total.clone(),
        );

        let unbound_reconfigures_total = Counter::default();
        sub.register(
            "unbound_reconfigures_total",
            "Unbound reconfigures issued (each one restarts the resolver daemon)",
            unbound_reconfigures_total.clone(),
        );

        let process_resident_memory_bytes = Gauge::<i64, AtomicI64>::default();
        registry.register(
            "process_resident_memory_bytes",
            "Resident memory size in bytes",
            process_resident_memory_bytes.clone(),
        );

        Self {
            reconciliations_total,
            reconcile_duration_seconds,
            errors_total,
            records_managed,
            wan_ip_changes_total,
            dhcp_reservations_total,
            dhcp_pool_size,
            ip_conflicts_total,
            records_carried_forward_total,
            direct_records_carried_total,
            mass_delete_refused_total,
            unbound_reconfigures_total,
            process_resident_memory_bytes,
        }
    }

    /// Sample RSS from `/proc/self/status` (VmRSS) and update the gauge.
    pub fn update_process_rss(&self) {
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("VmRSS:") {
                    if let Some(kb_str) = rest.trim().strip_suffix("kB")
                        && let Ok(kb) = kb_str.trim().parse::<i64>()
                    {
                        self.process_resident_memory_bytes.set(kb * 1024);
                    }
                    break;
                }
            }
        }
    }
}

/// Build a label set with a single `target` key.
#[must_use]
pub fn target_label(target: &str) -> Labels {
    vec![("target".to_owned(), target.to_owned())]
}

/// Build a label set with a single `source` key (for error categorisation).
///
/// Takes an [`ErrorSource`] rather than a `&str` so that every `errors_total`
/// series the binary can create is one the seeded table declares — a bare
/// string literal does not compile here.
#[must_use]
pub fn error_label(source: ErrorSource) -> Labels {
    vec![("source".to_owned(), source.label().to_owned())]
}

/// Declare the closed set of `source=` labels for `fleet_dns_errors_total_total`.
///
/// The enum variants, their label strings and [`ErrorSource::ALL`] all come out
/// of the one list below, so they cannot drift apart: a source that is added,
/// renamed or dropped is at the same time a variant, a label, an element of the
/// seeded set, and (via the exhaustive `match` in `Error::metric_label`) a
/// compile-time obligation on every `Error` arm.
macro_rules! error_sources {
    ($( $(#[$doc:meta])* $variant:ident => $label:literal ),+ $(,)?) => {
        /// Every `source=` label `fleet_dns_errors_total_total` can be
        /// incremented with.
        ///
        /// `errors_total` is a [`Family`]: a label set is only exposed once it
        /// has been touched, and a counter first touched by a failure starts at
        /// 1 — so a source that is not pre-seeded is invisible to
        /// `increase(fleet_dns_errors_total_total[15m])` until its *second*
        /// failure after a restart. [`Metrics::new`] instantiates every element
        /// of [`ErrorSource::ALL`] at 0, and [`error_label`] accepts nothing
        /// else, so "emitted but not seeded" is not expressible.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum ErrorSource {
            $( $(#[$doc])* $variant, )+
        }

        impl ErrorSource {
            /// Every source, in declaration order — the set [`Metrics::new`]
            /// seeds.
            pub const ALL: &'static [Self] = &[ $( Self::$variant, )+ ];

            /// The `source=` label value for this source.
            #[must_use]
            pub const fn label(self) -> &'static str {
                match self {
                    $( Self::$variant => $label, )+
                }
            }
        }
    };
}

error_sources! {
    /// Pass-level failures, from `Error::metric_label`.
    Kube => "kube",
    Reqwest => "reqwest",
    SerdeJson => "serde_json",
    Config => "config",
    OpnSense => "opnsense",
    Cloudflare => "cloudflare",
    Zitadel => "zitadel",
    Mail => "mail",
    Policy => "policy",
    /// Per-target outcomes, from `Reconciler::record_target_result`.
    OpnSenseNat => "opnsense_nat",
    OpnSenseUnbound => "opnsense_unbound",
    DnsmasqHosts => "dnsmasq_hosts",
    /// Per-step outcomes recorded directly in the reconciler.
    CoreDns => "coredns",
    DnsmasqRange => "dnsmasq_range",
    OpnSenseUnboundApply => "opnsense_unbound_apply",
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a fresh registry with all fleet-dns metrics registered.
    fn test_registry_and_metrics() -> (Registry, Metrics) {
        let mut registry = Registry::default();
        let metrics = Metrics::new(&mut registry);
        (registry, metrics)
    }

    #[test]
    fn metrics_registration_does_not_panic() {
        let (_registry, _metrics) = test_registry_and_metrics();
    }

    #[test]
    fn metrics_can_be_cloned_and_incremented() {
        let (_registry, metrics) = test_registry_and_metrics();
        let m2 = metrics.clone();

        metrics.reconciliations_total.inc();
        // Clone shares the same underlying counter.
        assert_eq!(m2.reconciliations_total.get(), 1);
    }

    #[test]
    fn target_label_format() {
        let labels = target_label("cloudflare");
        assert_eq!(labels, vec![("target".to_owned(), "cloudflare".to_owned())]);
    }

    #[test]
    fn error_label_format() {
        let labels = error_label(ErrorSource::OpnSense);
        assert_eq!(
            labels.len(),
            1,
            "error_label should produce exactly one pair"
        );
        assert_eq!(labels[0], ("source".to_owned(), "opnsense".to_owned()));
    }

    #[test]
    fn encode_produces_text() {
        let (registry, metrics) = test_registry_and_metrics();
        metrics.reconciliations_total.inc();

        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, &registry).unwrap();

        assert!(buf.contains("fleet_dns_reconciliations_total"));
    }

    fn encode(registry: &Registry) -> String {
        let mut buf = String::new();
        prometheus_client::encoding::text::encode(&mut buf, registry).unwrap();
        buf
    }

    /// The `source=` values of every `fleet_dns_errors_total_total` series in an
    /// encoded scrape, sorted.
    fn scraped_error_sources(text: &str) -> Vec<String> {
        const PREFIX: &str = "fleet_dns_errors_total_total{source=\"";
        let mut found: Vec<String> = text
            .lines()
            .filter_map(|line| line.strip_prefix(PREFIX))
            .filter_map(|rest| rest.split('"').next())
            .map(str::to_owned)
            .collect();
        found.sort();
        found
    }

    /// A fresh process scrapes every known `source=` at 0, so the rule's
    /// `increase(fleet_dns_errors_total_total[15m])` has a predecessor sample
    /// to diff against on the first failure.
    #[test]
    fn every_error_source_is_scraped_at_zero_from_start() {
        let (registry, _metrics) = test_registry_and_metrics();
        let text = encode(&registry);

        for source in ErrorSource::ALL {
            let label = source.label();
            let series = format!("fleet_dns_errors_total_total{{source=\"{label}\"}} 0\n");
            assert!(text.contains(&series), "no seeded series: {series}\n{text}");
        }
    }

    /// The seeded set is the declared table and nothing else: a source dropped
    /// from `ErrorSource::ALL` (or from the seeding loop) fails here even
    /// before anyone emits it.
    #[test]
    fn seeded_series_are_exactly_the_declared_table() {
        let (registry, _metrics) = test_registry_and_metrics();
        let text = encode(&registry);

        let mut declared: Vec<String> = ErrorSource::ALL
            .iter()
            .map(|source| source.label().to_owned())
            .collect();
        declared.sort();

        assert_eq!(
            scraped_error_sources(&text),
            declared,
            "seeded source= series drifted from ErrorSource::ALL\n{text}"
        );
    }

    /// The first failure after a restart is 0 -> 1, not an unseen 1.
    #[test]
    fn first_error_after_start_is_a_visible_increment() {
        let (registry, metrics) = test_registry_and_metrics();
        metrics
            .errors_total
            .get_or_create(&error_label(ErrorSource::Reqwest))
            .inc();

        let text = encode(&registry);
        assert!(text.contains("fleet_dns_errors_total_total{source=\"reqwest\"} 1\n"));
        assert!(text.contains("fleet_dns_errors_total_total{source=\"zitadel\"} 0\n"));
    }

    #[test]
    fn error_sources_are_unique() {
        let mut seen = std::collections::HashSet::new();
        for source in ErrorSource::ALL {
            assert!(
                seen.insert(source.label()),
                "duplicate error source label {}",
                source.label()
            );
        }
    }
}
