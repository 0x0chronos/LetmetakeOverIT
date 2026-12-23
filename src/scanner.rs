use crate::availability::AvailabilityChecker;
use crate::cli::Cli;
use crate::dns::{
    check_is_nxdomain, lookup_srv_targets, match_cloud_cidr, probe_dangling_ns, resolve_domain,
};
use crate::fingerprints::{matches_cname, matches_ip};
use crate::models::{Confidence, DnsResolution, Finding, Fingerprint, MatchedLocation, MatchedRecord};
use hickory_resolver::TokioAsyncResolver;
use std::sync::Arc;
use tokio::time::Duration;

#[derive(Debug, Clone)]
pub struct HttpSnapshot {
    pub status: u16,
    pub body: String,
}

pub struct Scanner {
    pub resolver: TokioAsyncResolver,
    pub http_client: reqwest::Client,
    pub http_client_no_redirect: reqwest::Client,
    pub availability: AvailabilityChecker,
    pub fingerprints: Vec<Fingerprint>,
    pub cli: Cli,
}

impl Scanner {
    pub fn new(
        resolver: TokioAsyncResolver,
        http_client: reqwest::Client,
        http_client_no_redirect: reqwest::Client,
        availability: AvailabilityChecker,
        fingerprints: Vec<Fingerprint>,
        cli: Cli,
    ) -> Arc<Self> {
        Arc::new(Self {
            resolver,
            http_client,
            http_client_no_redirect,
            availability,
            fingerprints,
            cli,
        })
    }

    pub async fn scan_domain(&self, domain: &str) -> Option<Finding> {
        let dns = resolve_domain(&self.resolver, domain).await;

        // 1. Direct NXDOMAIN -> check if target domain or subdomain root is unregistered
        if dns.is_nxdomain {
            let target = dns.nxdomain_target.as_deref().unwrap_or(domain);
            if self.availability.is_domain_available(target).await == Some(true) {
                return Some(Finding {
                    domain: domain.to_string(),
                    service: "Domain Available".to_string(),
                    confidence: Confidence::Confirmed,
                    record_type: if dns.cnames.is_empty() {
                        MatchedRecord::Domain
                    } else {
                        MatchedRecord::Cname
                    },
                    location: MatchedLocation::DomainAvailable,
                    evidence: format!("NXDOMAIN on {target} and domain is unregistered"),
                    cnames: dns.cnames,
                    a_records: dns.a_records,
                    aaaa_records: dns.aaaa_records,
                    ns_records: dns.ns_records,
                });
            }
        }

        // 2. CNAME Chain Takeover: check intermediate/terminal links for NXDOMAIN + available domain
        if self.cli.check_cname_chain && dns.cnames.len() >= 2 {
            for (idx, link) in dns.cnames.iter().enumerate() {
                if idx == 0 && dns.is_nxdomain {
                    continue;
                }
                if check_is_nxdomain(&self.resolver, link).await
                    && self.availability.is_domain_available(link).await == Some(true)
                {
                    let chain_str = format!("{domain} -> {}", dns.cnames[..=idx].join(" -> "));
                    return Some(Finding {
                        domain: domain.to_string(),
                        service: "CNAME Chain Takeover".to_string(),
                        confidence: Confidence::Confirmed,
                        record_type: MatchedRecord::Cname,
                        location: MatchedLocation::CnameChainAvailable,
                        evidence: format!("{link} is unregistered ({chain_str})"),
                        cnames: dns.cnames,
                        a_records: dns.a_records,
                        aaaa_records: dns.aaaa_records,
                        ns_records: dns.ns_records,
                    });
                }
            }
        }

        // 3. Dangling NS Takeover (direct SOA probe to cloud authoritative NS)
        if self.cli.check_ns && !dns.ns_records.is_empty() {
            if let Some((provider, rcode)) = probe_dangling_ns(
                &self.resolver,
                domain,
                &dns.ns_records,
                Duration::from_secs(self.cli.timeout),
            )
            .await
            {
                return Some(Finding {
                    domain: domain.to_string(),
                    service: format!("Dangling NS ({provider})"),
                    confidence: Confidence::Confirmed,
                    record_type: MatchedRecord::Ns,
                    location: MatchedLocation::DanglingNs,
                    evidence: format!("Authoritative NS returned {rcode} for SOA query"),
                    cnames: dns.cnames,
                    a_records: dns.a_records,
                    aaaa_records: dns.aaaa_records,
                    ns_records: dns.ns_records,
                });
            }
        }

        // 4. Fingerprint matching (cached single HTTP fetch per domain if any DNS record matches)
        let mut cached_http_follow: Option<Option<HttpSnapshot>> = None;
        let mut cached_http_nofollow: Option<Option<HttpSnapshot>> = None;

        for fp in &self.fingerprints {
            let Some((record_type, matched_val)) = match_dns_records(fp, &dns) else {
                continue;
            };

            if dns.is_nxdomain && fp.nxdomain {
                let confidence = if fp.status.eq_ignore_ascii_case("edge case") {
                    Confidence::Unlikely
                } else {
                    Confidence::Confirmed
                };
                if !(self.cli.exclude_unlikely && confidence == Confidence::Unlikely) {
                    return Some(Finding {
                        domain: domain.to_string(),
                        service: fp.service.clone(),
                        confidence,
                        record_type,
                        location: MatchedLocation::NxDomain,
                        evidence: format!("NXDOMAIN matching {} ({matched_val})", fp.service),
                        cnames: dns.cnames,
                        a_records: dns.a_records,
                        aaaa_records: dns.aaaa_records,
                        ns_records: dns.ns_records,
                    });
                }
            }

            let follow_redirect = !matches!(fp.http_status, Some(300..=399));
            let snapshot = if follow_redirect {
                if cached_http_follow.is_none() {
                    cached_http_follow = Some(self.fetch_http(domain, true).await);
                }
                cached_http_follow.as_ref().and_then(|o| o.as_ref())
            } else {
                if cached_http_nofollow.is_none() {
                    cached_http_nofollow = Some(self.fetch_http(domain, false).await);
                }
                cached_http_nofollow.as_ref().and_then(|o| o.as_ref())
            };

            if let Some(http) = snapshot {
                if let Some((location, confidence, evidence)) =
                    evaluate_http_match(fp, http, &matched_val)
                {
                    if !(self.cli.exclude_unlikely && confidence == Confidence::Unlikely) {
                        return Some(Finding {
                            domain: domain.to_string(),
                            service: fp.service.clone(),
                            confidence,
                            record_type,
                            location,
                            evidence,
                            cnames: dns.cnames,
                            a_records: dns.a_records,
                            aaaa_records: dns.aaaa_records,
                            ns_records: dns.ns_records,
                        });
                    }
                }
            }
        }

        // 5. Optional: Cloud CIDR dangling A-record check
        if self.cli.check_a_cidr && !self.cli.exclude_unlikely {
            for ip in &dns.a_records {
                if let Some(provider) = match_cloud_cidr(ip) {
                    if cached_http_follow.is_none() {
                        cached_http_follow = Some(self.fetch_http(domain, true).await);
                    }
                    if cached_http_follow.as_ref().and_then(|o| o.as_ref()).is_none() {
                        return Some(Finding {
                            domain: domain.to_string(),
                            service: format!("Dangling Cloud IP ({provider})"),
                            confidence: Confidence::Unlikely,
                            record_type: MatchedRecord::A,
                            location: MatchedLocation::CloudCidr,
                            evidence: format!("A record {ip} in {provider} CIDR with no HTTP response"),
                            cnames: dns.cnames,
                            a_records: dns.a_records,
                            aaaa_records: dns.aaaa_records,
                            ns_records: dns.ns_records,
                        });
                    }
                }
            }
        }

        // 6. Optional: SRV dangling targets
        if self.cli.check_srv {
            let srv_targets = lookup_srv_targets(&self.resolver, domain).await;
            for target in srv_targets {
                if check_is_nxdomain(&self.resolver, &target).await
                    && self.availability.is_domain_available(&target).await == Some(true)
                {
                    return Some(Finding {
                        domain: domain.to_string(),
                        service: "Dangling SRV Target".to_string(),
                        confidence: Confidence::Confirmed,
                        record_type: MatchedRecord::Srv,
                        location: MatchedLocation::DanglingSrv,
                        evidence: format!("SRV target {target} is NXDOMAIN and unregistered"),
                        cnames: dns.cnames,
                        a_records: dns.a_records,
                        aaaa_records: dns.aaaa_records,
                        ns_records: dns.ns_records,
                    });
                }
            }
        }

        None
    }

    async fn fetch_http(&self, domain: &str, follow_redirect: bool) -> Option<HttpSnapshot> {
        let client = if follow_redirect {
            &self.http_client
        } else {
            &self.http_client_no_redirect
        };

        for scheme in ["https", "http"] {
            let url = format!("{scheme}://{domain}");
            if let Ok(resp) = client.get(&url).send().await {
                let status = resp.status().as_u16();
                let body = resp.text().await.unwrap_or_default();
                return Some(HttpSnapshot { status, body });
            }
        }
        None
    }
}

pub fn match_dns_records(fp: &Fingerprint, dns: &DnsResolution) -> Option<(MatchedRecord, String)> {
    for cname in &dns.cnames {
        if fp.cname.iter().any(|p| matches_cname(cname, p)) {
            return Some((MatchedRecord::Cname, cname.clone()));
        }
    }
    for ip in &dns.a_records {
        if fp.a.iter().any(|p| matches_ip(ip, p)) {
            return Some((MatchedRecord::A, ip.clone()));
        }
    }
    for ip in &dns.aaaa_records {
        if fp.aaaa.iter().any(|p| matches_ip(ip, p)) {
            return Some((MatchedRecord::Aaaa, ip.clone()));
        }
    }
    None
}

/// Evaluates HTTP response against a fingerprint while minimizing false positives:
/// - If both `http_status` and `fingerprint` texts exist, both must match for `Potential` (or `Unlikely` if edge case).
/// - A status-only match (without `fingerprint` texts) is downgraded to `Unlikely`.
pub fn evaluate_http_match(
    fp: &Fingerprint,
    http: &HttpSnapshot,
    matched_dns: &str,
) -> Option<(MatchedLocation, Confidence, String)> {
    let is_edge_case = fp.status.eq_ignore_ascii_case("edge case");
    let has_texts = !fp.fingerprint.is_empty();
    let matched_text = fp
        .fingerprint
        .iter()
        .find(|t| !t.trim().is_empty() && http.body.contains(t.as_str()));

    let status_matches = fp.http_status.map(|s| s == http.status);

    match (has_texts, status_matches) {
        (true, Some(true)) => {
            let text = matched_text?;
            let conf = if is_edge_case {
                Confidence::Unlikely
            } else {
                Confidence::Potential
            };
            Some((
                MatchedLocation::HttpBody,
                conf,
                format!("HTTP {} + body matched \"{}\" ({})", http.status, text, matched_dns),
            ))
        }
        (true, Some(false)) => None,
        (true, None) => {
            let text = matched_text?;
            let conf = if is_edge_case {
                Confidence::Unlikely
            } else {
                Confidence::Potential
            };
            Some((
                MatchedLocation::HttpBody,
                conf,
                format!("HTTP body matched \"{}\" ({})", text, matched_dns),
            ))
        }
        (false, Some(true)) => Some((
            MatchedLocation::HttpStatus,
            Confidence::Unlikely,
            format!("HTTP status {} matched ({})", http.status, matched_dns),
        )),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_http_match_requires_body_when_both_defined() {
        let fp = Fingerprint {
            cname: vec!["example.cloud".into()],
            a: vec![],
            aaaa: vec![],
            fingerprint: vec!["NoSuchApp".into()],
            http_status: Some(404),
            nxdomain: false,
            service: "TestCloud".into(),
            status: "Vulnerable".into(),
            vulnerable: true,
        };

        // Generic 404 without expected body must NOT trigger false positive
        let generic_404 = HttpSnapshot {
            status: 404,
            body: "Page not found".into(),
        };
        assert!(evaluate_http_match(&fp, &generic_404, "app.example.cloud").is_none());

        // Matching status + body triggers Potential
        let real_404 = HttpSnapshot {
            status: 404,
            body: "Error: NoSuchApp here".into(),
        };
        let (_, conf, _) = evaluate_http_match(&fp, &real_404, "app.example.cloud").unwrap();
        assert_eq!(conf, Confidence::Potential);
    }

    #[test]
    fn test_status_only_is_unlikely() {
        let fp = Fingerprint {
            cname: vec!["status.cloud".into()],
            a: vec![],
            aaaa: vec![],
            fingerprint: vec![],
            http_status: Some(404),
            nxdomain: false,
            service: "StatusOnly".into(),
            status: "Vulnerable".into(),
            vulnerable: true,
        };
        let snap = HttpSnapshot {
            status: 404,
            body: "".into(),
        };
        let (_, conf, _) = evaluate_http_match(&fp, &snap, "a.status.cloud").unwrap();
        assert_eq!(conf, Confidence::Unlikely);
    }
}
