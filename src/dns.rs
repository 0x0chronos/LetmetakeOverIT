use crate::models::DnsResolution;
use hickory_proto::op::{Message, Query};
use hickory_proto::rr::{Name, RecordType};
use hickory_proto::serialize::binary::BinEncodable;
use hickory_resolver::config::{NameServerConfig, Protocol, ResolverConfig, ResolverOpts};
use hickory_resolver::error::ResolveErrorKind;
use hickory_resolver::TokioAsyncResolver;
use ipnet::IpNet;
use regex::Regex;
use std::collections::HashSet;
use std::net::{IpAddr, SocketAddr};
use std::str::FromStr;
use std::sync::OnceLock;
use tokio::net::UdpSocket;
use tokio::time::{timeout, Duration};

const MAX_CNAME_DEPTH: usize = 10;

pub const SRV_PREFIXES: &[&str] = &[
    "_sip._tcp.",
    "_sip._udp.",
    "_sips._tcp.",
    "_xmpp-client._tcp.",
    "_xmpp-server._tcp.",
    "_imap._tcp.",
    "_imaps._tcp.",
    "_submission._tcp.",
    "_pop3._tcp.",
    "_autodiscover._tcp.",
    "_mta-sts._tcp.",
    "_ldap._tcp.",
    "_kerberos._tcp.",
];

pub struct CloudDnsProvider {
    pub name: &'static str,
    regex: Regex,
}

fn cloud_dns_providers() -> &'static [CloudDnsProvider] {
    static PROVIDERS: OnceLock<Vec<CloudDnsProvider>> = OnceLock::new();
    PROVIDERS.get_or_init(|| {
        vec![
            CloudDnsProvider {
                name: "AWS Route53",
                regex: Regex::new(r"(?i)^ns-\d+\.awsdns-\d+\.(com|net|org|co\.uk)\.?$").unwrap(),
            },
            CloudDnsProvider {
                name: "Google Cloud DNS",
                regex: Regex::new(r"(?i)^ns-cloud-[a-z]\d+\.googledomains\.com\.?$").unwrap(),
            },
            CloudDnsProvider {
                name: "Azure DNS",
                regex: Regex::new(r"(?i)^ns\d+-\d+\.azure-dns\.(com|net|org|info)\.?$").unwrap(),
            },
            CloudDnsProvider {
                name: "DigitalOcean DNS",
                regex: Regex::new(r"(?i)^ns\d+\.digitalocean\.com\.?$").unwrap(),
            },
            CloudDnsProvider {
                name: "Vultr DNS",
                regex: Regex::new(r"(?i)^ns\d+\.vultr\.com\.?$").unwrap(),
            },
            CloudDnsProvider {
                name: "Linode DNS",
                regex: Regex::new(r"(?i)^ns\d+\.linode\.com\.?$").unwrap(),
            },
        ]
    })
}

pub fn identify_cloud_dns(ns: &str) -> Option<&'static str> {
    let clean = ns.trim().trim_end_matches('.');
    for p in cloud_dns_providers() {
        if p.regex.is_match(clean) {
            return Some(p.name);
        }
    }
    None
}

pub fn cloud_cidrs() -> &'static [(&'static str, IpNet)] {
    static CIDRS: OnceLock<Vec<(&'static str, IpNet)>> = OnceLock::new();
    CIDRS.get_or_init(|| {
        let raw = [
            ("AWS", "3.0.0.0/8"),
            ("AWS", "13.36.0.0/14"),
            ("AWS", "18.192.0.0/15"),
            ("AWS", "52.0.0.0/11"),
            ("AWS", "54.144.0.0/14"),
            ("GCP", "34.0.0.0/9"),
            ("GCP", "35.184.0.0/13"),
            ("Azure", "13.64.0.0/11"),
            ("Azure", "20.0.0.0/11"),
            ("Azure", "20.32.0.0/11"),
            ("Azure", "20.64.0.0/10"),
            ("Azure", "40.64.0.0/10"),
            ("DigitalOcean", "45.55.0.0/16"),
            ("DigitalOcean", "68.183.0.0/16"),
            ("DigitalOcean", "104.131.0.0/18"),
            ("DigitalOcean", "134.122.0.0/16"),
            ("DigitalOcean", "137.184.0.0/16"),
            ("DigitalOcean", "159.65.0.0/16"),
            ("DigitalOcean", "167.71.0.0/16"),
            ("Linode", "45.33.0.0/17"),
            ("Linode", "45.79.0.0/16"),
            ("Linode", "139.144.0.0/16"),
            ("Vultr", "45.32.0.0/16"),
        ];
        raw.into_iter()
            .filter_map(|(name, cidr)| cidr.parse::<IpNet>().ok().map(|net| (name, net)))
            .collect()
    })
}

pub fn match_cloud_cidr(ip_str: &str) -> Option<&'static str> {
    let ip: IpAddr = ip_str.trim().parse().ok()?;
    for (provider, net) in cloud_cidrs() {
        if net.contains(&ip) {
            return Some(*provider);
        }
    }
    None
}

pub fn build_resolver(custom_resolvers: &[SocketAddr], timeout_secs: u64) -> TokioAsyncResolver {
    let mut opts = ResolverOpts::default();
    opts.timeout = Duration::from_secs(timeout_secs);
    opts.attempts = 2;
    opts.use_hosts_file = false;

    if custom_resolvers.is_empty() {
        let mut cfg = ResolverConfig::cloudflare();
        for ns in ResolverConfig::google().name_servers() {
            cfg.add_name_server(ns.clone());
        }
        TokioAsyncResolver::tokio(cfg, opts)
    } else {
        let mut cfg = ResolverConfig::new();
        for addr in custom_resolvers {
            cfg.add_name_server(NameServerConfig::new(*addr, Protocol::Udp));
            cfg.add_name_server(NameServerConfig::new(*addr, Protocol::Tcp));
        }
        TokioAsyncResolver::tokio(cfg, opts)
    }
}

pub async fn resolve_domain(resolver: &TokioAsyncResolver, domain: &str) -> DnsResolution {
    let mut res = DnsResolution::default();
    let mut visited = HashSet::new();
    let mut current = domain.trim().trim_end_matches('.').to_ascii_lowercase();

    for _ in 0..MAX_CNAME_DEPTH {
        if !visited.insert(current.clone()) {
            break;
        }
        match resolver.lookup(&current, RecordType::CNAME).await {
            Ok(lookup) => {
                if let Some(rdata) = lookup.iter().next() {
                    let target = rdata.to_string().trim_end_matches('.').to_ascii_lowercase();
                    if target.is_empty() || visited.contains(&target) {
                        break;
                    }
                    res.cnames.push(target.clone());
                    current = target;
                    continue;
                }
                break;
            }
            Err(err) => {
                if let ResolveErrorKind::NoRecordsFound { response_code, .. } = err.kind() {
                    if *response_code == hickory_proto::op::ResponseCode::NXDomain {
                        res.is_nxdomain = true;
                        res.nxdomain_target = Some(current.clone());
                    }
                }
                break;
            }
        }
    }

    let query_target = res.cnames.last().cloned().unwrap_or_else(|| domain.to_string());
    let (a_res, aaaa_res, ns_res) = tokio::join!(
        resolver.ipv4_lookup(&query_target),
        resolver.ipv6_lookup(&query_target),
        resolver.lookup(domain, RecordType::NS),
    );

    if let Ok(ips) = a_res {
        res.a_records = ips.iter().map(|ip| ip.to_string()).collect();
    }
    if let Ok(ips) = aaaa_res {
        res.aaaa_records = ips.iter().map(|ip| ip.to_string()).collect();
    }
    if let Ok(ns_lookup) = ns_res {
        res.ns_records = ns_lookup
            .iter()
            .map(|r| r.to_string().trim_end_matches('.').to_ascii_lowercase())
            .collect();
    }

    res
}

/// Checks if an intermediate or terminal link in a CNAME chain returns NXDOMAIN.
pub async fn check_is_nxdomain(resolver: &TokioAsyncResolver, domain: &str) -> bool {
    match resolver.lookup(domain, RecordType::A).await {
        Ok(_) => false,
        Err(err) => matches!(
            err.kind(),
            ResolveErrorKind::NoRecordsFound {
                response_code: hickory_proto::op::ResponseCode::NXDomain,
                ..
            }
        ),
    }
}

/// Probes a cloud authoritative nameserver directly with a UDP SOA query for `domain`.
/// Returns `Some((provider, rcode))` if the authoritative NS responds with SERVFAIL or REFUSED.
pub async fn probe_dangling_ns(
    resolver: &TokioAsyncResolver,
    domain: &str,
    ns_records: &[String],
    timeout_dur: Duration,
) -> Option<(String, String)> {
    for ns in ns_records {
        let Some(provider) = identify_cloud_dns(ns) else {
            continue;
        };
        let Ok(ns_ips) = resolver.ipv4_lookup(ns).await else {
            continue;
        };
        let Some(ns_ip) = ns_ips.iter().next() else {
            continue;
        };

        let Ok(qname) = Name::from_str(&format!("{}.", domain.trim_end_matches('.'))) else {
            continue;
        };
        let mut msg = Message::new();
        msg.set_id(0x1337);
        msg.set_recursion_desired(false);
        msg.add_query(Query::query(qname, RecordType::SOA));

        let Ok(bytes) = msg.to_bytes() else {
            continue;
        };
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
            continue;
        };
        let target_addr = SocketAddr::new(IpAddr::V4(ns_ip.0), 53);
        if sock.send_to(&bytes, target_addr).await.is_err() {
            continue;
        }
        let mut buf = [0u8; 512];
        if let Ok(Ok((len, _))) = timeout(timeout_dur, sock.recv_from(&mut buf)).await {
            if let Ok(resp) = Message::from_vec(&buf[..len]) {
                let rcode = resp.response_code();
                if rcode == hickory_proto::op::ResponseCode::ServFail
                    || rcode == hickory_proto::op::ResponseCode::Refused
                {
                    return Some((provider.to_string(), format!("{rcode:?}")));
                }
            }
        }
    }
    None
}

pub async fn lookup_srv_targets(resolver: &TokioAsyncResolver, domain: &str) -> Vec<String> {
    let mut targets = Vec::new();
    for prefix in SRV_PREFIXES {
        let q = format!("{prefix}{}", domain.trim_end_matches('.'));
        if let Ok(lookup) = resolver.srv_lookup(&q).await {
            for srv in lookup.iter() {
                let t = srv.target().to_string().trim_end_matches('.').to_ascii_lowercase();
                if !t.is_empty() && t != "." {
                    targets.push(t);
                }
            }
        }
    }
    targets.sort();
    targets.dedup();
    targets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identify_cloud_dns() {
        assert_eq!(identify_cloud_dns("ns-123.awsdns-45.com."), Some("AWS Route53"));
        assert_eq!(identify_cloud_dns("ns1-01.azure-dns.com"), Some("Azure DNS"));
        assert_eq!(identify_cloud_dns("ns1.digitalocean.com"), Some("DigitalOcean DNS"));
        assert_eq!(identify_cloud_dns("ns1.cloudflare.com"), None);
    }

    #[test]
    fn test_match_cloud_cidr() {
        assert_eq!(match_cloud_cidr("52.10.20.30"), Some("AWS"));
        assert_eq!(match_cloud_cidr("34.100.1.1"), Some("GCP"));
        assert_eq!(match_cloud_cidr("192.168.1.1"), None);
    }
}
