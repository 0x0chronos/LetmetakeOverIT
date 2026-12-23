use crate::models::Fingerprint;
use anyhow::Result;
use ipnet::IpNet;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;

const EMBEDDED_BASE_FINGERPRINTS: &str = include_str!("../data/fingerprints.json");
const EMBEDDED_CUSTOM_FINGERPRINTS: &str = include_str!("../data/custom_fingerprints.json");

const AWS_REGIONS: &[&str] = &[
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "af-south-1", "ap-east-1", "ap-south-1",
    "ap-northeast-3", "ap-northeast-2", "ap-southeast-1", "ap-southeast-2", "ap-northeast-1",
    "ca-central-1", "eu-central-1", "eu-west-1", "eu-west-2", "eu-south-1", "eu-west-3",
    "eu-north-1", "me-south-1", "sa-east-1", "cn-north-1", "cn-northwest-1", "gov-west-1",
    "gov-east-1",
];

pub async fn load_fingerprints(
    exclude_unlikely: bool,
    update: bool,
    client: &reqwest::Client,
) -> Result<Vec<Fingerprint>> {
    let base_json = if update {
        let url = "https://raw.githubusercontent.com/EdOverflow/can-i-take-over-xyz/master/fingerprints.json";
        match client.get(url).send().await {
            Ok(resp) if resp.status().is_success() => {
                let text = resp.text().await?;
                let _ = tokio::fs::write("fingerprints.json", &text).await;
                text
            }
            _ => EMBEDDED_BASE_FINGERPRINTS.to_string(),
        }
    } else if Path::new("fingerprints.json").exists() {
        tokio::fs::read_to_string("fingerprints.json")
            .await
            .unwrap_or_else(|_| EMBEDDED_BASE_FINGERPRINTS.to_string())
    } else {
        EMBEDDED_BASE_FINGERPRINTS.to_string()
    };

    let base: Vec<Fingerprint> = serde_json::from_str(&base_json)?;
    let custom: Vec<Fingerprint> = serde_json::from_str(EMBEDDED_CUSTOM_FINGERPRINTS)?;

    Ok(merge_and_curate(base, custom, exclude_unlikely))
}

pub fn merge_and_curate(
    base: Vec<Fingerprint>,
    custom: Vec<Fingerprint>,
    exclude_unlikely: bool,
) -> Vec<Fingerprint> {
    let edge_case_overrides: HashSet<&str> =
        HashSet::from(["Acquia", "Fastly", "Instapage", "Unbounce", "UserVoice", "Zendesk"]);

    let fp_overrides: HashMap<&str, Vec<&str>> = HashMap::from([
        ("Acquia", vec!["The site you are looking for could not be found.", "Web Site Not Found"]),
        ("Campaign Monitor", vec!["Double check the URL or <a href=\"mailto:help@createsend.com"]),
        ("Cargo Collective", vec!["If you're moving your domain away from Cargo you must make this configuration through your registrar's DNS control panel."]),
        ("Ghost", vec!["The thing you were looking for is no longer here, or never was"]),
        ("Heroku", vec!["herokucdn.com/error-pages/no-such-app.html"]),
        ("Instapage", vec!["You've Discovered A Missing Link. Our Apologies!", "Looks Like You're Lost"]),
        ("Pantheon", vec!["The gods are wise, but do not know of the site which you seek."]),
        ("Readthedocs", vec!["is unknown to Read the Docs"]),
        ("Short.io", vec!["This domain is not configured on Short.io"]),
        ("Wix", vec!["Connect it to your Wix website in just a few easy steps", "Error ConnectYourDomain occurred"]),
        ("Ngrok", vec!["ngrok.io not found"]),
        ("Wordpress", vec!["Do you want to register "]),
    ]);

    let cname_overrides: HashMap<&str, Vec<&str>> = HashMap::from([
        ("Acquia", vec!["acquia-test.co"]),
        ("Campaign Monitor", vec!["createsend.com", "name.createsend.com"]),
        ("Canny", vec!["cname.canny.io"]),
        ("Cargo Collective", vec!["cargocollective.com", "subdomain.cargocollective.com"]),
        ("Fastly", vec!["fastly.net"]),
        ("Frontify", vec!["frontify.com"]),
        ("GetResponse", vec!["gr8.com"]),
        ("Github", vec!["github.io"]),
        ("Heroku", vec!["herokuapp.com"]),
        ("Intercom", vec!["custom.intercom.help"]),
        ("Instapage", vec!["pageserve.co", "secure.pageserve.co"]),
        ("Landingi", vec!["cname.landingi.com"]),
        ("Mashery", vec!["mashery.com"]),
        ("Microsoft Azure", vec!["trafficmanager.net"]),
        ("Netlify", vec!["cname.netlify.app", "cname.netlify.com", "netlify.com", "netlify.app"]),
        ("Pantheon", vec!["pantheonsite.io"]),
        ("Pingdom", vec!["stats.pingdom.com"]),
        ("Readthedocs", vec!["readthedocs.io"]),
        ("Shopify", vec!["myshopify.com"]),
        ("Short.io", vec!["cname.short.io"]),
        ("Smartling", vec!["smartling.com"]),
        ("Smugsmug", vec!["domains.smugmug.com"]),
        ("Tilda", vec!["tilda.ws"]),
        ("Tumblr", vec!["domains.tumblr.com"]),
        ("Unbounce", vec!["unbouncepages.com"]),
        ("UserVoice", vec!["uservoice.com"]),
        ("Webflow", vec!["proxy.webflow.com", "proxy-ssl.webflow.com"]),
        ("Wix", vec!["wixdns.net"]),
        ("Vercel", vec!["vercel.com", "cname.vercel-dns.com"]),
        ("AWS/S3", vec![
            "s3-accelerate.amazonaws.com",
            "s3-accelerate.dualstack.amazonaws.com",
            "s3-website-<region>.amazonaws.com",
            "s3.<region>.amazonaws.com",
        ]),
    ]);

    let a_overrides: HashMap<&str, Vec<&str>> = HashMap::from([
        ("Github", vec!["185.199.108.153", "185.199.109.153", "185.199.110.153", "185.199.111.153"]),
        ("Fastly", vec!["151.101.0.0/16"]),
        ("Pantheon", vec!["23.185.0.0/16"]),
        ("Vercel", vec!["76.76.21.21"]),
    ]);

    let aaaa_overrides: HashMap<&str, Vec<&str>> = HashMap::from([
        ("Github", vec!["2606:50c0:8000::153", "2606:50c0:8001::153", "2606:50c0:8002::153", "2606:50c0:8003::153"]),
        ("Fastly", vec!["2a04:4e42::/32"]),
        ("Pantheon", vec!["2620:12a:8000::/48"]),
    ]);

    let mut result = Vec::new();
    let mut seen_services = HashSet::new();

    for mut fp in base {
        if edge_case_overrides.contains(fp.service.as_str()) {
            fp.status = "Edge case".to_string();
        }
        if let Some(texts) = fp_overrides.get(fp.service.as_str()) {
            for t in texts {
                if !fp.fingerprint.iter().any(|x| x == t) {
                    fp.fingerprint.push((*t).to_string());
                }
            }
        }
        if let Some(cnames) = cname_overrides.get(fp.service.as_str()) {
            if fp.service == "AWS/S3" {
                for ep in cnames {
                    if ep.contains("<region>") {
                        for r in AWS_REGIONS {
                            fp.cname.push(ep.replace("<region>", r));
                        }
                    } else {
                        fp.cname.push((*ep).to_string());
                    }
                }
            } else {
                for c in cnames {
                    fp.cname.push((*c).to_string());
                }
            }
        }
        if fp.service == "Smugsmug" {
            fp.nxdomain = true;
        }
        if let Some(ips) = a_overrides.get(fp.service.as_str()) {
            fp.a.extend(ips.iter().map(|s| (*s).to_string()));
        }
        if let Some(ips) = aaaa_overrides.get(fp.service.as_str()) {
            fp.aaaa.extend(ips.iter().map(|s| (*s).to_string()));
        }

        normalize_fp_patterns(&mut fp);

        if fp.status.eq_ignore_ascii_case("not vulnerable") {
            continue;
        }
        if exclude_unlikely && fp.status.eq_ignore_ascii_case("edge case") {
            continue;
        }
        seen_services.insert(fp.service.to_lowercase());
        result.push(fp);
    }

    for mut fp in custom {
        normalize_fp_patterns(&mut fp);
        if fp.status.eq_ignore_ascii_case("not vulnerable")
            || seen_services.contains(&fp.service.to_lowercase())
        {
            continue;
        }
        if exclude_unlikely && fp.status.eq_ignore_ascii_case("edge case") {
            continue;
        }
        seen_services.insert(fp.service.to_lowercase());
        result.push(fp);
    }

    result
}

fn normalize_fp_patterns(fp: &mut Fingerprint) {
    fp.cname = fp
        .cname
        .iter()
        .map(|c| c.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    fp.cname.sort();
    fp.cname.dedup();
}

/// Strict DNS suffix match: `cname` must equal `pattern` or be a subdomain of `pattern`.
/// Prevents substring false positives such as `github.io.example.com` matching `github.io`.
pub fn matches_cname(cname: &str, pattern: &str) -> bool {
    let c = cname.trim().trim_end_matches('.').to_ascii_lowercase();
    let p = pattern.trim().trim_matches('.').to_ascii_lowercase();
    if c.is_empty() || p.is_empty() {
        return false;
    }
    c == p || c.ends_with(&format!(".{p}"))
}

/// Strict IP/CIDR match: supports exact IPv4/IPv6 or CIDR notation (e.g. `151.101.0.0/16`).
pub fn matches_ip(ip_str: &str, pattern: &str) -> bool {
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let pat = pattern.trim();
    if let Ok(net) = pat.parse::<IpNet>() {
        return net.contains(&ip);
    }
    if let Ok(target_ip) = pat.parse::<IpAddr>() {
        return ip == target_ip;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_strict_cname_matching() {
        assert!(matches_cname("foo.github.io.", "github.io"));
        assert!(matches_cname("github.io", ".github.io"));
        assert!(!matches_cname("github.io.attacker.com", "github.io"));
        assert!(!matches_cname("mygithub.io", "github.io"));
    }

    #[test]
    fn test_strict_ip_matching() {
        assert!(matches_ip("151.101.1.69", "151.101.0.0/16"));
        assert!(matches_ip("76.76.21.21", "76.76.21.21"));
        assert!(!matches_ip("10.151.101.1", "151.101.0.0/16"));
    }

    #[test]
    fn test_embedded_fingerprints_load() {
        let base: Vec<Fingerprint> = serde_json::from_str(EMBEDDED_BASE_FINGERPRINTS).unwrap();
        let custom: Vec<Fingerprint> = serde_json::from_str(EMBEDDED_CUSTOM_FINGERPRINTS).unwrap();
        let merged = merge_and_curate(base, custom, false);
        assert!(merged.len() > 70);
    }
}
