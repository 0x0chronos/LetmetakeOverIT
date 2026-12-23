use psl::Psl;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, RwLock};
use tokio::time::{timeout, Duration};

pub struct AvailabilityChecker {
    client: reqwest::Client,
    cache: RwLock<HashMap<String, Option<bool>>>,
    locks: Mutex<HashMap<String, Arc<Mutex<()>>>>,
    timeout_dur: Duration,
}

impl AvailabilityChecker {
    pub fn new(client: reqwest::Client, timeout_secs: u64) -> Self {
        Self {
            client,
            cache: RwLock::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
            timeout_dur: Duration::from_secs(timeout_secs),
        }
    }

    pub fn registrable_domain(domain: &str) -> Option<String> {
        let clean = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if clean.is_empty() {
            return None;
        }
        let d = psl::List.domain(clean.as_bytes())?;
        std::str::from_utf8(d.as_bytes())
            .ok()
            .map(|s| s.to_string())
    }

    pub fn is_valid_domain(domain: &str) -> bool {
        Self::registrable_domain(domain).is_some()
    }

    /// Returns `Some(true)` if the registrable domain is confirmed available for registration,
    /// `Some(false)` if registered, or `None` if lookup was inconclusive.
    pub async fn is_domain_available(&self, domain: &str) -> Option<bool> {
        let registrable = Self::registrable_domain(domain)?;

        if let Some(cached) = self.cache.read().await.get(&registrable).copied() {
            return cached;
        }

        let domain_lock = {
            let mut locks = self.locks.lock().await;
            locks
                .entry(registrable.clone())
                .or_insert_with(|| Arc::new(Mutex::new(())))
                .clone()
        };

        let _guard = domain_lock.lock().await;

        if let Some(cached) = self.cache.read().await.get(&registrable).copied() {
            return cached;
        }

        let res = match self.check_rdap(&registrable).await {
            Some(v) => Some(v),
            None => self.check_whois(&registrable).await,
        };

        self.cache.write().await.insert(registrable, res);
        res
    }

    async fn check_rdap(&self, registrable: &str) -> Option<bool> {
        let url = format!("https://rdap.org/domain/{registrable}");
        let resp = timeout(self.timeout_dur, self.client.get(&url).send())
            .await
            .ok()?
            .ok()?;

        match resp.status().as_u16() {
            404 => Some(true),
            200 => Some(false),
            _ => None,
        }
    }

    async fn check_whois(&self, registrable: &str) -> Option<bool> {
        let tld = registrable.rsplit('.').next()?;
        let whois_server = match tld {
            "com" | "net" => "whois.verisign-grs.com",
            "org" => "whois.pir.org",
            "io" => "whois.nic.io",
            "co" => "whois.nic.co",
            "uk" => "whois.nic.uk",
            "br" => "whois.registro.br",
            _ => "whois.iana.org",
        };

        let addr = format!("{whois_server}:43");
        let mut stream = timeout(self.timeout_dur, TcpStream::connect(&addr))
            .await
            .ok()?
            .ok()?;

        let query = format!("{registrable}\r\n");
        timeout(self.timeout_dur, stream.write_all(query.as_bytes()))
            .await
            .ok()?
            .ok()?;

        let mut buf = Vec::new();
        let _ = timeout(self.timeout_dur, stream.read_to_end(&mut buf)).await;
        let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
        if text.trim().is_empty() {
            return None;
        }

        let unregistered_markers = [
            "no match for",
            "not found",
            "no entries found",
            "no data found",
            "domain not found",
            "status: free",
            "status: available",
        ];
        for m in unregistered_markers {
            if text.contains(m) {
                return Some(true);
            }
        }

        let registered_markers = [
            "domain name:",
            "registry domain id:",
            "registrar:",
            "name server:",
            "creation date:",
        ];
        for m in registered_markers {
            if text.contains(m) {
                return Some(false);
            }
        }

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registrable_domain() {
        assert_eq!(
            AvailabilityChecker::registrable_domain("sub.a.example.co.uk."),
            Some("example.co.uk".to_string())
        );
        assert_eq!(
            AvailabilityChecker::registrable_domain("app.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(AvailabilityChecker::registrable_domain("localhost"), None);
    }
}
