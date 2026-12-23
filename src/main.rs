mod availability;
mod banner;
mod cli;
mod dns;
mod fingerprints;
mod models;
mod scanner;

use anyhow::Result;
use availability::AvailabilityChecker;
use clap::Parser;
use cli::Cli;
use colored::Colorize;
use dns::build_resolver;
use fingerprints::load_fingerprints;
use futures::stream::{self, StreamExt};
use models::{Confidence, Finding};
use scanner::Scanner;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Mutex;

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    if !cli.quiet {
        banner::print_banner();
    }

    let raw_domains = collect_domains(&cli)?;
    if raw_domains.is_empty() {
        eprintln!("{}", "No valid domains provided. Use -d <domain> or -l <file>.".red());
        std::process::exit(2);
    }

    let mut domains: Vec<String> = raw_domains
        .into_iter()
        .map(|d| {
            d.trim()
                .trim_start_matches("http://")
                .trim_start_matches("https://")
                .trim_end_matches('/')
                .to_ascii_lowercase()
        })
        .filter(|d| AvailabilityChecker::is_valid_domain(d))
        .collect();
    domains.sort();
    domains.dedup();

    if !cli.quiet {
        println!(
            "[*] Loaded {} unique valid domains (threads: {}, timeout: {}s)",
            domains.len(),
            cli.threads.max(1),
            cli.timeout
        );
    }

    let custom_resolvers = load_resolvers(&cli)?;
    let resolver = build_resolver(&custom_resolvers, cli.timeout);

    let timeout_dur = std::time::Duration::from_secs(cli.timeout);
    let http_client = reqwest::Client::builder()
        .timeout(timeout_dur)
        .danger_accept_invalid_certs(true)
        .user_agent("LetmetakeOverIT/0.1.0")
        .build()?;

    let http_client_no_redirect = reqwest::Client::builder()
        .timeout(timeout_dur)
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("LetmetakeOverIT/0.1.0")
        .build()?;

    let fingerprints = load_fingerprints(cli.exclude_unlikely, cli.update_fingerprints, &http_client).await?;
    if !cli.quiet {
        println!("[*] Loaded {} curated fingerprints\n", fingerprints.len());
    }

    let availability = AvailabilityChecker::new(http_client.clone(), cli.timeout);
    let scanner = Scanner::new(
        resolver,
        http_client,
        http_client_no_redirect,
        availability,
        fingerprints,
        cli.clone(),
    );

    let out_file = if let Some(path) = &cli.output {
        Some(Arc::new(Mutex::new(std::fs::File::create(path)?)))
    } else {
        None
    };

    let start = Instant::now();
    let total = domains.len();
    let processed = Arc::new(AtomicUsize::new(0));
    let found_count = Arc::new(AtomicUsize::new(0));

    let concurrency = cli.threads.max(1);
    let verbose = cli.verbose;
    let json_mode = cli.json;

    stream::iter(domains)
        .map(|domain| {
            let scanner = Arc::clone(&scanner);
            let out_file = out_file.clone();
            let processed = Arc::clone(&processed);
            let found_count = Arc::clone(&found_count);
            async move {
                let res = scanner.scan_domain(&domain).await;
                processed.fetch_add(1, Ordering::Relaxed);
                if let Some(finding) = res {
                    found_count.fetch_add(1, Ordering::Relaxed);
                    emit_finding(&finding, json_mode, out_file.as_ref()).await;
                } else if verbose && !json_mode {
                    println!("[-] {domain}");
                }
            }
        })
        .buffer_unordered(concurrency)
        .collect::<Vec<()>>()
        .await;

    if !cli.quiet {
        let elapsed = start.elapsed().as_secs_f64();
        let hits = found_count.load(Ordering::Relaxed);
        let done = processed.load(Ordering::Relaxed);
        println!(
            "\n[*] Done in {:.2}s | {}/{} domains checked | {} potential/confirmed findings",
            elapsed, done, total, hits
        );
    }

    Ok(())
}

async fn emit_finding(
    finding: &Finding,
    json_mode: bool,
    out_file: Option<&Arc<Mutex<std::fs::File>>>,
) {
    let line = if json_mode {
        serde_json::to_string(finding).unwrap_or_default()
    } else {
        let badge = match finding.confidence {
            Confidence::Confirmed => "[CONFIRMED]".bright_red().bold().to_string(),
            Confidence::Potential => "[POTENTIAL]".yellow().bold().to_string(),
            Confidence::Unlikely => "[UNLIKELY]".dimmed().to_string(),
        };
        format!(
            "{badge} [{}] {} ({}) — {}",
            finding.service.cyan(),
            finding.domain.bold(),
            finding.record_type,
            finding.evidence
        )
    };

    println!("{line}");

    if let Some(file_lock) = out_file {
        let plain = if json_mode {
            line
        } else {
            format!(
                "[{}] [{}] {} ({}) — {}",
                finding.confidence, finding.service, finding.domain, finding.record_type, finding.evidence
            )
        };
        let mut f = file_lock.lock().await;
        let _ = writeln!(f, "{plain}");
    }
}

fn collect_domains(cli: &Cli) -> Result<Vec<String>> {
    if let Some(d) = &cli.domain {
        return Ok(vec![d.clone()]);
    }
    if let Some(path) = &cli.list {
        if path.as_os_str() == "-" {
            let stdin = io::stdin();
            return Ok(stdin.lock().lines().map_while(Result::ok).collect());
        }
        let content = std::fs::read_to_string(path)?;
        return Ok(content.lines().map(|l| l.to_string()).collect());
    }
    Ok(vec![])
}

fn load_resolvers(cli: &Cli) -> Result<Vec<SocketAddr>> {
    let Some(path) = &cli.resolvers else {
        return Ok(vec![]);
    };
    let content = std::fs::read_to_string(path)?;
    let addrs = content
        .lines()
        .filter_map(|line| {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                return None;
            }
            if l.contains(':') {
                l.parse::<SocketAddr>().ok()
            } else {
                format!("{l}:53").parse::<SocketAddr>().ok()
            }
        })
        .collect();
    Ok(addrs)
}
