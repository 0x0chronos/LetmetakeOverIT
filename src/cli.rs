use clap::Parser;
use std::path::PathBuf;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "LetmetakeOverIT",
    version = "0.1.0",
    about = "High-precision subdomain takeover scanner — criada por Chronos"
)]
pub struct Cli {
    /// Single domain to check
    #[arg(short = 'd', long = "domain")]
    pub domain: Option<String>,

    /// File with list of domains (line-delimited, or '-' for stdin)
    #[arg(short = 'l', long = "list")]
    pub list: Option<PathBuf>,

    /// Output file for findings
    #[arg(short = 'o', long = "output")]
    pub output: Option<PathBuf>,

    /// Output findings as JSONL
    #[arg(long = "json")]
    pub json: bool,

    /// Number of concurrent domain checks
    #[arg(short = 't', long = "threads", default_value_t = 50)]
    pub threads: usize,

    /// Timeout in seconds for DNS/HTTP/RDAP requests
    #[arg(long = "timeout", default_value_t = 8)]
    pub timeout: u64,

    /// Custom DNS resolvers file (one IP or IP:port per line)
    #[arg(long = "resolvers")]
    pub resolvers: Option<PathBuf>,

    /// Exclude unlikely / edge-case findings
    #[arg(long = "exclude-unlikely", alias = "eu")]
    pub exclude_unlikely: bool,

    /// Check dangling NS delegations via direct SOA probes
    #[arg(long = "check-ns", default_value_t = true)]
    pub check_ns: bool,

    /// Check intermediate CNAME chain links for NXDOMAIN + available domain
    #[arg(long = "check-cname-chain", default_value_t = true)]
    pub check_cname_chain: bool,

    /// Check A records against known cloud provider CIDRs
    #[arg(long = "check-a-cidr")]
    pub check_a_cidr: bool,

    /// Check common SRV records for dangling targets
    #[arg(long = "check-srv")]
    pub check_srv: bool,

    /// Update fingerprints.json from can-i-take-over-xyz before scanning
    #[arg(long = "update-fingerprints")]
    pub update_fingerprints: bool,

    /// Print all checked domains (including non-vulnerable)
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,

    /// Quiet mode: suppress banner and progress, print only findings
    #[arg(short = 'q', long = "quiet")]
    pub quiet: bool,
}
