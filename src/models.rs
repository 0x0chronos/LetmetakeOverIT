use serde::{Deserialize, Deserializer, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Confidence {
    Confirmed,
    Potential,
    Unlikely,
}

impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Confidence::Confirmed => write!(f, "CONFIRMED"),
            Confidence::Potential => write!(f, "POTENTIAL"),
            Confidence::Unlikely => write!(f, "UNLIKELY"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum MatchedRecord {
    Cname,
    A,
    Aaaa,
    Ns,
    Srv,
    Domain,
    None,
}

impl std::fmt::Display for MatchedRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MatchedRecord::Cname => write!(f, "CNAME"),
            MatchedRecord::A => write!(f, "A"),
            MatchedRecord::Aaaa => write!(f, "AAAA"),
            MatchedRecord::Ns => write!(f, "NS"),
            MatchedRecord::Srv => write!(f, "SRV"),
            MatchedRecord::Domain => write!(f, "DOMAIN"),
            MatchedRecord::None => write!(f, "NONE"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MatchedLocation {
    NxDomain,
    HttpBody,
    HttpStatus,
    DomainAvailable,
    CnameChainAvailable,
    DanglingNs,
    CloudCidr,
    DanglingSrv,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fingerprint {
    #[serde(default)]
    pub cname: Vec<String>,
    #[serde(default)]
    pub a: Vec<String>,
    #[serde(default)]
    pub aaaa: Vec<String>,
    #[serde(default, deserialize_with = "deserialize_single_or_vec")]
    pub fingerprint: Vec<String>,
    pub http_status: Option<u16>,
    #[serde(default)]
    pub nxdomain: bool,
    pub service: String,
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub vulnerable: bool,
}

fn deserialize_single_or_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum SingleOrVec {
        Single(String),
        Vec(Vec<String>),
        Null,
    }

    match SingleOrVec::deserialize(deserializer)? {
        SingleOrVec::Single(s) => Ok(if s.is_empty() { vec![] } else { vec![s] }),
        SingleOrVec::Vec(v) => Ok(v.into_iter().filter(|s| !s.is_empty()).collect()),
        SingleOrVec::Null => Ok(vec![]),
    }
}

#[derive(Debug, Clone, Default)]
pub struct DnsResolution {
    pub cnames: Vec<String>,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ns_records: Vec<String>,
    pub is_nxdomain: bool,
    pub nxdomain_target: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub domain: String,
    pub service: String,
    pub confidence: Confidence,
    pub record_type: MatchedRecord,
    pub location: MatchedLocation,
    pub evidence: String,
    pub cnames: Vec<String>,
    pub a_records: Vec<String>,
    pub aaaa_records: Vec<String>,
    pub ns_records: Vec<String>,
}
