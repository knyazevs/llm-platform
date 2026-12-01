use crate::protocol::ClientReport;
use anyhow::{Context, Result};
use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, path::Path, str::FromStr};

pub const SCORE_RESTRICTED:u8=100;
pub const SCORE_COUNTRY_BLOCKED:u8=50;
pub const SCORE_RULE_MATCH:u8=50;
pub const SCORE_UNKNOWN:u8=40;
pub const SCORE_CONFLICT:u8=50;
pub const SCORE_ANONYMOUS:u8=40;
pub const SCORE_HOSTING:u8=25;
pub const SCORE_CHANGED:u8=25;
pub const SCORE_CLIENT_TIMEZONE:u8=15;
pub const SCORE_CLIENT_TZ_MISMATCH:u8=15;
pub const SCORE_CLIENT_LOCALE:u8=10;
pub const SCORE_CLIENT_VPN:u8=15;
pub const SCORE_CLIENT_PROXY:u8=10;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode { Shadow, Enforce, Strict }
impl FromStr for Mode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> { match s.to_ascii_lowercase().as_str() {
        "shadow" => Ok(Self::Shadow), "enforce" => Ok(Self::Enforce), "strict" => Ok(Self::Strict),
        _ => anyhow::bail!("POLICY_MODE must be shadow, enforce or strict"),
    } }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision { Allow, Verify, Deny }
impl Decision { pub fn as_str(self) -> &'static str { match self { Self::Allow => "allow", Self::Verify => "verify", Self::Deny => "deny" } } }
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub country: Option<String>,
    pub country_source: Option<String>,
    pub alternate_country: Option<String>,
    pub asn: Option<u32>,
    pub hosting: bool,
    pub anonymous: bool,
    pub reputation_known: bool,
    pub country_conflict: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Evaluation { pub decision: Decision, pub effective: Decision, pub score: u8, pub reasons: Vec<String> }
#[derive(Clone)]
pub struct Policy {
    pub mode: Mode,
    pub blocked: HashSet<String>,
    pub allowed: HashSet<String>,
    pub verify_anonymous: bool,
    pub verify_country_change: bool,
}
impl Policy {
    pub fn is_restricted_country(&self, c: &str) -> bool {
        self.blocked.contains(c) || (!self.allowed.is_empty() && !self.allowed.contains(c))
    }
    pub fn evaluate(&self, net: &Network, report: Option<&ClientReport>) -> Evaluation {
        let mut reasons = Vec::new();
        let mut score: u8 = 0;
        let blocked = [&net.country, &net.alternate_country].into_iter().flatten().any(|x| self.blocked.contains(x));
        let not_allowed = !self.allowed.is_empty() && [&net.country, &net.alternate_country].into_iter().flatten().any(|x| !self.allowed.contains(x));
        if blocked || not_allowed {
            score = score.saturating_add(SCORE_COUNTRY_BLOCKED).saturating_add(SCORE_RULE_MATCH);
            reasons.push("region_restricted".into());
        }
        if net.country.is_none() { score = score.saturating_add(SCORE_UNKNOWN); reasons.push("country_unknown".into()); }
        if net.country_conflict { score = score.saturating_add(SCORE_CONFLICT); reasons.push("country_sources_disagree".into()); if let Some(other)=&net.alternate_country { reasons.push(format!("alternate_country:{other}")); } }
        if net.anonymous { score = score.saturating_add(SCORE_ANONYMOUS); reasons.push("anonymous_network".into()); }
        if net.hosting { score = score.saturating_add(SCORE_HOSTING); reasons.push("hosting_network".into()); }
        if !net.reputation_known { reasons.push("reputation_unavailable".into()); }
        // Client-side signals contribute advisory risk points, never independently changing access decisions.
        if let Some(r) = report {
            if r.timezone.as_deref().and_then(timezone_country).is_some_and(|c| self.is_restricted_country(c)) {
                score = score.saturating_add(SCORE_CLIENT_TIMEZONE);
            }
            if timezone_mismatch(net.country.as_deref(), r.timezone.as_deref()) == Some(true) {
                score = score.saturating_add(SCORE_CLIENT_TZ_MISMATCH);
                reasons.push("client_timezone_mismatch_advisory".into());
            }
            if r.locale.as_deref().and_then(locale_country).is_some_and(|c| self.is_restricted_country(c)) {
                score = score.saturating_add(SCORE_CLIENT_LOCALE);
            }
            if r.proxy_env_present {
                score = score.saturating_add(SCORE_CLIENT_PROXY);
                reasons.push("client_proxy_env_advisory".into());
            }
            if r.vpn_interface_hint == Some(true) {
                score = score.saturating_add(SCORE_CLIENT_VPN);
                reasons.push("client_vpn_interface_advisory".into());
            }
        }
        score = score.min(100);
        let decision = if blocked || not_allowed { Decision::Deny }
            else if net.country.is_none() || net.country_conflict || (self.verify_anonymous && net.anonymous)
                || (self.mode == Mode::Strict && (!net.reputation_known || net.hosting || net.anonymous)) { Decision::Verify }
            else { Decision::Allow };
        let effective = if self.mode == Mode::Shadow { Decision::Allow } else { decision };
        if reasons.is_empty() { reasons.push("no_restrictions_detected".into()); }
        Evaluation { decision, effective, score, reasons }
    }
    /// Enrollment may create an identity for manual review, never a session.
    pub fn apply_enrollment(&self, mut e: Evaluation, net: &Network, enrollment: bool) -> Evaluation {
        if enrollment && e.effective == Decision::Verify && net.country.is_some() && net.asn.is_some() && !net.country_conflict && (self.mode != Mode::Strict || net.reputation_known) {
            e.reasons.push("enrollment_only_pending_review".into()); e.effective = Decision::Allow;
        }
        e
    }
    /// Apply account history and an administrator approval, never overriding a prohibited or unknown region.
    pub fn apply_review(&self, mut e: Evaluation, net: &Network, changed: bool, approved: bool) -> Evaluation {
        if changed {
            e.reasons.push("country_changed_since_session_advisory".into());
            e.score = e.score.saturating_add(SCORE_CHANGED).min(100);
            if self.verify_country_change && e.decision == Decision::Allow { e.decision = Decision::Verify; }
        }
        if approved && e.decision == Decision::Verify && net.country.is_some() && net.asn.is_some() && !net.country_conflict
            && (self.mode != Mode::Strict || net.reputation_known) {
            e.reasons.push("scoped_review_approved".into());
            e.decision = Decision::Allow;
        }
        e.effective = if self.mode == Mode::Shadow { Decision::Allow } else { e.decision };
        e
    }
}
// Own deserialization structs keep the MaxMind schema surface small.
#[derive(Deserialize)] struct CountryRecord { country: Option<CountryCode> }
#[derive(Deserialize)] struct CountryCode { iso_code: Option<String> }
#[derive(Deserialize)] struct AsnRecord {
    autonomous_system_number: Option<u32>,
    autonomous_system_organization: Option<String>,
}
#[derive(Default, Deserialize)] #[serde(default)] struct AnonymousRecord {
    is_anonymous: bool, is_anonymous_vpn: bool, is_hosting_provider: bool,
    is_public_proxy: bool, is_residential_proxy: bool, is_tor_exit_node: bool,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CidrNet {
    V4(u32, u32),
    V6(u128, u128),
}
impl CidrNet {
    pub fn parse(s: &str) -> Option<Self> {
        let s = s.trim();
        if let Some((ip_s, pfx_s)) = s.split_once('/') {
            let ip: IpAddr = ip_s.trim().parse().ok()?;
            let pfx: u32 = pfx_s.trim().parse().ok()?;
            match ip {
                IpAddr::V4(v4) if pfx <= 32 => {
                    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
                    Some(Self::V4(u32::from(v4) & mask, mask))
                }
                IpAddr::V6(v6) if pfx <= 128 => {
                    let mask = if pfx == 0 { 0 } else { !0u128 << (128 - pfx) };
                    Some(Self::V6(u128::from(v6) & mask, mask))
                }
                _ => None,
            }
        } else {
            match s.parse::<IpAddr>().ok()? {
                IpAddr::V4(v4) => Some(Self::V4(u32::from(v4), !0u32)),
                IpAddr::V6(v6) => Some(Self::V6(u128::from(v6), !0u128)),
            }
        }
    }
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4(net, mask), IpAddr::V4(v4)) => (u32::from(v4) & mask) == net,
            (Self::V6(net, mask), IpAddr::V6(v6)) => (u128::from(v6) & mask) == net,
            _ => false,
        }
    }
}
pub struct GeoDb {
    country: Option<Reader<Vec<u8>>>, asn: Option<Reader<Vec<u8>>>, anon: Option<Reader<Vec<u8>>>,
    tor_exits: HashSet<IpAddr>,
    vpn_cidrs: Vec<CidrNet>,
}
pub fn timezone_country(tz: &str) -> Option<&'static str> {
    match tz.trim() {
        "Europe/Moscow" | "Europe/Kaliningrad" | "Europe/Samara" | "Europe/Volgograd"
        | "Europe/Saratov" | "Europe/Astrakhan" | "Europe/Ulyanovsk" | "Europe/Kirov"
        | "Asia/Yekaterinburg" | "Asia/Omsk" | "Asia/Novosibirsk" | "Asia/Barnaul"
        | "Asia/Tomsk" | "Asia/Novokuznetsk" | "Asia/Krasnoyarsk" | "Asia/Irkutsk"
        | "Asia/Chita" | "Asia/Yakutsk" | "Asia/Khandyga" | "Asia/Vladivostok"
        | "Asia/Ust-Nera" | "Asia/Magadan" | "Asia/Sakhalin" | "Asia/Srednekolymsk"
        | "Asia/Kamchatka" | "Asia/Anadyr" => Some("RU"),
        "Europe/Berlin" | "Europe/Busingen" => Some("DE"),
        "Europe/Amsterdam" => Some("NL"),
        "Europe/London" => Some("GB"),
        "Europe/Paris" => Some("FR"),
        "Europe/Warsaw" => Some("PL"),
        "Europe/Kyiv" | "Europe/Kiev" | "Europe/Uzhgorod" | "Europe/Zaporozhye" | "Europe/Simferopol" => Some("UA"),
        "Europe/Minsk" => Some("BY"),
        "Asia/Almaty" | "Asia/Qyzylorda" | "Asia/Qostanay" | "Asia/Aqtobe" | "Asia/Aqtau" | "Asia/Atyrau" | "Asia/Oral" => Some("KZ"),
        "Asia/Tashkent" | "Asia/Samarkand" => Some("UZ"),
        "Asia/Tbilisi" => Some("GE"),
        "Asia/Yerevan" => Some("AM"),
        "Asia/Baku" => Some("AZ"),
        "Asia/Bishkek" => Some("KG"),
        "Asia/Dushanbe" => Some("TJ"),
        "Asia/Ashgabat" => Some("TM"),
        "Europe/Istanbul" | "Asia/Istanbul" => Some("TR"),
        "Europe/Helsinki" => Some("FI"),
        "Europe/Stockholm" => Some("SE"),
        "Europe/Oslo" => Some("NO"),
        "Europe/Copenhagen" => Some("DK"),
        "Europe/Zurich" => Some("CH"),
        "Europe/Vienna" => Some("AT"),
        "Europe/Brussels" => Some("BE"),
        "Europe/Madrid" | "Atlantic/Canary" | "Africa/Ceuta" => Some("ES"),
        "Europe/Rome" => Some("IT"),
        "Europe/Lisbon" | "Atlantic/Madeira" | "Atlantic/Azores" => Some("PT"),
        "Europe/Prague" => Some("CZ"),
        "Europe/Budapest" => Some("HU"),
        "Europe/Bucharest" => Some("RO"),
        "Europe/Sofia" => Some("BG"),
        "Europe/Athens" => Some("GR"),
        "Europe/Belgrade" => Some("RS"),
        "Europe/Riga" => Some("LV"),
        "Europe/Tallinn" => Some("EE"),
        "Europe/Vilnius" => Some("LT"),
        "Europe/Chisinau" => Some("MD"),
        "Europe/Dublin" => Some("IE"),
        "Asia/Dubai" => Some("AE"),
        "Asia/Jerusalem" | "Asia/Tel_Aviv" => Some("IL"),
        "Asia/Tokyo" => Some("JP"),
        "Asia/Seoul" => Some("KR"),
        "Asia/Shanghai" | "Asia/Urumqi" | "Asia/Hong_Kong" => Some("CN"),
        "Asia/Singapore" => Some("SG"),
        "Asia/Kolkata" | "Asia/Calcutta" => Some("IN"),
        "Asia/Bangkok" => Some("TH"),
        "Asia/Ho_Chi_Minh" | "Asia/Saigon" => Some("VN"),
        "Asia/Jakarta" | "Asia/Makassar" | "Asia/Jayapura" => Some("ID"),
        "Australia/Sydney" | "Australia/Melbourne" | "Australia/Brisbane" | "Australia/Perth" | "Australia/Adelaide" => Some("AU"),
        "Pacific/Auckland" => Some("NZ"),
        "America/Toronto" | "America/Vancouver" | "America/Edmonton" | "America/Winnipeg" | "America/Halifax" => Some("CA"),
        "America/Mexico_City" | "America/Cancun" | "America/Monterrey" | "America/Tijuana" => Some("MX"),
        "America/Sao_Paulo" | "America/Fortaleza" | "America/Manaus" => Some("BR"),
        "America/Argentina/Buenos_Aires" => Some("AR"),
        "America/New_York" | "America/Detroit" | "America/Chicago" | "America/Denver"
        | "America/Los_Angeles" | "America/Phoenix" | "America/Anchorage" | "Pacific/Honolulu" => Some("US"),
        _ => None,
    }
}
pub fn timezone_mismatch(country: Option<&str>, tz: Option<&str>) -> Option<bool> {
    let c = country?;
    let expected = tz.and_then(timezone_country)?;
    Some(!c.eq_ignore_ascii_case(expected))
}
pub fn locale_country(locale: &str) -> Option<&'static str> {
    let norm = locale.trim().replace('_', "-").to_ascii_lowercase();
    if norm == "ru" || norm.starts_with("ru-") || norm.ends_with("-ru") { Some("RU") }
    else if norm == "de" || norm.starts_with("de-") || norm.ends_with("-de") { Some("DE") }
    else if norm == "fr" || norm.starts_with("fr-") || norm.ends_with("-fr") { Some("FR") }
    else if norm == "uk" || norm.starts_with("uk-") || norm.ends_with("-ua") { Some("UA") }
    else if norm == "be" || norm.starts_with("be-") || norm.ends_with("-by") { Some("BY") }
    else if norm == "kk" || norm.starts_with("kk-") || norm.ends_with("-kz") { Some("KZ") }
    else if norm == "tr" || norm.starts_with("tr-") || norm.ends_with("-tr") { Some("TR") }
    else if norm.ends_with("-us") { Some("US") }
    else if norm.ends_with("-gb") { Some("GB") }
    else { None }
}
pub fn is_known_hosting_org(org: &str) -> bool {
    let lower = org.to_ascii_lowercase();
    ["hetzner", "digitalocean", "ovh", "amazon", "aws", "google", "microsoft", "oracle",
     "vultr", "linode", "akamai", "contabo", "aeza", "selectel", "scaleway", "choopa",
     "m247", "datacamp", "cdn77", "leaseweb", "tzulo", "hostinger", "ionos", "kamatera",
     "upcloud", "cherry servers", "servers.com", "melbikomas", "proton", "mullvad",
     "nordvpn", "expressvpn", "surfshark", "cloudflare"]
        .iter()
        .any(|kw| lower.contains(kw))
}
fn open_db(path: Option<&Path>) -> Result<Option<Reader<Vec<u8>>>> {
    path.map(|p| Reader::open_readfile(p).with_context(|| format!("cannot read MMDB {}", p.display()))).transpose()
}
pub fn country_code(s: &str) -> Option<String> {
    let s = s.trim().to_ascii_uppercase();
    if s.len() == 2 && s.bytes().all(|b| b.is_ascii_uppercase()) && !matches!(s.as_str(), "XX" | "T1" | "ZZ") { Some(s) } else { None }
}
impl GeoDb {
    pub fn open(country: Option<&Path>, asn: Option<&Path>, anon: Option<&Path>) -> Result<Self> {
        let country = open_db(country)?; let asn = open_db(asn)?; let anon = open_db(anon)?;
        for (db, kind) in [(&country, "Country"), (&asn, "ASN"), (&anon, "Anonymous")] {
            if let Some(db) = db { anyhow::ensure!(db.metadata.database_type.contains(kind), "wrong MMDB type; expected {kind}"); }
        }
        Ok(Self { country, asn, anon, tor_exits: HashSet::new(), vpn_cidrs: Vec::new() })
    }
    pub fn with_tor_exits(mut self, path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).with_context(|| format!("cannot read Tor exit list {}", path.display()))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') { continue; }
            if let Ok(ip) = trimmed.parse::<IpAddr>() { self.tor_exits.insert(ip); }
        }
        Ok(self)
    }
    pub fn with_vpn_cidrs(mut self, path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path).with_context(|| format!("cannot read VPN CIDR list {}", path.display()))?;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') { continue; }
            if let Some(net) = CidrNet::parse(trimmed) { self.vpn_cidrs.push(net); }
        }
        Ok(self)
    }
    pub fn lookup(&self, ip: IpAddr, trusted_country: Option<&str>) -> Network {
        let local = self.country.as_ref().and_then(|r| r.lookup::<CountryRecord>(ip).ok()).and_then(|x| x.country?.iso_code).and_then(|x| country_code(&x));
        let edge = trusted_country.and_then(country_code);
        let country_conflict = local.as_ref().zip(edge.as_ref()).is_some_and(|(a,b)| a != b);
        // Preserve both sources; the policy checks every configured blocked/allowed country.
        let alternate_country = if country_conflict { edge.clone() } else { None };
        let (country, country_source) = if local.is_some() { (local, Some("maxmind".into())) }
        else if edge.is_some() { (edge, Some("cloudflare".into())) } else { (None, None) };
        let asn_rec = self.asn.as_ref().and_then(|r| r.lookup::<AsnRecord>(ip).ok());
        let asn = asn_rec.as_ref().and_then(|x| x.autonomous_system_number);
        let asn_hosting = asn_rec.as_ref().and_then(|x| x.autonomous_system_organization.as_deref()).is_some_and(is_known_hosting_org);
        let is_tor = self.tor_exits.contains(&ip);
        let is_vpn_cidr = self.vpn_cidrs.iter().any(|c| c.contains(ip));
        // Anonymous IP databases are sparse: AddressNotFound in a loaded DB means no listed match,
        // not proof that the network is residential or that no VPN exists.
        let (rep, reputation_known) = match self.anon.as_ref().map(|r| r.lookup::<AnonymousRecord>(ip)) {
            Some(Ok(x)) => (x, true),
            Some(Err(maxminddb::MaxMindDBError::AddressNotFoundError(_))) => (AnonymousRecord::default(), true),
            _ => (AnonymousRecord::default(), false),
        };
        Network { country, country_source, alternate_country, asn, hosting: rep.is_hosting_provider || asn_hosting,
            anonymous: rep.is_anonymous || rep.is_anonymous_vpn || rep.is_public_proxy || rep.is_residential_proxy || rep.is_tor_exit_node || is_tor || is_vpn_cidr,
            reputation_known, country_conflict }
    }
}
#[cfg(test)] mod tests {
    use super::*;
    fn policy(mode: Mode) -> Policy { Policy { mode, blocked: ["RU".into()].into(), allowed: HashSet::new(), verify_anonymous: true, verify_country_change: false } }
    fn de() -> Network { Network { country: Some("DE".into()), reputation_known: true, ..Default::default() } }
    #[test] fn ru_is_denied() { let n = Network {country:Some("RU".into()),..Default::default()}; assert_eq!(policy(Mode::Enforce).evaluate(&n,None).effective,Decision::Deny); }
    #[test] fn shadow_only_observes() { let n=Network {country:Some("RU".into()),..Default::default()}; let e=policy(Mode::Shadow).evaluate(&n,None); assert_eq!(e.decision,Decision::Deny); assert_eq!(e.effective,Decision::Allow); }
    #[test] fn normal_de() { assert_eq!(policy(Mode::Enforce).evaluate(&de(),None).effective,Decision::Allow); }
    #[test] fn unknown_never_enforced_as_allow() { assert_eq!(policy(Mode::Enforce).evaluate(&Network::default(),None).effective,Decision::Verify); }
    #[test] fn vpn_review() { let n=Network {anonymous:true,..de()}; assert_eq!(policy(Mode::Enforce).evaluate(&n,None).effective,Decision::Verify); }
    #[test] fn strict_needs_rep() { let n=Network {reputation_known:false,..de()}; assert_eq!(policy(Mode::Strict).evaluate(&n,None).effective,Decision::Verify); }
    #[test] fn locale_is_not_location() { let r=ClientReport {version:"0.1".into(),os:"windows".into(),arch:"x86_64".into(),timezone:Some("Europe/Moscow".into()),locale:Some("ru-RU".into()),proxy_env_present:true,vpn_interface_hint:Some(true)}; assert_eq!(policy(Mode::Enforce).evaluate(&de(),Some(&r)).effective,Decision::Allow); }
    #[test] fn alternate_blocked_country_is_denied() { let mut p=policy(Mode::Enforce); p.blocked.insert("FR".into()); let n=Network{alternate_country:Some("FR".into()),country_conflict:true,..de()}; assert_eq!(p.evaluate(&n,None).decision,Decision::Deny); }
    #[test] fn approval_is_scoped_and_never_overrides_deny_or_conflict() {
        let p=policy(Mode::Enforce); let n=Network{anonymous:true,asn:Some(123),..de()};
        assert_eq!(p.apply_review(p.evaluate(&n,None),&n,false,true).effective,Decision::Allow);
        for n in [Network{country:Some("RU".into()),..n.clone()},Network{country_conflict:true,..n.clone()},Network{country:None,..n.clone()},Network{asn:None,..n.clone()}] {
            assert_ne!(p.apply_review(p.evaluate(&n,None),&n,false,true).effective,Decision::Allow);
        }
        let strict=policy(Mode::Strict); let n=Network{reputation_known:false,..n}; assert_eq!(strict.apply_review(strict.evaluate(&n,None),&n,false,true).effective,Decision::Verify);
    }
    #[test] fn changed_country_optional_review() { let mut p=policy(Mode::Enforce); p.verify_country_change=true; let n=Network{asn:Some(123),..de()}; assert_eq!(p.apply_review(p.evaluate(&n,None),&n,true,false).effective,Decision::Verify); assert_eq!(p.apply_review(p.evaluate(&n,None),&n,true,true).effective,Decision::Allow); }
    #[test] fn conflict_review() { let n=Network {country_conflict:true,..de()}; assert_eq!(policy(Mode::Enforce).evaluate(&n,None).effective,Decision::Verify); }
    #[test] fn hosting_org_and_timezone_mismatch() {
        assert!(is_known_hosting_org("Hetzner Online GmbH"));
        assert!(!is_known_hosting_org("Rostelecom PJSC"));
        assert_eq!(timezone_mismatch(Some("DE"), Some("Europe/Moscow")), Some(true));
        assert_eq!(timezone_mismatch(Some("RU"), Some("Europe/Moscow")), Some(false));
        let r = ClientReport { version:"0.1".into(), os:"windows".into(), arch:"x86_64".into(), timezone:Some("Europe/Moscow".into()), locale:None, proxy_env_present:false, vpn_interface_hint:None };
        let e = policy(Mode::Enforce).evaluate(&de(), Some(&r));
        assert!(e.reasons.contains(&"client_timezone_mismatch_advisory".to_string()));
        assert_eq!(e.effective, Decision::Allow);
        let c = CidrNet::parse("192.0.2.0/24").unwrap();
        assert!(c.contains("192.0.2.42".parse().unwrap()));
        assert!(!c.contains("192.0.3.1".parse().unwrap()));
        assert_eq!(timezone_country("Asia/Tokyo"), Some("JP"));
    }
}
