use crate::protocol::ClientReport;
use anyhow::{Context, Result};
use maxminddb::Reader;
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, net::IpAddr, path::Path, str::FromStr};

pub const SCORE_RESTRICTED:u8=100;
pub const SCORE_UNKNOWN:u8=40;
pub const SCORE_CONFLICT:u8=50;
pub const SCORE_ANONYMOUS:u8=40;
pub const SCORE_HOSTING:u8=25;
pub const SCORE_CHANGED:u8=25;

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
    pub fn evaluate(&self, net: &Network, report: Option<&ClientReport>) -> Evaluation {
        let mut reasons = Vec::new();
        let mut score = 0;
        let blocked = [&net.country, &net.alternate_country].into_iter().flatten().any(|x| self.blocked.contains(x));
        let not_allowed = !self.allowed.is_empty() && [&net.country, &net.alternate_country].into_iter().flatten().any(|x| !self.allowed.contains(x));
        if blocked || not_allowed { score = SCORE_RESTRICTED; reasons.push("region_restricted".into()); }
        if net.country.is_none() { score = score.max(SCORE_UNKNOWN); reasons.push("country_unknown".into()); }
        if net.country_conflict { score = score.max(SCORE_CONFLICT); reasons.push("country_sources_disagree".into()); if let Some(other)=&net.alternate_country { reasons.push(format!("alternate_country:{other}")); } }
        if net.anonymous { score = score.max(SCORE_ANONYMOUS); reasons.push("anonymous_network".into()); }
        if net.hosting { score = score.max(SCORE_HOSTING); reasons.push("hosting_network".into()); }
        if !net.reputation_known { reasons.push("reputation_unavailable".into()); }
        // Client-side signals never independently change a regional access decision.
        if report.is_some_and(|r| r.proxy_env_present) { reasons.push("client_proxy_env_advisory".into()); }
        if report.is_some_and(|r| r.vpn_interface_hint == Some(true)) { reasons.push("client_vpn_interface_advisory".into()); }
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
            e.score = e.score.max(SCORE_CHANGED);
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
#[derive(Deserialize)] struct AsnRecord { autonomous_system_number: Option<u32> }
#[derive(Default, Deserialize)] #[serde(default)] struct AnonymousRecord {
    is_anonymous: bool, is_anonymous_vpn: bool, is_hosting_provider: bool,
    is_public_proxy: bool, is_residential_proxy: bool, is_tor_exit_node: bool,
}
pub struct GeoDb {
    country: Option<Reader<Vec<u8>>>, asn: Option<Reader<Vec<u8>>>, anon: Option<Reader<Vec<u8>>>,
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
        Ok(Self { country, asn, anon })
    }
    pub fn lookup(&self, ip: IpAddr, trusted_country: Option<&str>) -> Network {
        let local = self.country.as_ref().and_then(|r| r.lookup::<CountryRecord>(ip).ok()).and_then(|x| x.country?.iso_code).and_then(|x| country_code(&x));
        let edge = trusted_country.and_then(country_code);
        let country_conflict = local.as_ref().zip(edge.as_ref()).is_some_and(|(a,b)| a != b);
        // Preserve both sources; the policy checks every configured blocked/allowed country.
        let alternate_country = if country_conflict { edge.clone() } else { None };
        let (country, country_source) = if local.is_some() { (local, Some("maxmind".into())) }
        else if edge.is_some() { (edge, Some("cloudflare".into())) } else { (None, None) };
        let asn = self.asn.as_ref().and_then(|r| r.lookup::<AsnRecord>(ip).ok()).and_then(|x| x.autonomous_system_number);
        // Anonymous IP databases are sparse: AddressNotFound in a loaded DB means no listed match,
        // not proof that the network is residential or that no VPN exists.
        let (rep, reputation_known) = match self.anon.as_ref().map(|r| r.lookup::<AnonymousRecord>(ip)) {
            Some(Ok(x)) => (x, true),
            Some(Err(maxminddb::MaxMindDBError::AddressNotFoundError(_))) => (AnonymousRecord::default(), true),
            _ => (AnonymousRecord::default(), false),
        };
        Network { country, country_source, alternate_country, asn, hosting: rep.is_hosting_provider,
            anonymous: rep.is_anonymous || rep.is_anonymous_vpn || rep.is_public_proxy || rep.is_residential_proxy || rep.is_tor_exit_node,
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
}
