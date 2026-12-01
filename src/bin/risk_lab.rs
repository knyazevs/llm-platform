//! Offline regression and calibration harness. Uses the production Policy, no network/DB.
use anyhow::{Context, Result};
use clap::Parser;
use llm_platform::{policy::{Decision, Evaluation, Mode, Network, Policy}, protocol::ClientReport};
use serde::{Deserialize, Serialize};
use std::{collections::{HashSet, BTreeSet}, fs, path::PathBuf};

#[derive(Parser)]
#[command(version, about="Offline regional policy lab; synthetic fixtures only")]
struct Args {
    #[arg(long)] fixtures: Option<PathBuf>,
    #[arg(long)] json: bool,
    /// Fail if fixture expectations or safety invariants do not hold.
    #[arg(long)] check: bool,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    id: String,
    #[serde(default)] network: Network,
    #[serde(default)] report: Option<ClientReport>,
    #[serde(default)] changed: bool,
    #[serde(default)] approved: bool,
    expected: Expected,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Expected { shadow: Decision, enforce: Decision, strict: Decision }
impl Expected { fn for_mode(&self, m: Mode) -> Decision { match m { Mode::Shadow => self.shadow, Mode::Enforce => self.enforce, Mode::Strict => self.strict } } }
#[derive(Debug, Serialize)]
struct Row { id: String, mode: Mode, expected: Decision, evaluation: Evaluation, passed: bool }
#[derive(Debug, Serialize)]
struct Summary { mode: Mode, allow: usize, verify: usize, deny: usize, mismatches: usize }
#[derive(Debug, Serialize)]
struct Results { policy: &'static str, synthetic_only: bool, rows: Vec<Row>, summary: Vec<Summary> }
const BUILTIN: &str = include_str!("../../tests/fixtures/risk_cases.json");
const MODES: [Mode; 3] = [Mode::Shadow, Mode::Enforce, Mode::Strict];
fn policy(mode: Mode) -> Policy { Policy { mode, blocked: HashSet::from(["RU".into()]), allowed: HashSet::new(), verify_anonymous: true, verify_country_change: true } }
fn run(raw: &str) -> Result<Results> {
    let cases: Vec<Fixture> = serde_json::from_str(raw).context("invalid fixture JSON")?;
    anyhow::ensure!(!cases.is_empty() && cases.len() <= 1000, "expected 1..1000 fixtures");
    let mut ids = BTreeSet::new();
    for c in &cases {
        anyhow::ensure!(!c.id.is_empty() && c.id.len() <= 80 && c.id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b)) && ids.insert(&c.id), "invalid or duplicate fixture id");
        anyhow::ensure!(c.report.as_ref().map(ClientReport::valid).unwrap_or(true), "invalid client report: {}", c.id);
        anyhow::ensure!(!c.changed || c.network.country.is_some(), "country change requires known country: {}", c.id);
        for code in [&c.network.country, &c.network.alternate_country].into_iter().flatten() {
            anyhow::ensure!(llm_platform::policy::country_code(code).as_ref() == Some(code), "invalid country code: {}", c.id);
        }
        anyhow::ensure!(c.network.country_conflict == c.network.country.as_ref().zip(c.network.alternate_country.as_ref()).is_some_and(|(a,b)| a != b), "inconsistent country conflict: {}", c.id);
    }
    let mut rows = vec![]; let mut summary = vec![];
    for mode in MODES {
        let p = policy(mode);
        let mut s = Summary { mode, allow: 0, verify: 0, deny: 0, mismatches: 0 };
        for c in &cases {
            let e = p.apply_review(p.evaluate(&c.network, c.report.as_ref()), &c.network, c.changed, c.approved);
            let expected = c.expected.for_mode(mode);
            let baseline = p.apply_review(p.evaluate(&c.network, None), &c.network, c.changed, c.approved);
            let restricted = [&c.network.country, &c.network.alternate_country].into_iter().flatten().any(|x| x == "RU");
            let invariant = e.decision == baseline.decision && e.effective == baseline.effective
                && (mode != Mode::Shadow || e.effective == Decision::Allow)
                && (!restricted || (e.decision == Decision::Deny && (mode == Mode::Shadow || e.effective == Decision::Deny)));
            // Reconstruct the prior country used by the runtime report. A change
            // requires two known, different countries, just like the gateway.
            let previous = if c.changed { Some(if c.network.country.as_deref()==Some("DE") { "FR" } else { "DE" }) } else { None };
            let explanation = llm_platform::access::explain(&p,&c.network,c.report.as_ref(),previous,c.approved,false,true);
            let revoked = llm_platform::access::explain(&p,&c.network,c.report.as_ref(),previous,c.approved,true,true);
            let sum_points = explanation["factors"].as_array().map(|rows|rows.iter().filter_map(|row|row["score_floor"].as_u64()).sum::<u64>().min(100));
            let report_matches = explanation["calculated_decision"] == e.decision.as_str()
                && explanation["effective_regional_decision"] == e.effective.as_str()
                && explanation["access_status"] == e.effective.as_str()
                && explanation["risk_score"].as_u64()==Some(u64::from(e.score))
                && explanation["reasons"]==serde_json::json!(&e.reasons)
                && sum_points==Some(u64::from(e.score))
                && revoked["access_status"]=="device_revoked";
            let passed = e.effective == expected && invariant && report_matches;
            if !passed { s.mismatches += 1; }
            match e.effective { Decision::Allow => s.allow += 1, Decision::Verify => s.verify += 1, Decision::Deny => s.deny += 1 }
            rows.push(Row { id: c.id.clone(), mode, expected, evaluation: e, passed });
        }
        summary.push(s);
    }
    Ok(Results { policy: "RU blocked; anonymous and country changes require review; approvals assumed already scoped", synthetic_only: true, rows, summary })
}
fn main() -> Result<()> {
    let args = Args::parse();
    let input = match args.fixtures { Some(path) => { anyhow::ensure!(fs::metadata(&path)?.len() <= 1024*1024, "fixture file too large"); fs::read_to_string(path)? }, None => BUILTIN.into() };
    let result = run(&input)?;
    if args.json { println!("{}", serde_json::to_string_pretty(&result)?); }
    else {
        println!("Synthetic fixtures only. {}", result.policy);
        for r in &result.rows { println!("{:?} {:32} {:6} expected={:6} {}", r.mode, r.id, r.evaluation.effective.as_str(), r.expected.as_str(), if r.passed { "PASS" } else { "FAIL" }); }
        for s in &result.summary { println!("{:?}: allow={} verify={} deny={} mismatches={}", s.mode, s.allow, s.verify, s.deny, s.mismatches); }
    }
    anyhow::ensure!(!args.check || result.summary.iter().all(|s| s.mismatches == 0), "fixture regression");
    Ok(())
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn builtin_expectations() { let r = run(BUILTIN).unwrap(); assert!(r.rows.iter().all(|x| x.passed)); }
    #[test] fn rejects_empty() { assert!(run("[]").is_err()); }
    #[test] fn rejects_duplicate_ids() { let mut v: Vec<serde_json::Value> = serde_json::from_str(BUILTIN).unwrap(); v.push(v[0].clone()); assert!(run(&serde_json::to_string(&v).unwrap()).is_err()); }
}
