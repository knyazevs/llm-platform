//! Read-only policy analysis. Historical replay is a counterfactual, not a location detector.
use crate::policy::{Decision, Evaluation, Mode, Network, Policy};
use serde::{Deserialize, Serialize};

pub const REPLAY_LIMIT: u32 = 2000;
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplayInput {
    pub network: Network,
    pub changed: bool,
    pub approved: bool,
    pub enrollment: bool,
}
impl ReplayInput {
    pub fn evaluate(&self, policy: &Policy) -> Evaluation {
        let e = policy.apply_review(policy.evaluate(&self.network, None), &self.network, self.changed, self.approved);
        policy.apply_enrollment(e, &self.network, self.enrollment)
    }
}
#[derive(Debug, Default, Serialize)]
pub struct Counts { pub allow: u64, pub verify: u64, pub deny: u64 }
impl Counts {
    pub fn add(&mut self, decision: Decision) { match decision { Decision::Allow => self.allow += 1, Decision::Verify => self.verify += 1, Decision::Deny => self.deny += 1 } }
}
#[derive(Debug, Serialize)]
pub struct Comparison { pub mode: Mode, pub decision: Counts, pub effective: Counts, pub changed_effective: u64 }
#[derive(Debug, Serialize)]
pub struct ReplayResult { pub eligible: u64, pub sampled: usize, pub limit: u32, pub modes: Vec<Comparison> }
pub fn compare(policy: &Policy, eligible: u64, inputs: &[(ReplayInput, String)]) -> ReplayResult {
    let modes = [Mode::Shadow, Mode::Enforce, Mode::Strict].into_iter().map(|mode| {
        let mut p = policy.clone(); p.mode = mode;
        let mut c = Comparison { mode, decision: Counts::default(), effective: Counts::default(), changed_effective: 0 };
        for (input, original) in inputs {
            let e = input.evaluate(&p);
            c.decision.add(e.decision); c.effective.add(e.effective);
            if e.effective.as_str() != original.as_str() { c.changed_effective += 1; }
        }
        c
    }).collect();
    ReplayResult { eligible, sampled: inputs.len(), limit: REPLAY_LIMIT, modes }
}
#[derive(Debug, Serialize)]
pub struct Bucket { pub day: i64, pub stage: String, pub decision: String, pub effective: String, pub count: u64 }
#[derive(Debug, Serialize)]
pub struct Analytics { pub since: i64, pub until: i64, pub total: u64, pub replay: ReplayResult, pub buckets: Vec<Bucket> }

#[cfg(test)] mod tests {
    use super::*;
    use std::collections::HashSet;
    fn p() -> Policy { Policy { mode: Mode::Enforce, blocked: HashSet::from(["RU".into()]), allowed: HashSet::new(), verify_anonymous: true, verify_country_change: true } }
    #[test] fn replay_distinguishes_decision_and_effective() {
        let n = Network { country: Some("RU".into()), ..Default::default() };
        let input = ReplayInput { network: n, changed: false, approved: true, enrollment: false };
        let r = compare(&p(), 1, &[(input, "deny".into())]);
        assert_eq!(r.modes[0].decision.deny, 1); assert_eq!(r.modes[0].effective.allow, 1);
        assert_eq!(r.modes[0].changed_effective, 1); assert_eq!(r.modes[1].effective.deny, 1);
    }
    #[test] fn enrollment_only_is_not_a_session() {
        let n = Network { country: Some("DE".into()), asn: Some(123), anonymous: true, reputation_known: true, ..Default::default() };
        let mut i = ReplayInput { network: n, changed: false, approved: false, enrollment: true };
        assert_eq!(i.evaluate(&p()).decision, Decision::Verify); assert_eq!(i.evaluate(&p()).effective, Decision::Allow);
        i.enrollment = false; assert_eq!(i.evaluate(&p()).effective, Decision::Verify);
    }
}
