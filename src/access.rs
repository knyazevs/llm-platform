//! User-visible current policy explanation. No new scores or blocking rules.
use crate::{policy::{Decision, Mode, Network, Policy, SCORE_COUNTRY_BLOCKED, SCORE_RULE_MATCH, SCORE_UNKNOWN, SCORE_CONFLICT, SCORE_ANONYMOUS, SCORE_HOSTING, SCORE_CHANGED, SCORE_CLIENT_TIMEZONE, SCORE_CLIENT_TZ_MISMATCH, SCORE_CLIENT_LOCALE, SCORE_CLIENT_VPN, SCORE_CLIENT_PROXY, SCORE_IMPOSSIBLE_TRAVEL, SCORE_ASN_ROTATION, SCORE_SYNERGY_VPN, SCORE_RTT_MISMATCH, locale_country, rtt_distance_anomaly, timezone_country, timezone_mismatch},protocol::{now,ClientReport}};
use serde_json::{json, Value};

pub fn explain(p:&Policy,n:&Network,r:Option<&ClientReport>,previous:Option<&str>,approved:bool,revoked:bool,proof_required:bool)->Value {
    explain_full(p, n, r, previous, approved, revoked, proof_required, false, false, None, None)
}

pub fn explain_with_history(p:&Policy,n:&Network,r:Option<&ClientReport>,previous:Option<&str>,approved:bool,revoked:bool,proof_required:bool,impossible_travel:bool,asn_rotation:bool)->Value {
    explain_full(p, n, r, previous, approved, revoked, proof_required, impossible_travel, asn_rotation, None, None)
}

pub fn explain_full(p:&Policy,n:&Network,r:Option<&ClientReport>,previous:Option<&str>,approved:bool,revoked:bool,proof_required:bool,impossible_travel:bool,asn_rotation:bool,server_country:Option<&str>,rtt_ms:Option<u64>)->Value {
    let changed=previous.zip(n.country.as_deref()).is_some_and(|(old,new)|old!=new);
    let mut e=p.apply_history(p.apply_review(p.evaluate(n,r),n,changed,approved), impossible_travel, asn_rotation);
    let rtt_anomaly = rtt_distance_anomaly(server_country, n.country.as_deref(), rtt_ms);
    if rtt_anomaly == Some(true) {
        e.score = e.score.saturating_add(SCORE_RTT_MISMATCH).min(100);
        e.reasons.push("rtt_distance_anomaly_advisory".into());
    }
    let countries:Vec<&String>=[&n.country,&n.alternate_country].into_iter().flatten().collect();
    let blocked=countries.iter().any(|x|p.blocked.contains(*x));
    let outside_allowlist=!p.allowed.is_empty() && countries.iter().any(|x|!p.allowed.contains(*x));
    let mut factors=json!([
        {"factor":"device_identity","value":if revoked {"revoked"} else {"registered"},"note":"Device signature verified; does not establish physical location."},
        {"factor":"ip_country","value":n.country,"note":"Country of observed public network; null means unknown."},
        {"factor":"country_source","value":n.country_source,"note":"Source used for the country lookup."},
        {"factor":"alternate_country","value":n.alternate_country,"note":"Second country when sources disagree."},
        {"factor":"country_conflict","value":n.country_conflict,"note":"Disagreement requires review in enforced modes."},
        {"factor":"blocked_country_match","value":blocked,"note":"Matching a prohibited country denies regional access."},
        {"factor":"allowlist_enabled","value":!p.allowed.is_empty(),"note":"Optional additional country restriction."},
        {"factor":"outside_allowlist","value":if countries.is_empty() {None} else {Some(outside_allowlist)},"note":"Observed country outside configured allowlist."},
        {"factor":"asn","value":n.asn,"note":"Observed network ASN; null means unavailable."},
        {"factor":"reputation_available","value":n.reputation_known,"note":"Strict mode requires available reputation data."},
        {"factor":"anonymous_network","value":n.reputation_known.then_some(n.anonymous),"note":"Aggregated known VPN/proxy/Tor listing; false is not proof of no VPN."},
        {"factor":"hosting_network","value":n.reputation_known.then_some(n.hosting),"note":"Known hosting listing; strict mode may require review."},
        {"factor":"previous_accepted_country","value":previous,"note":"Last allowed session in retained history, if any."},
        {"factor":"country_changed","value":previous.zip(n.country.as_deref()).map(|(old,new)|old!=new),"note":"Compared only when both countries are known."},
        {"factor":"impossible_travel","value":impossible_travel,"note":"Country change faster than 900 km/h between sessions."},
        {"factor":"asn_rotation","value":asn_rotation,"note":"4+ distinct ASNs observed for this device in the last 24h."},
        {"factor":"hosting_vpn_synergy","value":n.hosting && (r.is_some_and(|x| x.vpn_interface_hint == Some(true) || timezone_mismatch(n.country.as_deref(), x.timezone.as_deref()) == Some(true))),"note":"Combined hosting ASN + client VPN/timezone mismatch."},
        {"factor":"rtt_distance_anomaly","value":rtt_anomaly,"note":"Speed-of-light RTT check between server and observed IP country."},
        {"factor":"verify_country_change","value":p.verify_country_change,"note":"Whether a detected change triggers review."},
        {"factor":"verify_anonymous","value":p.verify_anonymous,"note":"Whether anonymous network listing triggers review outside strict mode."},
        {"factor":"scoped_review_present","value":approved,"note":"A matching, valid manual review exists; does not override prohibited or unknown regions."},
        {"factor":"scoped_review_applied","value":e.reasons.iter().any(|x|x=="scoped_review_approved"),"note":"Whether the review changed the policy decision."},
        {"factor":"client_report_shared","value":r.is_some(),"note":"Optional current CLI report; not verified location evidence."},
        {"factor":"client_proxy_env_present","value":r.map(|x|x.proxy_env_present),"note":"Advisory only; no score or decision change."},
        {"factor":"client_vpn_interface_hint","value":r.and_then(|x|x.vpn_interface_hint),"note":"Advisory only; no score or decision change."},
        {"factor":"client_timezone","value":r.and_then(|x|x.timezone.as_deref()),"note":"Not used to score or block."},
        {"factor":"client_timezone_mismatch","value":crate::policy::timezone_mismatch(n.country.as_deref(), r.and_then(|x|x.timezone.as_deref())),"note":"Advisory comparison of client timezone vs observed IP country."},
        {"factor":"client_locale","value":r.and_then(|x|x.locale.as_deref()),"note":"Not used to score or block."},
        {"factor":"client_os","value":r.map(|x|x.os.as_str()),"note":"Not used to score or block."},
        {"factor":"client_arch","value":r.map(|x|x.arch.as_str()),"note":"Not used to score or block."},
        {"factor":"client_version","value":r.map(|x|x.version.as_str()),"note":"Not used to score or block."},
        {"factor":"inference_request_proof_required","value":proof_required,"note":"Separate request authentication rule, not a region factor."}
    ]);
    // Expose the active score floors from the same constants used by Policy.
    let tz_restricted = r.and_then(|x| x.timezone.as_deref()).and_then(timezone_country).is_some_and(|c| p.is_restricted_country(c));
    let tz_mismatch = timezone_mismatch(n.country.as_deref(), r.and_then(|x| x.timezone.as_deref())) == Some(true);
    let loc_restricted = r.and_then(|x| x.locale.as_deref()).and_then(locale_country).is_some_and(|c| p.is_restricted_country(c));
    if let Some(rows)=factors.as_array_mut() {
        for row in rows {
            let floor=match row["factor"].as_str().unwrap_or("") {
                "ip_country" if blocked || outside_allowlist=>SCORE_COUNTRY_BLOCKED,
                "ip_country" if n.country.is_none()=>SCORE_UNKNOWN,
                "country_conflict" if n.country_conflict=>SCORE_CONFLICT,
                "blocked_country_match" if blocked=>SCORE_RULE_MATCH,
                "outside_allowlist" if outside_allowlist=>SCORE_RULE_MATCH,
                "anonymous_network" if n.anonymous=>SCORE_ANONYMOUS,
                "hosting_network" if n.hosting=>SCORE_HOSTING,
                "country_changed" if changed=>SCORE_CHANGED,
                "impossible_travel" if impossible_travel=>SCORE_IMPOSSIBLE_TRAVEL,
                "asn_rotation" if asn_rotation=>SCORE_ASN_ROTATION,
                "hosting_vpn_synergy" if n.hosting && (tz_mismatch || r.is_some_and(|x|x.vpn_interface_hint==Some(true)))=>SCORE_SYNERGY_VPN,
                "rtt_distance_anomaly" if rtt_anomaly==Some(true)=>SCORE_RTT_MISMATCH,
                "client_timezone" if tz_restricted=>SCORE_CLIENT_TIMEZONE,
                "client_timezone_mismatch" if tz_mismatch=>SCORE_CLIENT_TZ_MISMATCH,
                "client_locale" if loc_restricted=>SCORE_CLIENT_LOCALE,
                "client_vpn_interface_hint" if r.is_some_and(|x|x.vpn_interface_hint==Some(true))=>SCORE_CLIENT_VPN,
                "client_proxy_env_present" if r.is_some_and(|x|x.proxy_env_present)=>SCORE_CLIENT_PROXY,
                _=>0,
            };
            row["score_floor"]=json!(floor);
        }
    }
    let mut actions=Vec::new();
    if revoked {actions.push("Device access was revoked. Contact the administrator to resolve the account status.");}
    if e.decision==Decision::Deny {actions.push("The observed region is restricted by policy. If the lookup is incorrect, contact the administrator to review the GeoIP data.");}
    if e.decision==Decision::Verify {actions.push("Contact the administrator for network verification. A manual review cannot override a prohibited or unknown region.");}
    if !n.reputation_known {actions.push("Network reputation data is unavailable. The administrator can check the configured database.");}
    if p.mode==Mode::Shadow {actions.push("Shadow mode only observes the regional policy; it does not enforce the calculated decision.");}
    json!({"schema_version":1,"checked_at":now(),"device_status":if revoked {"revoked"} else {"registered"},"policy_mode":p.mode,
        "risk_score":e.score,"risk_score_note":"Additive regional & network risk score (0-100, capped at 100). Each active factor adds its points; policy decisions follow explicit rules, not score thresholds alone.",
        "risk_level":match e.decision {Decision::Allow=>"allowed_by_policy",Decision::Verify=>"review_required",Decision::Deny=>"restricted"},
        "calculated_decision":e.decision,"effective_regional_decision":e.effective,"access_status":if revoked {"device_revoked"} else {e.effective.as_str()},
        "reasons":e.reasons,"factors":factors,"next_steps":actions,
        "limitations":["Current snapshot for this registered device and request; not proof of physical location.","Does not create a model session or guarantee availability, quotas, or future access.","Upstream WAF decisions and other external checks are not visible.","Optional CLI fields are current self-reported hints; existing model sessions may carry an earlier proxy advisory.","The reputation database is aggregate: individual VPN/proxy/Tor subtypes are not distinguished by the policy."]})
}

#[cfg(test)] mod tests {
    use super::*;
    fn policy(mode:Mode)->Policy {Policy{mode,blocked:["RU".into()].into(),allowed:Default::default(),verify_anonymous:true,verify_country_change:true}}
    #[test] fn explains_actual_policy_without_requiring_session() {
        let p=policy(Mode::Enforce); let n=Network{country:Some("RU".into()),..Default::default()};
        let x=explain(&p,&n,None,Some("DE"),true,false,true);
        assert_eq!(x["risk_score"],100); assert_eq!(x["access_status"],"deny");
        assert_eq!(x["calculated_decision"],"deny");
        let factors=x["factors"].as_array().unwrap();
        assert!(factors.iter().any(|f|f["factor"]=="anonymous_network"&&f["value"].is_null()));
        let shadow=explain(&policy(Mode::Shadow),&n,None,None,false,false,true);
        assert_eq!(shadow["calculated_decision"],"deny"); assert_eq!(shadow["access_status"],"allow");
        assert_eq!(explain(&p,&n,None,None,false,true,true)["access_status"],"device_revoked");
    }
    #[test] fn strict_missing_reputation_is_review_even_with_zero_score() {
        let n=Network{country:Some("DE".into()),..Default::default()};
        let x=explain(&policy(Mode::Strict),&n,None,None,false,false,true);
        assert_eq!(x["risk_score"],0);assert_eq!(x["access_status"],"verify");
    }
}
