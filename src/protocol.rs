use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn digest(s: &str) -> String { hex::encode(Sha256::digest(s.as_bytes())) }
pub fn encode(bytes: &[u8]) -> String { URL_SAFE_NO_PAD.encode(bytes) }
pub fn decode_fixed<const N: usize>(s: &str) -> Result<[u8; N]> {
    URL_SAFE_NO_PAD.decode(s).context("invalid base64url")?.try_into().map_err(|_| anyhow!("invalid length"))
}
pub fn new_key() -> SigningKey { SigningKey::generate(&mut OsRng) }
pub fn public_key(key: &SigningKey) -> String { encode(&key.verifying_key().to_bytes()) }
pub fn device_id(public: &str) -> String { digest(public) }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientReport {
    pub version: String,
    pub os: String,
    pub arch: String,
    pub timezone: Option<String>,
    pub locale: Option<String>,
    pub proxy_env_present: bool,
    #[serde(default)]
    pub vpn_interface_hint: Option<bool>,
}
impl ClientReport {
    pub fn valid(&self) -> bool {
        [&self.version, &self.os, &self.arch].into_iter().all(|x| !x.is_empty() && x.len() <= 80 && !x.chars().any(char::is_control))
            && [&self.timezone, &self.locale].into_iter().flatten().all(|x| x.len() <= 100 && !x.chars().any(char::is_control))
    }
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Enroll { pub code: String, pub public_key: String }
#[derive(Debug, Serialize, Deserialize)]
pub struct Enrolled { pub device_id: String }
#[derive(Debug, Serialize, Deserialize)]
pub struct ChallengeRequest { pub device_id: String }
#[derive(Debug, Serialize, Deserialize)]
pub struct Challenge { pub nonce: String, pub expires_at: i64 }
#[derive(Debug, Serialize, Deserialize)]
pub struct Proof {
    pub device_id: String,
    pub nonce: String,
    // Exact UTF-8 JSON string, signed as sent; avoids divergent JSON canonicalization.
    pub report_json: String,
    pub signature: String,
}
/// A diagnostic request, signed with the registered key, not a session token.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRequest {
    pub device_id: String,
    pub report: Option<ClientReport>,
    #[serde(default)]
    pub rtt_ms: Option<u64>,
}
#[derive(Debug, Serialize, Deserialize)]
pub struct Session { pub token: String, pub expires_at: i64 }
fn proof_bytes(device: &str, nonce: &str, report: &str) -> Vec<u8> {
    format!("llm-platform/session/v1\n{device}\n{nonce}\n{report}").into_bytes()
}
pub fn make_proof(key: &SigningKey, device: &str, nonce: &str, report: Option<ClientReport>) -> Result<Proof> {
    let report_json = serde_json::to_string(&report)?;
    let signature = encode(&key.sign(&proof_bytes(device, nonce, &report_json)).to_bytes());
    Ok(Proof { device_id: device.into(), nonce: nonce.into(), report_json, signature })
}
pub fn verify_proof(public: &str, proof: &Proof) -> Result<Option<ClientReport>> {
    anyhow::ensure!(proof.device_id == device_id(public), "wrong device");
    anyhow::ensure!(proof.report_json.len() <= 2048, "report too large");
    let key = VerifyingKey::from_bytes(&decode_fixed(public)?)?;
    let signature = Signature::from_bytes(&decode_fixed(&proof.signature)?);
    key.verify_strict(&proof_bytes(&proof.device_id, &proof.nonce, &proof.report_json), &signature)?;
    let report: Option<ClientReport> = serde_json::from_str(&proof.report_json)?;
    anyhow::ensure!(report.as_ref().map(ClientReport::valid).unwrap_or(true), "invalid report");
    Ok(report)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn signed_report_integrity() {
        let k = new_key(); let p = public_key(&k); let d = device_id(&p);
        let mut proof = make_proof(&k, &d, "nonce", None).unwrap();
        assert!(verify_proof(&p, &proof).is_ok());
        proof.report_json = " {} ".into();
        assert!(verify_proof(&p, &proof).is_err());
        let mut proof = make_proof(&k, &d, "nonce", None).unwrap();
        proof.nonce = "changed".into(); assert!(verify_proof(&p, &proof).is_err());
    }
}
