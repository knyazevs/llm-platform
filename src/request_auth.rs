//! Proof of possession for the fixed inference and logout routes.
use crate::protocol::{decode_fixed, digest, encode, now, random_token};
use anyhow::{Context, Result};
use axum::http::HeaderMap;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub const TIME_HEADER: &str = "x-llm-timestamp";
pub const NONCE_HEADER: &str = "x-llm-nonce";
pub const SIGNATURE_HEADER: &str = "x-llm-signature";
pub const WINDOW_SECONDS: u64 = 60;

fn message(token: &str, method: &str, path: &str, body: &[u8], timestamp: i64, nonce: &str) -> Vec<u8> {
    format!("llm-platform/request/v1\n{}\n{method}\n{path}\n{timestamp}\n{nonce}\n{}", digest(token), hex::encode(Sha256::digest(body))).into_bytes()
}

pub fn sign(key: &SigningKey, token: &str, method: &str, path: &str, body: &[u8]) -> [( &'static str, String); 3] {
    let timestamp = now();
    let nonce = random_token();
    let signature = encode(&key.sign(&message(token, method, path, body, timestamp, &nonce)).to_bytes());
    [(TIME_HEADER, timestamp.to_string()), (NONCE_HEADER, nonce), (SIGNATURE_HEADER, signature)]
}

pub fn present(headers: &HeaderMap) -> bool {
    [TIME_HEADER, NONCE_HEADER, SIGNATURE_HEADER].iter().any(|name| headers.contains_key(*name))
}

/// Returns the canonical nonce only after verifying the exact request. Caller must
/// atomically consume it in the session database before allowing an operation.
pub fn verify(public: &str, token: &str, method: &str, path: &str, body: &[u8], headers: &HeaderMap, clock: i64) -> Result<String> {
    fn one<'a>(h: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
        anyhow::ensure!(h.get_all(name).iter().count() == 1, "missing or duplicate proof header");
        Ok(h.get(name).context("missing proof header")?.to_str()?)
    }
    let raw_time = one(headers, TIME_HEADER)?;
    anyhow::ensure!(raw_time.len() <= 20, "invalid timestamp");
    let timestamp: i64 = raw_time.parse()?;
    anyhow::ensure!(timestamp.to_string() == raw_time && timestamp.abs_diff(clock) <= WINDOW_SECONDS, "stale request");
    let nonce = one(headers, NONCE_HEADER)?;
    anyhow::ensure!(nonce.len() == 43 && encode(&decode_fixed::<32>(nonce)?) == nonce, "invalid nonce");
    let sig = one(headers, SIGNATURE_HEADER)?;
    anyhow::ensure!(sig.len() == 86, "invalid signature length");
    let key = VerifyingKey::from_bytes(&decode_fixed(public)?)?;
    key.verify_strict(&message(token, method, path, body, timestamp, nonce), &Signature::from_bytes(&decode_fixed(sig)?))?;
    Ok(nonce.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{new_key, public_key};
    #[test]
    fn signed_request_binds_all_fields() {
        let key = new_key(); let public = public_key(&key);
        let mut headers = HeaderMap::new();
        for (name, value) in sign(&key, "token", "POST", "/v1/chat/completions", b"{}") { headers.insert(name, value.parse().unwrap()); }
        let clock = now();
        assert!(verify(&public,"token","POST","/v1/chat/completions",b"{}",&headers,clock).is_ok());
        for (t,m,p,b) in [("other","POST","/v1/chat/completions",b"{}".as_slice()), ("token","GET","/v1/chat/completions",b"{}"), ("token","POST","/auth/logout",b"{}"), ("token","POST","/v1/chat/completions",b"[]")] {
            assert!(verify(&public,t,m,p,b,&headers,clock).is_err());
        }
        assert!(verify(&public,"token","POST","/v1/chat/completions",b"{}",&headers,clock+120).is_err());
        assert!(verify(&public_key(&new_key()),"token","POST","/v1/chat/completions",b"{}",&headers,clock).is_err());
        headers.append(NONCE_HEADER, "duplicate".parse().unwrap());
        assert!(verify(&public,"token","POST","/v1/chat/completions",b"{}",&headers,clock).is_err());
    }
}
