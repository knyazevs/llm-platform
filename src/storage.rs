use crate::{analytics::{Analytics, Bucket, ReplayInput, REPLAY_LIMIT, compare}, policy::{Evaluation, Network, Policy}, protocol::{digest, now, random_token}};
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde::Serialize;
use std::{path::Path, time::Duration};

pub struct Store { conn: Connection }
#[derive(Debug, Serialize)]
pub struct Event { pub ts: i64, pub device: String, pub stage: String, pub country: Option<String>, pub country_source: Option<String>, pub asn: Option<u32>, pub score: u8, pub decision: String, pub effective: String, pub reasons: Vec<String> }
#[derive(Debug, Clone)]
pub struct Principal { pub device: String, pub user: String, pub proxy_advisory: bool }
#[derive(Debug, Serialize)]
pub struct Review { pub id:i64, pub device:String, pub country:String, pub asn:u32, pub created:i64, pub expires:i64, pub note:String, pub revoked:bool }
impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) { std::fs::create_dir_all(p)?; }
        let conn = Connection::open(path)?;
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;
            CREATE TABLE IF NOT EXISTS enrollment(code_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY, user_id TEXT NOT NULL, public_key TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, created INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS challenges(nonce_hash TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id), expires INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id), expires INTEGER NOT NULL, proxy_advisory INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS request_nonces(token_hash TEXT NOT NULL REFERENCES sessions(token_hash) ON DELETE CASCADE, nonce_hash TEXT NOT NULL, PRIMARY KEY(token_hash,nonce_hash));
            CREATE TABLE IF NOT EXISTS access_nonces(device TEXT NOT NULL REFERENCES devices(id), nonce_hash TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(device,nonce_hash));
            CREATE INDEX IF NOT EXISTS access_nonce_expiry ON access_nonces(expires);
            CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, device TEXT NOT NULL, stage TEXT NOT NULL, country TEXT, country_source TEXT, asn INTEGER, score INTEGER NOT NULL, decision TEXT NOT NULL, effective TEXT NOT NULL, reasons TEXT NOT NULL);
            CREATE INDEX IF NOT EXISTS events_ts ON events(ts);
            CREATE INDEX IF NOT EXISTS events_device_stage ON events(device,stage,id);
            CREATE TABLE IF NOT EXISTS reviews(id INTEGER PRIMARY KEY, device TEXT NOT NULL REFERENCES devices(id), country TEXT NOT NULL, asn INTEGER NOT NULL, created INTEGER NOT NULL, expires INTEGER NOT NULL, note TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0);
            CREATE INDEX IF NOT EXISTS reviews_scope ON reviews(device,country,asn,expires);
            CREATE TABLE IF NOT EXISTS event_replay(event_id INTEGER PRIMARY KEY REFERENCES events(id) ON DELETE CASCADE, input TEXT NOT NULL);")?;
        Ok(Self { conn })
    }
    pub fn new_enrollment(&mut self, user: &str, ttl: i64) -> Result<String> {
        anyhow::ensure!(!user.trim().is_empty() && user.len() <= 100 && !user.chars().any(char::is_control), "invalid user id");
        let code = random_token(); self.conn.execute("INSERT INTO enrollment VALUES (?1,?2,?3)", params![digest(&code),user,now()+ttl])?; Ok(code)
    }
    pub fn enroll(&mut self, code: &str, device: &str, public: &str) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let user: Option<String> = tx.query_row("SELECT user_id FROM enrollment WHERE code_hash=?1 AND expires>?2", params![digest(code),now()], |r|r.get(0)).optional()?;
        let Some(user) = user else { return Ok(false) };
        let inserted = tx.execute("INSERT OR IGNORE INTO devices(id,user_id,public_key,created) VALUES (?1,?2,?3,?4)",params![device,user,public,now()])?;
        if inserted != 1 { return Ok(false) }
        tx.execute("DELETE FROM enrollment WHERE code_hash=?1",[digest(code)])?; tx.commit()?; Ok(true)
    }
    pub fn public_key(&self, device: &str) -> Result<Option<String>> { Ok(self.conn.query_row("SELECT public_key FROM devices WHERE id=?1 AND revoked=0",[device],|r|r.get(0)).optional()?) }
    pub fn challenge(&mut self, device: &str, nonce: &str, expires: i64) -> Result<bool> {
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM devices WHERE id=?1 AND revoked=0)",[device],|r|r.get(0))?;
        if !exists { return Ok(false) }
        // One live challenge per device. A new request invalidates the old challenge.
        tx.execute("DELETE FROM challenges WHERE device=?1",[device])?;
        tx.execute("INSERT INTO challenges VALUES (?1,?2,?3)",params![digest(nonce),device,expires])?; tx.commit()?; Ok(true)
    }
    pub fn consume_challenge(&mut self, device: &str, nonce: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM challenges WHERE nonce_hash=?1 AND device=?2 AND expires>?3 AND EXISTS(SELECT 1 FROM devices WHERE id=?2 AND revoked=0)",params![digest(nonce),device,now()])? == 1)
    }
    pub fn issue_session(&mut self, device: &str, token: &str, expires: i64, proxy_advisory: bool) -> Result<bool> {
        Ok(self.conn.execute("INSERT INTO sessions SELECT ?1,id,?3,?4 FROM devices WHERE id=?2 AND revoked=0",params![digest(token),device,expires,proxy_advisory])? == 1)
    }
    pub fn principal(&self, token: &str) -> Result<Option<Principal>> {
        Ok(self.conn.query_row("SELECT d.id,d.user_id,s.proxy_advisory FROM sessions s JOIN devices d ON d.id=s.device WHERE s.token_hash=?1 AND s.expires>?2 AND d.revoked=0",params![digest(token),now()],|r|Ok(Principal {device:r.get(0)?,user:r.get(1)?,proxy_advisory:r.get(2)?})).optional()?)
    }
    pub fn consume_request_nonce(&mut self, token:&str, nonce:&str) -> Result<bool> {
        Ok(self.conn.execute("INSERT OR IGNORE INTO request_nonces(token_hash,nonce_hash) SELECT s.token_hash,?2 FROM sessions s JOIN devices d ON d.id=s.device WHERE s.token_hash=?1 AND s.expires>?3 AND d.revoked=0", params![digest(token),digest(nonce),now()])?==1)
    }
    pub fn access_identity(&self, device: &str) -> Result<Option<(String, bool)>> {
        Ok(self.conn.query_row("SELECT public_key,revoked FROM devices WHERE id=?1",[device],|r|Ok((r.get(0)?,r.get(1)?))).optional()?)
    }
    /// A valid diagnostic proof remains non-replayable for the full timestamp window.
    /// Revoked devices may inspect their own revoked status, not obtain a session.
    pub fn consume_access_nonce(&mut self, device:&str, nonce:&str) -> Result<bool> {
        let t=now();
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM access_nonces WHERE expires<=?1",[t])?;
        let n=tx.execute("INSERT OR IGNORE INTO access_nonces(device,nonce_hash,expires) SELECT id,?2,?3 FROM devices WHERE id=?1",params![device,digest(nonce),t+2*crate::request_auth::WINDOW_SECONDS as i64+1])?;
        tx.commit()?; Ok(n==1)
    }
    pub fn revoke_sessions(&mut self, device:&str) -> Result<usize> {
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let count=tx.execute("DELETE FROM sessions WHERE device=?1",[device])?;
        tx.execute("DELETE FROM challenges WHERE device=?1",[device])?;
        tx.commit()?; Ok(count)
    }
    pub fn logout(&mut self, token: &str) -> Result<()> { self.conn.execute("DELETE FROM sessions WHERE token_hash=?1",[digest(token)])?; Ok(()) }
    pub fn revoke(&mut self, device: &str) -> Result<bool> {
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n=tx.execute("UPDATE devices SET revoked=1 WHERE id=?1",[device])?;
        tx.execute("DELETE FROM sessions WHERE device=?1",[device])?;
        tx.execute("DELETE FROM challenges WHERE device=?1",[device])?; tx.execute("UPDATE reviews SET revoked=1 WHERE device=?1",[device])?; tx.commit()?; Ok(n>0)
    }
    pub fn last_session_country(&self, device: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT country FROM events WHERE device=?1 AND stage='session' AND effective='allow' AND decision='allow' AND country IS NOT NULL ORDER BY id DESC LIMIT 1",[device],|r|r.get(0)).optional()?)
    }
    pub fn last_session_geo(&self, device: &str) -> Result<Option<(String, i64)>> {
        Ok(self.conn.query_row("SELECT country, ts FROM events WHERE device=?1 AND stage='session' AND effective='allow' AND decision='allow' AND country IS NOT NULL ORDER BY id DESC LIMIT 1",[device],|r|Ok((r.get(0)?,r.get(1)?))).optional()?)
    }
    pub fn recent_distinct_asns(&self, device: &str, since_ts: i64) -> Result<usize> {
        let count: i64 = self.conn.query_row("SELECT COUNT(DISTINCT asn) FROM events WHERE device=?1 AND ts>=?2 AND asn IS NOT NULL",params![device,since_ts],|r|r.get(0))?;
        Ok(count.max(0) as usize)
    }
    pub fn approve(&mut self, device:&str, country:&str, asn:u32, ttl:i64, note:&str) -> Result<i64> {
        anyhow::ensure!(crate::policy::country_code(country).as_deref()==Some(country) && asn>0 && (60..=604800).contains(&ttl),"invalid review scope or duration");
        anyhow::ensure!(!note.trim().is_empty() && note.len()<=300 && !note.chars().any(char::is_control),"review requires a short reason");
        let tx=self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        anyhow::ensure!(tx.execute("INSERT INTO reviews(device,country,asn,created,expires,note) SELECT id,?2,?3,?4,?5,?6 FROM devices WHERE id=?1 AND revoked=0",params![device,country,asn,now(),now()+ttl,note])?==1,"device not found or revoked");
        let id=tx.last_insert_rowid(); tx.commit()?; Ok(id)
    }
    pub fn has_review(&self, device:&str, network:&Network) -> Result<bool> {
        let (Some(country),Some(asn))=(&network.country,network.asn) else {return Ok(false)};
        Ok(self.conn.query_row("SELECT EXISTS(SELECT 1 FROM reviews r JOIN devices d ON d.id=r.device WHERE r.device=?1 AND r.country=?2 AND r.asn=?3 AND r.expires>?4 AND r.revoked=0 AND d.revoked=0)",params![device,country,asn,now()],|r|r.get(0))?)
    }
    pub fn revoke_review(&mut self,id:i64)->Result<bool>{Ok(self.conn.execute("UPDATE reviews SET revoked=1 WHERE id=?1 AND revoked=0",[id])?==1)}
    pub fn reviews(&self)->Result<Vec<Review>>{
        let mut q=self.conn.prepare("SELECT id,device,country,asn,created,expires,note,revoked FROM reviews ORDER BY id DESC LIMIT 500")?;
        let rows=q.query_map([],|r|Ok(Review{id:r.get(0)?,device:r.get(1)?,country:r.get(2)?,asn:r.get(3)?,created:r.get(4)?,expires:r.get(5)?,note:r.get(6)?,revoked:r.get(7)?}))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn event(&mut self, device: &str, stage: &str, n: &Network, e: &Evaluation, changed: bool, approved: bool) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("INSERT INTO events(ts,device,stage,country,country_source,asn,score,decision,effective,reasons) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)",params![now(),device,stage,n.country,n.country_source,n.asn,e.score,e.decision.as_str(),e.effective.as_str(),serde_json::to_string(&e.reasons)?])?;
        let input = ReplayInput { network: n.clone(), changed, approved, enrollment: stage == "enroll" };
        tx.execute("INSERT INTO event_replay(event_id,input) VALUES (?1,?2)",params![tx.last_insert_rowid(),serde_json::to_string(&input)?])?;
        tx.commit()?; Ok(())
    }
    pub fn analytics(&self, days: u32, policy: &Policy) -> Result<Analytics> {
        anyhow::ensure!((1..=30).contains(&days), "days must be 1..30");
        let until = now(); let since = until - i64::from(days)*86400;
        // One read snapshot, including concurrent administrative writers.
        let tx = self.conn.unchecked_transaction()?;
        let buckets = {
            let mut q = tx.prepare("SELECT ts/86400,stage,decision,effective,COUNT(*) FROM events WHERE ts>=?1 AND ts<=?2 GROUP BY 1,2,3,4 ORDER BY 1,2,3,4")?;
            let rows = q.query_map(params![since,until], |r| Ok(Bucket { day:r.get(0)?,stage:r.get(1)?,decision:r.get(2)?,effective:r.get(3)?,count:r.get(4)? }))?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };
        let total = buckets.iter().map(|b|b.count).sum();
        let eligible = tx.query_row("SELECT COUNT(*) FROM events e JOIN event_replay r ON r.event_id=e.id WHERE e.ts>=?1 AND e.ts<=?2", params![since,until], |r|r.get::<_,u64>(0))?;
        let inputs = {
            let mut q = tx.prepare("SELECT r.input,e.effective FROM events e JOIN event_replay r ON r.event_id=e.id WHERE e.ts>=?1 AND e.ts<=?2 ORDER BY e.ts DESC,e.id DESC LIMIT ?3")?;
            let rows = q.query_map(params![since,until,REPLAY_LIMIT], |r| Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?)))?;
            let mut inputs = Vec::new();
            for row in rows { let (raw, effective) = row?; inputs.push((serde_json::from_str::<ReplayInput>(&raw).context("corrupt replay input")?,effective)); }
            inputs
        };
        tx.commit()?;
        Ok(Analytics { since, until, total, replay: compare(policy,eligible,&inputs), buckets })
    }
    pub fn events(&self, limit: u32) -> Result<Vec<Event>> {
        let mut s=self.conn.prepare("SELECT ts,device,stage,country,country_source,asn,score,decision,effective,reasons FROM events ORDER BY id DESC LIMIT ?1")?;
        let rows=s.query_map([limit.min(500)],|r| Ok((r.get::<_,i64>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,Option<String>>(4)?,r.get::<_,Option<u32>>(5)?,r.get::<_,u8>(6)?,r.get::<_,String>(7)?,r.get::<_,String>(8)?,r.get::<_,String>(9)?)))?;
        let mut out=Vec::new(); for row in rows { let (ts,device,stage,country,country_source,asn,score,decision,effective,reasons)=row?; out.push(Event{ts,device,stage,country,country_source,asn,score,decision,effective,reasons:serde_json::from_str(&reasons).context("corrupt event")?}); } Ok(out)
    }
    pub fn cleanup(&mut self, retention_days: i64) -> Result<()> {
        for t in ["enrollment","challenges","sessions","access_nonces"] { self.conn.execute(&format!("DELETE FROM {t} WHERE expires<=?1"),[now()])?; }
        self.conn.execute("DELETE FROM events WHERE ts<?1",[now()-retention_days*86400])?; self.conn.execute("DELETE FROM reviews WHERE expires<?1",[now()-retention_days*86400])?; Ok(())
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn enrollment_session_lifecycle() {
        let mut s=Store::open(Path::new(":memory:")).unwrap(); let c=s.new_enrollment("test",600).unwrap();
        assert!(s.enroll(&c,"d","pk").unwrap()); assert!(!s.enroll(&c,"d2","pk2").unwrap());
        assert!(s.challenge("d","n",now()+60).unwrap()); assert!(s.consume_challenge("d","n").unwrap()); assert!(!s.consume_challenge("d","n").unwrap());
        assert!(s.issue_session("d","token",now()+60,false).unwrap()); assert_eq!(s.principal("token").unwrap().unwrap().user,"test");
        assert!(s.revoke("d").unwrap()); assert!(s.principal("token").unwrap().is_none());
    }
    #[test] fn nonce_is_single_use_and_session_bound() {
        let mut s=Store::open(Path::new(":memory:")).unwrap();let c=s.new_enrollment("test",600).unwrap();
        assert!(s.enroll(&c,"d","pk").unwrap());
        assert!(s.issue_session("d","first",now()+60,false).unwrap());
        assert!(s.issue_session("d","second",now()+60,false).unwrap());
        assert!(s.consume_request_nonce("first","nonce").unwrap());
        assert!(!s.consume_request_nonce("first","nonce").unwrap());
        assert!(s.consume_request_nonce("second","nonce").unwrap());
        assert!(!s.consume_request_nonce("missing","nonce").unwrap());
        assert_eq!(s.revoke_sessions("d").unwrap(),2);
        assert!(s.public_key("d").unwrap().is_some());
        assert!(!s.consume_request_nonce("first","fresh").unwrap());
        let count:i64=s.conn.query_row("SELECT count(*) FROM request_nonces",[],|r|r.get(0)).unwrap();assert_eq!(count,0);
    }
    #[test] fn review_scope_expiry_and_revoke() {
        let mut s=Store::open(Path::new(":memory:")).unwrap(); let c=s.new_enrollment("test",600).unwrap(); assert!(s.enroll(&c,"d","pk").unwrap());
        let n=Network{country:Some("DE".into()),asn:Some(123),..Default::default()};
        assert!(!s.has_review("d",&n).unwrap()); let id=s.approve("d","DE",123,60,"verified manually").unwrap();
        assert!(s.has_review("d",&n).unwrap()); assert!(!s.has_review("d",&Network{asn:Some(456),..n.clone()}).unwrap());
        assert!(!s.has_review("other",&n).unwrap()); assert!(!s.has_review("d",&Network{country:Some("FR".into()),..n.clone()}).unwrap());
        s.conn.execute("UPDATE reviews SET expires=?1 WHERE id=?2",params![now()-1,id]).unwrap(); assert!(!s.has_review("d",&n).unwrap());
        let id=s.approve("d","DE",123,60,"verified again").unwrap(); assert!(s.revoke_review(id).unwrap()); assert!(!s.has_review("d",&n).unwrap());
        s.approve("d","DE",123,60,"verified again").unwrap(); s.revoke("d").unwrap(); assert!(!s.has_review("d",&n).unwrap());
    }
    #[test] fn analytics_legacy_coverage_and_retention() {
        use crate::policy::{Mode, Policy};
        use std::collections::HashSet;
        let mut s=Store::open(Path::new(":memory:")).unwrap();
        let p=Policy{mode:Mode::Enforce,blocked:HashSet::from(["RU".into()]),allowed:HashSet::new(),verify_anonymous:true,verify_country_change:true};
        let n=Network{country:Some("RU".into()),..Default::default()};
        let e=p.evaluate(&n,None);
        s.conn.execute("INSERT INTO events(ts,device,stage,score,decision,effective,reasons) VALUES (?1,'legacy','chat',0,'allow','allow','[]')",[now()]).unwrap();
        s.event("new","chat",&n,&e,false,false).unwrap();
        let a=s.analytics(7,&p).unwrap();
        assert_eq!(a.total,2); assert_eq!(a.replay.eligible,1); assert_eq!(a.replay.sampled,1);
        assert_eq!(a.replay.modes[1].effective.deny,1);
        assert_eq!(a.buckets.iter().map(|b|b.count).sum::<u64>(),2);
        assert!(s.analytics(0,&p).is_err());
        s.conn.execute("UPDATE events SET ts=?1",[now()-8*86400]).unwrap();
        assert_eq!(s.analytics(7,&p).unwrap().total,0);
        s.cleanup(7).unwrap();
        assert_eq!(s.conn.query_row("SELECT COUNT(*) FROM event_replay",[],|r|r.get::<_,u64>(0)).unwrap(),0);
    }
    #[test] fn expired_credentials() {
        let mut s=Store::open(Path::new(":memory:")).unwrap(); let c=s.new_enrollment("test",-10).unwrap(); assert!(!s.enroll(&c,"d","pk").unwrap());
        let c=s.new_enrollment("test",600).unwrap(); assert!(s.enroll(&c,"d","pk").unwrap());
        assert!(s.challenge("d","n",now()-10).unwrap()); assert!(!s.consume_challenge("d","n").unwrap());
        assert!(s.issue_session("d","tok",now()-10,false).unwrap()); assert!(s.principal("tok").unwrap().is_none());
    }
}
