//! Opt-in local transcript store, separate from gateway audit data.
use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::Value;
use std::{path::Path, time::Duration};

pub const MAX_HISTORY: usize = 8 * 1024 * 1024;
const SCHEMA: &str = "CREATE TABLE IF NOT EXISTS conversations (
 id TEXT PRIMARY KEY, server TEXT NOT NULL, device TEXT NOT NULL,
 workspace TEXT NOT NULL, model TEXT NOT NULL, updated INTEGER NOT NULL,
 revision INTEGER NOT NULL DEFAULT 0, generation TEXT NOT NULL, messages TEXT NOT NULL
);";

pub struct History { db: Connection }
pub struct Conversation { pub id: String, pub messages: Vec<Value>, revision: i64, generation:String }

fn valid_id(id: &str) -> Result<()> {
    anyhow::ensure!(!id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "session name must contain 1–64 ASCII letters, digits, hyphens or underscores");
    Ok(())
}
impl History {
    pub fn open(path: &Path) -> Result<Self> {
        let parent = path.parent().context("missing history directory")?;
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))?; }
        // Pre-create with restricted Unix permissions. Windows inherits profile ACLs.
        let mut opts = std::fs::OpenOptions::new(); opts.create(true).append(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; opts.mode(0o600); }
        drop(opts.open(path)?);
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?; }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch(SCHEMA)?;
        Ok(Self { db })
    }
    pub fn create(&self, id: &str, server: &str, device: &str, workspace: &str, model: &str, system: Value) -> Result<Conversation> {
        valid_id(id)?;
        let messages = vec![system];
        let generation=crate::protocol::random_token();
        self.db.execute("INSERT INTO conversations(id,server,device,workspace,model,updated,generation,messages) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",params![id,server,device,workspace,model,crate::protocol::now(),generation,serde_json::to_string(&messages)?]).context("cannot create session (name may already exist; use --resume)")?;
        Ok(Conversation { id: id.into(), messages, revision: 0,generation })
    }
    pub fn resume(&self, id: &str, server: &str, device: &str, workspace: &str, model: &str) -> Result<Conversation> {
        valid_id(id)?;
        let row: Option<(String, String, String, String, i64, String, String)> = self.db.query_row("SELECT server,device,workspace,model,revision,generation,messages FROM conversations WHERE id=?1",[id],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?,r.get(4)?,r.get(5)?,r.get(6)?))).optional()?;
        let (s,d,w,m,revision,generation,raw) = row.context("session not found")?;
        anyhow::ensure!(s==server && d==device && w==workspace && m==model,"session belongs to a different server, identity, workspace or model");
        anyhow::ensure!(raw.len()<=MAX_HISTORY,"stored conversation too large");
        let messages: Vec<Value> = serde_json::from_str(&raw)?;
        anyhow::ensure!(messages.first().and_then(|v|v["role"].as_str())==Some("system"),"invalid stored conversation");
        Ok(Conversation{id:id.into(),messages,revision,generation})
    }
    pub fn save(&self, conversation: &mut Conversation, messages: &[Value]) -> Result<()> {
        let raw=serde_json::to_string(messages)?;
        anyhow::ensure!(raw.len()<=MAX_HISTORY,"local history limit reached; use /clear or a new session");
        let n=self.db.execute("UPDATE conversations SET messages=?1,updated=?2,revision=revision+1 WHERE id=?3 AND revision=?4 AND generation=?5",params![raw,crate::protocol::now(),conversation.id,conversation.revision,conversation.generation])?;
        anyhow::ensure!(n==1,"session changed or deleted by another process; restart before saving again");
        conversation.revision+=1;
        Ok(())
    }
    pub fn list(&self) -> Result<Vec<Value>> {
        let mut s=self.db.prepare("SELECT id,model,updated,length(CAST(messages AS BLOB)) FROM conversations ORDER BY updated DESC,id LIMIT 1000")?;
        let rows=s.query_map([],|r|Ok(serde_json::json!({"id":r.get::<_,String>(0)?,"model":r.get::<_,String>(1)?,"updated":r.get::<_,i64>(2)?,"bytes":r.get::<_,i64>(3)?})))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }
    pub fn delete(&self,id:&str)->Result<()> {valid_id(id)?;anyhow::ensure!(self.db.execute("DELETE FROM conversations WHERE id=?1",[id])?==1,"session not found");Ok(())}
}

/// Bound serialized request content, not model tokenizer units. Keep entire user turns,
/// including assistant tool_calls and their results. Never drop the active turn.
pub fn context_window(messages:&[Value], tools:Option<&Value>, budget:usize)->Result<(Vec<Value>,usize)> {
    anyhow::ensure!(messages.first().and_then(|v|v["role"].as_str())==Some("system"),"missing system message");
    let starts:Vec<usize>=messages.iter().enumerate().skip(1).filter(|(_,v)|v["role"]=="user").map(|(i,_)|i).collect();
    anyhow::ensure!(starts.first().copied()==Some(1),"missing user turn");
    let overhead=tools.map(serde_json::to_vec).transpose()?.map_or(0,|v|v.len())+512;
    // JSON array length = sum of serialized items + commas + brackets.
    let sizes:Vec<usize>=messages.iter().map(|m|serde_json::to_vec(m).map(|v|v.len()+1)).collect::<serde_json::Result<_>>()?;
    let mut total=sizes.iter().sum::<usize>().saturating_add(1).saturating_add(overhead);
    for (dropped,&start) in starts.iter().enumerate(){
        if total<=budget {let selected=std::iter::once(messages[0].clone()).chain(messages[start..].iter().cloned()).collect();return Ok((selected,dropped))}
        if let Some(&next)=starts.get(dropped+1){total=total.saturating_sub(sizes[start..next].iter().sum::<usize>());}
    }
    anyhow::bail!("current turn and tool schemas exceed context byte budget; use a smaller prompt/tool result or raise --context-bytes")
}

/// Replace large tool outputs from completed earlier turns with a compact placeholder to save tokens.
pub fn compact_old_tool_outputs(messages: &[Value]) -> Vec<Value> {
    let last_user = messages.iter().rposition(|m| m["role"] == "user").unwrap_or(0);
    messages
        .iter()
        .enumerate()
        .map(|(i, m)| {
            if i < last_user && m["role"] == "tool" {
                if let Some(s) = m["content"].as_str() {
                    if s.len() > 1024 {
                        let mut clone = m.clone();
                        clone["content"] = serde_json::json!(format!("[old tool output omitted to save tokens; original bytes: {}]", s.len()));
                        return clone;
                    }
                }
            }
            m.clone()
        })
        .collect()
}

#[cfg(test)] mod tests {
    use super::*; use serde_json::json;
    #[test] fn resume_scope_and_concurrent_save(){let t=tempfile::tempdir().unwrap();let h=History::open(&t.path().join("h.sqlite3")).unwrap();let sys=json!({"role":"system","content":"s"});let mut c=h.create("one","server","device","root","model",sys.clone()).unwrap();let mut stale=h.resume("one","server","device","root","model").unwrap();assert!(h.resume("one","other","device","root","model").is_err());let m=vec![sys,json!({"role":"user","content":"u"}),json!({"role":"assistant","content":"a"})];h.save(&mut c,&m).unwrap();assert!(h.save(&mut stale,&m).is_err());assert_eq!(h.resume("one","server","device","root","model").unwrap().messages,m);assert_eq!(h.list().unwrap().len(),1);h.delete("one").unwrap();assert!(h.resume("one","server","device","root","model").is_err());h.create("one","server","device","root","model",m[0].clone()).unwrap();assert!(h.save(&mut stale,&m).is_err());}
    #[test] fn trim_whole_tool_turn(){let m=vec![json!({"role":"system","content":"s"}),json!({"role":"user","content":"old"}),json!({"role":"assistant","tool_calls":[{"id":"a"}]}),json!({"role":"tool","tool_call_id":"a","content":"x".repeat(4000)}),json!({"role":"assistant","content":"done"}),json!({"role":"user","content":"new"})];let (v,n)=context_window(&m,None,1024).unwrap();assert_eq!(n,1);assert_eq!(v,vec![m[0].clone(),m[5].clone()]);assert!(context_window(&m,None,100).is_err());assert_eq!(context_window(&m,None,10000).unwrap().0,m);}
}
