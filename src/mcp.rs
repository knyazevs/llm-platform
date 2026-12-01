//! Explicitly configured legacy MCP stdio clients. Not a sandbox.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, io::{self, Write}, path::{Path, PathBuf}, process::Stdio, time::Duration};
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, process::{Child, ChildStdin, ChildStdout, Command}, time::timeout};
const MAX_LINE: usize = 256 * 1024;
const MAX_TOOLS: usize = 32;
const MAX_OUTPUT: usize = 16 * 1024;
const DEADLINE: Duration = Duration::from_secs(15);
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config { servers: BTreeMap<String, ServerConfig> }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig { command: PathBuf, #[serde(default)] args: Vec<String>, #[serde(default)] pass_env: Vec<String> }
fn valid_id(s: &str) -> bool { !s.is_empty() && s.len() <= 32 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-') }
fn alias(server: &str, name: &str) -> String {
    let mut h = Sha256::new(); h.update(server.as_bytes()); h.update([0]); h.update(name.as_bytes());
    format!("mcp_{}", &hex::encode(h.finalize())[..32])
}
struct Connection { child: Child, input: ChildStdin, output: BufReader<ChildStdout>, next: u64, broken: bool }
impl Connection {
    async fn start(cfg: &ServerConfig, cwd: &Path) -> Result<Self> {
        ensure!(cfg.command.is_absolute() && cfg.command.is_file(), "MCP command must be an absolute executable file path");
        let mut cmd = Command::new(&cfg.command);
        cmd.args(&cfg.args).current_dir(cwd).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).kill_on_drop(true);
        // Minimal platform bootstrap variables; other variables require an explicit allowlist.
        #[cfg(windows)] for k in ["SystemRoot", "WINDIR", "TEMP", "TMP"] { if let Some(v) = std::env::var_os(k) { cmd.env(k, v); } }
        for k in &cfg.pass_env { ensure!(valid_id(k), "invalid pass_env name"); if let Some(v) = std::env::var_os(k) { cmd.env(k, v); } }
        let mut child = cmd.spawn().context("cannot launch MCP executable")?;
        let input = child.stdin.take().context("missing MCP stdin")?;
        let output = BufReader::new(child.stdout.take().context("missing MCP stdout")?);
        let mut c = Self { child, input, output, next: 1, broken: false };
        let r = c.request("initialize", json!({"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"llm-platform","version":env!("CARGO_PKG_VERSION")}})).await?;
        ensure!(matches!(r["protocolVersion"].as_str(), Some("2025-11-25" | "2025-06-18" | "2025-03-26" | "2024-11-05")), "unsupported MCP protocol version");
        ensure!(r.pointer("/capabilities/tools").is_some_and(Value::is_object), "MCP server has no tools capability");
        timeout(DEADLINE, c.send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}))).await??;
        Ok(c)
    }
    async fn send(&mut self, value: Value) -> Result<()> {
        let mut b = serde_json::to_vec(&value)?; ensure!(b.len() < MAX_LINE, "MCP request exceeds limit"); b.push(b'\n'); self.input.write_all(&b).await?; self.input.flush().await?; Ok(())
    }
    async fn receive(&mut self) -> Result<Value> {
        let mut line = Vec::new();
        loop {
            let buf = self.output.fill_buf().await?; ensure!(!buf.is_empty(), "MCP subprocess closed stdout");
            let n = buf.iter().position(|b| *b == b'\n').map_or(buf.len(), |i| i + 1);
            ensure!(line.len() + n <= MAX_LINE, "MCP response exceeds limit");
            line.extend_from_slice(&buf[..n]); let done = buf[n-1] == b'\n'; self.output.consume(n);
            if done { return Ok(serde_json::from_slice(&line).context("invalid MCP JSON line")?); }
        }
    }
    async fn exchange(&mut self, method: &str, params: Value) -> Result<Value> {
        let id = self.next; self.next += 1;
        self.send(json!({"jsonrpc":"2.0","id":id,"method":method,"params":params})).await?;
        for _ in 0..128 {
            let v = self.receive().await?;
            ensure!(v["jsonrpc"] == "2.0", "invalid MCP protocol response");
            if v.get("method").is_some() {
                if let Some(id) = v.get("id") {
                    // No server-initiated sampling, filesystem roots or elicitation.
                    self.send(json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"Client method not supported"}})).await?;
                }
                continue;
            }
            ensure!(v["id"].as_u64() == Some(id), "unexpected MCP response id");
            ensure!(v.get("error").is_none(), "MCP server returned JSON-RPC error");
            return v.get("result").cloned().context("missing MCP result");
        }
        anyhow::bail!("too many MCP notifications")
    }
    async fn request(&mut self, method: &str, params: Value) -> Result<Value> {
        ensure!(!self.broken, "MCP connection closed after previous error; restart CLI");
        match timeout(DEADLINE, self.exchange(method, params)).await {
            Ok(Ok(v)) => Ok(v), other => { self.broken = true; let _ = self.child.start_kill(); match other { Ok(Err(e)) => Err(e), _ => anyhow::bail!("MCP request timed out") } }
        }
    }
}
struct Tool { server: String, name: String, definition: Value }
#[derive(Default)]
pub struct Registry { servers: BTreeMap<String, Connection>, tools: BTreeMap<String, Tool> }
impl Registry {
    pub async fn load(path: &Path, cwd: &Path, confirm: bool) -> Result<Self> {
        ensure!(path.metadata()?.len() <= 64 * 1024, "MCP config too large");
        let config: Config = serde_json::from_slice(&std::fs::read(path)?)?;
        ensure!(!config.servers.is_empty() && config.servers.len() <= 4, "configure 1 to 4 MCP servers");
        for (id,cfg) in &config.servers { ensure!(valid_id(id), "invalid MCP server id"); ensure!(cfg.command.is_absolute() && cfg.command.is_file(), "MCP command must be an absolute executable file path"); }
        if confirm {
            eprintln!("MCP starts trusted local programs with your OS permissions; they are NOT sandboxed. Tool definitions go to the model. Approved results can be sent and saved locally.");
            for (id,cfg) in &config.servers { eprintln!("{}", json!({"id":id,"command":cfg.command,"args":cfg.args,"pass_env":cfg.pass_env})); }
            if !approve("Start these MCP servers?")? { return Ok(Self::default()); }
        }
        let mut registry = Self::default();
        for (id,cfg) in config.servers {
            let mut connection = Connection::start(&cfg,cwd).await?;
            let mut cursor: Option<String> = None; let mut seen = BTreeSet::new();
            for _ in 0..8 {
                let params = cursor.as_ref().map_or_else(||json!({}),|c|json!({"cursor":c}));
                let result = connection.request("tools/list",params).await?;
                for t in result["tools"].as_array().context("invalid tools/list")? {
                    ensure!(registry.tools.len() < MAX_TOOLS, "too many MCP tools");
                    let name = t["name"].as_str().filter(|n|!n.is_empty() && n.len()<=128 && !n.chars().any(char::is_control)).context("invalid MCP tool name")?;
                    let schema = t.get("inputSchema").filter(|s|s.is_object() && s["type"]=="object").context("MCP tool requires object inputSchema")?;
                    ensure!(serde_json::to_vec(schema)?.len() <= 8192, "MCP tool schema too large");
                    let desc = t["description"].as_str().unwrap_or(""); ensure!(desc.len()<=2048,"MCP description too large");
                    let key=alias(&id,name); let def=json!({"type":"function","function":{"name":key,"description":format!("MCP {id}/{name}: {desc}"),"parameters":schema}});
                    ensure!(!registry.tools.contains_key(&key), "duplicate MCP tool name");
                    registry.tools.insert(key,Tool{server:id.clone(),name:name.into(),definition:def});
                }
                cursor = match result.get("nextCursor") { None|Some(Value::Null)=>None, Some(v)=>Some(v.as_str().filter(|s|!s.is_empty()&&s.len()<=4096).context("invalid MCP cursor")?.into()) };
                if let Some(c)=&cursor {ensure!(seen.insert(c.clone()),"repeated MCP cursor");} else {break;}
            }
            ensure!(cursor.is_none(),"MCP page limit exceeded");
            registry.servers.insert(id,connection);
        }
        Ok(registry)
    }
    pub fn definitions(&self) -> impl Iterator<Item=Value> + '_ { self.tools.values().map(|t|t.definition.clone()) }
    pub fn len(&self)->usize {self.tools.len()}
    pub async fn execute(&mut self, alias: &str, raw: &str, read_only: bool) -> Result<String> {
        ensure!(!read_only,"MCP disabled in plan/read-only mode");
        let tool=self.tools.get(alias).context("unknown MCP tool")?;
        ensure!(raw.len()<=32*1024,"MCP arguments too large"); let args:Value=serde_json::from_str(raw)?; ensure!(args.is_object(),"MCP arguments must be an object");
        eprintln!("MCP tool requested: {}\n{}",json!({"server":tool.server,"tool":tool.name}),serde_json::to_string_pretty(&args)?);
        if !approve("Execute and share result with model?")? {return Ok("User denied this MCP tool call".into());}
        let c=self.servers.get_mut(&tool.server).context("MCP server missing")?;
        let result=c.request("tools/call",json!({"name":tool.name,"arguments":args})).await?;
        let serialized=serde_json::to_string(&result)?;
        ensure!(serialized.len()<=MAX_OUTPUT,"MCP tool result exceeds 16 KiB; not sent to model");
        Ok(serialized)
    }
}
fn approve(prompt:&str)->Result<bool>{eprint!("{prompt} [y/N] ");io::stderr().flush()?;let mut s=String::new();io::stdin().read_line(&mut s)?;Ok(matches!(s.trim(),"y"|"Y"|"yes"|"YES"))}
#[cfg(test)] mod tests {use super::*;#[test]fn stable_alias(){assert_eq!(alias("s","a"),alias("s","a"));assert_ne!(alias("s","a"),alias("s","b"));assert_ne!(alias("s","a"),alias("t","a"));assert_eq!(alias("s","a").len(),36);}#[tokio::test]async fn disabled_and_unknown(){let mut r=Registry::default();assert!(r.execute("mcp_x","{}",true).await.is_err());assert!(r.execute("mcp_x","{}",false).await.is_err());}}
