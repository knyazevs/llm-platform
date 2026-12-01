use anyhow::{Context,Result};
use serde_json::{json,Value};
use std::{fs,io::{self,Read,Write},path::{Component,Path,PathBuf},process::Stdio,str::FromStr,time::{Duration,SystemTime,UNIX_EPOCH}};
use tokio::io::AsyncReadExt;
use walkdir::WalkDir;
const LIMIT:usize=48*1024;
const EXEC_LIMIT:usize=12*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum ApprovalMode { Ask, AutoRead, Auto }
impl FromStr for ApprovalMode {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ask" => Ok(Self::Ask),
            "auto-read" | "auto_read" => Ok(Self::AutoRead),
            "auto" | "yolo" => Ok(Self::Auto),
            _ => anyhow::bail!("approval mode must be ask, auto-read or auto"),
        }
    }
}
impl ApprovalMode {
    pub fn as_str(self) -> &'static str {
        match self { Self::Ask => "ask", Self::AutoRead => "auto-read", Self::Auto => "auto" }
    }
}
pub struct Workspace {pub root:PathBuf,pub shell:bool}
fn protected(name:&str)->bool {let n=name.to_ascii_lowercase();n==".git"||n==".env"||n.starts_with(".env.")||n==".ssh"||n==".aws"||n==".gnupg"||n=="identity.json"||n=="credentials"||n=="node_modules"||n=="target"||n.ends_with(".pem")||n.ends_with(".key")||n.ends_with(".pfx")||n.ends_with(".sqlite3")||n.ends_with(".sqlite3-wal")||n.ends_with(".sqlite3-shm")}
fn clip(s:&str,max:usize)->String{let mut i=s.len().min(max);while !s.is_char_boundary(i){i-=1}if i<s.len(){format!("{}\n[truncated]",&s[..i])}else{s.into()}}
fn spec(name:&str,desc:&str,props:Value,required:&[&str])->Value{json!({"type":"function","function":{"name":name,"description":desc,"parameters":{"type":"object","properties":props,"required":required,"additionalProperties":false}}})}
pub fn definitions(plan:bool,shell:bool,git:bool)->Value{
    let mut defs=vec![
        spec("list_files","List files in the workspace (limited)",json!({}),&[]),
        spec("read_file","Read a UTF-8 file inside the workspace",json!({"path":{"type":"string"}}),&["path"]),
        spec("search","Search project text for a literal string",json!({"query":{"type":"string"}}),&["query"]),
        spec("system_info","Inspect local OS, workspace path, and available script/shell runtimes",json!({}),&[])
    ];
    if git {defs.push(spec("git_status","Read Git working tree status",json!({}),&[]));defs.push(spec("git_diff","Read unstaged Git diff for one non-protected workspace file",json!({"path":{"type":"string"}}),&["path"]));}
    if !plan {
        defs.push(spec("write_file","Create or replace a UTF-8 file",json!({"path":{"type":"string"},"content":{"type":"string"}}),&["path","content"]));
        if shell{
            defs.push(spec("shell","Run a local shell command (PowerShell on Windows, sh on Unix); NOT sandboxed",json!({"command":{"type":"string"}}),&["command"]));
            defs.push(spec("run_script","Write and run a local script (python, powershell, or sh) to process files or run multi-step PC tasks and print only a compact summary to save tokens",json!({"language":{"type":"string","enum":["python","powershell","sh"]},"code":{"type":"string"}}),&["language","code"]));
        }
    }
    json!(defs)
}
impl Workspace {
    pub fn new(root:PathBuf,shell:bool)->Result<Self>{let root=root.canonicalize()?;anyhow::ensure!(root.is_dir(),"workspace must be directory");Ok(Self{root,shell})}
    fn path(&self,relative:&str,new:bool)->Result<PathBuf>{
        let p=Path::new(relative);anyhow::ensure!(!p.as_os_str().is_empty()&&!p.is_absolute(),"relative path required");let mut out=self.root.clone();
        for c in p.components(){match c{Component::Normal(s)=>{let n=s.to_str().context("non-UTF8 path")?;anyhow::ensure!(!protected(n)&&!n.contains(':')&&!n.ends_with('.')&&!n.ends_with(' '),"protected or invalid path");out.push(s);if let Ok(meta)=fs::symlink_metadata(&out){anyhow::ensure!(!meta.file_type().is_symlink(),"symlink denied");let actual=out.canonicalize()?;anyhow::ensure!(actual.starts_with(&self.root),"path escapes workspace");}},_=>anyhow::bail!("path traversal or absolute path denied")}}
        if out.exists(){let actual=out.canonicalize()?;anyhow::ensure!(actual.starts_with(&self.root)&&actual.is_file(),"not a regular workspace file");}else{anyhow::ensure!(new,"file not found");let parent=out.parent().context("missing parent")?.canonicalize()?;anyhow::ensure!(parent.starts_with(&self.root)&&parent.is_dir(),"parent must be inside workspace");}
        Ok(out)
    }
    fn files(&self)->impl Iterator<Item=walkdir::DirEntry>+'_ {WalkDir::new(&self.root).follow_links(false).max_depth(12).into_iter().filter_entry(|e|e.depth()==0||!protected(&e.file_name().to_string_lossy())).filter_map(|e|e.ok()).filter(|e|e.file_type().is_file()).take(2000)}
    fn read(&self,relative:&str)->Result<String>{let p=self.path(relative,false)?;let mut b=Vec::new();fs::File::open(p)?.take((LIMIT+1)as u64).read_to_end(&mut b)?;let s=String::from_utf8_lossy(&b);Ok(clip(&s,LIMIT))}
    fn list(&self)->String {let mut out=String::new();for e in self.files().take(250){out.push_str(&e.path().strip_prefix(&self.root).unwrap_or(e.path()).to_string_lossy());out.push('\n');if out.len()>LIMIT{break}}clip(&out,LIMIT)}
    fn search(&self,q:&str)->Result<String>{anyhow::ensure!(!q.is_empty()&&q.len()<=512,"invalid query");let mut out=String::new();for e in self.files(){if e.metadata().map(|m|m.len()>128*1024).unwrap_or(true){continue}let p=e.path().strip_prefix(&self.root)?.to_string_lossy();if let Ok(s)=self.read(&p){for (i,line) in s.lines().enumerate(){if line.contains(q){out.push_str(&format!("{p}:{}: {}\n",i+1,clip(line,512)));if out.len()>=LIMIT{return Ok(clip(&out,LIMIT))}}}}}Ok(if out.is_empty(){"No matches".into()}else{out})}
    pub async fn approve_and_execute(&self,name:&str,raw:&str,plan:bool,git:bool,approval:&mut ApprovalMode)->Result<String>{
        anyhow::ensure!(raw.len()<=256*1024,"tool arguments too large");let v:Value=serde_json::from_str(raw)?;let o=v.as_object().context("object arguments required")?;
        let keys:&[&str]=match name{"list_files"=>&[],"system_info"=>&[],"git_status" if git=>&[],"git_diff" if git=>&["path"],"read_file"=>&["path"],"search"=>&["query"],"write_file" if !plan=>&["path","content"],"shell" if !plan&&self.shell=>&["command"],"run_script" if !plan&&self.shell=>&["language","code"],_=>anyhow::bail!("tool not allowed")};
        anyhow::ensure!(o.len()==keys.len()&&keys.iter().all(|k|o.get(*k).is_some_and(Value::is_string)),"invalid tool arguments");
        let arg=|k:&str|->Result<&str>{o.get(k).and_then(Value::as_str).context("missing argument")};
        if name=="read_file"||name=="write_file"||name=="git_diff"{self.path(arg("path")?,name=="write_file")?;}
        let is_read = matches!(name, "list_files" | "read_file" | "search" | "system_info" | "git_status" | "git_diff");
        let auto = *approval == ApprovalMode::Auto || (*approval == ApprovalMode::AutoRead && is_read);
        if auto {
            let preview = match name {
                "shell" => format!(": {}", clip(arg("command").unwrap_or(""), 120)),
                "run_script" => format!(" ({})", arg("language").unwrap_or("")),
                "read_file" | "write_file" | "git_diff" => format!(": {}", arg("path").unwrap_or("")),
                "search" => format!(": {}", arg("query").unwrap_or("")),
                _ => String::new(),
            };
            println!("[auto] {name}{preview}");
        } else {
            let preview=serde_json::to_string_pretty(&v)?;println!("\nTool requested: {name}\n{preview}\nApprove? [y/N/a(ll)] ");io::stdout().flush()?;let mut reply=String::new();io::stdin().read_line(&mut reply)?;
            match reply.trim() {
                "a"|"A"|"all"|"ALL" => { *approval = ApprovalMode::Auto; }
                "y"|"Y"|"yes"|"YES" => {}
                _ => return Ok("User denied this tool call".into()),
            }
        }
        match name {"git_status"=>self.run_git(None).await,"git_diff"=>self.run_git(Some(arg("path")?)).await,"list_files"=>Ok(self.list()),"system_info"=>Ok(self.system_info()),"read_file"=>self.read(arg("path")?),"search"=>self.search(arg("query")?),"write_file"=>{let p=self.path(arg("path")?,true)?;let s=arg("content")?;anyhow::ensure!(s.len()<=256*1024,"file too large");fs::write(p,s)?;Ok("File written".into())},"shell"=>self.run_shell(arg("command")?).await,"run_script"=>self.run_script(arg("language")?,arg("code")?).await,_=>anyhow::bail!("unknown tool")}
    }
    fn system_info(&self)->String {
        let has = |bin: &str| -> bool {
            let candidate = if cfg!(windows) && !bin.ends_with(".exe") { format!("{bin}.exe") } else { bin.to_string() };
            std::env::var_os("PATH").is_some_and(|paths| std::env::split_paths(&paths).any(|dir| dir.join(&candidate).is_file()))
        };
        json!({
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "workspace": self.root,
            "runtimes": {
                "python": has("python") || has("python3"),
                "powershell": has("powershell") || has("pwsh"),
                "node": has("node"),
                "git": has("git")
            }
        }).to_string()
    }
    async fn run_shell(&self,command:&str)->Result<String>{
        anyhow::ensure!(!command.is_empty()&&command.len()<=8192,"invalid command");
        #[cfg(windows)] let mut p=tokio::process::Command::new("powershell.exe");
        #[cfg(not(windows))] let mut p=tokio::process::Command::new("sh");
        #[cfg(windows)] p.args(["-NoProfile","-NonInteractive","-Command",command]);
        #[cfg(not(windows))] p.args(["-c",command]);
        self.run_process_capped(p, EXEC_LIMIT).await
    }
    async fn run_script(&self,language:&str,code:&str)->Result<String>{
        anyhow::ensure!(!code.is_empty()&&code.len()<=64*1024,"invalid script length");
        let ext = match language {
            "python" => "py",
            "powershell" => "ps1",
            "sh" => "sh",
            _ => anyhow::bail!("unsupported script language: {language}"),
        };
        let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
        let script_path = std::env::temp_dir().join(format!("llm_script_{}_{}.{}", std::process::id(), nanos, ext));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup { fn drop(&mut self) { let _ = fs::remove_file(&self.0); } }
        fs::write(&script_path, code)?;
        let _cleanup = Cleanup(script_path.clone());
        let mut p = match language {
            "python" => {
                let py = if cfg!(windows) { "python" } else { "python3" };
                let mut cmd = tokio::process::Command::new(py);
                cmd.arg(&script_path);
                cmd
            }
            "powershell" => {
                let mut cmd = tokio::process::Command::new(if cfg!(windows) { "powershell.exe" } else { "pwsh" });
                cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File"]).arg(&script_path);
                cmd
            }
            "sh" => {
                let mut cmd = tokio::process::Command::new("sh");
                cmd.arg(&script_path);
                cmd
            }
            _ => unreachable!(),
        };
        self.run_process_capped(p, EXEC_LIMIT).await
    }
    async fn run_git(&self, path:Option<&str>)->Result<String>{
        // Do not invoke a shell or accept arbitrary Git flags. Treat repository config
        // as potentially unsafe; disable common helper and diff execution paths.
        anyhow::ensure!(self.root.join(".git").is_dir(),"Git tools require a repository root with a .git directory");
        anyhow::ensure!(!fs::symlink_metadata(self.root.join(".git"))?.file_type().is_symlink(),"symlinked .git denied");
        let mut p=tokio::process::Command::new("git");
        for (k,_) in std::env::vars_os(){if k.to_string_lossy().to_ascii_uppercase().starts_with("GIT_"){p.env_remove(k);}}
        p.env("GIT_CONFIG_NOSYSTEM","1").env("GIT_CONFIG_GLOBAL",if cfg!(windows){"NUL"}else{"/dev/null"}).env("GIT_TERMINAL_PROMPT","0").env("GIT_OPTIONAL_LOCKS","0");
        p.args(["--no-pager","--literal-pathspecs","-c","core.fsmonitor=false","-c","core.hooksPath=","-c","core.untrackedCache=false","-c","diff.external=","-c","core.quotePath=true"]);
        if let Some(path)=path {self.path(path,false)?;p.args(["diff","--no-ext-diff","--no-textconv","--no-color","--ignore-submodules=all","--",path]);}
        else {p.args(["status","--porcelain=v1","--untracked-files=no","--ignore-submodules=all"]);}
        self.run_process(p).await
    }
    async fn run_process(&self, p:tokio::process::Command)->Result<String>{
        self.run_process_capped(p, LIMIT).await
    }
    async fn run_process_capped(&self,mut p:tokio::process::Command, max_bytes:usize)->Result<String>{
        let mut child=p.current_dir(&self.root).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).kill_on_drop(true).spawn()?;
        let stdout=child.stdout.take().context("stdout missing")?;let stderr=child.stderr.take().context("stderr missing")?;
        async fn bounded<R:tokio::io::AsyncRead+Unpin>(mut r:R, max:usize)->Result<Vec<u8>> {let mut saved=Vec::new();let mut b=[0u8;4096];loop{let n=r.read(&mut b).await?;if n==0{break}let keep=n.min(max.saturating_sub(saved.len()));saved.extend_from_slice(&b[..keep]);}Ok(saved)}
        let result=tokio::time::timeout(Duration::from_secs(60),async {let (a,b,c)=tokio::join!(bounded(stdout, max_bytes),bounded(stderr, max_bytes),child.wait());Ok::<_,anyhow::Error>((a?,b?,c?))}).await;
        match result{Ok(r)=>{let(a,b,status)=r?;Ok(clip(&format!("Exit: {status}\nSTDOUT:\n{}\nSTDERR:\n{}",String::from_utf8_lossy(&a),String::from_utf8_lossy(&b)),max_bytes))},Err(_)=>{let _=child.kill().await;anyhow::bail!("command timed out; child processes may remain")}}
    }
}
#[cfg(test)] mod tests {use super::*;#[test]fn workspace_bounds(){let t=tempfile::tempdir().unwrap();fs::write(t.path().join("ok.txt"),"hello").unwrap();fs::write(t.path().join(".env"),"secret").unwrap();let w=Workspace::new(t.path().into(),false).unwrap();assert_eq!(w.read("ok.txt").unwrap(),"hello");assert!(w.path("../x",true).is_err());assert!(w.read(".env").is_err());assert!(!w.list().contains(".env"));}#[cfg(unix)]#[test]fn symlink_denied(){let t=tempfile::tempdir().unwrap();std::os::unix::fs::symlink("/etc/passwd",t.path().join("link")).unwrap();let w=Workspace::new(t.path().into(),false).unwrap();assert!(w.read("link").is_err());}}
