use anyhow::{Context, Result};
use axum::{body::{Body, Bytes}, extract::{ConnectInfo, DefaultBodyLimit, Query, State}, http::{HeaderMap, Method, Uri, StatusCode, header}, response::{IntoResponse, Response, Html}, routing::{get, post}, Json, Router};
use clap::{Parser, Subcommand};
use futures_util::StreamExt;
use llm_platform::{policy::{Decision, Evaluation, GeoDb, Mode, Network, Policy}, protocol::*, storage::{Principal, Store}};
use serde_json::{json, Value};
use std::{collections::HashMap, env, net::{IpAddr, SocketAddr}, path::PathBuf, sync::{Arc, Mutex, MutexGuard}, time::{Duration, Instant}};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;

#[derive(Parser)] #[command(version, about="LM Studio policy gateway")]
struct Args { #[command(subcommand)] cmd: Command }
#[derive(Subcommand)] enum Command { Serve, Doctor { #[arg(long = "public")] public_deploy: bool }, Enroll { #[arg(long)] user: String, #[arg(long, default_value_t=30)] minutes: u32 }, Revoke { device: String }, RevokeSessions { device: String }, Events { #[arg(long,default_value_t=50)] limit: u32 }, Approve { device:String, #[arg(long)] country:String, #[arg(long)] asn:u32, #[arg(long,default_value_t=60)] minutes:u32, #[arg(long)] reason:String }, Reviews, RevokeReview { id:i64 }, Analytics { #[arg(long,default_value_t=7)] days:u32 } }
fn var(key: &str, default: &str) -> String { env::var(key).unwrap_or_else(|_|default.into()) }
fn optional(key: &str) -> Option<String> { env::var(key).ok().filter(|s|!s.trim().is_empty()) }
fn flag(key: &str, default: bool) -> Result<bool> { match optional(key) { None=>Ok(default),Some(s)=>match s.as_str(){"true"|"1"=>Ok(true),"false"|"0"=>Ok(false),_=>anyhow::bail!("invalid bool: {key}")} } }
fn number(key: &str, default: u64, min:u64,max:u64) -> Result<u64> { let v=var(key,&default.to_string()).parse::<u64>().with_context(||format!("invalid {key}"))?; anyhow::ensure!((min..=max).contains(&v),"{key} outside allowed range"); Ok(v) }
struct Config { require_request_proof: bool, bind: SocketAddr, upstream: String, upstream_token: Option<String>, trust_cf: bool, trust_proxy_headers: bool, server_country: Option<String>, policy: Policy, admin_token: Option<String>, session_ttl: i64, retention: i64, auth_rpm: u32, chat_rpm: u32, concurrency: usize, max_tokens:u64, model:Option<String> }
fn parse_upstream_url(raw: &str) -> Result<String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let u = url::Url::parse(trimmed)?;
    anyhow::ensure!(
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none(),
        "UPSTREAM_URL / LM_STUDIO_URL must be a base URL without query, fragment, or credentials"
    );
    let path = u.path().trim_end_matches('/');
    anyhow::ensure!(
        !path.ends_with("/chat/completions") && !path.ends_with("/models"),
        "UPSTREAM_URL / LM_STUDIO_URL must be a base URL (e.g. https://routerai.ru/api/v1), not a specific endpoint"
    );
    let normalized = trimmed.strip_suffix("/v1").unwrap_or(trimmed).trim_end_matches('/');
    Ok(normalized.to_string())
}

impl Config {
    fn load() -> Result<Self> {
        let bind: SocketAddr=var("GATEWAY_BIND","127.0.0.1:8080").parse()?;
        // This MVP uses HTTP on loopback; terminate external TLS at a trusted local tunnel.
        anyhow::ensure!(bind.ip().is_loopback(),"gateway must bind loopback; use a local HTTPS tunnel");
        let raw_upstream = optional("UPSTREAM_URL").unwrap_or_else(|| var("LM_STUDIO_URL", "http://127.0.0.1:1234"));
        let upstream = parse_upstream_url(&raw_upstream)?;
        let upstream_token = optional("UPSTREAM_TOKEN").or_else(|| optional("LM_STUDIO_TOKEN"));
        let countries=|key:&str, default:&str| -> Result<std::collections::HashSet<String>> { var(key,default).split(',').filter(|s|!s.trim().is_empty()).map(|s|llm_platform::policy::country_code(s).context("invalid country code")).collect() };
        let admin_token=optional("ADMIN_TOKEN"); if let Some(t)=&admin_token { anyhow::ensure!(t.len()>=32,"ADMIN_TOKEN must have at least 32 characters"); }
        let server_country = optional("SERVER_COUNTRY").map(|s| llm_platform::policy::country_code(&s).context("invalid SERVER_COUNTRY")).transpose()?;
        Ok(Self {require_request_proof:flag("REQUIRE_REQUEST_PROOF",true)?,bind,upstream,upstream_token,trust_cf:flag("TRUST_CLOUDFLARE",false)?,trust_proxy_headers:flag("TRUST_PROXY_HEADERS",false)?,server_country,policy:Policy{mode:var("POLICY_MODE","shadow").parse::<Mode>()?,blocked:countries("BLOCKED_COUNTRIES","RU")?,allowed:countries("ALLOWED_COUNTRIES","")?,verify_anonymous:flag("VERIFY_ANONYMOUS",true)?,verify_country_change:flag("VERIFY_COUNTRY_CHANGE",false)?},admin_token,session_ttl:number("SESSION_TTL_SECONDS",900,60,3600)? as i64,retention:number("EVENT_RETENTION_DAYS",14,1,365)? as i64,auth_rpm:number("AUTH_RPM",30,1,1000)? as u32,chat_rpm:number("CHAT_RPM",30,1,1000)? as u32,concurrency:number("MAX_CONCURRENT",2,1,128)? as usize,max_tokens:number("MAX_OUTPUT_TOKENS",4096,1,131072)?,model:optional("ALLOWED_MODEL") })
    }
}
#[derive(Default)] struct Rate { entries: HashMap<String,(Instant,u32)> }
impl Rate { fn allow(&mut self,key:String,limit:u32)->bool { let now=Instant::now(); self.entries.retain(|_,(t,_)|now.duration_since(*t)<Duration::from_secs(60)); if !self.entries.contains_key(&key) && self.entries.len()>=10000 {return false} let e=self.entries.entry(key).or_insert((now,0)); if e.1>=limit {false} else {e.1+=1;true} } }
struct App { cfg:Config, store:Mutex<Store>, geo:GeoDb, http:reqwest::Client, rate:Mutex<Rate>, permits:Arc<Semaphore> }
type Shared=Arc<App>;
#[derive(Debug)] struct ApiError(StatusCode,&'static str,&'static str);
type ApiResult<T>=std::result::Result<T,ApiError>;
impl IntoResponse for ApiError { fn into_response(self)->Response { (self.0,Json(json!({"error":{"message":self.2,"type":"gateway_error","code":self.1}}))).into_response() } }
impl From<anyhow::Error> for ApiError { fn from(e:anyhow::Error)->Self { tracing::error!(error=%e,"internal failure"); Self(StatusCode::INTERNAL_SERVER_ERROR,"internal_error","Internal gateway error") } }
fn auth_error()->ApiError { ApiError(StatusCode::UNAUTHORIZED,"unauthorized","Invalid or expired credentials") }
fn invalid()->ApiError { ApiError(StatusCode::BAD_REQUEST,"invalid_request","Invalid request") }
fn limit_error()->ApiError { ApiError(StatusCode::TOO_MANY_REQUESTS,"rate_limit","Rate limit exceeded") }
fn bearer(h:&HeaderMap)->ApiResult<&str>{ if h.get_all(header::AUTHORIZATION).iter().count()!=1{return Err(auth_error())} let s=h.get(header::AUTHORIZATION).and_then(|v|v.to_str().ok()).and_then(|v|v.strip_prefix("Bearer ")).filter(|v|!v.is_empty()&&v.len()<=512).ok_or_else(auth_error)?; Ok(s) }
fn lock_store(a:&App)->ApiResult<MutexGuard<'_,Store>> { a.store.lock().map_err(|_|ApiError(StatusCode::INTERNAL_SERVER_ERROR,"internal_error","Storage unavailable")) }
fn limit(a:&App,key:String,n:u32)->ApiResult<()> { if a.rate.lock().map_err(|_|ApiError(StatusCode::INTERNAL_SERVER_ERROR,"internal_error","Rate limiter unavailable"))?.allow(key,n) {Ok(())} else {Err(limit_error())} }
fn proxy_client_ip(h:&HeaderMap)->Option<IpAddr> {
    if let Some(ip)=h.get("x-real-ip").and_then(|x|x.to_str().ok()).and_then(|x|x.trim().parse::<IpAddr>().ok()) {
        return Some(ip);
    }
    h.get("x-forwarded-for")
        .and_then(|x|x.to_str().ok())
        .and_then(|x|x.split(',').next())
        .and_then(|x|x.trim().parse::<IpAddr>().ok())
}
fn network(a:&App,peer:SocketAddr,h:&HeaderMap)->ApiResult<(IpAddr,Network)> {
    let (ip,country)=if a.cfg.trust_cf && peer.ip().is_loopback() {
        // No fallback to socket IP in tunnel mode; missing trusted metadata is an error.
        let ip=h.get("cf-connecting-ip").and_then(|x|x.to_str().ok()).and_then(|x|x.parse::<IpAddr>().ok()).ok_or(ApiError(StatusCode::BAD_REQUEST,"missing_edge_ip","Missing trusted edge metadata"))?;
        (ip,h.get("cf-ipcountry").and_then(|x|x.to_str().ok()))
    } else if a.cfg.trust_proxy_headers && peer.ip().is_loopback() {
        (proxy_client_ip(h).unwrap_or(peer.ip()), None)
    } else {(peer.ip(),None)};
    Ok((ip,a.geo.lookup(ip,country)))
}
fn country_changed(previous:Option<&str>, n:&Network)->bool {
    previous.zip(n.country.as_deref()).is_some_and(|(old,new)|old!=new)
}
fn evaluate(a:&App,device:&str,stage:&str,n:&Network,r:Option<&ClientReport>,proxy_advisory:bool)->ApiResult<Evaluation>{
    let mut e=a.cfg.policy.evaluate(n,r); if proxy_advisory && !e.reasons.iter().any(|x|x=="client_proxy_env_advisory"){e.reasons.push("client_proxy_env_advisory".into());}
    let mut store=lock_store(a)?;
    let prev_geo=store.last_session_geo(device)?;
    let previous=prev_geo.as_ref().map(|(c,_)|c.as_str());
    let changed=matches!(stage,"challenge"|"session"|"chat"|"models") && country_changed(previous,n);
    let impossible_travel=stage!="enroll" && llm_platform::policy::is_impossible_travel(previous, prev_geo.as_ref().map(|(_,ts)|*ts), n.country.as_deref(), now());
    let asn_rotation=stage!="enroll" && store.recent_distinct_asns(device, now()-86400)? >= 4;
    let approved=stage!="enroll" && store.has_review(device,n)?;
    e=a.cfg.policy.apply_review(e,n,changed,approved);
    e=a.cfg.policy.apply_history(e,impossible_travel,asn_rotation);
    e=a.cfg.policy.apply_enrollment(e,n,stage=="enroll");
    store.event(device,stage,n,&e,changed,approved)?; Ok(e)
}
fn enforce(e:&Evaluation)->ApiResult<()> { match e.effective {Decision::Allow=>Ok(()),Decision::Deny=>Err(ApiError(StatusCode::FORBIDDEN,"unsupported_region","Access is not available in your region")),Decision::Verify=>Err(ApiError(StatusCode::FORBIDDEN,"region_verification_required","Region verification required; contact administrator"))} }
async fn enroll(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,h:HeaderMap,Json(r):Json<Enroll>)->ApiResult<Json<Enrolled>> {
    let (ip,n)=network(&a,peer,&h)?; limit(&a,format!("auth:{ip}"),a.cfg.auth_rpm)?;
    if r.code.len()!=43 || r.public_key.len()!=43 {return Err(invalid())}
    let bytes=decode_fixed::<32>(&r.public_key).map_err(|_|invalid())?; let key=ed25519_dalek::VerifyingKey::from_bytes(&bytes).map_err(|_|invalid())?; if key.is_weak() || encode(&bytes)!=r.public_key {return Err(invalid())}
    let d=device_id(&r.public_key); let e=evaluate(&a,&d,"enroll",&n,None,false)?;
    enforce(&e)?;
    if !lock_store(&a)?.enroll(&r.code,&d,&r.public_key)? {return Err(auth_error())} Ok(Json(Enrolled{device_id:d}))
}
async fn challenge(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,h:HeaderMap,Json(r):Json<ChallengeRequest>)->ApiResult<Json<Challenge>> {
    let (ip,n)=network(&a,peer,&h)?; limit(&a,format!("auth:{ip}"),a.cfg.auth_rpm)?; if r.device_id.len()!=64 || !r.device_id.bytes().all(|b|b.is_ascii_hexdigit()) {return Err(invalid())}
    let e=evaluate(&a,&r.device_id,"challenge",&n,None,false)?; enforce(&e)?;
    let nonce=random_token(); let expires_at=now()+120; if !lock_store(&a)?.challenge(&r.device_id,&nonce,expires_at)? {return Err(auth_error())} Ok(Json(Challenge{nonce,expires_at}))
}
async fn session(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,h:HeaderMap,Json(r):Json<Proof>)->ApiResult<Json<Session>> {
    let (ip,n)=network(&a,peer,&h)?; limit(&a,format!("auth:{ip}"),a.cfg.auth_rpm)?;
    if r.device_id.len()!=64 || r.nonce.len()!=43 || r.signature.len()!=86 {return Err(invalid())}
    let public=lock_store(&a)?.public_key(&r.device_id)?.ok_or_else(auth_error)?;
    let report=verify_proof(&public,&r).map_err(|_|auth_error())?;
    if !lock_store(&a)?.consume_challenge(&r.device_id,&r.nonce)? {return Err(auth_error())}
    let e=evaluate(&a,&r.device_id,"session",&n,report.as_ref(),false)?; enforce(&e)?;
    let token=random_token(); let expires_at=now()+a.cfg.session_ttl;
    if !lock_store(&a)?.issue_session(&r.device_id,&token,expires_at,report.is_some_and(|r|r.proxy_env_present))? {return Err(auth_error())} Ok(Json(Session{token,expires_at}))
}
fn request_principal(a:&App,h:&HeaderMap,method:&str,path:&str,body:&[u8])->ApiResult<Principal>{
    let token=bearer(h)?;
    let mut store=lock_store(a)?;
    let p=store.principal(token)?.ok_or_else(auth_error)?;
    if a.cfg.require_request_proof || llm_platform::request_auth::present(h) {
        let public=store.public_key(&p.device)?.ok_or_else(auth_error)?;
        let nonce=llm_platform::request_auth::verify(&public,token,method,path,body,h,now()).map_err(|_|auth_error())?;
        if !store.consume_request_nonce(token,&nonce)? {return Err(auth_error())}
    }
    Ok(p)
}
fn authenticate(a:&App,h:&HeaderMap,peer:SocketAddr,stage:&str,method:&str,path:&str,body:&[u8])->ApiResult<Principal>{
    let (ip,n)=network(a,peer,h)?; limit(a,format!("api-ip:{ip}"),a.cfg.chat_rpm.saturating_mul(5))?;
    let p=request_principal(a,h,method,path,body)?;
    limit(a,format!("api-user:{}",p.user),a.cfg.chat_rpm)?;
    let e=evaluate(a,&p.device,stage,&n,None,p.proxy_advisory)?; enforce(&e)?; Ok(p)
}
/// Diagnostic-only route. The device id serves as the public proof context,
/// not a bearer credential. A valid Ed25519 signature is always required.
async fn access(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,uri:Uri,h:HeaderMap,body:Bytes)->ApiResult<Response>{
    if uri.query().is_some() || body.len()>4096 {return Err(invalid())}
    let (ip,n)=network(&a,peer,&h)?;
    limit(&a,format!("access-ip:{ip}"),a.cfg.auth_rpm)?;
    let r:AccessRequest=serde_json::from_slice(&body).map_err(|_|invalid())?;
    if r.device_id.len()!=64 || !r.device_id.bytes().all(|b|b.is_ascii_hexdigit()) || r.report.as_ref().is_some_and(|x|!x.valid()) {return Err(invalid())}
    let (public,_)=lock_store(&a)?.access_identity(&r.device_id)?.ok_or_else(auth_error)?;
    if device_id(&public)!=r.device_id {return Err(auth_error())}
    let nonce=llm_platform::request_auth::verify(&public,&r.device_id,"POST","/auth/access",&body,&h,now()).map_err(|_|auth_error())?;
    limit(&a,format!("access-device:{}",r.device_id),a.cfg.auth_rpm.min(20))?;
    let mut store=lock_store(&a)?;
    if !store.consume_access_nonce(&r.device_id,&nonce)? {return Err(auth_error())}
    let (_,revoked)=store.access_identity(&r.device_id)?.ok_or_else(auth_error)?;
    let prev_geo=store.last_session_geo(&r.device_id)?;
    let previous=prev_geo.as_ref().map(|(c,_)|c.as_str());
    let impossible_travel=llm_platform::policy::is_impossible_travel(previous, prev_geo.as_ref().map(|(_,ts)|*ts), n.country.as_deref(), now());
    let asn_rotation=store.recent_distinct_asns(&r.device_id, now()-86400)? >= 4;
    let approved=store.has_review(&r.device_id,&n)?;
    let report=llm_platform::access::explain_full(&a.cfg.policy,&n,r.report.as_ref(),previous,approved,revoked,a.cfg.require_request_proof,impossible_travel,asn_rotation,a.cfg.server_country.as_deref(),r.rtt_ms);
    Ok(([(header::CACHE_CONTROL,"no-store"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],Json(report)).into_response())
}
async fn logout(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,uri:Uri,h:HeaderMap,body:Bytes)->ApiResult<StatusCode>{
    if uri.query().is_some(){return Err(invalid())}
    limit(&a,format!("logout:{}",peer.ip()),a.cfg.auth_rpm)?;
    request_principal(&a,&h,"POST","/auth/logout",&body)?;
    lock_store(&a)?.logout(bearer(&h)?)?;Ok(StatusCode::NO_CONTENT)
}
async fn models(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,method:Method,uri:Uri,h:HeaderMap,body:Bytes)->ApiResult<Response>{if method!=Method::GET || uri.query().is_some(){return Err(invalid())} authenticate(&a,&h,peer,"models","GET","/v1/models",&body)?; proxy(&a,"/v1/models",None).await}
async fn chat(State(a):State<Shared>,ConnectInfo(peer):ConnectInfo<SocketAddr>,uri:Uri,h:HeaderMap,body:Bytes)->ApiResult<Response>{
    if uri.query().is_some(){return Err(invalid())}
    authenticate(&a,&h,peer,"chat","POST","/v1/chat/completions",&body)?;
    let mut v:Value=serde_json::from_slice(&body).map_err(|_|invalid())?;
    let o=v.as_object_mut().ok_or_else(invalid)?;
    let model=o.get("model").and_then(Value::as_str).filter(|s|!s.is_empty()).ok_or_else(invalid)?;
    if a.cfg.model.as_ref().is_some_and(|allowed|allowed!=model){return Err(ApiError(StatusCode::FORBIDDEN,"model_not_allowed","Model not allowed"))}
    if !o.get("messages").is_some_and(Value::is_array){return Err(invalid())}
    if o.get("n").is_some_and(|x|x.as_u64()!=Some(1)){return Err(invalid())}
    let mut capped=a.cfg.max_tokens;
    for key in ["max_tokens","max_completion_tokens"] {if let Some(x)=o.remove(key){capped=capped.min(x.as_u64().filter(|n|*n>0).ok_or_else(invalid)?);}}
    o.insert("max_tokens".into(),json!(capped));
    proxy(&a,"/v1/chat/completions",Some(v)).await
}
async fn proxy(a:&App,path:&str,body:Option<Value>)->ApiResult<Response>{
    let permit=a.permits.clone().try_acquire_owned().map_err(|_|ApiError(StatusCode::TOO_MANY_REQUESTS,"busy","Inference queue full; try later"))?;
    let mut req=if let Some(body)=body {a.http.post(format!("{}{path}",a.cfg.upstream)).json(&body)}else{a.http.get(format!("{}{path}",a.cfg.upstream))};
    if let Some(token)=&a.cfg.upstream_token {req=req.bearer_auth(token);}
    let resp=req.send().await.map_err(|e|{tracing::warn!(error=%e,"upstream failed");ApiError(StatusCode::BAD_GATEWAY,"upstream_unavailable","Upstream LLM provider is unavailable")})?;
    let status=resp.status();
    if !status.is_success(){
        tracing::warn!(%status,"upstream rejected request");
        return Err(ApiError(StatusCode::BAD_GATEWAY,"upstream_error","Upstream LLM provider rejected the request; check server logs"));
    }
    let content=resp.headers().get(header::CONTENT_TYPE).cloned().unwrap_or_else(||header::HeaderValue::from_static("application/json"));
    // Permit stays owned by the body until EOF, error or downstream disconnect.
    let stream=resp.bytes_stream().map(move |item|{let _keep=&permit;item});
    Ok(Response::builder().status(status).header(header::CONTENT_TYPE,content).header(header::CACHE_CONTROL,"no-store").header("x-accel-buffering","no").body(Body::from_stream(stream)).map_err(|e|ApiError::from(anyhow::Error::new(e)))?)
}
fn admin_auth(a:&App,h:&HeaderMap)->ApiResult<()> { let secret=a.cfg.admin_token.as_ref().ok_or(ApiError(StatusCode::NOT_FOUND,"not_found","Not found"))?; let provided=bearer(h)?; if !bool::from(secret.as_bytes().ct_eq(provided.as_bytes())){return Err(auth_error())} Ok(()) }
async fn admin_events(State(a):State<Shared>,h:HeaderMap)->ApiResult<Response> {
    admin_auth(&a,&h)?; let events={let store=lock_store(&a)?;store.events(200)?};
    Ok(([(header::CACHE_CONTROL,"no-store")],Json(json!({"mode":a.cfg.policy.mode,"events":events}))).into_response())
}
async fn admin_reviews(State(a):State<Shared>,h:HeaderMap)->ApiResult<Response>{
    admin_auth(&a,&h)?;let reviews=lock_store(&a)?.reviews()?;
    Ok(([(header::CACHE_CONTROL,"no-store")],Json(json!({"reviews":reviews}))).into_response())
}
#[derive(serde::Deserialize)]
struct AnalyticsQuery { #[serde(default="default_days")] days:u32 }
fn default_days()->u32 { 7 }
async fn admin_analytics(State(a):State<Shared>,h:HeaderMap,Query(q):Query<AnalyticsQuery>)->ApiResult<Response>{
    admin_auth(&a,&h)?;
    if !(1..=30).contains(&q.days) { return Err(invalid()); }
    limit(&a,"admin:analytics".into(),12)?;
    let result=lock_store(&a)?.analytics(q.days,&a.cfg.policy)?;
    Ok(([(header::CACHE_CONTROL,"no-store")],Json(result)).into_response())
}
async fn dashboard(State(a):State<Shared>)->ApiResult<Response>{ if a.cfg.admin_token.is_none(){return Err(ApiError(StatusCode::NOT_FOUND,"not_found","Not found"))} Ok(([(header::CACHE_CONTROL,"no-store"),(header::X_CONTENT_TYPE_OPTIONS,"nosniff")],Html(include_str!("../../deploy/dashboard.html"))).into_response()) }
fn load_geo(cfg: &Config) -> Result<GeoDb> {
    let country=optional("GEO_COUNTRY_DB").map(PathBuf::from);
    let secondary_country=optional("GEO_SECONDARY_COUNTRY_DB").map(PathBuf::from);
    let asn=optional("GEO_ASN_DB").map(PathBuf::from);
    let anon=optional("GEO_ANONYMOUS_DB").map(PathBuf::from);
    let mut geo=GeoDb::open_with_secondary(country.as_deref(),secondary_country.as_deref(),asn.as_deref(),anon.as_deref())?;
    if let Some(tor_path)=optional("TOR_EXIT_LIST").map(PathBuf::from) {
        geo=geo.with_tor_exits(&tor_path)?;
    }
    if let Some(vpn_path)=optional("VPN_CIDR_LIST").map(PathBuf::from) {
        geo=geo.with_vpn_cidrs(&vpn_path)?;
    }
    anyhow::ensure!(cfg.policy.mode==Mode::Shadow || cfg.trust_cf || country.is_some(),"enforced policy requires country MMDB or trusted Cloudflare metadata");
    if cfg.policy.mode==Mode::Strict {anyhow::ensure!(anon.is_some(),"strict requires GEO_ANONYMOUS_DB");}
    Ok(geo)
}
async fn doctor(public_deploy: bool) -> Result<()> {
    let cfg=Config::load()?;
    let _geo=load_geo(&cfg)?;
    println!("PASS: configuration and MMDB file types; policy={:?}",cfg.policy.mode);
    if public_deploy {
        anyhow::ensure!(cfg.policy.mode!=Mode::Shadow,"public deployment must not use shadow policy");
        anyhow::ensure!(cfg.require_request_proof,"public deployment requires signed requests");
        anyhow::ensure!(cfg.trust_cf,"this public deployment profile requires a trusted local Cloudflare tunnel");
        anyhow::ensure!(cfg.policy.blocked.contains("RU") || (!cfg.policy.allowed.is_empty() && !cfg.policy.allowed.contains("RU")),"public deployment profile requires RU restriction");
        let u=url::Url::parse(&cfg.upstream)?;
        let local=match u.host(){Some(url::Host::Ipv4(a))=>a.is_loopback(),Some(url::Host::Ipv6(a))=>a.is_loopback(),_=>false};
        anyhow::ensure!(local || u.scheme()=="https","public deployment profile requires a loopback upstream or an HTTPS remote upstream");
        println!("PASS: public profile policy and upstream checks");
    }
    if cfg.policy.mode==Mode::Shadow {println!("WARN: shadow mode does not enforce regional restrictions");}
    if optional("GEO_ANONYMOUS_DB").is_none(){println!("WARN: IP reputation database missing; VPN/proxy classification unavailable");}
    if cfg.upstream_token.is_none(){println!("WARN: no upstream API token configured");}
    let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(Duration::from_secs(10)).build()?;
    let mut req=http.get(format!("{}/v1/models",cfg.upstream));
    if let Some(t)=&cfg.upstream_token {req=req.bearer_auth(t);}
    let mut response=req.send().await.context("upstream unavailable")?;
    anyhow::ensure!(response.status().is_success(),"upstream model list returned HTTP {}",response.status());
    let mut bytes=Vec::new();
    while let Some(chunk)=response.chunk().await? {
        anyhow::ensure!(bytes.len()+chunk.len()<=1024*1024,"model list exceeds 1 MiB");
        bytes.extend_from_slice(&chunk);
    }
    let body:Value=serde_json::from_slice(&bytes).context("invalid upstream model list")?;
    let models=body.get("data").and_then(Value::as_array).context("missing model list data")?;
    let ids:Vec<&str>=models.iter().filter_map(|m|m.get("id").and_then(Value::as_str)).filter(|s|!s.is_empty()).collect();
    anyhow::ensure!(!ids.is_empty(),"no model IDs returned by upstream");
    if let Some(model)=&cfg.model {anyhow::ensure!(ids.contains(&model.as_str()),"ALLOWED_MODEL is absent from model list");}
    println!("PASS: upstream returned {} model IDs",ids.len());
    println!("NOTE: model listing does not prove inference readiness. Database, actual tunnel, WAF and external network exposure are not checked.");
    Ok(())
}
#[tokio::main] async fn main()->Result<()> {
    // Only the explicit working directory is a configuration source. Never search ancestors.
    let dotenv_path=std::path::Path::new(".env");
    if dotenv_path.exists() { dotenvy::from_path(dotenv_path).context("failed to load working-directory .env")?; }
    tracing_subscriber::fmt().with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_|"info".into())).init();
    let args=Args::parse(); if let Command::Doctor{public_deploy}=&args.cmd {return doctor(*public_deploy).await;} let db=PathBuf::from(var("DB_PATH","data/gateway.sqlite3")); let mut store=Store::open(&db)?;
    match args.cmd {
        Command::Enroll{user,minutes}=>{anyhow::ensure!((1..=1440).contains(&minutes),"minutes must be 1..1440");println!("{}",store.new_enrollment(&user,minutes as i64*60)?);return Ok(())}
        Command::Revoke{device}=>{anyhow::ensure!(store.revoke(&device)?,"device not found");println!("Revoked {device}");return Ok(())}
        Command::RevokeSessions{device}=>{println!("Revoked {} sessions",store.revoke_sessions(&device)?);return Ok(())}
        Command::Events{limit}=>{println!("{}",serde_json::to_string_pretty(&store.events(limit)?)?);return Ok(())}
        Command::Approve{device,country,asn,minutes,reason}=>{
            let cfg=Config::load()?;let country=llm_platform::policy::country_code(&country).context("invalid country")?;
            anyhow::ensure!(!cfg.policy.blocked.contains(&country) && (cfg.policy.allowed.is_empty() || cfg.policy.allowed.contains(&country)),"cannot approve a restricted country");
            let id=store.approve(&device,&country,asn,i64::from(minutes)*60,&reason)?;println!("Review approved: {id}");return Ok(())
        }
        Command::Reviews=>{println!("{}",serde_json::to_string_pretty(&store.reviews()?)?);return Ok(())}
        Command::RevokeReview{id}=>{anyhow::ensure!(store.revoke_review(id)?,"active review not found");println!("Review revoked: {id}");return Ok(())}
        Command::Analytics{days}=>{let cfg=Config::load()?;println!("{}",serde_json::to_string_pretty(&store.analytics(days,&cfg.policy)?)?);return Ok(())}
        Command::Serve=>{}
        Command::Doctor{..}=>unreachable!(),
    }
    let cfg=Config::load()?; let geo=load_geo(&cfg)?;
    let bind=cfg.bind; let permits=Arc::new(Semaphore::new(cfg.concurrency)); let http=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).connect_timeout(Duration::from_secs(10)).timeout(Duration::from_secs(300)).build()?;
    store.cleanup(cfg.retention)?; let a=Arc::new(App{cfg,store:Mutex::new(store),geo,http,rate:Mutex::new(Rate::default()),permits});
    let cleanup=a.clone(); tokio::spawn(async move { let mut tick=tokio::time::interval(Duration::from_secs(3600));loop {tick.tick().await;if let Ok(mut s)=cleanup.store.lock(){if let Err(e)=s.cleanup(cleanup.cfg.retention){tracing::error!(error=%e,"cleanup failed");}}} });
    let router=Router::new().route("/health",get(||async{Json(json!({"status":"ok"}))})).route("/auth/enroll",post(enroll)).route("/auth/challenge",post(challenge)).route("/auth/session",post(session)).route("/auth/logout",post(logout)).route("/auth/access",post(access)).route("/v1/models",get(models)).route("/v1/chat/completions",post(chat)).route("/admin",get(dashboard)).route("/admin/events",get(admin_events)).route("/admin/reviews",get(admin_reviews)).route("/admin/analytics",get(admin_analytics)).layer(DefaultBodyLimit::max(2*1024*1024)).with_state(a.clone());
    tracing::info!(%bind,mode=?a.cfg.policy.mode,trust_cloudflare=a.cfg.trust_cf,"gateway listening");
    if !a.cfg.require_request_proof {tracing::warn!("Legacy bearer-only API compatibility enabled; not suitable for production");}
    if a.cfg.policy.mode==Mode::Shadow {tracing::warn!("SHADOW: regional restrictions are not enforced");}
    axum::serve(tokio::net::TcpListener::bind(bind).await?,router.into_make_service_with_connect_info::<SocketAddr>()).with_graceful_shutdown(async{let _=tokio::signal::ctrl_c().await;}).await?;Ok(())
}

#[cfg(test)]
mod tests {
    use super::parse_upstream_url;

    #[test]
    fn normalizes_valid_upstream_urls() {
        assert_eq!(parse_upstream_url("http://127.0.0.1:1234").unwrap(), "http://127.0.0.1:1234");
        assert_eq!(parse_upstream_url("http://127.0.0.1:1234/v1/").unwrap(), "http://127.0.0.1:1234");
        assert_eq!(parse_upstream_url("https://routerai.ru/api/v1").unwrap(), "https://routerai.ru/api");
        assert_eq!(parse_upstream_url("https://routerai.ru/api/v1/").unwrap(), "https://routerai.ru/api");
        assert_eq!(parse_upstream_url("https://routerai.ru/api").unwrap(), "https://routerai.ru/api");
    }

    #[test]
    fn rejects_invalid_upstream_urls() {
        assert!(parse_upstream_url("https://routerai.ru/api/v1/chat/completions").is_err());
        assert!(parse_upstream_url("https://user:pass@routerai.ru/api/v1").is_err());
        assert!(parse_upstream_url("https://routerai.ru/api/v1?foo=bar").is_err());
        assert!(parse_upstream_url("ftp://routerai.ru/api/v1").is_err());
    }

    #[test]
    fn extracts_proxy_client_ip() {
        use super::proxy_client_ip;
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", "203.0.113.5, 172.18.0.3".parse().unwrap());
        assert_eq!(proxy_client_ip(&h), Some("203.0.113.5".parse().unwrap()));
        h.insert("x-real-ip", "198.51.100.42".parse().unwrap());
        assert_eq!(proxy_client_ip(&h), Some("198.51.100.42".parse().unwrap()));
    }
}
