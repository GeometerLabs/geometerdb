// Purpose: Zero-dependency HTTP/1.1 REST API server and embedded GeometerDB Studio UI
//          (`geometerdb serve`) built directly on `tokio::net::TcpListener`.
// Architectural layer: crates/geometerdb-cli (local HTTP server & Studio UI).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use geometerdb::{GeometerDb, QueryError};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use uuid::Uuid;

const STUDIO_HTML: &str = include_str!("studio.html");
const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_MAX_CONCURRENT_CONNS: usize = 256;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(10);
const BUSY_RESPONSE_TIMEOUT: Duration = Duration::from_millis(500);

/// Shared immutable server state passed to every HTTP connection task.
#[derive(Clone)]
pub struct ServerState {
    pub db: GeometerDb,
    pub backend: String,
    pub max_conns: usize,
    demo: bool,
    credentials: Credentials,
}

/// An agent identity is assigned by the local operator, never by a tool argument.
#[derive(Clone, Copy)]
pub(super) enum Principal<'a> {
    Admin,
    Agent(&'a str),
}

impl<'a> Principal<'a> {
    pub(super) fn agent(id: &'a str) -> Result<Self, String> {
        if id.trim().is_empty() || id.trim() != id || id.chars().any(char::is_control) {
            return Err("Provide a nonempty --agent without surrounding whitespace".to_string());
        }
        Ok(Self::Agent(id))
    }
}

#[derive(Clone)]
struct Credentials {
    admin: [u8; 32],
    agent: Option<([u8; 32], String)>,
}

fn read_token(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Err(std::env::VarError::NotPresent) => Ok(None),
        Ok(token)
            if token.len() >= 32
                && token.len() <= 1024
                && token.bytes().all(|b| b.is_ascii_graphic()) =>
        {
            Ok(Some(token))
        }
        _ => Err(format!(
            "{name} must contain 32 to 1024 printable ASCII characters without spaces"
        )),
    }
}

impl Credentials {
    fn new(admin: &str, agent_token: Option<&str>, agent: &str) -> Result<Self, String> {
        Principal::agent(agent)?;
        if agent_token == Some(admin) {
            return Err("GEOMETERDB_AGENT_TOKEN must differ from GEOMETERDB_TOKEN".to_string());
        }
        Ok(Self {
            admin: Sha256::digest(admin.as_bytes()).into(),
            agent: agent_token.map(|t| (Sha256::digest(t.as_bytes()).into(), agent.to_owned())),
        })
    }

    fn authenticate(&self, header: &str) -> Option<Principal<'_>> {
        let (scheme, token) = header.split_once(' ')?;
        if !scheme.eq_ignore_ascii_case("Bearer") {
            return None;
        }
        let digest: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        if bool::from(self.admin.ct_eq(&digest)) {
            return Some(Principal::Admin);
        }
        self.agent.as_ref().and_then(|(hash, agent)| {
            bool::from(hash.ct_eq(&digest)).then_some(Principal::Agent(agent))
        })
    }
}

/// The request contains a bearer token, so it must never derive Debug.
pub struct HttpRequest {
    authorization: String,
    host: String,
    origin: Option<String>,
    content_type: Option<String>,
    pub method: String,
    pub path: String,
    pub query: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Simple HTTP/1.1 response representation.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub reason: &'static str,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl HttpResponse {
    fn json(status: u16, value: &Value) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason: status_reason(status),
            content_type: "application/json; charset=utf-8",
            body,
        }
    }

    fn html(html: &'static str) -> Self {
        Self {
            status: 200,
            reason: "OK",
            content_type: "text/html; charset=utf-8",
            body: html.as_bytes().to_vec(),
        }
    }

    fn no_content() -> Self {
        Self {
            status: 204,
            reason: "No Content",
            content_type: "text/plain; charset=utf-8",
            body: Vec::new(),
        }
    }

    fn error(status: u16, message: impl Into<String>) -> Self {
        Self::json(status, &json!({ "error": message.into() }))
    }

    fn to_wire_bytes(&self) -> Vec<u8> {
        let header = format!(
            "HTTP/1.1 {} {}\r\n\
             Content-Type: {}\r\n\
             Content-Length: {}\r\n\
             Cache-Control: no-store\r\n\
             Referrer-Policy: no-referrer\r\n\
             X-Content-Type-Options: nosniff\r\n\
             X-Frame-Options: DENY\r\n\
             Content-Security-Policy: default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'\r\n\
             Connection: close\r\n\
             \r\n",
            self.status,
            self.reason,
            self.content_type,
            self.body.len()
        );
        let mut buf = Vec::with_capacity(header.len() + self.body.len());
        buf.extend_from_slice(header.as_bytes());
        buf.extend_from_slice(&self.body);
        buf
    }
}

fn status_reason(code: u16) -> &'static str {
    match code {
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        415 => "Unsupported Media Type",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Error",
    }
}

fn configured_max_conns() -> usize {
    std::env::var("GEOMETERDB_MAX_CONNS")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(DEFAULT_MAX_CONCURRENT_CONNS)
        .clamp(1, 4096)
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
            Err(err) => {
                eprintln!("Warning: failed to install SIGTERM handler: {err}");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            eprintln!("\nReceived SIGINT; shutting down GeometerDB server.");
        }
        _ = terminate => {
            eprintln!("\nReceived SIGTERM; shutting down GeometerDB server.");
        }
    }
}

/// Start the Tokio runtime and serve the HTTP API + Studio UI on `host:port`.
pub fn run_server(
    db: GeometerDb,
    backend: String,
    host: &str,
    port: u16,
    demo: bool,
    agent: &str,
) -> Result<(), String> {
    let ip: IpAddr = if host.eq_ignore_ascii_case("localhost") {
        IpAddr::from([127, 0, 0, 1])
    } else {
        host.parse()
            .map_err(|_| "Use an IP address or localhost for --host".to_string())?
    };
    let explicit = read_token("GEOMETERDB_TOKEN")?;
    if !ip.is_loopback() && explicit.is_none() {
        return Err("Non-loopback listeners require an explicit GEOMETERDB_TOKEN. Keep this HTTP server on a trusted local interface.".to_string());
    }
    let generated = explicit
        .is_none()
        .then(|| format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple()));
    let credentials = Credentials::new(
        explicit
            .as_deref()
            .or(generated.as_deref())
            .expect("admin token"),
        read_token("GEOMETERDB_AGENT_TOKEN")?.as_deref(),
        agent,
    )?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("Failed to initialize Tokio runtime: {e}"))?;

    let max_conns = configured_max_conns();
    let state = Arc::new(ServerState {
        db,
        backend,
        max_conns,
        demo,
        credentials,
    });
    rt.block_on(serve_loop(state, SocketAddr::new(ip, port), generated))
}

async fn serve_loop(
    state: Arc<ServerState>,
    addr: SocketAddr,
    generated: Option<String>,
) -> Result<(), String> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|e| format!("Failed to bind HTTP server on '{addr}': {e}"))?;

    let local_addr = listener.local_addr().unwrap_or(addr);
    let pubkey = state.db.verifying_key_hex();
    let short_pk = &pubkey[..16.min(pubkey.len())];
    let key_id = state.db.key_id();

    println!("GeometerDB Server & Studio");
    if let Some(token) = generated {
        println!("  Open this private Studio link locally. It grants administrator access.");
        println!("  Studio UI:   http://{local_addr}/#token={token}");
    } else {
        println!("  Studio UI:   http://{local_addr}/ (enter GEOMETERDB_TOKEN)");
    }
    println!("  HTTP API:    http://{local_addr}/v1/health");
    println!("  Backend:     {}", state.backend);
    println!("  Tenant:      {}", state.db.tenant_id());
    println!("  Public Key:  {short_pk}...");
    println!("  Key ID:      {key_id}");
    println!("  Max Conns:   {}", state.max_conns);
    println!("  Press Ctrl-C to stop.");
    std::io::Write::flush(&mut std::io::stdout()).map_err(|e| e.to_string())?;

    let max_conns = state.max_conns;
    let conn_limit = Arc::new(Semaphore::new(max_conns));
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            accepted = listener.accept() => {
                match accepted {
                    Ok((mut stream, _peer)) => {
                        match conn_limit.clone().try_acquire_owned() {
                            Ok(permit) => {
                                let st = Arc::clone(&state);
                                tokio::spawn(async move {
                                    let _permit = permit;
                                    handle_connection(stream, st).await;
                                });
                            }
                            Err(_) => {
                                let bytes = HttpResponse::error(
                                    503,
                                    "Server busy: too many concurrent connections",
                                )
                                .to_wire_bytes();
                                let _ = tokio::time::timeout(BUSY_RESPONSE_TIMEOUT, async {
                                    let _ = stream.write_all(&bytes).await;
                                    let _ = stream.shutdown().await;
                                })
                                .await;
                            }
                        }
                    }
                    Err(err) => {
                        eprintln!("Accept error: {err}");
                    }
                }
            }
        }
    }

    drop(listener);
    let in_flight = max_conns.saturating_sub(conn_limit.available_permits());
    if in_flight > 0 {
        eprintln!(
            "Waiting up to {}s for {in_flight} in-flight connection(s) to drain...",
            SHUTDOWN_DRAIN_TIMEOUT.as_secs()
        );
    }
    match tokio::time::timeout(
        SHUTDOWN_DRAIN_TIMEOUT,
        conn_limit.acquire_many(max_conns as u32),
    )
    .await
    {
        Ok(Ok(_permits)) => {
            eprintln!("GeometerDB server drained all connections cleanly.");
        }
        Ok(Err(_)) => {
            eprintln!("GeometerDB server shutdown complete.");
        }
        Err(_) => {
            let remaining = max_conns.saturating_sub(conn_limit.available_permits());
            eprintln!(
                "Shutdown drain timeout ({}s) reached with {remaining} connection(s) still active; exiting.",
                SHUTDOWN_DRAIN_TIMEOUT.as_secs()
            );
        }
    }

    Ok(())
}

async fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let response = match tokio::time::timeout(IO_TIMEOUT, read_http_request(&mut stream)).await {
        Ok(Ok(Some(req))) => {
            let st = Arc::clone(&state);
            match tokio::task::spawn_blocking(move || dispatch_request(&st, &req)).await {
                Ok(resp) => resp,
                Err(err) => HttpResponse::error(500, format!("Worker task error: {err}")),
            }
        }
        Ok(Ok(None)) => return, // Peer closed before sending request bytes.
        Ok(Err((code, msg))) => HttpResponse::error(code, msg),
        Err(_) => HttpResponse::error(400, "request timed out while reading"),
    };

    let bytes = response.to_wire_bytes();
    let _ = tokio::time::timeout(IO_TIMEOUT, stream.write_all(&bytes)).await;
    let _ = stream.shutdown().await;
}

async fn read_http_request(stream: &mut TcpStream) -> Result<Option<HttpRequest>, (u16, String)> {
    let mut buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    // 1. Read until the end of HTTP headers (`\r\n\r\n`).
    let header_end = loop {
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err((400, "HTTP request headers exceed 64 KiB limit".to_string()));
        }
        let n = stream
            .read(&mut tmp)
            .await
            .map_err(|e| (400, format!("Failed reading request: {e}")))?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            return Err((400, "Incomplete HTTP request headers".to_string()));
        }
        buf.extend_from_slice(&tmp[..n]);
    };

    let header_str = std::str::from_utf8(&buf[..header_end])
        .map_err(|_| (400, "HTTP headers must be valid UTF-8".to_string()))?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "Missing HTTP request line".to_string()))?;

    let mut req_parts = request_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or_else(|| (400, "Missing HTTP method".to_string()))?
        .to_ascii_uppercase();
    let raw_target = req_parts
        .next()
        .ok_or_else(|| (400, "Missing HTTP request target".to_string()))?;

    let mut headers = HashMap::new();
    for line in lines {
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "Malformed header".to_string()));
        };
        let key = k.trim().to_ascii_lowercase();
        if key == "transfer-encoding" {
            return Err((
                400,
                "Transfer encoding is unsupported. Send Content-Length.".to_string(),
            ));
        }
        if matches!(
            key.as_str(),
            "authorization" | "host" | "content-length" | "content-type" | "origin"
        ) && headers.insert(key, v.trim().to_owned()).is_some()
        {
            return Err((400, "Duplicate request header".to_string()));
        }
    }
    let content_length = headers
        .get("content-length")
        .map(|n| n.parse::<usize>())
        .transpose()
        .map_err(|_| (400, "Invalid Content-Length".to_string()))?
        .unwrap_or(0);

    if content_length > MAX_BODY_BYTES {
        return Err((
            413,
            format!("Request body exceeds {} byte limit", MAX_BODY_BYTES),
        ));
    }

    let body_start = header_end + 4;
    let mut body = Vec::with_capacity(content_length);
    if buf.len() > body_start {
        let already = &buf[body_start..];
        let take = already.len().min(content_length);
        body.extend_from_slice(&already[..take]);
    }

    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(tmp.len());
        let n = stream
            .read(&mut tmp[..to_read])
            .await
            .map_err(|e| (400, format!("Failed reading request body: {e}")))?;
        if n == 0 {
            return Err((
                400,
                "Unexpected EOF before full Content-Length body was received".to_string(),
            ));
        }
        body.extend_from_slice(&tmp[..n]);
    }

    let (raw_path, raw_query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (raw_target, None),
    };

    let query = parse_query_string(raw_query.unwrap_or(""));

    Ok(Some(HttpRequest {
        authorization: headers.remove("authorization").unwrap_or_default(),
        host: headers.remove("host").unwrap_or_default(),
        origin: headers.remove("origin"),
        content_type: headers.remove("content-type"),
        method,
        path: raw_path.to_string(),
        query,
        body,
    }))
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_query_string(qs: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in qs.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = match pair.split_once('=') {
            Some((k, v)) => (k, v),
            None => (pair, ""),
        };
        let dk = percent_decode(k, true);
        let dv = percent_decode(v, true);
        map.insert(dk, dv);
    }
    map
}

fn percent_decode(input: &str, plus_as_space: bool) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_json_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, HttpResponse> {
    if body.is_empty() {
        return serde_json::from_slice(b"{}")
            .map_err(|e| HttpResponse::error(400, format!("Invalid JSON body: {e}")));
    }
    serde_json::from_slice(body)
        .map_err(|e| HttpResponse::error(400, format!("Invalid JSON body: {e}")))
}

fn query_error_response(err: QueryError) -> HttpResponse {
    let status = match &err {
        QueryError::InvalidArgument(_) | QueryError::Serialization(_) | QueryError::Hex(_) => 400,
        QueryError::AclDenied { .. } | QueryError::Forbidden(_) => 403,
        QueryError::NotFound(_) => 404,
        QueryError::Conflict(_) | QueryError::MissingRequiredEvidence(_) => 409,
        _ => 500,
    };
    HttpResponse::error(status, err.to_string())
}

// ---------------------------------------------------------------------------
// Request DTOs matching sdk/python/geometerdb.py & sdk/typescript/geometerdb.ts
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct PutFactReq {
    entity: String,
    predicate: String,
    value: Value,
    #[serde(default)]
    official: Option<bool>,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    search_text: Option<String>,
    #[serde(default)]
    valid_until_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct AllowReq {
    agent: String,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    branches: Option<Vec<String>>,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    admin: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct RevokeReq {
    agent: String,
}

#[derive(Debug, Deserialize)]
struct AskReq {
    #[serde(default)]
    agent: Option<String>,
    question: String,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    top_k: Option<usize>,
}

#[derive(Debug, Deserialize)]
struct RequireSpecReq {
    entity: String,
    predicate: String,
    #[serde(default)]
    live: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckActionReq {
    agent: String,
    #[serde(default)]
    rules: Vec<geometerdb::Rule>,
    #[serde(default)]
    reject_replay: bool,
    action: String,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    ask: Option<String>,
    #[serde(default)]
    targets: Option<Vec<String>>,
    #[serde(default)]
    require: Option<Vec<RequireSpecReq>>,
    #[serde(default)]
    args: Option<Value>,
    #[serde(default)]
    idempotency_key: Option<String>,
    #[serde(default)]
    ttl_ms: Option<i64>,
    #[serde(default)]
    enforcement: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RecheckActionReq {
    id: String,
    args: Value,
}

#[derive(Debug, Deserialize)]
struct CommitActionReq {
    id: String,
    #[serde(default)]
    outcome: Option<String>,
    #[serde(rename = "ref", default)]
    commit_ref: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    args: Option<Value>,
    #[serde(default)]
    connector_id: Option<String>,
    #[serde(default)]
    executed_at_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ReconcileActionReq {
    id: String,
    outcome: String,
    #[serde(rename = "ref", default)]
    commit_ref: Option<String>,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    connector_id: Option<String>,
    #[serde(default)]
    executed_at_ms: Option<i64>,
}

#[derive(Debug, Deserialize)]
struct ProposeReq {
    agent: String,
    entity: String,
    predicate: String,
    value: Value,
    #[serde(default)]
    source: Option<String>,
    #[serde(default)]
    customer: Option<String>,
    #[serde(default)]
    branch: Option<String>,
    #[serde(default)]
    official: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct ResolveQuarantineReq {
    approve: bool,
    #[serde(default)]
    note: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ForgetReq {
    customer: String,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct VerifyReq {
    receipt: Value,
    #[serde(default)]
    pubkey: Option<String>,
    #[serde(default)]
    keyring: Option<geometerdb::TrustedKeyRing>,
}

// ---------------------------------------------------------------------------
// Router & handlers
// ---------------------------------------------------------------------------

/// These three operations are shared by the local agent HTTP and MCP profiles.
/// All outcome reports and unscoped reads require an explicitly trusted operator.
#[derive(Clone, Copy)]
pub(super) enum ScopedCall {
    Ask,
    Check,
    Propose,
}

impl ScopedCall {
    pub(super) fn run(
        self,
        db: &GeometerDb,
        principal: Principal<'_>,
        body: &[u8],
    ) -> HttpResponse {
        let bound;
        let body = if let Principal::Agent(agent) = principal {
            let mut input: serde_json::Map<String, Value> = match parse_json_body(body) {
                Ok(v) => v,
                Err(resp) => return resp,
            };
            if input
                .get("agent")
                .is_some_and(|requested| requested.as_str() != Some(agent))
            {
                return HttpResponse::error(403, "Use the configured agent identity");
            }
            if matches!(self, Self::Check)
                && input
                    .get("enforcement")
                    .is_some_and(|v| v != "advisory_only")
            {
                return HttpResponse::error(
                    403,
                    "Only a trusted integration can declare conditional writes",
                );
            }
            if matches!(self, Self::Propose)
                && input
                    .get("source")
                    .and_then(Value::as_str)
                    .is_none_or(|v| v.trim().is_empty())
            {
                return HttpResponse::error(400, "Agent proposals require a source");
            }
            input.insert("agent".to_string(), Value::String(agent.to_owned()));
            bound = serde_json::to_vec(&input).expect("JSON object");
            &bound
        } else {
            body
        };
        match self {
            Self::Ask => handle_ask(db, body),
            Self::Check => handle_check_action(db, body),
            Self::Propose => handle_propose(db, body),
        }
    }
}

/// Studio is a local app. Accept literal addresses or localhost only, so a website
/// pointing an arbitrary DNS name at this listener cannot host the inspector.
fn valid_host(host: &str) -> bool {
    let hostname = host.split_once(':').map_or(host, |(name, _)| name);
    host.parse::<SocketAddr>().is_ok()
        || host.parse::<IpAddr>().is_ok()
        || (hostname.eq_ignore_ascii_case("localhost")
            && host
                .split_once(':')
                .is_none_or(|(_, port)| port.parse::<u16>().is_ok()))
}

/// Route a parsed HTTP request against ServerState. Only the static UI is public.
pub fn dispatch_request(state: &ServerState, req: &HttpRequest) -> HttpResponse {
    if !valid_host(&req.host)
        || req
            .origin
            .as_ref()
            .is_some_and(|origin| !origin.eq_ignore_ascii_case(&format!("http://{}", req.host)))
    {
        return HttpResponse::error(403, "Use the local Studio origin");
    }
    let path = req.path.trim_end_matches('/');
    let path = if path.is_empty() { "/" } else { path };
    let route = (req.method.as_str(), path);
    if route == ("GET", "/") {
        return HttpResponse::html(STUDIO_HTML);
    }
    let Some(principal) = state.credentials.authenticate(&req.authorization) else {
        return HttpResponse::error(401, "Provide a valid GeometerDB bearer token");
    };
    if req.method == "POST"
        && !req.body.is_empty()
        && !req.content_type.as_deref().is_some_and(|v| {
            v.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/json")
        })
    {
        return HttpResponse::error(415, "Send application/json");
    }
    match route {
        ("GET", "/v1/health") => handle_health(state),
        ("POST", "/v1/verify") => handle_verify(&req.body),
        ("POST", "/v1/ask") => ScopedCall::Ask.run(&state.db, principal, &req.body),
        ("POST", "/v1/actions/check") => ScopedCall::Check.run(&state.db, principal, &req.body),
        ("POST", "/v1/propose") => ScopedCall::Propose.run(&state.db, principal, &req.body),
        _ if !matches!(principal, Principal::Admin) => {
            HttpResponse::error(403, "Administrator access required")
        }
        ("OPTIONS", _) => HttpResponse::no_content(),
        ("POST", "/v1/actions/recheck") => handle_recheck_action(state, &req.body),
        ("POST", p) if p.starts_with("/v1/studio/") => {
            let op = &p["/v1/studio/".len()..];
            if op.is_empty() || op.contains('/') {
                return HttpResponse::error(404, "Unknown Studio operation");
            }
            let body = match parse_json_body(&req.body) {
                Ok(value) => value,
                Err(resp) => return resp,
            };
            match crate::workbench::run(&state.db, op, body) {
                Ok(value) => HttpResponse::json(200, &value),
                Err(msg) => HttpResponse::error(400, msg),
            }
        }
        ("GET", "/v1/status") => handle_status(state),
        ("GET", "/v1/facts") => handle_list_facts(state, &req.query),
        ("POST", "/v1/facts") => handle_put_fact(state, &req.body),
        ("POST", "/v1/allow") => handle_allow(state, &req.body),
        ("POST", "/v1/revoke") => handle_revoke(state, &req.body),
        ("POST", "/v1/actions/commit") => handle_commit_action(state, &req.body),
        ("POST", "/v1/actions/reconcile") => handle_reconcile_action(state, &req.body),
        ("GET", "/v1/actions") => handle_list_actions(state, &req.query),
        ("GET", "/v1/quarantine") => handle_list_quarantine(state),
        ("POST", "/v1/forget") => handle_forget(state, &req.body),
        ("POST", "/v1/demo/seed") if state.demo => handle_demo_seed(state),
        ("POST", "/v1/demo/seed") => {
            HttpResponse::error(403, "Start an isolated demo with geometerdb serve --demo")
        }
        ("GET", p) if p.starts_with("/v1/actions/") => {
            let raw_id = &p["/v1/actions/".len()..];
            if raw_id.is_empty() || raw_id.contains('/') {
                return HttpResponse::error(404, format!("Route not found: GET {p}"));
            }
            let receipt_id = percent_decode(raw_id, false);
            handle_explain_action(state, &receipt_id)
        }
        ("POST", p) if p.starts_with("/v1/quarantine/") && p.ends_with("/resolve") => {
            let inner = &p["/v1/quarantine/".len()..p.len() - "/resolve".len()];
            if inner.is_empty() || inner.contains('/') {
                return HttpResponse::error(404, format!("Route not found: POST {p}"));
            }
            let quarantine_id = percent_decode(inner, false);
            handle_resolve_quarantine(state, &quarantine_id, &req.body)
        }
        _ => HttpResponse::error(404, format!("Route not found: {} {}", req.method, req.path)),
    }
}

fn handle_health(state: &ServerState) -> HttpResponse {
    let schema_version = match state.db.engine().schema_version() {
        Ok(v) => v,
        Err(err) => return query_error_response(err),
    };
    let mut payload = json!({
        "ok": true,
        "version": env!("CARGO_PKG_VERSION"),
        "schema_version": schema_version,
        "tenant": state.db.tenant_id(),
        "verifying_key_hex": state.db.verifying_key_hex(),
        "key_id": state.db.key_id(),
        "backend": state.backend,
        "demo": state.demo,
        "max_conns": state.max_conns,
    });
    if let Some(pool) = state.db.pool_stats() {
        payload["postgres_pool"] = json!(pool);
    }
    HttpResponse::json(200, &payload)
}

fn handle_status(state: &ServerState) -> HttpResponse {
    match state.db.status() {
        Ok(st) => {
            let mut payload = json!({
                "tenant": st.tenant_id,
                "schema_version": st.schema_version,
                "active_facts": st.active_facts,
                "pending_quarantine": st.pending_quarantine,
                "action_commits": st.action_commits,
                "acl_revision": st.acl_revision,
                "snapshot_root": st.snapshot_root,
                "verifying_key_hex": st.verifying_key_hex,
                "key_id": state.db.key_id(),
                "bm25_docs": st.bm25_docs,
                "hydrated": st.hydrated,
                "backend": state.backend,
            });
            if let Some(pool) = state.db.pool_stats() {
                payload["postgres_pool"] = json!(pool);
            }
            HttpResponse::json(200, &payload)
        }
        Err(err) => query_error_response(err),
    }
}

fn handle_list_facts(state: &ServerState, query: &HashMap<String, String>) -> HttpResponse {
    let limit = query
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 5000);
    match state.db.list_facts(limit) {
        Ok(facts) => HttpResponse::json(200, &json!({ "facts": facts })),
        Err(err) => query_error_response(err),
    }
}

fn handle_put_fact(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: PutFactReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = state
        .db
        .put_fact(input.entity, input.predicate, input.value);
    if input.official == Some(false) {
        builder = builder.note();
    } else {
        builder = builder.official();
    }
    if let Some(source) = input.source {
        if !source.trim().is_empty() {
            builder = builder.source(source);
        }
    }
    if let Some(customer) = input.customer {
        if !customer.trim().is_empty() {
            builder = builder.for_customer(customer);
        }
    }
    if let Some(branch) = input.branch {
        if !branch.trim().is_empty() {
            builder = builder.in_branch(branch);
        }
    }
    if let Some(search_text) = input.search_text {
        if !search_text.trim().is_empty() {
            builder = builder.search_text(search_text);
        }
    }
    if let Some(valid_until_ms) = input.valid_until_ms {
        builder = builder.valid_until(valid_until_ms);
    }

    match builder.save() {
        Ok(fact) => HttpResponse::json(200, &json!({ "fact": fact })),
        Err(err) => query_error_response(err),
    }
}

fn handle_allow(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: AllowReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = state.db.allow(input.agent);
    if let Some(branch) = input.branch {
        if !branch.trim().is_empty() {
            builder = builder.in_branch(branch);
        }
    }
    if let Some(branches) = input.branches {
        for b in branches {
            if !b.trim().is_empty() {
                builder = builder.in_branch(b);
            }
        }
    }
    if let Some(customer) = input.customer {
        if !customer.trim().is_empty() {
            builder = builder.for_customer(customer);
        }
    }
    if input.admin == Some(true) {
        builder = builder.admin();
    }

    match builder.save() {
        Ok(acl_revision) => HttpResponse::json(200, &json!({ "acl_revision": acl_revision })),
        Err(err) => query_error_response(err),
    }
}

fn handle_revoke(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: RevokeReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    match state.db.revoke(input.agent) {
        Ok(acl_revision) => HttpResponse::json(200, &json!({ "acl_revision": acl_revision })),
        Err(err) => query_error_response(err),
    }
}

fn handle_ask(db: &GeometerDb, body: &[u8]) -> HttpResponse {
    let input: AskReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = db.ask(input.question);
    if let Some(agent) = input.agent {
        if !agent.trim().is_empty() {
            builder = builder.as_agent(agent);
        }
    }
    if let Some(customer) = input.customer {
        if !customer.trim().is_empty() {
            builder = builder.for_customer(customer);
        }
    }
    if let Some(branch) = input.branch {
        if !branch.trim().is_empty() {
            builder = builder.in_branch(branch);
        }
    }
    if let Some(top_k) = input.top_k {
        builder = builder.top_k(top_k.max(1));
    }

    match builder.run() {
        Ok(res) => match serde_json::to_value(&res) {
            Ok(val) => HttpResponse::json(200, &val),
            Err(err) => HttpResponse::error(500, format!("Failed to serialize AskResult: {err}")),
        },
        Err(err) => query_error_response(err),
    }
}

fn handle_check_action(db: &GeometerDb, body: &[u8]) -> HttpResponse {
    let input: CheckActionReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = db
        .check_action(input.agent, input.action)
        .rules(input.rules)
        .advisory_only();
    if let Some(customer) = input.customer {
        if !customer.trim().is_empty() {
            builder = builder.for_customer(customer);
        }
    }
    if let Some(branch) = input.branch {
        if !branch.trim().is_empty() {
            builder = builder.in_branch(branch);
        }
    }
    if let Some(ask) = input.ask {
        if !ask.trim().is_empty() {
            builder = builder.ask(ask);
        }
    }
    if let Some(targets) = input.targets {
        for t in targets {
            if !t.trim().is_empty() {
                builder = builder.target(t);
            }
        }
    }
    if let Some(reqs) = input.require {
        for r in reqs {
            if r.live.unwrap_or(true) {
                builder = builder.require_live(r.entity, r.predicate);
            } else {
                builder = builder.require(r.entity, r.predicate);
            }
        }
    }
    if let Some(args) = input.args {
        builder = builder.args(args);
    }
    if let Some(key) = input.idempotency_key {
        if !key.trim().is_empty() {
            builder = builder.idempotency_key(key);
        }
    }
    if let Some(ttl_ms) = input.ttl_ms {
        builder = builder.ttl_ms(ttl_ms);
    }
    if let Some(mode) = input.enforcement.as_deref() {
        match mode.trim().to_ascii_lowercase().as_str() {
            "advisory_only" => builder = builder.advisory_only(),
            "enforced_cas" => builder = builder.enforced_cas(),
            other => {
                return HttpResponse::error(
                    400,
                    format!("Unsupported enforcement mode '{other}'. Expected 'enforced_cas' or 'advisory_only'."),
                );
            }
        }
    }

    let checked = if input.reject_replay {
        builder.run_once()
    } else {
        builder.run()
    };
    match checked {
        Ok(checked) => HttpResponse::json(
            200,
            &json!({
                "prepared_action_id": checked.id,
                "facts": checked.facts,
                "preconditions": checked.preconditions,
                "valid_until_ms": checked.valid_until_ms,
                "summary": checked.summary,
                "receipt": checked.receipt,
            }),
        ),
        Err(err) => query_error_response(err),
    }
}

fn handle_recheck_action(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: RecheckActionReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    match state.db.recheck(&input.id, &input.args) {
        Ok(_) => HttpResponse::json(200, &json!({"ok": true})),
        Err(err) => query_error_response(err),
    }
}

fn handle_commit_action(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: CommitActionReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let outcome_str = input
        .outcome
        .as_deref()
        .unwrap_or("committed")
        .trim()
        .to_ascii_lowercase();

    let mut builder = state.db.commit(input.id);
    builder = match outcome_str.as_str() {
        "committed" => builder.confirmed(input.commit_ref.unwrap_or_default()),
        "aborted" => builder.aborted(
            input
                .reason
                .unwrap_or_else(|| "external_aborted".to_string()),
        ),
        "reconciling" | "timed_out" => builder.timed_out(
            input
                .reason
                .unwrap_or_else(|| "external_timeout".to_string()),
        ),
        other => {
            return HttpResponse::error(
                400,
                format!(
                    "Invalid outcome '{other}'. Expected 'committed', 'aborted', or 'reconciling'."
                ),
            );
        }
    };

    if let Some(args) = input.args {
        builder = builder.args(args);
    }
    if let (Some(cid), Some(exec_ms)) = (input.connector_id, input.executed_at_ms) {
        if !cid.trim().is_empty() {
            builder = builder.from_connector(cid, exec_ms);
        }
    }

    match builder.run() {
        Ok(committed) => match serde_json::to_value(&committed) {
            Ok(val) => HttpResponse::json(200, &val),
            Err(err) => {
                HttpResponse::error(500, format!("Failed to serialize CommittedAction: {err}"))
            }
        },
        Err(err) => query_error_response(err),
    }
}

fn handle_reconcile_action(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: ReconcileActionReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = state.db.reconcile(input.id);
    builder = match input.outcome.trim().to_ascii_lowercase().as_str() {
        "committed" => {
            let commit_ref = input
                .commit_ref
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            let Some(r) = commit_ref else {
                return HttpResponse::error(
                    400,
                    "Field 'ref' is required when reconciling with outcome='committed'.",
                );
            };
            builder.confirmed(r)
        }
        "aborted" => builder.aborted(
            input
                .reason
                .unwrap_or_else(|| "confirmed_aborted_during_reconciliation".to_string()),
        ),
        other => {
            return HttpResponse::error(
                400,
                format!("Invalid reconcile outcome '{other}'. Expected 'committed' or 'aborted'."),
            );
        }
    };

    if let (Some(cid), Some(exec_ms)) = (input.connector_id, input.executed_at_ms) {
        if !cid.trim().is_empty() {
            builder = builder.from_connector(cid, exec_ms);
        }
    }

    match builder.run() {
        Ok(settled) => match serde_json::to_value(&settled) {
            Ok(val) => HttpResponse::json(200, &val),
            Err(err) => {
                HttpResponse::error(500, format!("Failed to serialize CommittedAction: {err}"))
            }
        },
        Err(err) => query_error_response(err),
    }
}

fn handle_list_actions(state: &ServerState, query: &HashMap<String, String>) -> HttpResponse {
    let limit = query
        .get("limit")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 1000);
    match state.db.list_actions(limit) {
        Ok(actions) => HttpResponse::json(200, &json!({ "actions": actions })),
        Err(err) => query_error_response(err),
    }
}

fn handle_explain_action(state: &ServerState, receipt_id: &str) -> HttpResponse {
    match state.db.explain(receipt_id) {
        Ok(exp) => HttpResponse::json(
            200,
            &json!({
                "explanation": {
                    "action_receipt": exp.action_receipt,
                    "context_receipt": exp.context_receipt,
                    "outcome": exp.outcome,
                    "acl_changed_between_read_and_commit": exp.acl_changed_between_read_and_commit,
                    "precondition_count": exp.precondition_count,
                    "plain_english_timeline": exp.plain_english_timeline,
                    "related_action_receipts": exp.related_action_receipts,
                }
            }),
        ),
        Err(err) => query_error_response(err),
    }
}

fn handle_propose(db: &GeometerDb, body: &[u8]) -> HttpResponse {
    let input: ProposeReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let mut builder = db.propose(input.agent, input.entity, input.predicate, input.value);
    if let Some(source) = input.source {
        if !source.trim().is_empty() {
            builder = builder.from_source(source);
        }
    }
    if let Some(customer) = input.customer {
        if !customer.trim().is_empty() {
            builder = builder.for_customer(customer);
        }
    }
    if let Some(branch) = input.branch {
        if !branch.trim().is_empty() {
            builder = builder.in_branch(branch);
        }
    }
    if input.official == Some(true) {
        builder = builder.as_official();
    }

    match builder.submit_and_merge() {
        Ok(res) => match serde_json::to_value(&res) {
            Ok(val) => HttpResponse::json(200, &val),
            Err(err) => {
                HttpResponse::error(500, format!("Failed to serialize ProposalResult: {err}"))
            }
        },
        Err(err) => query_error_response(err),
    }
}

fn handle_list_quarantine(state: &ServerState) -> HttpResponse {
    match state.db.list_quarantine() {
        Ok(items) => HttpResponse::json(200, &json!({ "items": items })),
        Err(err) => query_error_response(err),
    }
}

fn handle_resolve_quarantine(
    state: &ServerState,
    quarantine_id: &str,
    body: &[u8],
) -> HttpResponse {
    let input: ResolveQuarantineReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let note = input.note.as_deref().unwrap_or("");
    match state
        .db
        .resolve_quarantine(quarantine_id, input.approve, note)
    {
        Ok(()) => HttpResponse::json(200, &json!({ "ok": true })),
        Err(err) => query_error_response(err),
    }
}

fn handle_forget(state: &ServerState, body: &[u8]) -> HttpResponse {
    let input: ForgetReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let reason = input
        .reason
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("user-request");

    match state.db.forget(&input.customer, reason) {
        Ok(receipt) => HttpResponse::json(200, &json!({ "receipt": receipt })),
        Err(err) => query_error_response(err),
    }
}

fn handle_verify(body: &[u8]) -> HttpResponse {
    let input: VerifyReq = match parse_json_body(body) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let receipt_json = match &input.receipt {
        Value::String(s) => s.clone(),
        other => match serde_json::to_string(other) {
            Ok(s) => s,
            Err(err) => {
                return HttpResponse::error(
                    400,
                    format!("Failed to serialize receipt JSON: {err}"),
                );
            }
        },
    };

    let pubkey_opt = input
        .pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let report = if let Some(mut kr) = input.keyring {
        if let Err(err) = kr.validate() {
            return HttpResponse::error(400, format!("Invalid trusted keyring: {err}"));
        }
        if let Some(pk) = pubkey_opt {
            if let Err(err) = kr.add_active(pk.to_ascii_lowercase(), None) {
                return HttpResponse::error(400, format!("Invalid pubkey for keyring: {err}"));
            }
        }
        geometerdb_verify::verify_any_json_with_keyring(&receipt_json, &kr)
    } else {
        GeometerDb::verify_receipt_json(&receipt_json, pubkey_opt)
    };
    let status_str = if report.status.is_verified() {
        "ok"
    } else {
        "invalid"
    };

    let mut checks: Vec<Value> = report
        .checked_claims
        .iter()
        .map(|claim| json!({ "claim": claim, "passed": true }))
        .collect();
    for failure in &report.failures {
        checks.push(json!({ "claim": failure, "passed": false }));
    }

    HttpResponse::json(
        200,
        &json!({
            "status": status_str,
            "raw_status": report.status.as_str(),
            "kind": report.kind,
            "receipt_id": report.receipt_id,
            "checks": checks,
            "failures": report.failures,
            "boundaries": report.untested_boundaries,
        }),
    )
}

fn handle_demo_seed(state: &ServerState) -> HttpResponse {
    match crate::showcase::seed_interactive_showcase(&state.db) {
        Ok(summary) => HttpResponse::json(
            200,
            &json!({
                "ok": true,
                "summary": summary,
            }),
        ),
        Err(msg) => HttpResponse::error(500, msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(method: &str, path: &str, body: Option<Value>) -> HttpRequest {
        let (p, q) = match path.split_once('?') {
            Some((a, b)) => (a.to_string(), parse_query_string(b)),
            None => (path.to_string(), HashMap::new()),
        };
        let bytes = body
            .map(|v| serde_json::to_vec(&v).unwrap())
            .unwrap_or_default();
        HttpRequest {
            authorization: "Bearer test-admin".to_string(),
            host: "127.0.0.1:7432".to_string(),
            origin: None,
            content_type: Some("application/json".to_string()),
            method: method.to_string(),
            path: p,
            query: q,
            body: bytes,
        }
    }

    fn state(demo: bool) -> ServerState {
        ServerState {
            db: GeometerDb::in_memory().expect("in-memory db"),
            backend: "sqlite".to_string(),
            max_conns: DEFAULT_MAX_CONCURRENT_CONNS,
            demo,
            credentials: Credentials::new("test-admin", Some("test-agent"), "support_bot").unwrap(),
        }
    }

    #[test]
    fn token_and_origin_are_enforced_before_routing() {
        assert!(Credentials::new("same", Some("same"), "bot").is_err());
        assert!(Credentials::new("one", Some("two"), "  ").is_err());
        let state = state(false);
        let mut request = req("GET", "/", None);
        request.authorization.clear();
        let home = dispatch_request(&state, &request);
        assert_eq!(home.status, 200);
        let wire = String::from_utf8(home.to_wire_bytes()).unwrap();
        assert!(!wire.contains("Access-Control-Allow-Origin"));
        assert!(!wire.contains("test-admin"));
        assert!(wire.contains("Cache-Control: no-store"));
        request.path = "/v1/health".to_string();
        for auth in ["", "Bearer", "Bearer invalid", "Basic test-admin"] {
            request.authorization = auth.to_string();
            assert_eq!(dispatch_request(&state, &request).status, 401);
        }
        request.authorization = "Bearer test-admin".to_string();
        request.origin = Some("http://localhost:8080".to_string());
        assert_eq!(dispatch_request(&state, &request).status, 403);
        request.origin = Some("http://127.0.0.1:7432".to_string());
        assert_eq!(dispatch_request(&state, &request).status, 200);
        request.origin = None;
        request.host = "other.example".to_string();
        assert_eq!(dispatch_request(&state, &request).status, 403);

        let mut seed = req("POST", "/v1/demo/seed", Some(json!({})));
        assert_eq!(dispatch_request(&state, &seed).status, 403);
        seed.content_type = Some("text/plain".to_string());
        assert_eq!(dispatch_request(&state, &seed).status, 415);
        assert!(state.db.list_facts(10).unwrap().is_empty());
    }

    #[test]
    fn scoped_access_binds_identity_and_honors_revocation() {
        let state = state(false);
        let as_agent = |method, path, body| {
            let mut request = req(method, path, Some(body));
            request.authorization = "Bearer test-agent".to_string();
            dispatch_request(&state, &request)
        };
        for (method, path) in [
            ("GET", "/v1/status"),
            ("GET", "/v1/facts"),
            ("GET", "/v1/actions"),
            ("POST", "/v1/facts"),
            ("POST", "/v1/allow"),
            ("POST", "/v1/revoke"),
            ("POST", "/v1/forget"),
            ("POST", "/v1/actions/recheck"),
            ("POST", "/v1/actions/commit"),
            ("POST", "/v1/actions/reconcile"),
            ("POST", "/v1/demo/seed"),
            ("POST", "/v1/quarantine/one/resolve"),
            ("POST", "/v1/studio/view"),
        ] {
            assert_eq!(as_agent(method, path, json!({})).status, 403, "{path}");
        }
        let ask = json!({"question": "credit"});
        assert_eq!(as_agent("POST", "/v1/ask", ask.clone()).status, 403);
        state
            .db
            .allow("support_bot")
            .in_branch("billing")
            .save()
            .unwrap();
        state
            .db
            .put_fact("p", "credit", json!(100))
            .in_branch("billing")
            .save()
            .unwrap();
        let response = as_agent("POST", "/v1/ask", ask.clone());
        assert_eq!(response.status, 200);
        let body: Value = serde_json::from_slice(&response.body).unwrap();
        assert_eq!(body["facts"][0]["value"], 100);
        for path in ["/v1/ask", "/v1/actions/check", "/v1/propose"] {
            assert_eq!(as_agent("POST", path, json!({"agent":"other"})).status, 403);
            assert_eq!(as_agent("POST", path, json!({"agent":""})).status, 403);
        }
        assert_eq!(
            as_agent(
                "POST",
                "/v1/actions/check",
                json!({"enforcement":"enforced_cas"})
            )
            .status,
            403
        );
        state.db.revoke("support_bot").unwrap();
        assert_eq!(as_agent("POST", "/v1/ask", ask).status, 403);
    }

    #[test]
    fn http_rules_and_preflight_recheck_block_invalid_or_stale_arguments() {
        let state = state(false);
        let post = |path, body| dispatch_request(&state, &req("POST", path, Some(body)));
        state
            .db
            .put_fact("policy", "cap", json!({"inr": 5000}))
            .save()
            .unwrap();
        state.db.allow("bot").save().unwrap();
        let check = |amount| {
            post(
                "/v1/actions/check",
                json!({
                    "agent":"bot", "action":"credit", "rules":[{"entity":"policy","predicate":"cap",
                    "field":"inr", "arg":"amount","op":"lte"}],"args":{"amount":amount}
                }),
            )
        };
        let denied = check(5001);
        assert_eq!(denied.status, 400);
        assert!(String::from_utf8_lossy(&denied.body).contains("RULE_DENIED"));
        let checked = check(5000);
        assert_eq!(
            checked.status,
            200,
            "{}",
            String::from_utf8_lossy(&checked.body)
        );
        let data: Value = serde_json::from_slice(&checked.body).unwrap();
        let recheck = |amount| {
            post(
                "/v1/actions/recheck",
                json!({
                    "id":data["prepared_action_id"],"args":{"amount":amount}
                }),
            )
        };
        assert_eq!(recheck(5000).status, 200);
        assert_ne!(recheck(5001).status, 200);
        state
            .db
            .put_fact("policy", "cap", json!({"inr": 2000}))
            .save()
            .unwrap();
        assert_ne!(recheck(5000).status, 200);
    }

    #[test]
    fn http_routes_match_sdk_contract_end_to_end() {
        let state = state(true);

        // GET / returns Studio HTML.
        let home = dispatch_request(&state, &req("GET", "/", None));
        assert_eq!(home.status, 200);
        assert!(String::from_utf8_lossy(&home.body).contains("GeometerDB Studio"));

        // GET /v1/health.
        let health = dispatch_request(&state, &req("GET", "/v1/health", None));
        assert_eq!(health.status, 200);
        let hjson: Value = serde_json::from_slice(&health.body).unwrap();
        assert_eq!(hjson["ok"], true);
        assert_eq!(hjson["tenant"], "default");
        assert_eq!(hjson["backend"], "sqlite");
        assert!(hjson["key_id"].as_str().unwrap().starts_with("gdbk_"));
        assert_eq!(hjson["max_conns"], DEFAULT_MAX_CONCURRENT_CONNS);
        assert!(hjson.get("postgres_pool").is_none());

        // POST /v1/facts + POST /v1/allow + POST /v1/ask.
        let put = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/facts",
                Some(json!({
                    "entity": "policy_1",
                    "predicate": "policy.max_credit_usd",
                    "value": {"limit": 5000},
                    "official": true,
                    "branch": "india_retail"
                })),
            ),
        );
        assert_eq!(put.status, 200);

        let allow = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/allow",
                Some(json!({"agent": "support_bot", "branch": "india_retail"})),
            ),
        );
        assert_eq!(allow.status, 200);
        let ajson: Value = serde_json::from_slice(&allow.body).unwrap();
        assert!(ajson["acl_revision"].as_u64().unwrap() >= 1);

        let ask = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/ask",
                Some(json!({
                    "agent": "support_bot",
                    "question": "max credit policy_1",
                    "branch": "india_retail"
                })),
            ),
        );
        assert_eq!(ask.status, 200);

        // POST /v1/actions/check -> POST /v1/actions/commit -> GET /v1/actions/{id} -> POST /v1/verify.
        let check = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/actions/check",
                Some(json!({
                    "agent": "support_bot",
                    "action": "billing.issue_credit",
                    "branch": "india_retail",
                    "require": [{"entity": "policy_1", "predicate": "policy.max_credit_usd", "live": true}]
                })),
            ),
        );
        assert_eq!(check.status, 200);
        let cjson: Value = serde_json::from_slice(&check.body).unwrap();
        let prep_id = cjson["prepared_action_id"].as_str().unwrap().to_string();

        let commit = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/actions/commit",
                Some(json!({"id": prep_id, "outcome": "committed", "ref": "tx_1"})),
            ),
        );
        assert_eq!(commit.status, 200);
        let cmjson: Value = serde_json::from_slice(&commit.body).unwrap();
        assert_eq!(cmjson["committed"], true);
        assert_eq!(cmjson["outcome"], "committed_unconditional_warning");
        let receipt_id = cmjson["receipt_id"].as_str().unwrap();

        let explain = dispatch_request(
            &state,
            &req("GET", &format!("/v1/actions/{receipt_id}"), None),
        );
        assert_eq!(explain.status, 200);
        let exjson: Value = serde_json::from_slice(&explain.body).unwrap();
        assert!(exjson["explanation"]["plain_english_timeline"].is_array());

        let verify = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/verify",
                Some(json!({
                    "receipt": cmjson["receipt"],
                    "pubkey": hjson["verifying_key_hex"]
                })),
            ),
        );
        assert_eq!(verify.status, 200);
        let vjson: Value = serde_json::from_slice(&verify.body).unwrap();
        assert_eq!(vjson["status"], "ok");
        assert!(!vjson["checks"].as_array().unwrap().is_empty());

        // POST /v1/demo/seed populates quarantine & actions.
        let seeded = dispatch_request(&state, &req("POST", "/v1/demo/seed", Some(json!({}))));
        assert_eq!(seeded.status, 200);
        let qlist = dispatch_request(&state, &req("GET", "/v1/quarantine", None));
        assert_eq!(qlist.status, 200);
        let qjson: Value = serde_json::from_slice(&qlist.body).unwrap();
        let qid = qjson["items"][0]["quarantine_id"]
            .as_str()
            .unwrap()
            .to_string();

        let resolve = dispatch_request(
            &state,
            &req(
                "POST",
                &format!("/v1/quarantine/{qid}/resolve"),
                Some(json!({"approve": false, "note": "rejected in test"})),
            ),
        );
        assert_eq!(resolve.status, 200);
        assert_eq!(
            serde_json::from_slice::<Value>(&resolve.body).unwrap()["ok"],
            true
        );

        // POST /v1/forget.
        let forget = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/forget",
                Some(json!({"customer": "cust_418", "reason": "test-erasure"})),
            ),
        );
        assert_eq!(forget.status, 200);
        let fjson: Value = serde_json::from_slice(&forget.body).unwrap();
        assert_eq!(fjson["receipt"]["payload"]["kind"], "erasure_receipt");
    }

    #[test]
    fn verify_endpoint_supports_keyring_active_retired_revoked_and_rejects_invalid() {
        let state = state(false);
        state
            .db
            .put_fact("policy_k", "policy.limit", json!(1000))
            .save()
            .unwrap();
        state.db.allow("bot_k").save().unwrap();

        let ask = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/ask",
                Some(json!({"agent": "bot_k", "question": "policy limit"})),
            ),
        );
        assert_eq!(ask.status, 200);
        let ask_json: Value = serde_json::from_slice(&ask.body).unwrap();
        let receipt = ask_json["receipt"].clone();
        let pk = state.db.verifying_key_hex();

        // Active key in keyring -> ok.
        let active_resp = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/verify",
                Some(json!({
                    "receipt": &receipt,
                    "keyring": {
                        "keys": [{ "pubkey_hex": &pk, "status": "active", "label": "primary" }]
                    }
                })),
            ),
        );
        assert_eq!(active_resp.status, 200);
        let active_json: Value = serde_json::from_slice(&active_resp.body).unwrap();
        assert_eq!(active_json["status"], "ok");
        assert_eq!(active_json["raw_status"], "proved_for_model");

        // Retired key in keyring -> ok (rotation continuity).
        let retired_resp = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/verify",
                Some(json!({
                    "receipt": &receipt,
                    "keyring": {
                        "keys": [{ "pubkey_hex": &pk, "status": "retired", "label": "rotated-q1" }]
                    }
                })),
            ),
        );
        assert_eq!(retired_resp.status, 200);
        let retired_json: Value = serde_json::from_slice(&retired_resp.body).unwrap();
        assert_eq!(retired_json["status"], "ok");

        // Revoked key in keyring -> invalid / counterexample.
        let revoked_resp = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/verify",
                Some(json!({
                    "receipt": &receipt,
                    "keyring": {
                        "keys": [{ "pubkey_hex": &pk, "status": "revoked", "label": "compromised" }]
                    }
                })),
            ),
        );
        assert_eq!(revoked_resp.status, 200);
        let revoked_json: Value = serde_json::from_slice(&revoked_resp.body).unwrap();
        assert_eq!(revoked_json["status"], "invalid");
        assert_eq!(revoked_json["raw_status"], "counterexample");

        // Invalid empty keyring -> 400 Bad Request.
        let invalid_resp = dispatch_request(
            &state,
            &req(
                "POST",
                "/v1/verify",
                Some(json!({
                    "receipt": &receipt,
                    "keyring": { "keys": [] }
                })),
            ),
        );
        assert_eq!(invalid_resp.status, 400);
    }

    #[test]
    fn service_unavailable_503_wire_encoding() {
        let resp = HttpResponse::error(503, "Server busy: too many concurrent connections");
        assert_eq!(resp.status, 503);
        assert_eq!(resp.reason, "Service Unavailable");
        let wire = String::from_utf8(resp.to_wire_bytes()).expect("valid utf8 wire bytes");
        assert!(wire.starts_with("HTTP/1.1 503 Service Unavailable\r\n"));
        assert!(wire.contains("Content-Type: application/json; charset=utf-8\r\n"));
        let (_, body) = wire.split_once("\r\n\r\n").expect("header/body separator");
        let parsed: Value = serde_json::from_str(body).expect("valid json error body");
        assert_eq!(
            parsed["error"],
            "Server busy: too many concurrent connections"
        );
    }
}
