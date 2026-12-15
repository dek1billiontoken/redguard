//! Pure-Rust synchronous Model Context Protocol (MCP) client over `stdio`
//! and Streamable `http`/`http-sse`.
//!
//! Speaks JSON-RPC 2.0 (`initialize`, `notifications/initialized`,
//! `tools/list`, `tools/call`) using `std::process::Command` (shell-free
//! argument splitting) for `stdio` servers and `ureq` (strict HTTPS or loopback
//! HTTP) for `http`/`http-sse` servers.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";
const LIST_TIMEOUT: Duration = Duration::from_secs(20);
const CALL_TIMEOUT: Duration = Duration::from_secs(45);
const MAX_STDIO_LINES: usize = 512;
const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct McpToolInfo {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

#[derive(Debug, Clone)]
pub struct McpEndpoint<'a> {
    pub transport: &'a str,
    pub target: &'a str,
    pub auth_token: Option<&'a str>,
}

/// Parses a `stdio` command string into `(program, args)` without invoking a shell.
/// Supports single and double quotes and `\"` escapes inside double quotes.
pub fn split_command_args(raw: &str) -> Result<(String, Vec<String>)> {
    if raw.bytes().any(|b| b == 0 || b == b'\r' || b == b'\n') {
        bail!("stdio command contains disallowed control characters");
    }
    let mut parts: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let mut chars = raw.chars().peekable();
    let mut started = false;

    while let Some(c) = chars.next() {
        if in_single {
            if c == '\'' {
                in_single = false;
            } else {
                cur.push(c);
            }
        } else if in_double {
            if c == '"' {
                in_double = false;
            } else if c == '\\' && matches!(chars.peek(), Some('"' | '\\')) {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else {
                cur.push(c);
            }
        } else {
            match c {
                '\'' => {
                    in_single = true;
                    started = true;
                }
                '"' => {
                    in_double = true;
                    started = true;
                }
                ch if ch.is_whitespace() => {
                    if started || !cur.is_empty() {
                        parts.push(std::mem::take(&mut cur));
                        started = false;
                    }
                }
                ch => {
                    cur.push(ch);
                    started = true;
                }
            }
        }
    }
    if in_single || in_double {
        bail!("unterminated quote in stdio command");
    }
    if started || !cur.is_empty() {
        parts.push(cur);
    }
    if parts.is_empty() || parts[0].is_empty() {
        bail!("stdio command cannot be empty");
    }
    let program = parts.remove(0);
    Ok((program, parts))
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if h.eq_ignore_ascii_case("localhost") {
        return true;
    }
    h.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn validate_http_target(target: &str) -> Result<()> {
    let t = target.trim();
    if t.bytes().any(|b| b.is_ascii_control()) {
        bail!("MCP HTTP target contains control characters");
    }
    let (scheme, rest) = t
        .split_once("://")
        .ok_or_else(|| anyhow!("MCP HTTP target must start with https:// or loopback http://"))?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        bail!("MCP HTTP target has invalid host");
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        bracketed
            .split(']')
            .next()
            .ok_or_else(|| anyhow!("invalid IPv6 host in MCP target"))?
    } else {
        authority.split(':').next().unwrap_or("")
    };
    if host.is_empty() {
        bail!("MCP HTTP target host cannot be empty");
    }
    if scheme.eq_ignore_ascii_case("https") {
        if let Ok(ip) = host.parse::<IpAddr>()
            && !ip.is_loopback()
        {
            // Disallow link-local / metadata / private IPs even over HTTPS.
            match ip {
                IpAddr::V4(v4)
                    if v4.is_private()
                        || v4.is_link_local()
                        || v4.is_unspecified()
                        || v4.is_multicast() =>
                {
                    bail!("MCP HTTP target IP {ip} is not allowed");
                }
                IpAddr::V6(v6)
                    if v6.is_unspecified()
                        || v6.is_multicast()
                        || ((v6.segments()[0] & 0xfe00) == 0xfc00)
                        || ((v6.segments()[0] & 0xffc0) == 0xfe80) =>
                {
                    bail!("MCP HTTP target IP {ip} is not allowed");
                }
                _ => {}
            }
        }
        return Ok(());
    }
    if scheme.eq_ignore_ascii_case("http") && is_loopback_host(host) {
        return Ok(());
    }
    bail!("MCP HTTP target must use https:// (or http:// on loopback only)")
}

pub fn validate_endpoint(transport: &str, target: &str) -> Result<()> {
    let t = target.trim();
    if t.is_empty() {
        bail!("MCP target cannot be empty");
    }
    match transport {
        "in-process" => Ok(()),
        "stdio" => {
            split_command_args(t)?;
            Ok(())
        }
        "http" | "http-sse" => validate_http_target(t),
        other => bail!("unsupported MCP transport {other:?} (use stdio, http, or http-sse)"),
    }
}

/// Connects to an external MCP server, completes handshake, and returns its discovered tools.
pub fn list_tools(ep: &McpEndpoint<'_>) -> Result<Vec<McpToolInfo>> {
    validate_endpoint(ep.transport, ep.target)?;
    let resp = match ep.transport {
        "stdio" => stdio_exchange(ep.target, "tools/list", json!({}), LIST_TIMEOUT)?,
        "http" | "http-sse" => http_exchange(
            ep.target,
            ep.auth_token,
            "tools/list",
            json!({}),
            LIST_TIMEOUT,
        )?,
        other => bail!("transport {other:?} is not an external MCP server"),
    };
    parse_tools_list(&resp)
}

/// Calls a tool on an external MCP server and returns the structured JSON result.
pub fn call_tool(ep: &McpEndpoint<'_>, tool_name: &str, args: &Value) -> Result<Value> {
    validate_endpoint(ep.transport, ep.target)?;
    if tool_name.trim().is_empty() {
        bail!("MCP tool name cannot be empty");
    }
    let arguments = if args.is_object() {
        args.clone()
    } else {
        json!({})
    };
    let params = json!({
        "name": tool_name,
        "arguments": arguments,
    });
    match ep.transport {
        "stdio" => stdio_exchange(ep.target, "tools/call", params, CALL_TIMEOUT),
        "http" | "http-sse" => {
            http_exchange(ep.target, ep.auth_token, "tools/call", params, CALL_TIMEOUT)
        }
        other => bail!("transport {other:?} is not an external MCP server"),
    }
}

fn initialize_payload() -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "redguard",
                "version": env!("CARGO_PKG_VERSION")
            }
        }
    })
}

fn initialized_notification() -> Value {
    json!({
        "jsonrpc": "2.0",
        "method": "notifications/initialized"
    })
}

fn request_payload(id: u64, method: &str, params: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": method,
        "params": params
    })
}

fn unwrap_jsonrpc_result(msg: &Value) -> Result<Value> {
    if let Some(err) = msg.get("error") {
        let code = err["code"].as_i64().unwrap_or(-1);
        let text = err["message"].as_str().unwrap_or("MCP JSON-RPC error");
        bail!("MCP error ({code}): {text}");
    }
    msg.get("result")
        .cloned()
        .ok_or_else(|| anyhow!("MCP response missing 'result' field"))
}

fn parse_tools_list(result: &Value) -> Result<Vec<McpToolInfo>> {
    let arr = result["tools"]
        .as_array()
        .ok_or_else(|| anyhow!("MCP tools/list result missing 'tools' array"))?;
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(name) = item["name"].as_str().filter(|s| !s.is_empty()) else {
            continue;
        };
        out.push(McpToolInfo {
            name: name.to_string(),
            description: item["description"].as_str().unwrap_or("").to_string(),
            input_schema: item
                .get("inputSchema")
                .or_else(|| item.get("input_schema"))
                .cloned()
                .unwrap_or_else(|| json!({"type": "object", "properties": {}})),
        });
    }
    Ok(out)
}

/// Parses an HTTP response body that is either plain JSON or Server-Sent Events (`data: {...}`).
pub fn parse_jsonrpc_body(body: &[u8], expected_id: Option<u64>) -> Result<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        return Ok(v);
    }
    let text = String::from_utf8_lossy(body);
    let mut last_json: Option<Value> = None;
    let mut data_buf = String::new();
    for raw_line in text.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(rest) = line.strip_prefix("data:") {
            let chunk = rest.trim_start();
            if !data_buf.is_empty() {
                data_buf.push('\n');
            }
            data_buf.push_str(chunk);
        } else if line.is_empty() && !data_buf.is_empty() {
            if let Ok(v) = serde_json::from_str::<Value>(&data_buf) {
                if expected_id.is_some_and(|id| v["id"].as_u64() == Some(id)) {
                    return Ok(v);
                }
                last_json = Some(v);
            }
            data_buf.clear();
        }
    }
    if !data_buf.is_empty()
        && let Ok(v) = serde_json::from_str::<Value>(&data_buf)
    {
        if expected_id.is_some_and(|id| v["id"].as_u64() == Some(id)) {
            return Ok(v);
        }
        last_json = Some(v);
    }
    last_json.ok_or_else(|| {
        let snippet: String = text.chars().take(200).collect();
        anyhow!("MCP HTTP response is neither JSON nor SSE JSON-RPC: {snippet}")
    })
}

fn post_mcp_http(
    agent: &ureq::Agent,
    url: &str,
    payload: &Value,
    bearer: Option<&str>,
    session_id: Option<&str>,
) -> Result<(u16, Option<String>, Vec<u8>)> {
    let mut req = agent
        .post(url)
        .header("Accept", "application/json, text/event-stream")
        .header("Content-Type", "application/json");
    if let Some(b) = bearer {
        req = req.header("Authorization", b);
    }
    if let Some(sid) = session_id {
        req = req.header("Mcp-Session-Id", sid);
    }
    let mut resp = req.send_json(payload)?;
    let status = resp.status().as_u16();
    let sid_out = resp
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let mut buf = Vec::new();
    resp.body_mut()
        .as_reader()
        .take(MAX_HTTP_BODY_BYTES as u64)
        .read_to_end(&mut buf)?;
    Ok((status, sid_out, buf))
}

fn http_exchange(
    url: &str,
    auth_token: Option<&str>,
    method: &str,
    params: Value,
    timeout: Duration,
) -> Result<Value> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();

    let bearer = auth_token
        .filter(|t| !t.trim().is_empty())
        .map(|t| format!("Bearer {}", t.trim()));

    let (init_status, session_id, init_body) =
        post_mcp_http(&agent, url, &initialize_payload(), bearer.as_deref(), None)
            .context("MCP HTTP initialize")?;
    if !(200..300).contains(&init_status) {
        let preview = String::from_utf8_lossy(&init_body[..init_body.len().min(250)]);
        bail!("MCP HTTP initialize failed ({init_status}): {preview}");
    }
    let init_msg = parse_jsonrpc_body(&init_body, Some(1))?;
    let _ = unwrap_jsonrpc_result(&init_msg)?;

    // Best-effort notifications/initialized (some servers return 202/204 with empty body).
    let _ = post_mcp_http(
        &agent,
        url,
        &initialized_notification(),
        bearer.as_deref(),
        session_id.as_deref(),
    );

    let req = request_payload(2, method, params);
    let (status, _, body) =
        post_mcp_http(&agent, url, &req, bearer.as_deref(), session_id.as_deref())
            .with_context(|| format!("MCP HTTP {method}"))?;
    if !(200..300).contains(&status) {
        let preview = String::from_utf8_lossy(&body[..body.len().min(250)]);
        bail!("MCP HTTP {method} failed ({status}): {preview}");
    }
    let msg = parse_jsonrpc_body(&body, Some(2))?;
    unwrap_jsonrpc_result(&msg)
}

fn stdio_exchange(target: &str, method: &str, params: Value, timeout: Duration) -> Result<Value> {
    let (program, args) = split_command_args(target)?;
    let mut cmd = Command::new(&program);
    cmd.args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd
        .spawn()
        .with_context(|| format!("failed to spawn MCP stdio server `{program}`"))?;

    let mut stdin = child.stdin.take().context("missing stdio stdin")?;
    let stdout = child.stdout.take().context("missing stdio stdout")?;

    let (tx, rx) = mpsc::channel::<Result<Value>>();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        for _ in 0..MAX_STDIO_LINES {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => {
                    let _ = tx.send(Err(anyhow!("MCP stdio server closed stdout")));
                    return;
                }
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_str::<Value>(trimmed)
                        && v.get("id").is_some()
                        && tx.send(Ok(v)).is_err()
                    {
                        return;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(anyhow!("MCP stdio read failed: {e}")));
                    return;
                }
            }
        }
        let _ = tx.send(Err(anyhow!(
            "MCP stdio server exceeded {MAX_STDIO_LINES} lines without JSON-RPC reply"
        )));
    });

    let deadline = Instant::now() + timeout;
    let outcome = (|| -> Result<Value> {
        write_json_line(&mut stdin, &initialize_payload())?;
        let init_msg = recv_jsonrpc_id(&rx, 1, deadline, &program)?;
        let _ = unwrap_jsonrpc_result(&init_msg)?;

        write_json_line(&mut stdin, &initialized_notification())?;
        write_json_line(&mut stdin, &request_payload(2, method, params))?;
        let resp_msg = recv_jsonrpc_id(&rx, 2, deadline, &program)?;
        unwrap_jsonrpc_result(&resp_msg)
    })();

    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
    outcome
}

fn write_json_line<W: Write>(w: &mut W, v: &Value) -> Result<()> {
    let mut line = serde_json::to_vec(v)?;
    line.push(b'\n');
    w.write_all(&line)?;
    w.flush()?;
    Ok(())
}

fn recv_jsonrpc_id(
    rx: &mpsc::Receiver<Result<Value>>,
    expected_id: u64,
    deadline: Instant,
    program: &str,
) -> Result<Value> {
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            bail!("MCP stdio `{program}` timed out waiting for id {expected_id}");
        };
        match rx.recv_timeout(rem) {
            Ok(Ok(v)) => {
                if v.get("id").and_then(Value::as_u64) == Some(expected_id) {
                    return Ok(v);
                }
            }
            Ok(Err(e)) => return Err(e),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                bail!("MCP stdio `{program}` timed out waiting for id {expected_id}");
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                bail!("MCP stdio `{program}` closed before replying to id {expected_id}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn splits_stdio_command_safely() {
        let (prog, args) =
            split_command_args(r#"npx -y "@modelcontextprotocol/server" --dir 'a b'"#).unwrap();
        assert_eq!(prog, "npx");
        assert_eq!(
            args,
            vec!["-y", "@modelcontextprotocol/server", "--dir", "a b"]
        );
        assert!(split_command_args("").is_err());
        assert!(split_command_args("echo 'unclosed").is_err());
        assert!(split_command_args("cmd\nwhoami").is_err());
    }

    #[test]
    fn validates_http_ssrf_rules() {
        assert!(validate_endpoint("http-sse", "http://127.0.0.1:9001/mcp").is_ok());
        assert!(validate_endpoint("http", "http://localhost:8080/mcp").is_ok());
        assert!(validate_endpoint("http-sse", "https://mcp.example.com/sse").is_ok());
        assert!(validate_endpoint("http-sse", "http://169.254.169.254/latest").is_err());
        assert!(validate_endpoint("http-sse", "http://10.0.0.5:9000/mcp").is_err());
        assert!(validate_endpoint("https", "https://127.0.0.1/mcp").is_err());
    }

    #[test]
    fn parses_plain_json_and_sse_jsonrpc() {
        let plain = br#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#;
        assert_eq!(parse_jsonrpc_body(plain, Some(2)).unwrap()["id"], 2);

        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"ping\"}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"ok\":true}}\n\n";
        let v = parse_jsonrpc_body(sse, Some(2)).unwrap();
        assert_eq!(v["result"]["ok"], true);
    }

    #[test]
    fn real_http_mcp_handshake_list_and_call() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = std::thread::spawn(move || {
            for _ in 0..6 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).unwrap();
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        let clen = head
                            .lines()
                            .find_map(|l| {
                                let (k, v) = l.split_once(':')?;
                                k.trim()
                                    .eq_ignore_ascii_case("content-length")
                                    .then(|| v.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if buf.len() >= pos + 4 + clen {
                            break;
                        }
                    }
                }
                let raw = String::from_utf8_lossy(&buf);
                let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
                let head_lc = head.to_ascii_lowercase();
                assert!(
                    head_lc.contains("authorization: bearer secret-tok"),
                    "{head}"
                );
                let req: Value = serde_json::from_str(body).unwrap();
                let method = req["method"].as_str().unwrap_or("");
                let (status, ctype, resp_body) = match method {
                    "initialize" => (
                        "200 OK",
                        "application/json",
                        json!({"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}}}}).to_string(),
                    ),
                    "notifications/initialized" => ("202 Accepted", "application/json", String::new()),
                    "tools/list" => {
                        assert!(head_lc.contains("mcp-session-id: sess-42"), "{head}");
                        (
                            "200 OK",
                            "text/event-stream",
                            format!(
                                "event: message\ndata: {}\n\n",
                                json!({
                                    "jsonrpc": "2.0",
                                    "id": 2,
                                    "result": {
                                        "tools": [{
                                            "name": "ip_reputation",
                                            "description": "Lookup IP threat intelligence",
                                            "inputSchema": {"type": "object", "properties": {"ip": {"type": "string"}}}
                                        }]
                                    }
                                })
                            ),
                        )
                    }
                    "tools/call" => {
                        assert!(head_lc.contains("mcp-session-id: sess-42"), "{head}");
                        let ip = req["params"]["arguments"]["ip"].as_str().unwrap_or("");
                        (
                            "200 OK",
                            "application/json",
                            json!({
                                "jsonrpc": "2.0",
                                "id": 2,
                                "result": {
                                    "content": [{"type": "text", "text": format!("risk:{ip}:high")}],
                                    "isError": false
                                }
                            })
                            .to_string(),
                        )
                    }
                    _ => ("400 Bad Request", "application/json", "{}".into()),
                };
                let reply = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nMcp-Session-Id: sess-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                    resp_body.len()
                );
                stream.write_all(reply.as_bytes()).unwrap();
                let _ = stream.shutdown(std::net::Shutdown::Both);
            }
        });

        let url = format!("http://{addr}/mcp");
        let ep = McpEndpoint {
            transport: "http-sse",
            target: &url,
            auth_token: Some("secret-tok"),
        };
        let tools = list_tools(&ep).unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name, "ip_reputation");

        let out = call_tool(&ep, "ip_reputation", &json!({"ip": "203.0.113.7"})).unwrap();
        assert_eq!(out["content"][0]["text"], "risk:203.0.113.7:high");

        server.join().unwrap();
    }
}
