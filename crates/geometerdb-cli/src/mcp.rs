// Purpose: Local stdio MCP (Model Context Protocol) JSON-RPC 2.0 server (`geometerdb mcp`)
//          exposing scoped tools by default and 9 operator tools with --admin over newline-delimited stdin/stdout JSON-RPC.
// Architectural layer: crates/geometerdb-cli (local MCP tool server for coding & AI agents).

use std::io::{self, BufRead, Write};

use crate::serve::{Principal, ScopedCall};
use geometerdb::GeometerDb;
use serde_json::{json, Value};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Run the newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout.
///
/// All diagnostic logs go exclusively to `stderr` so `stdout` carries only valid JSON-RPC frames.
pub fn run_mcp_stdio(db: GeometerDb, agent: &str, admin: bool) -> Result<(), String> {
    let principal = if admin {
        eprintln!("Administrator MCP session. The connected client can grant access, publish facts and erase customer records.");
        Principal::Admin
    } else {
        let bound = Principal::agent(agent)?;
        eprintln!("Agent MCP session for {agent}. Access follows this principal's grants.");
        bound
    };
    eprintln!(
        "geometerdb mcp server ready (tenant={}, pubkey={}...)",
        db.tenant_id(),
        &db.verifying_key_hex()[..16.min(db.verifying_key_hex().len())]
    );

    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = io::BufWriter::new(stdout.lock());

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("Failed reading MCP stdin: {e}"))?;
        if let Some(resp) = handle_jsonrpc_line(&db, principal, &line) {
            let encoded = serde_json::to_string(&resp)
                .map_err(|e| format!("Failed encoding JSON-RPC response: {e}"))?;
            writeln!(out, "{encoded}").map_err(|e| format!("Failed writing MCP stdout: {e}"))?;
            out.flush()
                .map_err(|e| format!("Failed flushing MCP stdout: {e}"))?;
        }
    }

    Ok(())
}

/// Process a single JSON-RPC 2.0 request line and return an optional JSON-RPC 2.0 response value.
/// Returns `None` for blank lines and notifications (such as `notifications/initialized`).
fn handle_jsonrpc_line(db: &GeometerDb, principal: Principal<'_>, line: &str) -> Option<Value> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }

    let msg: Value = match serde_json::from_str(trimmed) {
        Ok(v) => v,
        Err(err) => {
            return Some(jsonrpc_error(
                Value::Null,
                -32700,
                &format!("Parse error: {err}"),
            ));
        }
    };

    let id = msg.get("id").cloned();
    let method = match msg.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            // If this is a notification or malformed response without method, ignore if no id.
            let resp_id = id?;
            return Some(jsonrpc_error(
                resp_id,
                -32600,
                "Invalid Request: missing 'method'",
            ));
        }
    };

    // Notifications do not receive a JSON-RPC response.
    if method == "notifications/initialized"
        || (method.starts_with("notifications/") && id.is_none())
    {
        return None;
    }

    let resp_id = id.unwrap_or(Value::Null);
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => Some(jsonrpc_ok(
            resp_id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "geometerdb",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        )),
        "ping" => Some(jsonrpc_ok(resp_id, json!({}))),
        "tools/list" => Some(jsonrpc_ok(
            resp_id,
            json!({ "tools": tool_definitions(principal) }),
        )),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(
                    resp_id,
                    -32602,
                    "Invalid params: missing tool 'name'",
                ));
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));

            match call_tool(db, principal, name, &args) {
                Ok(ToolOutcome::Ok(val)) => {
                    let text =
                        serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    Some(jsonrpc_ok(
                        resp_id,
                        json!({
                            "content": [
                                { "type": "text", "text": text }
                            ],
                            "isError": false
                        }),
                    ))
                }
                Ok(ToolOutcome::ToolError(msg)) => Some(jsonrpc_ok(
                    resp_id,
                    json!({
                        "content": [
                            { "type": "text", "text": msg }
                        ],
                        "isError": true
                    }),
                )),
                Err((code, msg)) => Some(jsonrpc_error(resp_id, code, &msg)),
            }
        }
        other => Some(jsonrpc_error(
            resp_id,
            -32601,
            &format!("Method not found: {other}"),
        )),
    }
}

enum ToolOutcome {
    Ok(Value),
    ToolError(String),
}

fn jsonrpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message,
        }
    })
}

fn req_str<'a>(args: &'a Value, key: &str) -> Result<&'a str, String> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("Missing required string argument '{key}'"))
}

fn opt_str<'a>(args: &'a Value, key: &str) -> Option<&'a str> {
    args.get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

/// The same allowlist controls discovery and invocation. Hiding a tool in
/// tools/list alone cannot prevent an arbitrary tools/call request.
fn scoped_tool(name: &str) -> Option<ScopedCall> {
    match name {
        "geometerdb_ask" => Some(ScopedCall::Ask),
        "geometerdb_check_action" => Some(ScopedCall::Check),
        "geometerdb_propose_write" => Some(ScopedCall::Propose),
        _ => None,
    }
}

fn call_tool(
    db: &GeometerDb,
    principal: Principal<'_>,
    name: &str,
    args: &Value,
) -> Result<ToolOutcome, (i64, String)> {
    if let Some(call) = scoped_tool(name) {
        let bytes = serde_json::to_vec(args).map_err(|e| (-32602, e.to_string()))?;
        let response = call.run(db, principal, &bytes);
        let result: Value =
            serde_json::from_slice(&response.body).map_err(|e| (-32603, e.to_string()))?;
        return Ok(if response.status == 200 {
            ToolOutcome::Ok(result)
        } else {
            ToolOutcome::ToolError(result["error"].as_str().unwrap_or("Tool failed").into())
        });
    }
    if !matches!(principal, Principal::Admin) {
        return Ok(ToolOutcome::ToolError(
            "Tool unavailable to this agent".to_string(),
        ));
    }
    match name {
        "geometerdb_put_fact" => Ok(tool_put_fact(db, args)),
        "geometerdb_allow" => Ok(tool_allow(db, args)),
        "geometerdb_commit_action" => Ok(tool_commit_action(db, args)),
        "geometerdb_reconcile_action" => Ok(tool_reconcile_action(db, args)),
        "geometerdb_explain_action" => Ok(tool_explain_action(db, args)),
        "geometerdb_forget_customer" => Ok(tool_forget_customer(db, args)),
        other => Err((-32602, format!("Unknown tool '{other}'"))),
    }
}

fn tool_put_fact(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let entity = match req_str(args, "entity") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };
    let predicate = match req_str(args, "predicate") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };
    let Some(value) = args.get("value").cloned() else {
        return ToolOutcome::ToolError("Missing required argument 'value'".to_string());
    };

    let mut builder = db.put_fact(entity, predicate, value);
    if args.get("official").and_then(Value::as_bool) == Some(false) {
        builder = builder.note();
    } else {
        builder = builder.official();
    }
    if let Some(customer) = opt_str(args, "customer") {
        builder = builder.for_customer(customer);
    }
    if let Some(branch) = opt_str(args, "branch") {
        builder = builder.in_branch(branch);
    }
    if let Some(source) = opt_str(args, "source") {
        builder = builder.source(source);
    }
    if let Some(search_text) = opt_str(args, "search_text") {
        builder = builder.search_text(search_text);
    }
    if let Some(valid_until_ms) = args.get("valid_until_ms").and_then(Value::as_i64) {
        builder = builder.valid_until(valid_until_ms);
    }

    match builder.save() {
        Ok(fact) => ToolOutcome::Ok(json!({ "fact": fact })),
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_allow(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let agent = match req_str(args, "agent") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };

    let mut builder = db.allow(agent);
    if let Some(branch) = opt_str(args, "branch") {
        builder = builder.in_branch(branch);
    }
    if let Some(branches) = args.get("branches").and_then(Value::as_array) {
        for b in branches.iter().filter_map(Value::as_str) {
            if !b.trim().is_empty() {
                builder = builder.in_branch(b.trim());
            }
        }
    }
    if let Some(customer) = opt_str(args, "customer") {
        builder = builder.for_customer(customer);
    }
    if args.get("admin").and_then(Value::as_bool) == Some(true) {
        builder = builder.admin();
    }

    match builder.save() {
        Ok(acl_revision) => ToolOutcome::Ok(json!({ "acl_revision": acl_revision })),
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_commit_action(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let id = match req_str(args, "id") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };
    let outcome = opt_str(args, "outcome").unwrap_or("committed");

    let mut builder = db.commit(id);
    builder = match outcome.to_ascii_lowercase().as_str() {
        "committed" => builder.confirmed(opt_str(args, "ref").unwrap_or("")),
        "aborted" => builder.aborted(opt_str(args, "reason").unwrap_or("external_aborted")),
        "reconciling" | "timed_out" => {
            builder.timed_out(opt_str(args, "reason").unwrap_or("external_timeout"))
        }
        other => {
            return ToolOutcome::ToolError(format!(
                "Invalid outcome '{other}'. Expected 'committed', 'aborted', or 'reconciling'."
            ));
        }
    };

    if let Some(action_args) = args.get("args").cloned() {
        if !action_args.is_null() {
            builder = builder.args(action_args);
        }
    }
    if let (Some(cid), Some(exec_ms)) = (
        opt_str(args, "connector_id"),
        args.get("executed_at_ms").and_then(Value::as_i64),
    ) {
        builder = builder.from_connector(cid, exec_ms);
    }

    match builder.run() {
        Ok(committed) => match serde_json::to_value(&committed) {
            Ok(val) => ToolOutcome::Ok(val),
            Err(err) => {
                ToolOutcome::ToolError(format!("Failed to serialize CommittedAction: {err}"))
            }
        },
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_reconcile_action(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let id = match req_str(args, "id") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };
    let outcome = match req_str(args, "outcome") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };

    let mut builder = db.reconcile(id);
    builder = match outcome.to_ascii_lowercase().as_str() {
        "committed" => match opt_str(args, "ref") {
            Some(r) => builder.confirmed(r),
            None => {
                return ToolOutcome::ToolError(
                    "Missing required 'ref' argument when reconciling with outcome='committed'."
                        .to_string(),
                );
            }
        },
        "aborted" => builder
            .aborted(opt_str(args, "reason").unwrap_or("confirmed_aborted_during_reconciliation")),
        other => {
            return ToolOutcome::ToolError(format!(
                "Invalid reconcile outcome '{other}'. Expected 'committed' or 'aborted'."
            ));
        }
    };

    if let (Some(cid), Some(exec_ms)) = (
        opt_str(args, "connector_id"),
        args.get("executed_at_ms").and_then(Value::as_i64),
    ) {
        builder = builder.from_connector(cid, exec_ms);
    }

    match builder.run() {
        Ok(settled) => match serde_json::to_value(&settled) {
            Ok(val) => ToolOutcome::Ok(val),
            Err(err) => {
                ToolOutcome::ToolError(format!("Failed to serialize CommittedAction: {err}"))
            }
        },
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_explain_action(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let receipt_id = match req_str(args, "receipt_id") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };

    match db.explain(receipt_id) {
        Ok(exp) => ToolOutcome::Ok(json!({
            "action_receipt": exp.action_receipt,
            "context_receipt": exp.context_receipt,
            "outcome": exp.outcome,
            "acl_changed_between_read_and_commit": exp.acl_changed_between_read_and_commit,
            "precondition_count": exp.precondition_count,
            "plain_english_timeline": exp.plain_english_timeline,
            "related_action_receipts": exp.related_action_receipts,
        })),
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_forget_customer(db: &GeometerDb, args: &Value) -> ToolOutcome {
    let customer = match req_str(args, "customer") {
        Ok(s) => s,
        Err(e) => return ToolOutcome::ToolError(e),
    };
    let reason = opt_str(args, "reason").unwrap_or("user-request");

    match db.forget(customer, reason) {
        Ok(receipt) => ToolOutcome::Ok(json!({ "receipt": receipt })),
        Err(err) => ToolOutcome::ToolError(err.to_string()),
    }
}

fn tool_definitions(principal: Principal<'_>) -> Value {
    let mut definitions = json!([
        {
            "name": "geometerdb_put_fact",
            "description": "Write an authoritative official fact (or working note when official=false) into GeometerDB, automatically superseding matching active facts while preserving bitemporal history.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "entity": { "type": "string", "description": "Target entity ID (e.g. 'policy_india_credit' or 'cust_418')." },
                    "predicate": { "type": "string", "description": "Predicate name (e.g. 'policy.max_credit_usd')." },
                    "value": { "description": "Fact value (any valid JSON value)." },
                    "official": { "type": "boolean", "description": "True for official World fact (default), false for working Note." },
                    "customer": { "type": "string", "description": "Optional customer / data-subject ID." },
                    "branch": { "type": "string", "description": "Optional taxonomy branch ID (auto-created under 'org')." },
                    "source": { "type": "string", "description": "Optional source provenance description." },
                    "search_text": { "type": "string", "description": "Optional extra lexical keywords for BM25 recall." },
                    "valid_until_ms": { "type": "integer", "description": "Optional validity expiration timestamp in Unix milliseconds." }
                },
                "required": ["entity", "predicate", "value"]
            }
        },
        {
            "name": "geometerdb_allow",
            "description": "Grant an AI agent branch-scoped, customer-scoped, or administrative ACL permissions in GeometerDB.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent": { "type": "string", "description": "Agent principal identifier (e.g. 'support_bot')." },
                    "branch": { "type": "string", "description": "Taxonomy branch ID to grant access to (defaults to 'org')." },
                    "branches": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional list of taxonomy branch IDs."
                    },
                    "customer": { "type": "string", "description": "Optional customer subject restriction." },
                    "admin": { "type": "boolean", "description": "Grant administrative roles (policy admin, privacy officer, curator)." }
                },
                "required": ["agent"]
            }
        },
        {
            "name": "geometerdb_ask",
            "description": "Execute a policy-scoped recall query for an agent and return authorized facts paired with an Ed25519-signed ContextReceipt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent": { "type": "string", "description": "Acting agent principal ID." },
                    "question": { "type": "string", "description": "Natural-language or keyword recall query." },
                    "customer": { "type": "string", "description": "Optional delegated customer subject scope." },
                    "branch": { "type": "string", "description": "Optional taxonomy branch filter." },
                    "top_k": { "type": "integer", "description": "Maximum number of authorized facts to return." }
                },
                "required": ["agent", "question"]
            }
        },
        {
            "name": "geometerdb_check_action",
            "description": "Prepare a high-stakes agent action by verifying mandatory evidence, pinning live fact preconditions, and persisting a durable prepared_action_id.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent": { "type": "string", "description": "Acting agent principal ID." },
                    "action": { "type": "string", "description": "Logical action kind (e.g. 'billing.issue_credit')." },
                    "customer": { "type": "string", "description": "Optional delegated customer subject scope." },
                    "branch": { "type": "string", "description": "Optional taxonomy branch filter." },
                    "ask": { "type": "string", "description": "Optional lexical recall query (defaults to action name)." },
                    "targets": {
                        "type": "array",
                        "items": { "type": "string" },
                        "description": "Optional target entity IDs."
                    },
                    "require": {
                        "type": "array",
                        "description": "Mandatory facts that must exist and match preconditions.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "entity": { "type": "string" },
                                "predicate": { "type": "string" },
                                "live": { "type": "boolean", "description": "True (default) to require unchanged at commit time; false for case-time check." }
                            },
                            "required": ["entity", "predicate"]
                        }
                    },
                    "rules": {
                        "type": "array",
                        "description": "Compare an action argument with a live fact. A mismatch prevents preparation.",
                        "items": {
                            "type": "object",
                            "properties": {
                                "arg": { "type": "string" },
                                "op": { "enum": ["eq","ne","lt","lte","gt","gte"] },
                                "entity": { "type": "string" },
                                "predicate": { "type": "string" },
                                "field": { "type": "string", "description": "Key for an object-valued fact." }
                            },
                            "required": ["arg", "op", "entity", "predicate"]
                        }
                    },
                    "enforcement": { "enum": ["advisory_only", "enforced_cas"], "description": "Default advisory_only. Declare enforced_cas only for a target that atomically checks the supplied versions." },
                    "args": { "description": "Canonical action arguments, required for comparison rules." },
                    "idempotency_key": { "type": "string", "description": "Optional idempotency key for safe retries." },
                    "ttl_ms": { "type": "integer", "description": "Authorization TTL in milliseconds (default 60000)." }
                },
                "required": ["agent", "action"]
            }
        },
        {
            "name": "geometerdb_commit_action",
            "description": "Re-validate pinned preconditions, ACL revision, and TTL for a prepared action and sign a tamper-evident ActionReceipt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Prepared action ID returned by geometerdb_check_action." },
                    "outcome": {
                        "type": "string",
                        "enum": ["committed", "aborted", "reconciling"],
                        "description": "Downstream execution outcome (default 'committed')."
                    },
                    "ref": { "type": "string", "description": "External ledger or transaction reference (when committed)." },
                    "reason": { "type": "string", "description": "Abort or timeout reason (when aborted or reconciling)." },
                    "args": { "description": "Resend the exact arguments when supplied at preparation." },
                    "connector_id": { "type": "string", "description": "Optional trusted connector identifier." },
                    "executed_at_ms": { "type": "integer", "description": "Optional connector-attested execution timestamp (Unix ms)." }
                },
                "required": ["id"]
            }
        },
        {
            "name": "geometerdb_reconcile_action",
            "description": "Settle an action currently in AwaitingReconciliation once the downstream system confirms whether the mutation posted or aborted.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "id": { "type": "string", "description": "Prepared action ID currently awaiting reconciliation." },
                    "outcome": {
                        "type": "string",
                        "enum": ["committed", "aborted"],
                        "description": "Confirmed downstream settlement outcome."
                    },
                    "ref": { "type": "string", "description": "External transaction reference (required when outcome='committed')." },
                    "reason": { "type": "string", "description": "Confirmed abort reason (when outcome='aborted')." },
                    "connector_id": { "type": "string", "description": "Optional trusted connector identifier." },
                    "executed_at_ms": { "type": "integer", "description": "Optional connector-attested execution timestamp (Unix ms)." }
                },
                "required": ["id", "outcome"]
            }
        },
        {
            "name": "geometerdb_explain_action",
            "description": "Reconstruct a plain-English audit timeline and linked receipts for a committed, blocked, or reconciled action receipt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "receipt_id": { "type": "string", "description": "Action receipt ID (e.g. 'act_...')." }
                },
                "required": ["receipt_id"]
            }
        },
        {
            "name": "geometerdb_propose_write",
            "description": "Submit a source-cited agent write proposal. Poison-screened; proposals targeting official World facts or guarded predicates are quarantined for human review.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "agent": { "type": "string", "description": "Proposing agent principal ID." },
                    "entity": { "type": "string", "description": "Target entity ID." },
                    "predicate": { "type": "string", "description": "Target predicate name." },
                    "value": { "description": "Proposed JSON value." },
                    "source": { "type": "string", "description": "Source provenance citation text." },
                    "customer": { "type": "string", "description": "Optional customer subject ID." },
                    "branch": { "type": "string", "description": "Optional taxonomy branch ID." },
                    "official": { "type": "boolean", "description": "True to request official World promotion (routed to quarantine)." }
                },
                "required": ["agent", "entity", "predicate", "value", "source"]
            }
        },
        {
            "name": "geometerdb_forget_customer",
            "description": "Cryptographically erase all records for a customer across all 7 tables and return an offline-verifiable zero-PII ErasureReceipt.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "customer": { "type": "string", "description": "Customer / data-subject identifier to erase." },
                    "reason": { "type": "string", "description": "Optional erasure request reference or reason." }
                },
                "required": ["customer"]
            }
        }
    ]);
    let tools = definitions.as_array_mut().expect("tool array");
    if let Principal::Agent(agent) = principal {
        tools.retain(|tool| scoped_tool(tool["name"].as_str().unwrap_or("")).is_some());
        for tool in tools.iter_mut() {
            let schema = &mut tool["inputSchema"];
            if let Some(fields) = schema["properties"].as_object_mut() {
                fields.remove("agent");
                fields.remove("enforcement");
            }
            if let Some(required) = schema["required"].as_array_mut() {
                required.retain(|field| field != "agent");
            }
            let description = tool["description"].as_str().unwrap_or("");
            tool["description"] = json!(format!("Act as {agent}. {description}"));
        }
    }
    for tool in tools {
        let name = tool["name"].as_str().unwrap_or("");
        let destructive = matches!(
            name,
            "geometerdb_allow" | "geometerdb_put_fact" | "geometerdb_forget_customer"
        );
        let read_only = matches!(name, "geometerdb_ask" | "geometerdb_explain_action");
        tool["annotations"] = json!({"readOnlyHint": read_only, "destructiveHint": destructive, "openWorldHint": false});
    }
    definitions
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rpc(db: &GeometerDb, req: Value) -> Value {
        let line = serde_json::to_string(&req).unwrap();
        handle_jsonrpc_line(db, Principal::Admin, &line).expect("expected JSON-RPC response")
    }

    fn parse_tool_json(resp: &Value) -> Value {
        assert_eq!(
            resp["result"]["isError"], false,
            "unexpected tool error: {resp}"
        );
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("tool text content");
        serde_json::from_str(text).expect("valid JSON tool payload")
    }

    #[test]
    fn agent_profile_only_advertises_and_invokes_scoped_tools() {
        let db = GeometerDb::in_memory().unwrap();
        db.put_fact("policy", "credit", json!(2000)).save().unwrap();
        db.allow("bot").save().unwrap();
        let rpc = |method, params| {
            let request = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params});
            handle_jsonrpc_line(&db, Principal::agent("bot").unwrap(), &request.to_string())
                .unwrap()
        };
        let list = rpc("tools/list", json!({}));
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 3);
        for tool in tools {
            assert!(tool["inputSchema"]["properties"].get("agent").is_none());
            assert!(tool["inputSchema"]["properties"]
                .get("enforcement")
                .is_none());
        }
        let call = |name, arguments| rpc("tools/call", json!({"name":name,"arguments":arguments}));
        for name in [
            "geometerdb_put_fact",
            "geometerdb_allow",
            "geometerdb_forget_customer",
            "geometerdb_commit_action",
            "geometerdb_reconcile_action",
            "geometerdb_explain_action",
        ] {
            let denied = call(name, json!({"agent":"bot","admin":true}));
            assert_eq!(denied["result"]["isError"], true, "{name}");
            assert!(denied["result"]["content"][0]["text"]
                .as_str()
                .unwrap()
                .contains("unavailable"));
        }
        let ask = call("geometerdb_ask", json!({"question":"credit"}));
        assert_eq!(parse_tool_json(&ask)["facts"][0]["value"], 2000);
        let other = call(
            "geometerdb_ask",
            json!({"question":"credit","agent":"other"}),
        );
        assert_eq!(other["result"]["isError"], true);
        let blocked = call(
            "geometerdb_check_action",
            json!({
                "action":"refund","args":{"amount":2001},
                "rules":[{"entity":"policy","predicate":"credit","arg":"amount","op":"lte"}]
            }),
        );
        assert_eq!(blocked["result"]["isError"], true);
        assert!(blocked["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("RULE_DENIED"));
    }

    #[test]
    fn mcp_initialize_list_and_end_to_end_tool_flow() {
        let db = GeometerDb::in_memory().expect("in-memory db");

        // 1. initialize
        let init = rpc(
            &db,
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        );
        assert_eq!(init["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(init["result"]["serverInfo"]["name"], "geometerdb");

        // 2. notifications/initialized produces no response
        assert!(handle_jsonrpc_line(
            &db,
            Principal::Admin,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
        )
        .is_none());

        // 3. ping
        let ping = rpc(&db, json!({"jsonrpc": "2.0", "id": 2, "method": "ping"}));
        assert_eq!(ping["result"], json!({}));

        // 4. tools/list lists all 9 tools
        let list = rpc(
            &db,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        );
        let tools = list["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 9);

        // 5. put_fact -> allow -> ask -> check_action -> commit_action -> explain_action
        let put_pol = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_put_fact",
                    "arguments": {
                        "entity": "policy_india_credit",
                        "predicate": "policy.max_credit_usd",
                        "value": {"max_credit_usd": 5000},
                        "official": true,
                        "branch": "india_retail",
                        "search_text": "india credit limit 5000"
                    }
                }
            }),
        ));
        assert_eq!(put_pol["fact"]["entity"], "policy_india_credit");

        let allow = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_allow",
                    "arguments": {
                        "agent": "support_bot",
                        "branch": "india_retail"
                    }
                }
            }),
        ));
        assert!(allow["acl_revision"].as_u64().unwrap() >= 1);

        let asked = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_ask",
                    "arguments": {
                        "agent": "support_bot",
                        "question": "india credit limit",
                        "branch": "india_retail"
                    }
                }
            }),
        ));
        assert!(!asked["facts"].as_array().unwrap().is_empty());

        let checked = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_check_action",
                    "arguments": {
                        "agent": "support_bot",
                        "action": "billing.issue_credit",
                        "branch": "india_retail",
                        "require": [
                            {"entity": "policy_india_credit", "predicate": "policy.max_credit_usd", "live": true}
                        ],
                        "args": {"amount_usd": 1500}
                    }
                }
            }),
        ));
        let prep_id = checked["prepared_action_id"].as_str().unwrap().to_string();

        let committed = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 8,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_commit_action",
                    "arguments": {
                        "id": prep_id,
                        "outcome": "committed",
                        "ref": "ledger_tx_mcp_1",
                        "args": {"amount_usd": 1500}
                    }
                }
            }),
        ));
        assert_eq!(committed["committed"], true);
        let receipt_id = committed["receipt_id"].as_str().unwrap().to_string();

        let explained = parse_tool_json(&rpc(
            &db,
            json!({
                "jsonrpc": "2.0",
                "id": 9,
                "method": "tools/call",
                "params": {
                    "name": "geometerdb_explain_action",
                    "arguments": { "receipt_id": receipt_id }
                }
            }),
        ));
        assert_eq!(explained["outcome"], "committed_unconditional_warning");
        assert!(!explained["plain_english_timeline"]
            .as_array()
            .unwrap()
            .is_empty());
    }
}
