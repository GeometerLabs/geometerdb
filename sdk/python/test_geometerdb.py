"""Standard-library unit tests for the zero-dependency Python GeometerDB SDK."""

from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlparse

from geometerdb import (
    GeometerDB,
    GeometerDBError,
    RequireSpec,
)


class _MockServerState:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []
        self.next_error: tuple[int, Any, str] | None = None


def _make_handler(state: _MockServerState) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            pass

        def _handle(self, method: str) -> None:
            parsed = urlparse(self.path)
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8") if length > 0 else ""
            parsed_body = json.loads(raw_body) if raw_body else None

            state.requests.append(
                {
                    "method": method,
                    "path": parsed.path,
                    "query": parse_qs(parsed.query),
                    "headers": dict(self.headers.items()),
                    "body": parsed_body,
                }
            )

            if state.next_error is not None:
                code, err_payload, content_type = state.next_error
                state.next_error = None
                encoded = (
                    json.dumps(err_payload).encode("utf-8")
                    if content_type == "application/json"
                    else str(err_payload).encode("utf-8")
                )
                self.send_response(code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(encoded)))
                self.end_headers()
                self.wfile.write(encoded)
                return

            response = self._route(method, parsed.path, parsed_body)
            encoded = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def _route(self, method: str, path: str, body: Any) -> dict[str, Any]:
            if method == "GET" and path == "/v1/health":
                return {
                    "ok": True,
                    "version": "0.1.0",
                    "schema_version": 3,
                    "tenant": "default",
                    "verifying_key_hex": "aa" * 32,
                    "backend": "sqlite",
                }
            if method == "GET" and path == "/v1/status":
                return {
                    "tenant": "default",
                    "active_facts": 5,
                    "pending_quarantine": 1,
                    "action_commits": 2,
                    "acl_revision": 3,
                    "snapshot_root": "bb" * 32,
                    "verifying_key_hex": "aa" * 32,
                }
            if method == "GET" and path == "/v1/facts":
                return {
                    "facts": [
                        {
                            "fact_id": "f_1",
                            "entity": "customer_418",
                            "predicate": "billing.credit_cap_inr",
                            "value": 5000,
                            "official": True,
                            "customer": "customer_418",
                            "branch": "billing",
                            "valid_from_ms": 1700000000000,
                            "valid_until_ms": None,
                            "recorded_at_ms": 1700000000100,
                        }
                    ]
                }
            if method == "POST" and path == "/v1/facts":
                return {
                    "fact": {
                        "fact_id": "f_2",
                        "entity": body["entity"],
                        "predicate": body["predicate"],
                        "value": body["value"],
                        "official": body.get("official", False),
                        "customer": body.get("customer"),
                        "branch": body.get("branch"),
                        "valid_from_ms": 1700000000000,
                        "valid_until_ms": body.get("valid_until_ms"),
                        "recorded_at_ms": 1700000000200,
                    }
                }
            if method == "POST" and path == "/v1/allow":
                return {"acl_revision": 4}
            if method == "POST" and path == "/v1/revoke":
                return {"acl_revision": 5}
            if method == "POST" and path == "/v1/ask":
                return {
                    "facts": [
                        {
                            "fact_id": "f_1",
                            "entity": "customer_418",
                            "predicate": "billing.credit_cap_inr",
                            "value": 5000,
                            "official": True,
                            "customer": "customer_418",
                            "branch": "billing",
                            "valid_from_ms": 1700000000000,
                            "valid_until_ms": None,
                            "recorded_at_ms": 1700000000100,
                        }
                    ],
                    "receipt": {"receipt_id": "rcpt_ctx_1", "kind": "context"},
                    "verifying_key_hex": "aa" * 32,
                }
            if method == "POST" and path == "/v1/actions/check":
                return {
                    "prepared_action_id": "pa_123",
                    "facts": [
                        {
                            "fact_id": "f_1",
                            "entity": "customer_418",
                            "predicate": "billing.credit_cap_inr",
                            "value": 5000,
                            "official": True,
                        }
                    ],
                    "preconditions": [
                        {
                            "entity": "customer_418",
                            "predicate": "billing.credit_cap_inr",
                            "expected_fact_id": "f_1",
                        }
                    ],
                    "valid_until_ms": 1700000060000,
                    "summary": "1 precondition bound",
                    "receipt": {"receipt_id": "rcpt_ctx_2"},
                }
            if method == "POST" and path == "/v1/actions/commit":
                return {
                    "receipt_id": "rcpt_act_1",
                    "outcome": body["outcome"],
                    "committed": body["outcome"] == "committed",
                    "verdict": "committed" if body["outcome"] == "committed" else "stale",
                    "warnings": [],
                    "receipt": {"receipt_id": "rcpt_act_1", "outcome": body["outcome"]},
                }
            if method == "POST" and path == "/v1/actions/reconcile":
                return {
                    "receipt_id": "rcpt_act_2",
                    "outcome": body["outcome"],
                    "committed": body["outcome"] == "committed",
                    "verdict": "reconciled",
                    "warnings": ["late reconciliation"],
                    "supersedes_receipt_id": "rcpt_act_1",
                    "receipt": {"receipt_id": "rcpt_act_2", "outcome": body["outcome"]},
                }
            if method == "GET" and path == "/v1/actions":
                return {"actions": [{"receipt_id": "rcpt_act_1", "outcome": "committed"}]}
            if method == "GET" and path.startswith("/v1/actions/"):
                return {
                    "explanation": {
                        "action_receipt": {"receipt_id": "rcpt_act_1"},
                        "context_receipt": {"receipt_id": "rcpt_ctx_2"},
                        "outcome": "committed",
                        "acl_changed_between_read_and_commit": False,
                        "precondition_count": 1,
                        "plain_english_timeline": [
                            "Checked preconditions",
                            "Committed action",
                        ],
                        "related_action_receipts": [],
                    }
                }
            if method == "POST" and path == "/v1/propose":
                return {
                    "task_id": "task_1",
                    "proposal_id": "prop_1",
                    "disposition": "quarantined",
                    "reason_code": "guarded_predicate_requires_review",
                    "quarantine_id": "q_1",
                }
            if method == "GET" and path == "/v1/quarantine":
                return {"items": [{"quarantine_id": "q_1", "status": "pending"}]}
            if method == "POST" and path.startswith("/v1/quarantine/") and path.endswith("/resolve"):
                return {"ok": True}
            if method == "POST" and path == "/v1/forget":
                return {"receipt": {"receipt_id": "rcpt_forget_1", "subject": body["customer"]}}
            if method == "POST" and path == "/v1/verify":
                return {
                    "status": "ok",
                    "checks": [{"name": "signature", "ok": True}],
                    "boundaries": ["offline_signature_verified"],
                }
            if method == "POST" and path == "/v1/demo/seed":
                return {"ok": True, "summary": "Seeded billing credit demo"}
            return {}

        def do_GET(self) -> None:  # noqa: N802
            self._handle("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._handle("POST")

    return Handler


class GeometerDBClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.state = _MockServerState()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(self.state))
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.db = GeometerDB(
            url=f"http://127.0.0.1:{self.port}/",
            timeout=5.0,
            headers={"X-Client-Test": "py-sdk"},
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_health_and_status(self) -> None:
        h = self.db.health()
        self.assertTrue(h.ok)
        self.assertEqual(h.schema_version, 3)
        self.assertEqual(h.backend, "sqlite")
        self.assertEqual(self.state.requests[-1]["headers"].get("X-Client-Test"), "py-sdk")

        s = self.db.status()
        self.assertEqual(s.active_facts, 5)
        self.assertEqual(s.acl_revision, 3)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/status")

    def test_facts_and_acl(self) -> None:
        facts = self.db.list_facts(limit=25)
        self.assertEqual(len(facts), 1)
        self.assertEqual(facts[0].fact_id, "f_1")
        self.assertEqual(self.state.requests[-1]["query"], {"limit": ["25"]})

        created = self.db.put_fact(
            "customer_418",
            "billing.credit_cap_inr",
            2000,
            official=True,
            customer="customer_418",
            branch="billing",
        )
        self.assertEqual(created.value, 2000)
        self.assertEqual(
            self.state.requests[-1]["body"],
            {
                "entity": "customer_418",
                "predicate": "billing.credit_cap_inr",
                "value": 2000,
                "official": True,
                "customer": "customer_418",
                "branch": "billing",
            },
        )

        rev = self.db.allow("support-agent", branch="billing", customer="customer_418")
        self.assertEqual(rev, 4)
        self.assertEqual(
            self.state.requests[-1]["body"],
            {
                "agent": "support-agent",
                "branch": "billing",
                "customer": "customer_418",
            },
        )

        rev2 = self.db.revoke("support-agent")
        self.assertEqual(rev2, 5)
        self.assertEqual(self.state.requests[-1]["body"], {"agent": "support-agent"})

    def test_ask_and_action_lifecycle(self) -> None:
        ans = self.db.ask(
            "support-agent",
            "credit cap for customer 418",
            customer="customer_418",
            top_k=5,
        )
        self.assertEqual(len(ans.facts), 1)
        self.assertEqual(ans.receipt["receipt_id"], "rcpt_ctx_1")
        self.assertEqual(self.state.requests[-1]["body"]["top_k"], 5)

        checked = self.db.check_action(
            "support-agent",
            "issue_credit",
            customer="customer_418",
            branch="billing",
            ask="credit cap",
            targets=["customer_418"],
            require=[RequireSpec("customer_418", "billing.credit_cap_inr", live=True)],
            args={"amount_inr": 5000},
            idempotency_key="idem-1",
            ttl_ms=30000,
        )
        self.assertEqual(checked.prepared_action_id, "pa_123")
        self.assertEqual(
            self.state.requests[-1]["body"]["require"],
            [{"entity": "customer_418", "predicate": "billing.credit_cap_inr", "live": True}],
        )

        committed = self.db.commit_action(
            checked.prepared_action_id,
            "committed",
            ref="stripe_cr_01",
            connector_id="billing-api",
        )
        self.assertTrue(committed.committed)
        self.assertEqual(committed.receipt_id, "rcpt_act_1")
        self.assertEqual(self.state.requests[-1]["body"]["id"], "pa_123")

        reconciled = self.db.reconcile_action(
            "rcpt_act_1",
            "aborted",
            reason="upstream timeout confirmed rolled back",
        )
        self.assertEqual(reconciled.supersedes_receipt_id, "rcpt_act_1")
        self.assertEqual(reconciled.warnings, ["late reconciliation"])

        actions = self.db.list_actions(limit=10)
        self.assertEqual(len(actions), 1)
        self.assertEqual(self.state.requests[-1]["query"], {"limit": ["10"]})

        expl = self.db.explain_action("rcpt/with space")
        self.assertEqual(expl.outcome, "committed")
        self.assertEqual(expl.precondition_count, 1)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/actions/rcpt%2Fwith%20space")

    def test_propose_quarantine_forget_verify_seed(self) -> None:
        prop = self.db.propose_write(
            "support-agent",
            "customer_418",
            "billing.credit_cap_inr",
            500000,
            source="ticket:991",
            customer="customer_418",
            branch="billing",
        )
        self.assertEqual(prop.disposition, "quarantined")
        self.assertEqual(prop.quarantine_id, "q_1")

        items = self.db.list_quarantine()
        self.assertEqual(len(items), 1)

        ok = self.db.resolve_quarantine("q/1", approve=False, note="prompt injection")
        self.assertTrue(ok)
        self.assertEqual(self.state.requests[-1]["path"], "/v1/quarantine/q%2F1/resolve")
        self.assertEqual(
            self.state.requests[-1]["body"],
            {"approve": False, "note": "prompt injection"},
        )

        forget_receipt = self.db.forget("customer_418", reason="user erasure request")
        self.assertEqual(forget_receipt["receipt_id"], "rcpt_forget_1")

        report = self.db.verify(forget_receipt, pubkey="aa" * 32)
        self.assertTrue(report.ok)
        self.assertEqual(report.status, "ok")

        seeded = self.db.seed_demo()
        self.assertTrue(seeded["ok"])

    def test_error_handling(self) -> None:
        self.state.next_error = (403, {"error": "agent lacks branch access"}, "application/json")
        with self.assertRaises(GeometerDBError) as ctx:
            self.db.ask("unauthorized-agent", "credit cap")
        self.assertEqual(ctx.exception.status_code, 403)
        self.assertEqual(ctx.exception.message, "agent lacks branch access")
        self.assertEqual(ctx.exception.body, {"error": "agent lacks branch access"})

        self.state.next_error = (500, "internal server error", "text/plain")
        with self.assertRaises(GeometerDBError) as ctx2:
            self.db.health()
        self.assertEqual(ctx2.exception.status_code, 500)
        self.assertEqual(ctx2.exception.message, "internal server error")


if __name__ == "__main__":
    unittest.main()
