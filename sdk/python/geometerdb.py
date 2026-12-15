"""Zero-dependency Python 3.9+ client for the GeometerDB REST API.

Uses only the Python standard library (`urllib.request`, `json`, `typing`,
`dataclasses`) to talk to a running `geometerdb serve` instance
(default `http://127.0.0.1:7432`).
"""

from __future__ import annotations

import functools
import inspect
import json
import os
import re
import secrets
import selectors
import shutil
import subprocess
import sys
import tempfile
import time
import weakref
from pathlib import Path
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional, Sequence, Union


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class GeometerDBError(Exception):
    """Raised when the GeometerDB server returns an HTTP error or is unreachable."""

    def __init__(
        self,
        status_code: int,
        message: str,
        body: Any = None,
    ) -> None:
        self.status_code = status_code
        self.message = message
        self.body = body
        prefix = (
            f"GeometerDB HTTP {status_code}"
            if status_code > 0
            else "GeometerDB connection error"
        )
        super().__init__(f"{prefix}: {message}")


@dataclass(frozen=True)
class HealthStatus:
    ok: bool
    version: str
    schema_version: int
    tenant: str
    verifying_key_hex: str
    backend: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> HealthStatus:
        return cls(
            ok=bool(data.get("ok", False)),
            version=str(data.get("version", "")),
            schema_version=int(data.get("schema_version", 0)),
            tenant=str(data.get("tenant", "")),
            verifying_key_hex=str(data.get("verifying_key_hex", "")),
            backend=str(data.get("backend", "")),
            raw=dict(data),
        )


@dataclass(frozen=True)
class DbStatus:
    tenant: str
    active_facts: int
    pending_quarantine: int
    action_commits: int
    acl_revision: int
    snapshot_root: str
    verifying_key_hex: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> DbStatus:
        return cls(
            tenant=str(data.get("tenant", "")),
            active_facts=int(data.get("active_facts", 0)),
            pending_quarantine=int(data.get("pending_quarantine", 0)),
            action_commits=int(data.get("action_commits", 0)),
            acl_revision=int(data.get("acl_revision", 0)),
            snapshot_root=str(data.get("snapshot_root", "")),
            verifying_key_hex=str(data.get("verifying_key_hex", "")),
            raw=dict(data),
        )


@dataclass(frozen=True)
class Fact:
    fact_id: str
    entity: str
    predicate: str
    value: Any
    official: bool = False
    customer: Optional[str] = None
    branch: Optional[str] = None
    valid_from_ms: Optional[int] = None
    valid_until_ms: Optional[int] = None
    recorded_at_ms: Optional[int] = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Fact:
        return cls(
            fact_id=str(data.get("fact_id", "")),
            entity=str(data.get("entity", "")),
            predicate=str(data.get("predicate", "")),
            value=data.get("value"),
            official=bool(data.get("official", False)),
            customer=data.get("customer"),
            branch=data.get("branch"),
            valid_from_ms=data.get("valid_from_ms"),
            valid_until_ms=data.get("valid_until_ms"),
            recorded_at_ms=data.get("recorded_at_ms"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class AskResult:
    facts: list[Fact]
    receipt: dict[str, Any]
    verifying_key_hex: str
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AskResult:
        facts = [Fact.from_dict(item) for item in data.get("facts", [])]
        return cls(
            facts=facts,
            receipt=dict(data.get("receipt") or {}),
            verifying_key_hex=str(data.get("verifying_key_hex", "")),
            raw=dict(data),
        )


@dataclass(frozen=True)
class RequireSpec:
    """Explicit precondition specification for `check_action`."""

    entity: str
    predicate: str
    live: Optional[bool] = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "entity": self.entity,
            "predicate": self.predicate,
        }
        if self.live is not None:
            payload["live"] = self.live
        return payload


@dataclass(frozen=True)
class CheckedAction:
    prepared_action_id: str
    facts: list[Fact]
    preconditions: list[dict[str, Any]]
    valid_until_ms: int
    summary: str
    receipt: dict[str, Any]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CheckedAction:
        facts = [Fact.from_dict(item) for item in data.get("facts", [])]
        return cls(
            prepared_action_id=str(data.get("prepared_action_id", "")),
            facts=facts,
            preconditions=list(data.get("preconditions", [])),
            valid_until_ms=int(data.get("valid_until_ms", 0)),
            summary=str(data.get("summary", "")),
            receipt=dict(data.get("receipt") or {}),
            raw=dict(data),
        )


@dataclass(frozen=True)
class CommittedAction:
    receipt_id: str
    outcome: str
    committed: bool
    verdict: str
    warnings: list[str]
    receipt: dict[str, Any]
    supersedes_receipt_id: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> CommittedAction:
        return cls(
            receipt_id=str(data.get("receipt_id", "")),
            outcome=str(data.get("outcome", "")),
            committed=bool(data.get("committed", False)),
            verdict=str(data.get("verdict", "")),
            warnings=[str(w) for w in data.get("warnings", [])],
            receipt=dict(data.get("receipt") or {}),
            supersedes_receipt_id=data.get("supersedes_receipt_id"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class ActionExplanation:
    action_receipt: dict[str, Any]
    context_receipt: Optional[dict[str, Any]]
    outcome: str
    acl_changed_between_read_and_commit: bool
    precondition_count: int
    plain_english_timeline: list[str]
    related_action_receipts: list[dict[str, Any]]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ActionExplanation:
        ctx = data.get("context_receipt")
        return cls(
            action_receipt=dict(data.get("action_receipt") or {}),
            context_receipt=dict(ctx) if isinstance(ctx, Mapping) else None,
            outcome=str(data.get("outcome", "")),
            acl_changed_between_read_and_commit=bool(
                data.get("acl_changed_between_read_and_commit", False)
            ),
            precondition_count=int(data.get("precondition_count", 0)),
            plain_english_timeline=[
                str(line) for line in data.get("plain_english_timeline", [])
            ],
            related_action_receipts=list(data.get("related_action_receipts", [])),
            raw=dict(data),
        )


@dataclass(frozen=True)
class ProposalResult:
    task_id: str
    proposal_id: str
    disposition: str
    reason_code: str
    fact_id: Optional[str] = None
    quarantine_id: Optional[str] = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> ProposalResult:
        return cls(
            task_id=str(data.get("task_id", "")),
            proposal_id=str(data.get("proposal_id", "")),
            disposition=str(data.get("disposition", "")),
            reason_code=str(data.get("reason_code", "")),
            fact_id=data.get("fact_id"),
            quarantine_id=data.get("quarantine_id"),
            raw=dict(data),
        )


@dataclass(frozen=True)
class VerifyReport:
    status: str
    checks: list[dict[str, Any]]
    boundaries: list[Any]
    raw: dict[str, Any] = field(default_factory=dict, repr=False)

    @property
    def ok(self) -> bool:
        return self.status == "ok"

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> VerifyReport:
        return cls(
            status=str(data.get("status", "invalid")),
            checks=list(data.get("checks", [])),
            boundaries=list(data.get("boundaries", [])),
            raw=dict(data),
        )


def _compact(mapping: Mapping[str, Any]) -> dict[str, Any]:
    """Return a shallow copy omitting keys whose value is None."""
    return {k: v for k, v in mapping.items() if v is not None}



class ToolAborted(Exception):
    """The target confirmed that no write occurred."""


class ToolUncertain(Exception):
    """Check the target before reconciling. Do not retry the tool blindly."""

    def __init__(self, action_id: str, outcome: CommittedAction) -> None:
        self.action_id = action_id
        self.outcome = outcome
        super().__init__(f"Tool outcome unknown. Reconcile {action_id} ({outcome.receipt_id}).")


def _comparison(text: str) -> dict[str, str]:
    match = re.fullmatch(r"\s*([a-zA-Z_]\w*)\s*(<=|>=|==|!=|<|>)\s*([a-zA-Z_][\w.]*)\s*", text)
    if not match:
        raise ValueError("Expected one comparison such as 'amount <= refund_limit'")
    ops = {"<": "lt", "<=": "lte", ">": "gt", ">=": "gte", "==": "eq", "!=": "ne"}
    return {"arg": match[1], "op": ops[match[2]], "entity": "policy", "predicate": match[3]}


def _shutdown(proc: Optional[subprocess.Popen], temp: Optional[tempfile.TemporaryDirectory]) -> None:
    if proc is not None:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if proc.stdout:
            proc.stdout.close()
    if temp:
        temp.cleanup()


def _binary() -> str:
    bundled = Path(__file__).resolve().parent / "geometerdb_bin" / "geometerdb"
    command = os.environ.get("GEOMETERDB_BIN") or (str(bundled) if bundled.is_file() else shutil.which("geometerdb"))
    if not command:
        raise FileNotFoundError("Install the GeometerDB CLI or set GEOMETERDB_BIN to its path")
    return command


def main() -> None:
    """Wheel entry point. The platform wheel includes the native binary."""
    command = _binary()
    os.execv(command, [command, *sys.argv[1:]])


class GeometerDB:
    """Zero-dependency HTTP client for `geometerdb serve`."""

    def __init__(
        self,
        url: str = "http://127.0.0.1:7432",
        timeout: float = 15.0,
        headers: Optional[Mapping[str, str]] = None,
        *, token: Optional[str] = None,
    ) -> None:
        self.url = url.rstrip("/")
        self.timeout = float(timeout)
        self._headers = dict(headers) if headers else {}

        self._cleanup = None
        if token:
            self._headers["Authorization"] = f"Bearer {token}"

    @classmethod
    def local(cls, path: Optional[str] = None, *, binary: Optional[str] = None) -> GeometerDB:
        """Start a private child on a free port. With no path, discard data on close."""
        temp = tempfile.TemporaryDirectory(prefix="geometerdb-") if path is None else None
        database = str(Path(temp.name) / "local.db") if temp else str(path)
        token = secrets.token_hex(32)
        env = {k: v for k, v in os.environ.items() if not k.startswith("GEOMETERDB_")}
        env["GEOMETERDB_TOKEN"] = token
        proc = None
        try:
            command = binary or _binary()
            proc = subprocess.Popen([command, "serve", "--db", database, "--port", "0"],
                                    env=env, stdout=subprocess.PIPE, stdin=subprocess.DEVNULL)
            # Read bytes rather than a buffered text stream so partial startup
            # lines cannot extend the deadline or consume the next ready event.
            deadline = time.monotonic() + 15
            output = b""
            with selectors.DefaultSelector() as poll:
                poll.register(proc.stdout, selectors.EVENT_READ)
                while poll.select(max(0, deadline - time.monotonic())):
                    chunk = os.read(proc.stdout.fileno(), 4096)
                    if not chunk:
                        raise RuntimeError("GeometerDB stopped during startup. Check the CLI error above.")
                    output += chunk
                    match = re.search(rb"HTTP API:\s+(http://127\.0\.0\.1:\d+)/v1/health", output)
                    if match:
                        db = cls(match[1].decode(), token=token)
                        db.health()
                        db._cleanup = weakref.finalize(db, _shutdown, proc, temp)
                        return db
            raise TimeoutError("GeometerDB did not start within 15 seconds")
        except BaseException:
            _shutdown(proc, temp)
            raise

    def close(self) -> None:
        if self._cleanup is not None:
            self._cleanup()

    def __enter__(self) -> GeometerDB:
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    def set(self, name: str, value: Any, *, branch: str = "org") -> Fact:
        """Store a trusted scalar policy for use in a guard."""
        return self.put_fact("policy", name, value, official=True, branch=branch)

    def recheck(self, action_id: str, args: Any) -> None:
        result = self._request("POST", "/v1/actions/recheck", payload={"id": action_id, "args": args})
        if result.get("ok") is not True:
            raise GeometerDBError(409, "Action recheck failed")

    def execute(self, agent: str, action: str, tool: Callable, *, args: Mapping[str, Any],
                rules: Sequence[Mapping[str, Any]], **options: Any) -> CommittedAction:
        """Run a trusted adapter(checked, args) once. Return its signed outcome.

        An adapter returns a transaction reference, raises ToolAborted for a known
        rejection, or raises another exception when the result is uncertain.
        """
        if not rules:
            raise ValueError("Specify at least one rule")
        raw = json.dumps(args, allow_nan=False)
        checked = self.check_action(agent, action, args=json.loads(raw), rules=rules,
                                    reject_replay=True, **options)
        action_id = checked.prepared_action_id
        self.recheck(action_id, json.loads(raw))
        try:
            ref = tool(checked, json.loads(raw))
            if not isinstance(ref, str) or not ref.strip():
                raise TypeError("A guarded tool must return its transaction reference")
        except ToolAborted as exc:
            return self.commit_action(action_id, "aborted", args=json.loads(raw), reason=str(exc))
        except Exception as exc:
            outcome = self.commit_action(action_id, "reconciling", args=json.loads(raw),
                                         reason="Tool did not confirm the outcome")
            raise ToolUncertain(action_id, outcome) from exc
        return self.commit_action(action_id, "committed", args=json.loads(raw), ref=ref)

    def guard(self, *, agent: str, require: str, branch: str = "org") -> Callable:
        """Decorate a synchronous advisory tool. Use execute for a conditional adapter."""
        rule = _comparison(require)

        def decorate(fn: Callable) -> Callable:
            if inspect.iscoroutinefunction(fn):
                raise TypeError("Use a synchronous adapter with this client")
            signature = inspect.signature(fn)

            @functools.wraps(fn)
            def guarded(*args: Any, **kwargs: Any) -> CommittedAction:
                bound = signature.bind(*args, **kwargs)
                bound.apply_defaults()
                def invoke(checked: CheckedAction, values: dict[str, Any]) -> str:
                    call = inspect.BoundArguments(signature, values)
                    return fn(*call.args, **call.kwargs)
                return self.execute(agent, fn.__name__, invoke, args=bound.arguments,
                                    rules=[rule], branch=branch)
            return guarded
        return decorate

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: Optional[Mapping[str, Any]] = None,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> dict[str, Any]:
        target = f"{self.url}{path}"
        if query:
            qs = urllib.parse.urlencode(_compact(query))
            if qs:
                target = f"{target}?{qs}"

        req_headers = {
            "Accept": "application/json",
            **self._headers,
        }
        data_bytes: Optional[bytes] = None
        if payload is not None:
            data_bytes = json.dumps(payload).encode("utf-8")
            req_headers["Content-Type"] = "application/json"

        request = urllib.request.Request(
            target,
            data=data_bytes,
            headers=req_headers,
            method=method,
        )

        try:
            # Credentials are scoped to this origin. Never follow a redirect with a bearer.
            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(request, timeout=self.timeout) as response:
                raw_bytes = response.read()
                if not raw_bytes:
                    return {}
                return json.loads(raw_bytes.decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw_err = exc.read().decode("utf-8", errors="replace") if exc.fp else ""
            exc.close()
            parsed_body: Any = raw_err
            message = exc.reason or f"HTTP {exc.code}"
            if raw_err:
                try:
                    parsed_body = json.loads(raw_err)
                    if isinstance(parsed_body, dict):
                        err_msg = (
                            parsed_body.get("error")
                            or parsed_body.get("message")
                            or parsed_body.get("detail")
                        )
                        if err_msg:
                            message = str(err_msg)
                    else:
                        message = str(parsed_body)
                except json.JSONDecodeError:
                    message = raw_err.strip() or message
            raise GeometerDBError(exc.code, message, body=parsed_body) from exc
        except urllib.error.URLError as exc:
            raise GeometerDBError(0, str(exc.reason)) from exc
        except TimeoutError as exc:
            raise GeometerDBError(0, f"request timed out after {self.timeout}s") from exc

    def health(self) -> HealthStatus:
        """GET /v1/health — Check server health, schema version, and public key."""
        return HealthStatus.from_dict(self._request("GET", "/v1/health"))

    def status(self) -> DbStatus:
        """GET /v1/status — Inspect tenant counts, ACL revision, and snapshot root."""
        return DbStatus.from_dict(self._request("GET", "/v1/status"))

    def list_facts(self, limit: int = 100) -> list[Fact]:
        """GET /v1/facts?limit=... — List active facts."""
        data = self._request("GET", "/v1/facts", query={"limit": limit})
        return [Fact.from_dict(item) for item in data.get("facts", [])]

    def put_fact(
        self,
        entity: str,
        predicate: str,
        value: Any,
        *,
        official: Optional[bool] = None,
        source: Optional[str] = None,
        customer: Optional[str] = None,
        branch: Optional[str] = None,
        search_text: Optional[str] = None,
        valid_until_ms: Optional[int] = None,
    ) -> Fact:
        """POST /v1/facts — Write a fact directly (trusted/admin ingest)."""
        body = _compact(
            {
                "entity": entity,
                "predicate": predicate,
                "value": value,
                "official": official,
                "source": source,
                "customer": customer,
                "branch": branch,
                "search_text": search_text,
                "valid_until_ms": valid_until_ms,
            }
        )
        data = self._request("POST", "/v1/facts", payload=body)
        return Fact.from_dict(data.get("fact", data))

    def allow(
        self,
        agent: str,
        *,
        branch: Optional[str] = None,
        customer: Optional[str] = None,
        admin: Optional[bool] = None,
    ) -> int:
        """POST /v1/allow — Grant scoped access to an agent and return the new ACL revision."""
        body = _compact(
            {
                "agent": agent,
                "branch": branch,
                "customer": customer,
                "admin": admin,
            }
        )
        data = self._request("POST", "/v1/allow", payload=body)
        return int(data["acl_revision"])

    def revoke(self, agent: str) -> int:
        """POST /v1/revoke — Revoke an agent's access and return the new ACL revision."""
        data = self._request("POST", "/v1/revoke", payload={"agent": agent})
        return int(data["acl_revision"])

    def ask(
        self,
        agent: str,
        question: str,
        *,
        customer: Optional[str] = None,
        branch: Optional[str] = None,
        top_k: Optional[int] = None,
    ) -> AskResult:
        """POST /v1/ask — Execute a policy-scoped read and return facts + signed receipt."""
        body = _compact(
            {
                "agent": agent,
                "question": question,
                "customer": customer,
                "branch": branch,
                "top_k": top_k,
            }
        )
        return AskResult.from_dict(self._request("POST", "/v1/ask", payload=body))

    def check_action(
        self,
        agent: str,
        action: str,
        *,
        customer: Optional[str] = None,
        branch: Optional[str] = None,
        ask: Optional[str] = None,
        targets: Optional[Sequence[str]] = None,
        require: Optional[Sequence[Union[RequireSpec, Mapping[str, Any]]]] = None,
        args: Any = None,
        idempotency_key: Optional[str] = None,
        ttl_ms: Optional[int] = None,
        rules: Optional[Sequence[Mapping[str, Any]]] = None,
        enforcement: Optional[str] = None,
        reject_replay: Optional[bool] = None,
    ) -> CheckedAction:
        """POST /v1/actions/check — Prepare an action and bind its preconditions to a snapshot."""
        req_items: Optional[list[dict[str, Any]]] = None
        if require is not None:
            req_items = [
                item.to_dict() if isinstance(item, RequireSpec) else dict(item)
                for item in require
            ]
        body = _compact(
            {
                "agent": agent,
                "action": action,
                "customer": customer,
                "branch": branch,
                "ask": ask,
                "targets": list(targets) if targets is not None else None,
                "require": req_items,
                "args": args,
                "idempotency_key": idempotency_key,
                "ttl_ms": ttl_ms,
                "rules": list(rules) if rules is not None else None,
                "enforcement": enforcement,
                "reject_replay": reject_replay,
            }
        )
        return CheckedAction.from_dict(
            self._request("POST", "/v1/actions/check", payload=body)
        )

    def commit_action(
        self,
        action_id: str,
        outcome: str = "committed",
        *,
        ref: Optional[str] = None,
        reason: Optional[str] = None,
        args: Any = None,
        connector_id: Optional[str] = None,
        executed_at_ms: Optional[int] = None,
    ) -> CommittedAction:
        """POST /v1/actions/commit — Verify preconditions and record the action outcome."""
        body = _compact(
            {
                "id": action_id,
                "outcome": outcome,
                "ref": ref,
                "reason": reason,
                "args": args,
                "connector_id": connector_id,
                "executed_at_ms": executed_at_ms,
            }
        )
        return CommittedAction.from_dict(
            self._request("POST", "/v1/actions/commit", payload=body)
        )

    def reconcile_action(
        self,
        action_id: str,
        outcome: str,
        *,
        ref: Optional[str] = None,
        reason: Optional[str] = None,
        connector_id: Optional[str] = None,
        executed_at_ms: Optional[int] = None,
    ) -> CommittedAction:
        """POST /v1/actions/reconcile — Finalize a previously `reconciling` action receipt."""
        body = _compact(
            {
                "id": action_id,
                "outcome": outcome,
                "ref": ref,
                "reason": reason,
                "connector_id": connector_id,
                "executed_at_ms": executed_at_ms,
            }
        )
        return CommittedAction.from_dict(
            self._request("POST", "/v1/actions/reconcile", payload=body)
        )

    def list_actions(self, limit: int = 50) -> list[dict[str, Any]]:
        """GET /v1/actions?limit=... — List recorded action commits."""
        data = self._request("GET", "/v1/actions", query={"limit": limit})
        return list(data.get("actions", []))

    def explain_action(self, receipt_id: str) -> ActionExplanation:
        """GET /v1/actions/{receipt_id} — Explain an action receipt and its linked context."""
        encoded = urllib.parse.quote(receipt_id, safe="")
        data = self._request("GET", f"/v1/actions/{encoded}")
        return ActionExplanation.from_dict(data.get("explanation", data))

    def propose_write(
        self,
        agent: str,
        entity: str,
        predicate: str,
        value: Any,
        source: str,
        *,
        customer: Optional[str] = None,
        branch: Optional[str] = None,
        official: Optional[bool] = None,
    ) -> ProposalResult:
        """POST /v1/propose — Submit a guarded write proposal (merged or quarantined)."""
        body = _compact(
            {
                "agent": agent,
                "entity": entity,
                "predicate": predicate,
                "value": value,
                "source": source,
                "customer": customer,
                "branch": branch,
                "official": official,
            }
        )
        return ProposalResult.from_dict(
            self._request("POST", "/v1/propose", payload=body)
        )

    def list_quarantine(self) -> list[dict[str, Any]]:
        """GET /v1/quarantine — List pending quarantine items."""
        data = self._request("GET", "/v1/quarantine")
        return list(data.get("items", []))

    def resolve_quarantine(
        self,
        quarantine_id: str,
        *,
        approve: bool,
        note: Optional[str] = None,
    ) -> bool:
        """POST /v1/quarantine/{id}/resolve — Approve or reject a quarantined proposal."""
        encoded = urllib.parse.quote(quarantine_id, safe="")
        body = _compact({"approve": approve, "note": note})
        data = self._request(
            "POST",
            f"/v1/quarantine/{encoded}/resolve",
            payload=body,
        )
        return bool(data.get("ok", False))

    def forget(
        self,
        customer: str,
        *,
        reason: Optional[str] = None,
    ) -> dict[str, Any]:
        """POST /v1/forget — Crypto-shred a subject's facts and return the signed receipt."""
        body = _compact({"customer": customer, "reason": reason})
        data = self._request("POST", "/v1/forget", payload=body)
        return dict(data.get("receipt", data))

    def verify(
        self,
        receipt: Union[Mapping[str, Any], str],
        *,
        pubkey: Optional[str] = None,
    ) -> VerifyReport:
        """POST /v1/verify — Verify a signed context, action, or erasure receipt."""
        receipt_val: Any = dict(receipt) if isinstance(receipt, Mapping) else receipt
        body = _compact({"receipt": receipt_val, "pubkey": pubkey})
        return VerifyReport.from_dict(
            self._request("POST", "/v1/verify", payload=body)
        )

    def seed_demo(self) -> dict[str, Any]:
        """POST /v1/demo/seed — Populate the built-in billing-credit demo dataset."""
        return self._request("POST", "/v1/demo/seed", payload={})


__all__ = [
    "ActionExplanation",
    "AskResult",
    "CheckedAction",
    "CommittedAction",
    "DbStatus",
    "Fact",
    "GeometerDB",
    "GeometerDBError",
    "HealthStatus",
    "ProposalResult",
    "RequireSpec",
    "VerifyReport",
    "ToolAborted",
    "ToolUncertain",
]
