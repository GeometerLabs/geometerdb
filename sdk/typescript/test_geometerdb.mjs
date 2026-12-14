import assert from "node:assert/strict";
import http from "node:http";
import { after, before, describe, it } from "node:test";

import { GeometerDB, GeometerDBError } from "./geometerdb.mjs";

function route(method, pathname, body) {
  if (method === "GET" && pathname === "/v1/health") {
    return {
      ok: true,
      version: "0.1.0",
      schema_version: 3,
      tenant: "default",
      verifying_key_hex: "aa".repeat(32),
      backend: "sqlite",
    };
  }
  if (method === "GET" && pathname === "/v1/status") {
    return {
      tenant: "default",
      active_facts: 5,
      pending_quarantine: 1,
      action_commits: 2,
      acl_revision: 3,
      snapshot_root: "bb".repeat(32),
      verifying_key_hex: "aa".repeat(32),
    };
  }
  if (method === "GET" && pathname === "/v1/facts") {
    return {
      facts: [
        {
          fact_id: "f_1",
          entity: "customer_418",
          predicate: "billing.credit_cap_inr",
          value: 5000,
          official: true,
          customer: "customer_418",
          branch: "billing",
          valid_from_ms: 1700000000000,
          valid_until_ms: null,
          recorded_at_ms: 1700000000100,
        },
      ],
    };
  }
  if (method === "POST" && pathname === "/v1/facts") {
    return {
      fact: {
        fact_id: "f_2",
        entity: body.entity,
        predicate: body.predicate,
        value: body.value,
        official: Boolean(body.official),
        customer: body.customer ?? null,
        branch: body.branch ?? null,
      },
    };
  }
  if (method === "POST" && pathname === "/v1/allow") {
    return { acl_revision: 4 };
  }
  if (method === "POST" && pathname === "/v1/revoke") {
    return { acl_revision: 5 };
  }
  if (method === "POST" && pathname === "/v1/ask") {
    return {
      facts: [
        {
          fact_id: "f_1",
          entity: "customer_418",
          predicate: "billing.credit_cap_inr",
          value: 5000,
          official: true,
        },
      ],
      receipt: { receipt_id: "rcpt_ctx_1", kind: "context" },
      verifying_key_hex: "aa".repeat(32),
    };
  }
  if (method === "POST" && pathname === "/v1/actions/check") {
    return {
      prepared_action_id: "pa_123",
      facts: [
        {
          fact_id: "f_1",
          entity: "customer_418",
          predicate: "billing.credit_cap_inr",
          value: 5000,
          official: true,
        },
      ],
      preconditions: [{ entity: "customer_418", predicate: "billing.credit_cap_inr" }],
      valid_until_ms: 1700000060000,
      summary: "1 precondition bound",
      receipt: { receipt_id: "rcpt_ctx_2" },
    };
  }
  if (method === "POST" && pathname === "/v1/actions/commit") {
    return {
      receipt_id: "rcpt_act_1",
      outcome: body.outcome,
      committed: body.outcome === "committed",
      verdict: body.outcome === "committed" ? "committed" : "stale",
      warnings: [],
      receipt: { receipt_id: "rcpt_act_1", outcome: body.outcome },
    };
  }
  if (method === "POST" && pathname === "/v1/actions/reconcile") {
    return {
      receipt_id: "rcpt_act_2",
      outcome: body.outcome,
      committed: body.outcome === "committed",
      verdict: "reconciled",
      warnings: ["late reconciliation"],
      supersedes_receipt_id: "rcpt_act_1",
      receipt: { receipt_id: "rcpt_act_2", outcome: body.outcome },
    };
  }
  if (method === "GET" && pathname === "/v1/actions") {
    return { actions: [{ receipt_id: "rcpt_act_1", outcome: "committed" }] };
  }
  if (method === "GET" && pathname.startsWith("/v1/actions/")) {
    return {
      explanation: {
        action_receipt: { receipt_id: "rcpt_act_1" },
        context_receipt: { receipt_id: "rcpt_ctx_2" },
        outcome: "committed",
        acl_changed_between_read_and_commit: false,
        precondition_count: 1,
        plain_english_timeline: ["Checked preconditions", "Committed action"],
        related_action_receipts: [],
      },
    };
  }
  if (method === "POST" && pathname === "/v1/propose") {
    return {
      task_id: "task_1",
      proposal_id: "prop_1",
      disposition: "quarantined",
      reason_code: "guarded_predicate_requires_review",
      quarantine_id: "q_1",
    };
  }
  if (method === "GET" && pathname === "/v1/quarantine") {
    return { items: [{ quarantine_id: "q_1", status: "pending" }] };
  }
  if (
    method === "POST" &&
    pathname.startsWith("/v1/quarantine/") &&
    pathname.endsWith("/resolve")
  ) {
    return { ok: true };
  }
  if (method === "POST" && pathname === "/v1/forget") {
    return { receipt: { receipt_id: "rcpt_forget_1", subject: body.customer } };
  }
  if (method === "POST" && pathname === "/v1/verify") {
    return {
      status: "ok",
      checks: [{ name: "signature", ok: true }],
      boundaries: ["offline_signature_verified"],
    };
  }
  if (method === "POST" && pathname === "/v1/demo/seed") {
    return { ok: true, summary: "Seeded billing credit demo" };
  }
  return {};
}

describe("GeometerDB ESM client", () => {
  const requests = [];
  let nextError = null;
  let server;
  let db;

  before(async () => {
    server = http.createServer((req, res) => {
      const chunks = [];
      req.on("data", (chunk) => chunks.push(chunk));
      req.on("end", () => {
        const parsedUrl = new URL(req.url, "http://127.0.0.1");
        const raw = Buffer.concat(chunks).toString("utf8");
        const body = raw ? JSON.parse(raw) : undefined;
        requests.push({
          method: req.method,
          pathname: parsedUrl.pathname,
          searchParams: Object.fromEntries(parsedUrl.searchParams.entries()),
          headers: req.headers,
          body,
        });

        if (nextError) {
          const { status, payload, contentType } = nextError;
          nextError = null;
          res.writeHead(status, { "Content-Type": contentType });
          res.end(
            contentType === "application/json"
              ? JSON.stringify(payload)
              : String(payload),
          );
          return;
        }

        const out = route(req.method, parsedUrl.pathname, body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(out));
      });
    });

    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    db = new GeometerDB({
      url: `http://127.0.0.1:${port}/`,
      timeoutMs: 5000,
      headers: { "x-client-test": "ts-sdk" },
    });
  });

  after(async () => {
    await new Promise((resolve) => server.close(resolve));
  });

  it("reads health and status with custom headers", async () => {
    const health = await db.health();
    assert.equal(health.ok, true);
    assert.equal(health.schema_version, 3);
    assert.equal(requests.at(-1).headers["x-client-test"], "ts-sdk");

    const status = await db.status();
    assert.equal(status.active_facts, 5);
    assert.equal(status.acl_revision, 3);
  });

  it("manages facts and ACLs while omitting undefined fields", async () => {
    const facts = await db.listFacts(25);
    assert.equal(facts.length, 1);
    assert.equal(requests.at(-1).searchParams.limit, "25");

    const created = await db.putFact({
      entity: "customer_418",
      predicate: "billing.credit_cap_inr",
      value: 2000,
      official: true,
      customer: "customer_418",
      branch: undefined,
    });
    assert.equal(created.value, 2000);
    assert.deepEqual(requests.at(-1).body, {
      entity: "customer_418",
      predicate: "billing.credit_cap_inr",
      value: 2000,
      official: true,
      customer: "customer_418",
    });

    assert.equal(
      await db.allow({ agent: "support-agent", branch: "billing", customer: "customer_418" }),
      4,
    );
    assert.equal(await db.revoke("support-agent"), 5);
  });

  it("handles ask, check, commit, reconcile, list, and explain", async () => {
    const asked = await db.ask({
      agent: "support-agent",
      question: "credit cap",
      customer: "customer_418",
      top_k: 5,
    });
    assert.equal(asked.facts.length, 1);
    assert.equal(asked.receipt.receipt_id, "rcpt_ctx_1");

    const checked = await db.checkAction({
      agent: "support-agent",
      action: "issue_credit",
      customer: "customer_418",
      require: [{ entity: "customer_418", predicate: "billing.credit_cap_inr", live: true }],
      args: { amount_inr: 5000 },
      idempotency_key: "idem-1",
      ttl_ms: 30000,
    });
    assert.equal(checked.prepared_action_id, "pa_123");

    const committed = await db.commitAction({
      id: checked.prepared_action_id,
      outcome: "committed",
      ref: "stripe_cr_01",
    });
    assert.equal(committed.committed, true);
    assert.equal(committed.receipt_id, "rcpt_act_1");

    const reconciled = await db.reconcileAction({
      id: "rcpt_act_1",
      outcome: "aborted",
      reason: "rolled back upstream",
    });
    assert.equal(reconciled.supersedes_receipt_id, "rcpt_act_1");

    const actions = await db.listActions(10);
    assert.equal(actions.length, 1);
    assert.equal(requests.at(-1).searchParams.limit, "10");

    const explanation = await db.explainAction("rcpt/with space");
    assert.equal(explanation.outcome, "committed");
    assert.equal(requests.at(-1).pathname, "/v1/actions/rcpt%2Fwith%20space");
  });

  it("handles propose, quarantine, forget, verify, and seedDemo", async () => {
    const prop = await db.proposeWrite({
      agent: "support-agent",
      entity: "customer_418",
      predicate: "billing.credit_cap_inr",
      value: 500000,
      source: "ticket:991",
      customer: "customer_418",
    });
    assert.equal(prop.disposition, "quarantined");
    assert.equal(prop.quarantine_id, "q_1");

    assert.equal((await db.listQuarantine()).length, 1);
    assert.equal(
      await db.resolveQuarantine("q/1", { approve: false, note: "prompt injection" }),
      true,
    );
    assert.equal(requests.at(-1).pathname, "/v1/quarantine/q%2F1/resolve");

    const forgetReceipt = await db.forget({
      customer: "customer_418",
      reason: "user request",
    });
    assert.equal(forgetReceipt.receipt_id, "rcpt_forget_1");

    const report = await db.verify({ receipt: forgetReceipt, pubkey: "aa".repeat(32) });
    assert.equal(report.status, "ok");

    const seeded = await db.seedDemo();
    assert.equal(seeded.ok, true);
  });

  it("surfaces structured and plain-text HTTP errors as GeometerDBError", async () => {
    nextError = {
      status: 403,
      payload: { error: "agent lacks branch access" },
      contentType: "application/json",
    };
    await assert.rejects(
      () => db.ask({ agent: "unauthorized", question: "credit cap" }),
      (err) => {
        assert.ok(err instanceof GeometerDBError);
        assert.equal(err.statusCode, 403);
        assert.match(err.message, /agent lacks branch access/);
        assert.deepEqual(err.body, { error: "agent lacks branch access" });
        return true;
      },
    );

    nextError = {
      status: 500,
      payload: "internal error",
      contentType: "text/plain",
    };
    await assert.rejects(
      () => db.health(),
      (err) => {
        assert.ok(err instanceof GeometerDBError);
        assert.equal(err.statusCode, 500);
        assert.match(err.message, /internal error/);
        return true;
      },
    );
  });
});
