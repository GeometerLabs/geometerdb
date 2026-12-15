/**
 * Zero-dependency TypeScript client for the GeometerDB REST API.
 *
 * Uses native `fetch` only (Node 18+, Deno, Bun, and modern browsers) to talk
 * to a running `geometerdb serve` instance (default `http://127.0.0.1:7432`).
 */

export interface GeometerDBOptions {
  url?: string;
  token?: string;
  timeoutMs?: number;
  headers?: Record<string, string>;
  fetch?: typeof globalThis.fetch;
}

export interface HealthStatus {
  ok: boolean;
  version: string;
  schema_version: number;
  tenant: string;
  verifying_key_hex: string;
  backend: "sqlite" | "postgres" | string;
}

export interface DbStatus {
  tenant: string;
  active_facts: number;
  pending_quarantine: number;
  action_commits: number;
  acl_revision: number;
  snapshot_root: string;
  verifying_key_hex: string;
}

export interface Fact {
  fact_id: string;
  entity: string;
  predicate: string;
  value: unknown;
  official?: boolean;
  customer?: string | null;
  branch?: string | null;
  valid_from_ms?: number | null;
  valid_until_ms?: number | null;
  recorded_at_ms?: number | null;
}

export interface PutFactInput {
  entity: string;
  predicate: string;
  value: unknown;
  official?: boolean;
  source?: string;
  customer?: string;
  branch?: string;
  search_text?: string;
  valid_until_ms?: number;
}

export interface AllowInput {
  agent: string;
  branch?: string;
  customer?: string;
  admin?: boolean;
}

export interface AskInput {
  agent: string;
  question: string;
  customer?: string;
  branch?: string;
  top_k?: number;
}

export interface AskResult {
  facts: Fact[];
  receipt: Record<string, unknown>;
  verifying_key_hex: string;
}

export interface RequireSpec {
  entity: string;
  predicate: string;
  live?: boolean;
}

export interface Rule {
  arg: string;
  op: "eq" | "ne" | "lt" | "lte" | "gt" | "gte";
  entity: string;
  predicate: string;
  field?: string;
}

export interface CheckActionInput {
  rules?: Rule[];
  enforcement?: "advisory_only" | "enforced_cas";
  reject_replay?: boolean;
  agent: string;
  action: string;
  customer?: string;
  branch?: string;
  ask?: string;
  targets?: string[];
  require?: RequireSpec[];
  args?: unknown;
  idempotency_key?: string;
  ttl_ms?: number;
}

export interface CheckedAction {
  prepared_action_id: string;
  facts: Fact[];
  preconditions: Record<string, unknown>[];
  valid_until_ms: number;
  summary: string;
  receipt: Record<string, unknown>;
}

export type ActionOutcome = "committed" | "aborted" | "reconciling";
export type ReconcileOutcome = "committed" | "aborted";

export interface CommitActionInput {
  id: string;
  outcome: ActionOutcome;
  ref?: string;
  reason?: string;
  args?: unknown;
  connector_id?: string;
  executed_at_ms?: number;
}

export interface ReconcileActionInput {
  id: string;
  outcome: ReconcileOutcome;
  ref?: string;
  reason?: string;
  connector_id?: string;
  executed_at_ms?: number;
}

export interface CommittedAction {
  receipt_id: string;
  outcome: string;
  committed: boolean;
  verdict: string;
  warnings: string[];
  supersedes_receipt_id?: string | null;
  receipt: Record<string, unknown>;
}

export interface ActionExplanation {
  action_receipt: Record<string, unknown>;
  context_receipt: Record<string, unknown> | null;
  outcome: string;
  acl_changed_between_read_and_commit: boolean;
  precondition_count: number;
  plain_english_timeline: string[];
  related_action_receipts: Record<string, unknown>[];
}

export interface ProposeWriteInput {
  agent: string;
  entity: string;
  predicate: string;
  value: unknown;
  source: string;
  customer?: string;
  branch?: string;
  official?: boolean;
}

export interface ProposalResult {
  task_id: string;
  proposal_id: string;
  disposition: string;
  reason_code: string;
  fact_id?: string | null;
  quarantine_id?: string | null;
}

export interface ResolveQuarantineInput {
  approve: boolean;
  note?: string;
}

export interface ForgetInput {
  customer: string;
  reason?: string;
}

export interface VerifyInput {
  receipt: Record<string, unknown> | string;
  pubkey?: string;
}

export interface VerifyReport {
  status: "ok" | "invalid" | string;
  checks: Record<string, unknown>[];
  boundaries: unknown[];
}

export interface SeedDemoResult {
  ok: boolean;
  summary: string;
}

export class GeometerDBError extends Error {
  readonly statusCode: number;
  readonly body: unknown;

  constructor(statusCode: number, message: string, body?: unknown) {
    const prefix =
      statusCode > 0
        ? `GeometerDB HTTP ${statusCode}`
        : "GeometerDB connection error";
    super(`${prefix}: ${message}`);
    this.name = "GeometerDBError";
    this.statusCode = statusCode;
    this.body = body;
  }
}

function compactObject<T extends Record<string, unknown>>(
  input: T,
): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(input)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

export class ToolAborted extends Error {}

export class ToolUncertain extends Error {
  readonly actionId: string;
  readonly outcome: CommittedAction;
  constructor(actionId: string, outcome: CommittedAction, cause: unknown) {
    super(`Tool outcome unknown. Reconcile ${actionId} (${outcome.receipt_id}).`, {cause});
    this.actionId = actionId;
    this.outcome = outcome;
  }
}

function comparison(text: string): Rule {
  const match = /^\s*([a-zA-Z_]\w*)\s*(<=|>=|==|!=|<|>)\s*([a-zA-Z_][\w.]*)\s*$/.exec(text);
  if (!match) throw new TypeError("Expected one comparison such as 'amount <= refund_limit'");
  const ops: Record<string, Rule["op"]> = { "<": "lt", "<=": "lte", ">": "gt", ">=": "gte", "==": "eq", "!=": "ne" };
  return { arg: match[1], op: ops[match[2]], entity: "policy", predicate: match[3] };
}

export class GeometerDB {
  readonly url: string;
  readonly timeoutMs: number;
  private readonly headers: Record<string, string>;
  private readonly fetchImpl: typeof globalThis.fetch;

  constructor(options?: string | GeometerDBOptions) {
    const opts: GeometerDBOptions =
      typeof options === "string" ? { url: options } : (options ?? {});
    this.url = (opts.url ?? "http://127.0.0.1:7432").replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.headers = { ...(opts.headers ?? {}) };
    if (opts.token) this.headers.Authorization = `Bearer ${opts.token}`;
    this.fetchImpl = opts.fetch ?? globalThis.fetch;
    if (typeof this.fetchImpl !== "function") {
      throw new GeometerDBError(
        0,
        "global fetch is unavailable; use Node 18+ or pass a custom fetch function",
      );
    }
  }

  private stop?: () => Promise<void>;

  /** Node only. Omit path for a disposable database. Always await close() in finally. */
  static async local(path?: string, binary?: string): Promise<GeometerDB> {
    const { start } = await import("./local.mjs");
    const server = await start(path, binary);
    try {
      const db = new GeometerDB(server);
      db.stop = server.close;
      await db.health();
      return db;
    } catch (e) {
      await server.close();
      throw e;
    }
  }

  async close(): Promise<void> {
    await this.stop?.();
  }

  set(name: string, value: unknown, branch = "org"): Promise<Fact> {
    return this.putFact({ entity: "policy", predicate: name, value, branch, official: true });
  }

  async recheck(id: string, args: unknown): Promise<void> {
    const result = await this.request<{ok: boolean}>("POST", "/v1/actions/recheck", { body: { id, args } });
    if (result.ok !== true) throw new GeometerDBError(409, "Action recheck failed");
  }

  /** Run the adapter once. Only an explicit ToolAborted means no side effect. */
  async execute<A extends Record<string, unknown>>(
    input: CheckActionInput & { args: A; rules: Rule[] },
    tool: (checked: CheckedAction, args: A) => string | Promise<string>,
  ): Promise<CommittedAction> {
    if (!input.rules?.length) throw new TypeError("Specify at least one rule");
    const raw = JSON.stringify(input.args);
    const args = JSON.parse(raw);
    const checked = await this.checkAction({ ...input, args, reject_replay: true });
    const id = checked.prepared_action_id;
    await this.recheck(id, args);
    let ref: string;
    try {
      ref = await tool(checked, JSON.parse(raw));
      if (typeof ref !== "string" || !ref.trim()) throw new TypeError("Expected a transaction reference");
    } catch (e) {
      if (e instanceof ToolAborted) {
        return this.commitAction({id, args, outcome:"aborted", reason:e.message});
      }
      const outcome = await this.commitAction({id, args, outcome:"reconciling", reason:"Tool did not confirm the outcome"});
      throw new ToolUncertain(id, outcome, e);
    }
    return this.commitAction({id, args, outcome:"committed", ref});
  }

  /** Wrap a simple advisory tool. Use execute when the target supports conditional writes. */
  guard<A extends Record<string, unknown>>(
    config: { agent: string; action: string; require: string; branch?: string },
    tool: (args: A) => string | Promise<string>,
  ): (args: A) => Promise<CommittedAction> {
    const rule = comparison(config.require);
    const { agent, action, branch = "org" } = config;
    return args => this.execute({ agent, action, branch, rules: [rule], args }, (_, values) => tool(values));
  }

  private async request<T>(
    method: "GET" | "POST",
    path: string,
    options?: {
      query?: Record<string, string | number | undefined>;
      body?: Record<string, unknown>;
    },
  ): Promise<T> {
    let target = `${this.url}${path}`;
    if (options?.query) {
      const params = new URLSearchParams();
      for (const [key, val] of Object.entries(options.query)) {
        if (val !== undefined) {
          params.set(key, String(val));
        }
      }
      const qs = params.toString();
      if (qs) {
        target = `${target}?${qs}`;
      }
    }

    const headers: Record<string, string> = {
      Accept: "application/json",
      ...this.headers,
    };
    let serializedBody: string | undefined;
    if (options?.body !== undefined) {
      serializedBody = JSON.stringify(compactObject(options.body));
      headers["Content-Type"] = "application/json";
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let response: Response;
    try {
      response = await this.fetchImpl(target, {
        method,
        redirect: "error",
        headers,
        body: serializedBody,
        signal: controller.signal,
      });
    } catch (err) {
      const message =
        err instanceof Error && err.name === "AbortError"
          ? `request timed out after ${this.timeoutMs}ms`
          : err instanceof Error
            ? err.message
            : String(err);
      throw new GeometerDBError(0, message);
    } finally {
      clearTimeout(timer);
    }

    const rawText = await response.text();
    let parsed: unknown = undefined;
    if (rawText) {
      try {
        parsed = JSON.parse(rawText);
      } catch {
        parsed = rawText;
      }
    }

    if (!response.ok) {
      let message = response.statusText || `HTTP ${response.status}`;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const obj = parsed as Record<string, unknown>;
        const errMsg = obj.error ?? obj.message ?? obj.detail;
        if (typeof errMsg === "string" && errMsg.length > 0) {
          message = errMsg;
        }
      } else if (typeof parsed === "string" && parsed.trim().length > 0) {
        message = parsed.trim();
      }
      throw new GeometerDBError(response.status, message, parsed);
    }

    return (parsed ?? {}) as T;
  }

  /** GET /v1/health */
  async health(): Promise<HealthStatus> {
    return this.request<HealthStatus>("GET", "/v1/health");
  }

  /** GET /v1/status */
  async status(): Promise<DbStatus> {
    return this.request<DbStatus>("GET", "/v1/status");
  }

  /** GET /v1/facts?limit=... */
  async listFacts(limit = 100): Promise<Fact[]> {
    const data = await this.request<{ facts: Fact[] }>("GET", "/v1/facts", {
      query: { limit },
    });
    return data.facts ?? [];
  }

  /** POST /v1/facts */
  async putFact(input: PutFactInput): Promise<Fact> {
    const data = await this.request<{ fact: Fact }>("POST", "/v1/facts", {
      body: input as unknown as Record<string, unknown>,
    });
    return data.fact;
  }

  /** POST /v1/allow */
  async allow(input: AllowInput): Promise<number> {
    const data = await this.request<{ acl_revision: number }>(
      "POST",
      "/v1/allow",
      {
        body: input as unknown as Record<string, unknown>,
      },
    );
    return data.acl_revision;
  }

  /** POST /v1/revoke */
  async revoke(agent: string): Promise<number> {
    const data = await this.request<{ acl_revision: number }>(
      "POST",
      "/v1/revoke",
      {
        body: { agent },
      },
    );
    return data.acl_revision;
  }

  /** POST /v1/ask */
  async ask(input: AskInput): Promise<AskResult> {
    return this.request<AskResult>("POST", "/v1/ask", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** POST /v1/actions/check */
  async checkAction(input: CheckActionInput): Promise<CheckedAction> {
    return this.request<CheckedAction>("POST", "/v1/actions/check", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** POST /v1/actions/commit */
  async commitAction(input: CommitActionInput): Promise<CommittedAction> {
    return this.request<CommittedAction>("POST", "/v1/actions/commit", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** POST /v1/actions/reconcile */
  async reconcileAction(input: ReconcileActionInput): Promise<CommittedAction> {
    return this.request<CommittedAction>("POST", "/v1/actions/reconcile", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** GET /v1/actions?limit=... */
  async listActions(limit = 50): Promise<Record<string, unknown>[]> {
    const data = await this.request<{ actions: Record<string, unknown>[] }>(
      "GET",
      "/v1/actions",
      { query: { limit } },
    );
    return data.actions ?? [];
  }

  /** GET /v1/actions/{receipt_id} */
  async explainAction(receiptId: string): Promise<ActionExplanation> {
    const encoded = encodeURIComponent(receiptId);
    const data = await this.request<{ explanation: ActionExplanation }>(
      "GET",
      `/v1/actions/${encoded}`,
    );
    return data.explanation;
  }

  /** POST /v1/propose */
  async proposeWrite(input: ProposeWriteInput): Promise<ProposalResult> {
    return this.request<ProposalResult>("POST", "/v1/propose", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** GET /v1/quarantine */
  async listQuarantine(): Promise<Record<string, unknown>[]> {
    const data = await this.request<{ items: Record<string, unknown>[] }>(
      "GET",
      "/v1/quarantine",
    );
    return data.items ?? [];
  }

  /** POST /v1/quarantine/{id}/resolve */
  async resolveQuarantine(
    quarantineId: string,
    input: ResolveQuarantineInput,
  ): Promise<boolean> {
    const encoded = encodeURIComponent(quarantineId);
    const data = await this.request<{ ok: boolean }>(
      "POST",
      `/v1/quarantine/${encoded}/resolve`,
      { body: input as unknown as Record<string, unknown> },
    );
    return Boolean(data.ok);
  }

  /** POST /v1/forget */
  async forget(input: ForgetInput): Promise<Record<string, unknown>> {
    const data = await this.request<{ receipt: Record<string, unknown> }>(
      "POST",
      "/v1/forget",
      { body: input as unknown as Record<string, unknown> },
    );
    return data.receipt;
  }

  /** POST /v1/verify */
  async verify(input: VerifyInput): Promise<VerifyReport> {
    return this.request<VerifyReport>("POST", "/v1/verify", {
      body: input as unknown as Record<string, unknown>,
    });
  }

  /** POST /v1/demo/seed */
  async seedDemo(): Promise<SeedDemoResult> {
    return this.request<SeedDemoResult>("POST", "/v1/demo/seed", { body: {} });
  }
}
