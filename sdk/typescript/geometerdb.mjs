/**
 * Zero-dependency, zero-build ESM JavaScript client for the GeometerDB REST API.
 *
 * Matches `geometerdb.ts` 1:1 and uses native `fetch` only (Node 18+, Deno,
 * Bun, and modern browsers).
 */

export class GeometerDBError extends Error {
  /**
   * @param {number} statusCode
   * @param {string} message
   * @param {unknown} [body]
   */
  constructor(statusCode, message, body) {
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

/**
 * @param {Record<string, unknown>} input
 * @returns {Record<string, unknown>}
 */
function compactObject(input) {
  /** @type {Record<string, unknown>} */
  const out = {};
  for (const [key, value] of Object.entries(input)) {
    if (value !== undefined) {
      out[key] = value;
    }
  }
  return out;
}

export class GeometerDB {
  /**
   * @param {string | { url?: string, timeoutMs?: number, headers?: Record<string, string>, fetch?: typeof globalThis.fetch }} [options]
   */
  constructor(options) {
    const opts = typeof options === "string" ? { url: options } : (options ?? {});
    this.url = (opts.url ?? "http://127.0.0.1:7432").replace(/\/+$/, "");
    this.timeoutMs = opts.timeoutMs ?? 15_000;
    this.headers = { ...(opts.headers ?? {}) };
    this.fetchImpl = opts.fetch ?? globalThis.fetch;
    if (typeof this.fetchImpl !== "function") {
      throw new GeometerDBError(
        0,
        "global fetch is unavailable; use Node 18+ or pass a custom fetch function",
      );
    }
  }

  /**
   * @param {"GET" | "POST"} method
   * @param {string} path
   * @param {{ query?: Record<string, string | number | undefined>, body?: Record<string, unknown> }} [options]
   * @returns {Promise<any>}
   */
  async _request(method, path, options) {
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

    /** @type {Record<string, string>} */
    const headers = {
      Accept: "application/json",
      ...this.headers,
    };
    let serializedBody;
    if (options?.body !== undefined) {
      serializedBody = JSON.stringify(compactObject(options.body));
      headers["Content-Type"] = "application/json";
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    let response;
    try {
      response = await this.fetchImpl(target, {
        method,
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
    let parsed;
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
        const errMsg = parsed.error ?? parsed.message ?? parsed.detail;
        if (typeof errMsg === "string" && errMsg.length > 0) {
          message = errMsg;
        }
      } else if (typeof parsed === "string" && parsed.trim().length > 0) {
        message = parsed.trim();
      }
      throw new GeometerDBError(response.status, message, parsed);
    }

    return parsed ?? {};
  }

  /** GET /v1/health */
  async health() {
    return this._request("GET", "/v1/health");
  }

  /** GET /v1/status */
  async status() {
    return this._request("GET", "/v1/status");
  }

  /** GET /v1/facts?limit=... */
  async listFacts(limit = 100) {
    const data = await this._request("GET", "/v1/facts", { query: { limit } });
    return data.facts ?? [];
  }

  /** POST /v1/facts */
  async putFact(input) {
    const data = await this._request("POST", "/v1/facts", { body: input });
    return data.fact;
  }

  /** POST /v1/allow */
  async allow(input) {
    const data = await this._request("POST", "/v1/allow", { body: input });
    return data.acl_revision;
  }

  /** POST /v1/revoke */
  async revoke(agent) {
    const data = await this._request("POST", "/v1/revoke", { body: { agent } });
    return data.acl_revision;
  }

  /** POST /v1/ask */
  async ask(input) {
    return this._request("POST", "/v1/ask", { body: input });
  }

  /** POST /v1/actions/check */
  async checkAction(input) {
    return this._request("POST", "/v1/actions/check", { body: input });
  }

  /** POST /v1/actions/commit */
  async commitAction(input) {
    return this._request("POST", "/v1/actions/commit", { body: input });
  }

  /** POST /v1/actions/reconcile */
  async reconcileAction(input) {
    return this._request("POST", "/v1/actions/reconcile", { body: input });
  }

  /** GET /v1/actions?limit=... */
  async listActions(limit = 50) {
    const data = await this._request("GET", "/v1/actions", { query: { limit } });
    return data.actions ?? [];
  }

  /** GET /v1/actions/{receipt_id} */
  async explainAction(receiptId) {
    const encoded = encodeURIComponent(receiptId);
    const data = await this._request("GET", `/v1/actions/${encoded}`);
    return data.explanation;
  }

  /** POST /v1/propose */
  async proposeWrite(input) {
    return this._request("POST", "/v1/propose", { body: input });
  }

  /** GET /v1/quarantine */
  async listQuarantine() {
    const data = await this._request("GET", "/v1/quarantine");
    return data.items ?? [];
  }

  /** POST /v1/quarantine/{id}/resolve */
  async resolveQuarantine(quarantineId, input) {
    const encoded = encodeURIComponent(quarantineId);
    const data = await this._request(
      "POST",
      `/v1/quarantine/${encoded}/resolve`,
      { body: input },
    );
    return Boolean(data.ok);
  }

  /** POST /v1/forget */
  async forget(input) {
    const data = await this._request("POST", "/v1/forget", { body: input });
    return data.receipt;
  }

  /** POST /v1/verify */
  async verify(input) {
    return this._request("POST", "/v1/verify", { body: input });
  }

  /** POST /v1/demo/seed */
  async seedDemo() {
    return this._request("POST", "/v1/demo/seed", { body: {} });
  }
}
