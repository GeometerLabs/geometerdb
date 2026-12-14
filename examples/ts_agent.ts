/**
 * Support agent tool-guard example using the zero-dependency TypeScript SDK.
 *
 * Start a server first: `geometerdb serve --db ./agent.db`
 * Then run:             `node --experimental-strip-types examples/ts_agent.ts`
 */

import { GeometerDB } from "../sdk/typescript/geometerdb.ts";

const db = new GeometerDB(
  process.env.GEOMETERDB_URL ?? "http://127.0.0.1:7432",
);

async function issueCreditProvider(
  customer: string,
  amountInr: number,
): Promise<string> {
  return `credit_ref_${customer}_${amountInr}`;
}

/** Drop-in tool handler compatible with OpenAI, Anthropic, or Vercel AI SDK. */
export async function guardedIssueCredit(params: {
  agent: string;
  customer: string;
  amountInr: number;
  simulateMidFlightCapDrop?: boolean;
}) {
  const checked = await db.checkAction({
    agent: params.agent,
    action: "issue_credit",
    customer: params.customer,
    branch: "billing",
    require: [
      {
        entity: params.customer,
        predicate: "billing.credit_cap_inr",
        live: true,
      },
    ],
    args: { amount_inr: params.amountInr },
  });

  if (params.simulateMidFlightCapDrop) {
    await db.putFact({
      entity: params.customer,
      predicate: "billing.credit_cap_inr",
      value: 2000,
      official: true,
      customer: params.customer,
      branch: "billing",
    });
  }

  const ref = await issueCreditProvider(params.customer, params.amountInr);
  return db.commitAction({
    id: checked.prepared_action_id,
    outcome: "committed",
    ref,
  });
}

async function main() {
  const health = await db.health();
  console.log(`Connected to GeometerDB ${health.version} (${health.backend})`);

  await db.putFact({
    entity: "customer_418",
    predicate: "billing.credit_cap_inr",
    value: 5000,
    official: true,
    customer: "customer_418",
    branch: "billing",
  });
  await db.allow({
    agent: "support-agent",
    branch: "billing",
    customer: "customer_418",
  });

  const commit = await guardedIssueCredit({
    agent: "support-agent",
    customer: "customer_418",
    amountInr: 5000,
    simulateMidFlightCapDrop: true,
  });
  console.log(`Commit verdict=${commit.verdict} committed=${commit.committed}`);

  const proposal = await db.proposeWrite({
    agent: "support-agent",
    entity: "customer_418",
    predicate: "billing.credit_cap_inr",
    value: 500_000,
    source: "ticket:991:untrusted_email",
    customer: "customer_418",
    branch: "billing",
  });
  console.log(
    `Injection proposal disposition=${proposal.disposition} reason=${proposal.reason_code}`,
  );

  const report = await db.verify({
    receipt: commit.receipt,
    pubkey: health.verifying_key_hex,
  });
  console.log(
    `Receipt verification: status=${report.status} (${report.checks.length} checks)`,
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
