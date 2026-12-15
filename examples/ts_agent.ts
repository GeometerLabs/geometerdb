// Run with Node 22.13+ from a source checkout with the CLI installed.
import { GeometerDB, GeometerDBError } from "../sdk/typescript/geometerdb.ts";
import assert from "node:assert/strict";

const db = await GeometerDB.local();
try {
  await db.set("refund_limit", 5000);
  await db.allow({ agent: "support_bot" });
  const ledger: number[] = [];
  const refund = db.guard(
    { agent: "support_bot", action: "refund", require: "amount <= refund_limit" },
    ({ amount }: { amount: number }) => {
      assert.ok(amount > 0);
      ledger.push(amount);
      return `simulated-${ledger.length}`;
    },
  );
  await assert.rejects(refund({amount:5001}), e => e instanceof GeometerDBError && e.message.includes("RULE_DENIED"));
  assert.deepEqual(ledger, []);
  console.log("$5,001 stopped before billing");
  const result = await refund({amount:2500});
  assert.deepEqual(ledger, [2500]);
  const pubkey = (await db.health()).verifying_key_hex;
  assert.equal((await db.verify({receipt:result.receipt, pubkey})).status, "ok");
  console.log("$2,500 recorded with a signed receipt.", result.verdict);
} finally {
  await db.close();
}
