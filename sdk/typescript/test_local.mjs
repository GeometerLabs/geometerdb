import assert from "node:assert/strict";
import test from "node:test";
import { GeometerDB, ToolAborted, ToolUncertain } from "./geometerdb.mjs";

test("local guard checks values, refuses retries and records timeouts", {skip: !process.env.GEOMETERDB_BIN}, async () => {
  const db = await GeometerDB.local();
  try {
    await db.set("limit",5000);
    await db.allow({agent:"support"});
    let calls=0;
    const write = () => String(++calls);
    const refund = db.guard({agent:"support", action:"refund", require:"amount <= limit"},write);
    for (const amount of [5001,"1",null,true,0.4]) await assert.rejects(refund({amount}), /RULE_DENIED/);
    assert.equal(calls,0);
    assert.equal((await refund({amount:5000})).outcome, "committed_unconditional_warning");
    const input={agent:"support",action:"refund",args:{amount:100},rules:[{arg:"amount",op:"lte",entity:"policy",predicate:"limit"}]};
    const once = {...input,idempotency_key:"transaction-1"};
    await db.execute(once,write);
    await assert.rejects(db.execute(once,write));
    assert.equal(calls,2);
    assert.equal((await db.execute(input,()=>{throw new ToolAborted("Known rejection")})).committed,false);
    await assert.rejects(db.execute(input,()=>{throw new Error("Network timeout")}), ToolUncertain);
  } finally { await db.close(); }
});
