# Agent Tool-Guard Recipes

Wrap side-effecting agent tools in a two-step **check -> execute -> commit** guard.
If an external API call times out with unknown status, commit with `outcome="reconciling"` and finalize later via `reconcile_action()` / `reconcileAction()`.

## OpenAI SDK (Python)

```python
from geometerdb import GeometerDB, RequireSpec

db = GeometerDB()

def handle_issue_credit(customer: str, amount_inr: int) -> dict:
    checked = db.check_action(
        "support-agent", "issue_credit", customer=customer, branch="billing",
        require=[RequireSpec(customer, "billing.credit_cap_inr", live=True)],
        args={"amount_inr": amount_inr},
    )
    ref = billing_api.issue_credit(customer, amount_inr)
    res = db.commit_action(checked.prepared_action_id, "committed", ref=ref)
    return {"committed": res.committed, "verdict": res.verdict, "receipt_id": res.receipt_id}
```

## Anthropic SDK (Python)

```python
from geometerdb import GeometerDB, RequireSpec

db = GeometerDB()

def run_tool_use(block) -> dict:
    if block.name != "issue_credit":
        raise ValueError(f"Unknown tool: {block.name}")
    customer, amount = block.input["customer"], block.input["amount_inr"]
    checked = db.check_action(
        "support-agent", "issue_credit", customer=customer, branch="billing",
        require=[RequireSpec(customer, "billing.credit_cap_inr", live=True)],
        args=block.input,
    )
    ref = billing_api.issue_credit(customer, amount)
    res = db.commit_action(checked.prepared_action_id, "committed", ref=ref)
    return {"type": "tool_result", "tool_use_id": block.id, "content": res.verdict}
```

## LangGraph (Python)

```python
from langchain_core.tools import tool
from geometerdb import GeometerDB, RequireSpec

db = GeometerDB()

@tool
def issue_credit(customer: str, amount_inr: int) -> str:
    """Issue a billing credit after verifying the live credit cap precondition."""
    checked = db.check_action(
        "support-agent", "issue_credit", customer=customer, branch="billing",
        require=[RequireSpec(customer, "billing.credit_cap_inr", live=True)],
        args={"amount_inr": amount_inr},
    )
    ref = billing_api.issue_credit(customer, amount_inr)
    res = db.commit_action(checked.prepared_action_id, "committed", ref=ref)
    return f"{res.verdict} (receipt={res.receipt_id})"
```

## Vercel AI SDK (TypeScript)

```ts
import { tool } from "ai";
import { z } from "zod";
import { GeometerDB } from "../sdk/typescript/geometerdb.ts";

const db = new GeometerDB();

export const issueCreditTool = tool({
  description: "Issue a billing credit after binding the live credit cap precondition.",
  parameters: z.object({ customer: z.string(), amountInr: z.number().int().positive() }),
  execute: async ({ customer, amountInr }) => {
    const checked = await db.checkAction({
      agent: "support-agent", action: "issue_credit", customer, branch: "billing",
      require: [{ entity: customer, predicate: "billing.credit_cap_inr", live: true }],
      args: { amount_inr: amountInr },
    });
    const ref = await billingApi.issueCredit(customer, amountInr);
    return db.commitAction({ id: checked.prepared_action_id, outcome: "committed", ref });
  },
});
```
