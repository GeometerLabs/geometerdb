# Bind the guard to the trusted tool

Keep the admin client, allowed identity and business rules in application code. Expose only the amount field to the model. Validate the customer against the authenticated session. A required fact checks that evidence exists. A rule also compares its value.

## Python tool for OpenAI, Anthropic or LangGraph

Use this function in a tool dispatcher or register it as a LangGraph tool. Supply your own trusted billing adapter. The example assumes a versioned official fact such as `{"limit":5000,"version":"v1"}` on the customer record.

```python
from geometerdb import ToolAborted

def refund(amount: int):
    """Issue a credit in whole US dollars to the signed-in customer."""
    if type(amount) is not int or amount <= 0:
        raise ValueError("Enter a positive integer")
    customer = session.customer_id
    def issue(checked, args):
        version = next(p.get("external_version_token") for p in checked.preconditions
                       if p["entity_id"] == customer and p["predicate"] == "credit")
        if not version:
            raise ToolAborted("Missing version")
        return billing.conditional_credit(customer, args["amount"], version,
                                          idempotency_key=checked.prepared_action_id)
    return db.execute("support_bot", "refund", issue, customer=customer, branch="billing",
        args={"amount":amount}, enforcement="enforced_cas", idempotency_key=session.request_id,
        rules=[dict(arg="amount", op="lte", entity=customer, predicate="credit", field="limit")])
```

## TypeScript tool for Vercel AI SDK

Use this handler as the tool's execute function with an integer input schema.

```ts
async function refund({amount}: {amount: number}) {
  if (!Number.isSafeInteger(amount) || amount <= 0) throw new Error("Invalid amount");
  const customer = session.customerId;
  return db.execute({
    agent:"support_bot", action:"refund", customer, branch:"billing", args:{amount},
    enforcement:"enforced_cas", idempotency_key:session.requestId,
    rules:[{arg:"amount",op:"lte",entity:customer,predicate:"credit",field:"limit"}],
  }, (checked, args) => {
    const version = checked.preconditions.find(p =>
      p.entity_id === customer && p.predicate === "credit")?.external_version_token;
    if (!version) throw new ToolAborted("Missing version");
    return billing.conditionalCredit(customer,args.amount,version,checked.prepared_action_id);
  });
}
```

The target must atomically compare the relevant versions, enforce its own constraints and deduplicate the write. Return a transaction reference only on confirmed success. Throw `ToolAborted` only for a confirmed refusal. An uncertain result raises `ToolUncertain` after recording a pending outcome. Reconcile against the billing ledger before another attempt. If recording itself fails, recover by the original idempotency key and check the target first. Leave enforcement advisory when a target cannot check versions.
