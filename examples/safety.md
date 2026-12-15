# Test an agent policy

Run the built-in checks from the repository root. No server, account, database file, or model is needed.

```sh
geometerdb test --template support
```

The checks exercise customer and branch isolation, policy changes held for review, limit enforcement, duplicate requests, receipt tampering, erasure, timeout reconciliation and changes during a simulated credit. Switch to `ecommerce`, `hr` or `finance` to try another starter. The final simulation always uses the same disposable billing ledger.

## Add your own cases

```sh
geometerdb test --template support --cases examples/safety.json --out results.json --html results.html
```

The example adds three checks. Open `results.html` in a browser to see each outcome. The JSON report contains `template`, `passed`, `failed` and a `results` array with `name`, `passed` and `detail` for every case. The command exits with a nonzero status on a failed check, invalid input or report write error. Use distinct file paths for input and reports.

Copy [safety.json](safety.json) and edit one case. To see a failure, change the second amount to `5000` while keeping `"expect": "rule_denied"`. Run the command again against the copy.

Each case starts with fresh synthetic data from the selected template. The runner adds any supplied `facts` as official branch facts, then checks the specified `args` and `rules` using the template agent. Every comparison must pass. A custom case ends at preparation and never calls an external tool.

| Field | Meaning |
| --- | --- |
| `name` | Single-line label for the report |
| `facts` | Optional array of objects with `entity`, `predicate` and `value` |
| `args` | Object containing the proposed tool arguments |
| `rules` | Nonempty array of comparisons. Each compares `arg` with a fact identified by `entity` and `predicate`. Optional `field` selects a single key in the fact's object value. |
| `expect` | `prepared` for success, `rule_denied` for a failed comparison or `missing_evidence` for an unavailable fact |

Use `eq` and `ne` for matching booleans, strings or signed 64-bit integers. For integer ordering use `lt`, `lte`, `gt` and `gte`. Supply whole units consistently. Values are never converted from strings to numbers.

These checks cover the listed local scenarios. Test your own tool's conditional writes, idempotency and permissions in its integration suite too.

## GitHub Actions

After checkout in a job with Rust 1.89 or newer, pin this action to a reviewed
GeometerDB commit. Within this repository CI uses the local action as follows.

```yaml
- uses: actions/checkout@v4
- uses: ./
  id: safety
  with:
    template: support
    cases: examples/safety.json
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: safety
    path: ${{ steps.safety.outputs.report }}
```
