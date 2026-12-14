"""Support agent tool-guard example using the zero-dependency Python SDK.

Start a server first: `geometerdb serve --db ./agent.db`
Then run:             `python3 examples/python_agent.py`
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))

from geometerdb import GeometerDB, RequireSpec  # noqa: E402


def issue_credit(customer: str, amount_inr: int) -> str:
    """Placeholder for your billing/Stripe credit API call."""
    return f"credit_ref_{customer}_{amount_inr}"


def main() -> None:
    db = GeometerDB(os.environ.get("GEOMETERDB_URL", "http://127.0.0.1:7432"))
    health = db.health()
    print(f"Connected to GeometerDB {health.version} ({health.backend})")

    # 1. Seed official ₹5,000 credit cap and grant scoped access to support-agent.
    db.put_fact(
        "customer_418",
        "billing.credit_cap_inr",
        5000,
        official=True,
        customer="customer_418",
        branch="billing",
    )
    db.allow("support-agent", branch="billing", customer="customer_418")

    # 2. Check preconditions before issuing a ₹5,000 credit.
    checked = db.check_action(
        "support-agent",
        "issue_credit",
        customer="customer_418",
        branch="billing",
        require=[RequireSpec("customer_418", "billing.credit_cap_inr", live=True)],
        args={"amount_inr": 5000},
    )
    print(f"Prepared action {checked.prepared_action_id}: {checked.summary}")

    # 3. Mid-flight policy change: finance lowers the cap to ₹2,000 before commit.
    db.put_fact(
        "customer_418",
        "billing.credit_cap_inr",
        2000,
        official=True,
        customer="customer_418",
        branch="billing",
    )

    # 4. Commit checks the bound precondition and flags the stale policy cap.
    result = db.commit_action(
        checked.prepared_action_id,
        "committed",
        ref=issue_credit("customer_418", 5000),
    )
    print(f"Commit verdict={result.verdict!r} committed={result.committed}")

    # 5. Untrusted prompt-injection ticket tries to raise the cap to ₹500,000.
    proposal = db.propose_write(
        "support-agent",
        "customer_418",
        "billing.credit_cap_inr",
        500_000,
        source="ticket:991:untrusted_email",
        customer="customer_418",
        branch="billing",
    )
    print(
        f"Injection proposal disposition={proposal.disposition!r} "
        f"reason={proposal.reason_code!r} quarantine_id={proposal.quarantine_id}"
    )

    # 6. Verify the signed action receipt against the server's verifying key.
    report = db.verify(result.receipt, pubkey=health.verifying_key_hex)
    print(f"Receipt verification: status={report.status!r} ({len(report.checks)} checks)")


if __name__ == "__main__":
    main()
