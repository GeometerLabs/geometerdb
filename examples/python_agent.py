"""A trusted tool wrapper with a local, disposable database and a simulated billing API."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdk" / "python"))
from geometerdb import GeometerDB, GeometerDBError

with GeometerDB.local() as db:
    db.set("refund_limit", 5000)
    db.allow("support_bot")
    ledger = []

    @db.guard(agent="support_bot", require="amount <= refund_limit")
    def refund(amount: int) -> str:
        if amount <= 0:
            raise ValueError("Use a positive amount")
        ledger.append(amount)
        return f"simulated-{len(ledger)}"

    try:
        refund(5001)
    except GeometerDBError as error:
        if "RULE_DENIED" not in str(error):
            raise
        print("$5,001 stopped before billing")
    assert not ledger
    result = refund(2500)
    assert ledger == [2500]
    assert db.verify(result.receipt, pubkey=db.health().verifying_key_hex).ok
    print("$2,500 recorded with a signed receipt.", result.verdict)
