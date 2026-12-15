"""Exercise real SDK and CLI together when GEOMETERDB_BIN is set."""
import os
import unittest
from geometerdb import GeometerDB, GeometerDBError, ToolAborted, ToolUncertain


@unittest.skipUnless(os.getenv("GEOMETERDB_BIN"), "requires a built CLI")
class LocalAgent(unittest.TestCase):
    def test_guard(self):
        with GeometerDB.local() as db:
            db.set("limit", 5000)
            db.allow("support")
            with self.assertRaises(ValueError):
                db.guard(agent="support", require="amount <= limit or true")
            calls = []

            @db.guard(agent="support", require="amount <= limit")
            def credit(amount):
                calls.append(amount)
                return "local-1"

            for value in [5001, "1", None, True, 0.4]:
                with self.assertRaisesRegex(GeometerDBError, "RULE_DENIED"):
                    credit(value)
            self.assertEqual(calls, [])
            result = credit(amount=5000)
            self.assertEqual(result.outcome, "committed_unconditional_warning")
            self.assertEqual(calls, [5000])
            self.assertTrue(db.verify(result.receipt, pubkey=db.health().verifying_key_hex).ok)

    def test_conditional_and_timeout(self):
        with GeometerDB.local() as db:
            db.set("limit", {"amount": 10, "version": "v1"})
            db.allow("support")
            options = dict(args={"amount": 10}, rules=[dict(arg="amount",op="lte",entity="policy",predicate="limit",field="amount")])
            ledger = []

            def write(checked, args):
                self.assertEqual(checked.preconditions[0]["external_version_token"], "v1")
                ledger.append(checked.prepared_action_id)
                return "simulated"

            db.execute("support","credit",write,**options,idempotency_key="only-once")
            with self.assertRaises(GeometerDBError):
                db.execute("support","credit",write,**options,idempotency_key="only-once")
            self.assertEqual(len(ledger), 1)

            def rejected(checked, args):
                raise ToolAborted("Version changed")
            self.assertFalse(db.execute("support", "credit", rejected, **options).committed)

            def lost(checked, args):
                raise TimeoutError()
            with self.assertRaises(ToolUncertain) as ctx:
                db.execute("support", "credit", lost, **options)
            self.assertEqual(ctx.exception.outcome.outcome,"awaiting_reconciliation")
