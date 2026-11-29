"""Run with python3 -m unittest discover -s tests/.../tests/support/measure."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import tempfile
import unittest
from paired import validate_samples
from mixed_trace import scan


class EvidenceChecks(unittest.TestCase):
    def test_no_ignored_test_or_partial_matrix_cannot_attest_a_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "log"
            for message in ("test result: ok. 0 passed; 0 failed;", "test result: ok. 1 passed; 0 failed;"):
                path.write_text(message)
                with self.assertRaises(ValueError):
                    validate_samples(path, "time")

    def test_only_positive_guard_results_contribute_held_intervals(self):
        messages = [
            "duration: 0.1 ms statement: BEGIN",
            "duration: 0.1 ms execute sqlx: SELECT identity_authority.lock_session($1,$2,$3,$4,$5)",
            "duration: 0.1 ms statement: ROLLBACK",
            "duration: 0.1 ms statement: BEGIN",
            "RSS_MIX_HELD ledger",
            "duration: 0.1 ms execute sqlx: SELECT 1 FROM rss_ledger.prepare_append($1,$2,$3,$4)",
            "duration: 0.1 ms statement: COMMIT",
        ]
        output = StringIO()
        with redirect_stdout(output):
            scan(f"100.{i:06}|12|identity_1234| LOG: {message}\n" for i, message in enumerate(messages))
        self.assertNotIn("session_guard", output.getvalue())
        self.assertIn('"hold_to_settlement_us","ledger",2', output.getvalue())


if __name__ == "__main__":
    unittest.main()
