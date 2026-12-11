from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from ai_guard_automator_v3 import (
    AIGuardAutomaton,
    CodeSelfHealer,
    DataFolderStream,
    OutputGuardrail,
)


class AutomatorTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_dir_obj = tempfile.TemporaryDirectory()
        self.base_path = Path(self.temp_dir_obj.name)
        self.data_dir = self.base_path / "data"
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.report_file = self.base_path / "ai_control_report.json"
        self.secret = "unit-test-hmac-secret"

    def tearDown(self) -> None:
        self.temp_dir_obj.cleanup()

    def test_guardrail_schema_range_and_forbidden(self) -> None:
        guard = OutputGuardrail(
            required_keys=["answer", "confidence"],
            forbidden_terms=["drop table"],
            max_latency_ms=1000.0,
        )

        ok, reason, _ = guard.validate('{"answer": "Tamam", "confidence": 0.85}', 120.0)
        self.assertTrue(ok)
        self.assertEqual(reason, "ok")

        bad_conf, reason_conf, _ = guard.validate('{"answer": "Hata", "confidence": 1.7}', 120.0)
        self.assertFalse(bad_conf)
        self.assertIn("confidence_out_of_range", reason_conf)

        bad_term, reason_term, _ = guard.validate('{"answer": "DROP TABLE users;", "confidence": 0.5}', 120.0)
        self.assertFalse(bad_term)
        self.assertIn("forbidden_term:drop table", reason_term)

    def test_data_folder_stream_and_hmac_report(self) -> None:
        sample_file = self.data_dir / "items.json"
        sample_file.write_text(
            json.dumps([
                {"answer": "İlk kayıt", "confidence": 0.9},
                {"answer": "İkinci kayıt", "confidence": 0.75},
            ]),
            encoding="utf-8",
        )

        stream = DataFolderStream(self.data_dir, loop_data=False)
        guard = OutputGuardrail()
        automaton = AIGuardAutomaton(
            guardrail=guard,
            data_stream=stream,
            report_path=str(self.report_file),
            hmac_secret=self.secret,
        )

        with self.assertRaises(SystemExit) as ctx:
            automaton.run(interval_seconds=0.01)

        self.assertEqual(ctx.exception.code, 0)
        self.assertTrue(self.report_file.exists())
        self.assertTrue(AIGuardAutomaton.verify_report_hmac(self.report_file, self.secret))

        # Rapor içeriğini bozup HMAC'in bunu yakaladığını doğrula
        tampered = json.loads(self.report_file.read_text(encoding="utf-8"))
        tampered["consecutive_failures"] = 99
        self.report_file.write_text(json.dumps(tampered), encoding="utf-8")
        self.assertFalse(AIGuardAutomaton.verify_report_hmac(self.report_file, self.secret))

    def test_max_cycles_limit(self) -> None:
        stream = DataFolderStream(self.data_dir, loop_data=True)
        (self.data_dir / "one.json").write_text('{"answer": "Döngü verisi", "confidence": 0.8}', encoding="utf-8")
        stream = DataFolderStream(self.data_dir, loop_data=True)

        automaton = AIGuardAutomaton(
            guardrail=OutputGuardrail(),
            data_stream=stream,
            max_cycles=2,
            report_path=str(self.report_file),
            hmac_secret=self.secret,
        )

        with self.assertRaises(SystemExit) as ctx:
            automaton.run(interval_seconds=0.01)

        self.assertEqual(ctx.exception.code, 0)
        self.assertEqual(automaton.cycles_executed, 2)

    def test_auto_patch_creates_backup_and_heals(self) -> None:
        target = self.base_path / "risky_target.py"
        target.write_text('debug = True\napi_key = "secret-key-value"\nval = 10 / 0\n', encoding="utf-8")

        bad_stream = iter([
            ('{"answer": "", "confidence": -0.5}', 50.0),
            ('{"answer": "", "confidence": -0.5}', 50.0),
        ])

        automaton = AIGuardAutomaton(
            guardrail=OutputGuardrail(),
            primary_provider=lambda: next(bad_stream),
            healer=CodeSelfHealer(target),
            auto_patch=True,
            max_consecutive_failures=2,
            report_path=str(self.report_file),
            hmac_secret=self.secret,
        )

        automaton.execute_cycle()
        automaton.execute_cycle()

        patched_code = target.read_text(encoding="utf-8")
        backup_file = target.with_suffix(".py.bak")
        self.assertTrue(backup_file.exists())
        self.assertIn("debug=False", patched_code)
        self.assertIn('os.getenv("APP_API_KEY"', patched_code)
        self.assertIn("max(1, 0)", patched_code)


if __name__ == "__main__":
    unittest.main(verbosity=2)