import json
from pathlib import Path
import subprocess
import sys
import unittest

from address_audit import MAX_BYTES, MAX_ROUTES


ROOT = Path(__file__).resolve().parents[1]
A, B, C = "a"*64, "b"*64, "c"*64


def run(*args, data=b""):
    return subprocess.run([sys.executable, str(ROOT/"address_doctor.py"), *args],
                          input=data, capture_output=True, timeout=5)


def audit(*pairs):
    payload = {"schema": 1, "routes": [{"before": before, "after": after} for before, after in pairs]}
    return run("audit", data=json.dumps(payload).encode())


class MigrationAuditTests(unittest.TestCase):
    def assert_report(self, result, code, statuses):
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stderr, b"")
        report = json.loads(result.stdout)
        self.assertEqual([x["status"] for x in report["routes"]], statuses)
        return report

    def test_redact_keeps_verdict_and_hides_addresses_and_names(self):
        manifest = {"schema": 2, "routes": [
            {"name": "private-alias", "before": f"{A}:{B}", "after": f"{A}:{B}",
             "target_profile": "avm-sdk"},
            {"name": "second", "before": f"{C}:{B}", "after": f"{C}:{B}",
             "target_profile": "avm-sdk"},
        ]}
        response = run("audit", "--deny-shared-account", "--redact",
                       data=json.dumps(manifest).encode())
        report = self.assert_report(response, 2, ["SAME_FULL_IDENTITY"] * 2)
        self.assertEqual(report["shared_account_count"], 1)
        self.assertTrue(report["shared_accounts_denied"])
        for value in (A, B, C, "private-alias", "second"):
            self.assertNotIn(value.encode(), response.stdout)

    def test_cli_version(self):
        r = run("--version")
        self.assertEqual(r.returncode, 0)
        self.assertTrue(r.stdout.strip().endswith(b"5.0.0"))

    def test_same_full_pair_ignores_case_and_known_separator(self):
        report = self.assert_report(audit((f"{A}:{B}", f"{A.upper()}::{B.upper()}")), 0,
                                    ["SAME_FULL_IDENTITY"])
        self.assertEqual(report["matches"], 1)
        self.assertTrue(report["ok"])

    def test_drop_dapp_detected(self):
        r = self.assert_report(audit((f"{A}:{B}", f"0:{B}")), 2, ["DAPP_DROPPED"])
        self.assertIsNone(r["routes"][0]["after"]["dapp_id"])

    def test_account_only_cannot_establish_full_identity(self):
        self.assert_report(audit((B, f"0:{B}"), (f"0:{B}", f"{A}:{B}")), 2,
                           ["IDENTITY_UNPROVABLE", "IDENTITY_UNPROVABLE"])

    def test_account_change_and_dapp_change_are_distinct(self):
        self.assert_report(audit((f"{A}:{B}", f"{C}:{B}"), (f"{A}:{B}", f"{A}:{C}")), 2,
                           ["DAPP_CHANGED", "ACCOUNT_CHANGED"])

    def test_same_account_in_different_dapps_keeps_both_routes(self):
        r = self.assert_report(audit((f"{A}:{B}", f"{A}::{B}"), (f"{C}:{B}", f"{C}::{B}")), 0,
                               ["SAME_FULL_IDENTITY"]*2)
        self.assertEqual(r["accounts_in_multiple_dapps"], [{"account_id":B,"dapp_ids":[A,C]}])

    def test_invalid_address_is_not_echoed_and_does_not_hide_later_rows(self):
        sample = "secret input that should not be echoed"
        x = audit((sample, f"{A}:{B}"), (f"{A}:{B}", f"{A}::{B}"))
        report = self.assert_report(x, 2, ["INVALID_ADDRESS", "SAME_FULL_IDENTITY"])
        self.assertNotIn(sample.encode(), x.stdout)
        self.assertEqual(report["routes"][0]["errors"], {"before":"UNSAFE_INPUT"})
        self.assertEqual(report["needs_review"], 1)

    def test_manifest_type_and_schema(self):
        for manifest in ([], {"schema":True, "routes":[]}, {"schema":2, "routes":[]},
                         {"schema":1,"routes":[]}, {"schema":1,"routes":[{"before":1,"after":B}]},
                         {"schema":1,"routes":[{"before":B,"after":B,"extra":True}]}):
            with self.subTest(manifest=manifest):
                x = run("audit", data=json.dumps(manifest).encode())
                self.assertEqual(x.returncode, 2)
                self.assertEqual(json.loads(x.stdout)["code"],"INVALID_MANIFEST")

    def test_duplicate_keys_rejected(self):
        x = run("audit", data=b'{"schema":1,"schema":1,"routes":[]}')
        self.assertIn("Duplicate", json.loads(x.stdout)["message"])
        self.assertEqual(x.returncode, 2)

    def test_input_size_and_route_count_bounds(self):
        x = run("audit", data=b" "*(MAX_BYTES+1))
        self.assertEqual(x.returncode, 2)
        self.assertIn("512 KiB", json.loads(x.stdout)["message"])
        y = audit(*[(A,B)]*(MAX_ROUTES+1))
        self.assertEqual(y.returncode, 2)
        self.assertEqual(json.loads(y.stdout)["code"],"INVALID_MANIFEST")

    def test_bad_encoding_and_deep_json_fail_cleanly(self):
        for data in (b"\xff", b"["*5000+b"]"*5000):
            x = run("audit",data=data)
            self.assertEqual(x.returncode, 2)
            self.assertEqual(json.loads(x.stdout)["code"],"INVALID_MANIFEST")

    def test_packaged_example(self):
        example = ROOT/"examples/migration.json"
        report = self.assert_report(run("audit",data=example.read_bytes()), 2,
                                    ["SAME_FULL_IDENTITY", "DAPP_DROPPED"])
        self.assertEqual(report["matches"],1)


if __name__ == "__main__":
    unittest.main()
