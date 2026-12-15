import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]


def run(routes, flag=()):
    result = subprocess.run(
        [sys.executable, str(ROOT / "address_doctor.py"), "audit", *flag],
        input=json.dumps({"schema": 2, "routes": routes}), text=True,
        capture_output=True, check=False)
    return result.returncode, json.loads(result.stdout)


class Profiles(unittest.TestCase):
    def setUp(self):
        self.route = json.loads((ROOT / "examples/profile-migration.json").read_text())["routes"][0]

    def test_correct_target_and_same_identity(self):
        code, result = run([self.route])
        self.assertEqual(code, 0)
        self.assertEqual(result["routes"][0]["status"], "SAME_FULL_IDENTITY")

    def test_same_identity_in_wrong_format(self):
        self.route["after"] = self.route["before"]
        code, result = run([self.route])
        self.assertEqual(code, 2)
        self.assertEqual(result["routes"][0]["status"], "TARGET_PROFILE_MISMATCH")

    def test_shared_id_is_opt_in_failure(self):
        another = dict(self.route, name="another",
                       before="c"*64+self.route["before"][64:],
                       after="c"*64+self.route["after"][64:])
        self.assertEqual(run([self.route, another])[0], 0)
        code, result = run([self.route, another], ("--deny-shared-account",))
        self.assertEqual(code, 2)
        self.assertTrue(result["shared_accounts_denied"])
        self.assertEqual(result["matches"], 2)

    def test_duplicate_names_fail(self):
        code, result = run([self.route, self.route])
        self.assertEqual(code, 2)
        self.assertEqual(result["code"], "INVALID_MANIFEST")
