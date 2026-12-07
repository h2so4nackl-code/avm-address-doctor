import json
import random
from pathlib import Path
import subprocess
import sys
import unittest

from address_doctor import Diagnostic, convert, parse, validate

APP = Path(__file__).resolve().parents[1] / "address_doctor.py"
DAPP, ACCOUNT = "a"*64, "b"*64
AVM, TVM, ABI = f"{DAPP}:{ACCOUNT}", f"{DAPP}::{ACCOUNT}", f"0:{ACCOUNT}"


class Parsing(unittest.TestCase):
    def test_explicit_forms(self):
        for raw, kind, dapp in ((AVM, "avm", DAPP), (TVM, "tvm", DAPP),
                                (ABI, "legacy", None), (ACCOUNT, "bare", None)):
            with self.subTest(raw=raw):
                result = parse(raw)
                self.assertEqual((result.kind, result.dapp_id, result.account_id), (kind, dapp, ACCOUNT))

    def test_case_normalization_and_many_roundtrips(self):
        rng = random.Random(788)
        for _ in range(250):
            dapp, account = (f"{rng.getrandbits(256):064x}" for _ in range(2))
            full = parse(dapp.upper() + ":" + account.upper())
            tvm = convert(full, "tvm-cli", None)["address"]
            self.assertEqual(tvm, dapp + "::" + account)
            self.assertEqual(convert(parse(tvm), "avm-sdk", None)["address"], dapp + ":" + account)

    def test_incomplete_ids_and_bad_separators(self):
        for value in (f"{DAPP[:-1]}:{ACCOUNT}", f"{DAPP}:{ACCOUNT}0", f"{DAPP}:::{ACCOUNT}",
                      f"::{ACCOUNT}", f"{DAPP}::", f"0x{DAPP}:{ACCOUNT}",
                      f"{DAPP}:{'g'*64}", f"0x{ACCOUNT}", DAPP + ACCOUNT):
            with self.subTest(value=value), self.assertRaises(Diagnostic):
                parse(value)

    def test_hidden_and_confusable_chars(self):
        for value in (AVM+"\r", " "+AVM, AVM[:20]+"\u200b"+AVM[20:], AVM.replace(":", "："),
                      AVM[:4]+"\x00"+AVM[4:], AVM+"\x7f"):
            with self.subTest(value=value), self.assertRaisesRegex(Diagnostic, "Unexpected"):
                parse(value)

    def test_numeric_full_dapp_is_not_workchain(self):
        self.assertEqual(parse(f"{'0'*64}:{ACCOUNT}").dapp_id, "0"*64)

    def test_nonzero_workchain_not_supported(self):
        with self.assertRaises(Diagnostic) as exc:
            parse(f"-1:{ACCOUNT}")
        self.assertEqual(exc.exception.code, "UNSUPPORTED_WORKCHAIN")

    def test_never_guesses_dapp_id(self):
        for raw in (ACCOUNT, ABI):
            with self.subTest(raw=raw), self.assertRaises(Diagnostic) as exc:
                convert(parse(raw), "avm-sdk", None)
            self.assertEqual(exc.exception.code, "MISSING_DAPP_ID")

    def test_explicit_known_dapp_for_account_only(self):
        self.assertEqual(convert(parse(ABI), "tvm-cli", DAPP)["address"], TVM)
        self.assertEqual(convert(parse(ACCOUNT), "tvm-cli", DAPP)["dapp_id_source"], "explicit_argument")

    def test_rejects_mismatched_override(self):
        with self.assertRaises(Diagnostic) as exc:
            convert(parse(AVM), "tvm-cli", ACCOUNT)
        self.assertEqual(exc.exception.code, "DAPP_CONFLICT")

    def test_wrong_profile_never_validates(self):
        for raw, profile, code in ((AVM, "tvm-cli", "WRONG_SEPARATOR"),
                                  (TVM, "avm-sdk", "WRONG_SEPARATOR"),
                                  (ABI, "avm-sdk", "MISSING_DAPP_ID"),
                                  (ACCOUNT, "tvm-abi", "MISSING_WORKCHAIN")):
            with self.subTest(profile=profile), self.assertRaises(Diagnostic) as exc:
                validate(parse(raw), profile)
            self.assertEqual(exc.exception.code, code)

    def test_no_dapp_drop_even_for_equal_halves(self):
        for source in (AVM, f"{ACCOUNT}::{ACCOUNT}"):
            for profile in ("tvm-abi", "faucet-observed"):
                with self.subTest(profile=profile), self.assertRaises(Diagnostic) as exc:
                    validate(parse(source), profile)
                self.assertEqual(exc.exception.code, "DAPP_WOULD_BE_LOST")


class CLI(unittest.TestCase):
    def run_cli(self, *args, data=None, code=0):
        proc = subprocess.run([sys.executable, str(APP), *args], input=data, capture_output=True, timeout=10)
        self.assertEqual(proc.returncode, code, proc.stderr)
        return proc

    def test_shell_friendly_convert(self):
        proc = self.run_cli("convert", AVM, "--to", "tvm-cli")
        self.assertEqual(proc.stdout.decode(), TVM+"\n")
        self.assertFalse(proc.stderr)

    def test_json_error_does_not_echo_input(self):
        proc = self.run_cli("check", "fake-secret-that-should-not-be-echoed", "--for", "avm-sdk", "--json", code=2)
        self.assertNotIn(b"fake-secret", proc.stdout)
        self.assertEqual(json.loads(proc.stdout)["code"], "UNKNOWN_FORMAT")

    def test_inspect_exposes_scope_not_live_verification(self):
        proc = self.run_cli("inspect", TVM, "--json")
        result = json.loads(proc.stdout)
        self.assertIn("offline", result["scope"])
        self.assertEqual(result["full_forms"]["avm-sdk"], AVM)

    def test_abi_informs_about_separate_routing(self):
        proc = self.run_cli("check", ABI, "--for", "tvm-abi", "--json")
        self.assertIn("routing context", json.loads(proc.stdout)["notice"])

    def test_faucet_is_not_claimed_current(self):
        proc = self.run_cli("check", ABI, "--for", "faucet-observed", "--json")
        self.assertIn("observed", json.loads(proc.stdout)["notice"])

    def test_batch_line_numbers_and_exit_status(self):
        proc = self.run_cli("batch", "--for", "tvm-cli", data=f"{TVM}\r\n{ABI}\n{TVM}".encode(), code=2)
        rows = [json.loads(s) for s in proc.stdout.splitlines()]
        self.assertEqual([x["line"] for x in rows], [1, 2, 3])
        self.assertEqual([x["ok"] for x in rows], [True, False, True])
        self.assertEqual(rows[1]["code"], "MISSING_DAPP_ID")

    def test_batch_invalid_bytes_and_blank(self):
        proc = self.run_cli("batch", "--for", "avm-sdk", data=b"\xff\n\n"+AVM.encode()+b"\r", code=2)
        self.assertEqual([json.loads(s)["code"] for s in proc.stdout.splitlines()],
                         ["UNSAFE_INPUT", "MISSING_ADDRESS", "UNSAFE_INPUT"])

    def test_batch_size_and_empty_limits(self):
        for data, code in ((b"x"*513, "BATCH_LIMIT"), (b"", "MISSING_ADDRESS")):
            proc = self.run_cli("batch", "--for", "tvm-cli", data=data, code=2)
            self.assertEqual(json.loads(proc.stdout)["code"], code)

    def test_unsupported_lossy_conversion_has_no_output(self):
        proc = self.run_cli("convert", AVM, "--to", "tvm-abi", code=2)
        self.assertFalse(proc.stdout)
