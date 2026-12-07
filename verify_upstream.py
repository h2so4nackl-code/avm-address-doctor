#!/usr/bin/env python3
"""Optional conformance against user-supplied pinned upstream tools; no public network."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
from urllib.parse import parse_qs, urlsplit

from address_doctor import convert, parse

DAPP, ACCOUNT = "a" * 64, "b" * 64


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify(tvm, reader):
    pair = parse(f"{DAPP}:{ACCOUNT}")
    tvm_output = convert(pair, "tvm-cli", None)["address"]
    avm_output = convert(pair, "avm-sdk", None)["address"]
    spec = importlib.util.spec_from_file_location("pinned_sdk_reader", reader)
    upstream = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(upstream)
    seen = []
    def fetch(uri, *args, **kwargs):
        seen.append(urlsplit(uri))
        return 404, b""
    upstream.fetch = fetch
    upstream.account("http://127.0.0.1", avm_output)
    require(len(seen) == 1 and seen[0].path == "/v2/account" and
            parse_qs(seen[0].query) == {"dapp_id": [DAPP], "account_id": [ACCOUNT]},
            "AVM SDK account reader did not preserve both IDs")
    try:
        upstream.account("http://127.0.0.1", tvm_output)
    except ValueError:
        pass
    else:
        raise RuntimeError("expected AVM reader not to split the TVM CLI form")

    # Reserve a loopback port without listening. The canonical case gets as
    # far as connecting; no server or external service is contacted.
    with socket.socket() as guard, tempfile.TemporaryDirectory() as work:
        guard.bind(("127.0.0.1", 0))
        env = {"HOME": work, "PATH": os.defpath, "LC_ALL": "C"}
        base = [str(tvm), "--config", str(Path(work) / "config.json"), "--url",
                f"http://127.0.0.1:{guard.getsockname()[1]}", "account"]
        header = subprocess.run([str(tvm), "--help"], env=env, cwd=work, capture_output=True,
                                text=True, timeout=10, check=True).stdout.splitlines()
        version = header[0].strip()
        require(version.endswith(" 3.1.0"), "expected tvm-cli account version 3.1.0")
        for value, expected in ((tvm_output, True), (avm_output, False), (f"0:{ACCOUNT}", False), (ACCOUNT, False)):
            p = subprocess.run([*base, value], env=env, cwd=work, capture_output=True, text=True, timeout=10)
            output = p.stdout + p.stderr
            if expected:
                require("Connecting to:" in output and "must be in the form" not in output,
                        "TVM CLI did not accept the canonical target for connection")
            else:
                require("must be in the form" in output and "Connecting to:" not in output,
                        "TVM CLI did not reject malformed target before connection")
    return {"scope": "syntax/argument conformance only; simulated AVM reader and closed local TVM endpoint",
            "avm_sdk_reader": {"single_colon_preserved_both_query_ids": True, "double_colon_rejected": True},
            "tvm_cli": {"version": version, "double_colon_reached_connection_stage": True,
                        "single_colon_legacy_and_bare_rejected_before_connection": True},
            "signed_or_sent_a_transaction": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tvm", required=True, type=Path)
    parser.add_argument("--reader", required=True, type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.tvm.resolve(), args.reader.resolve()), indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
