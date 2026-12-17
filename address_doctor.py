#!/usr/bin/env python3
"""Offline address diagnostics for Acki Nacki AVM SDK and tvm-cli."""
import argparse
from dataclasses import dataclass
import json
import re
import sys

from address_audit import AuditInputError, audit, load_manifest

VERSION = "5.0.0"

HEX = re.compile(r"[0-9a-fA-F]{64}", re.ASCII)
BATCH_LIMIT = 10000
LINE_LIMIT = 512
PROFILES = {
    "avm-sdk": ("avm", "<dapp_id>:<account_id>"),
    "tvm-cli": ("tvm", "<dapp_id>::<account_id>"),
    "tvm-abi": ("legacy", "0:<account_id>"),
    "faucet-observed": ("legacy", "0:<account_id>"),
}
SCOPE = "offline syntax only; no existence, VM, ownership, network or routing verification"


class Diagnostic(ValueError):
    def __init__(self, code, message, hint=None):
        super().__init__(message)
        self.code, self.hint = code, hint


@dataclass(frozen=True)
class Address:
    kind: str
    account_id: str
    dapp_id: str | None = None

    def text(self, kind):
        if kind == "legacy":
            return f"0:{self.account_id}"
        return (":" if kind == "avm" else "::").join((self.dapp_id, self.account_id))


def hex_id(value, field):
    if not HEX.fullmatch(value):
        raise Diagnostic("INVALID_HEX_ID", f"{field} must have exactly 64 ASCII hex characters.",
                         "Do not include 0x, abbreviations, or spaces.")
    return value.lower()


def parse(raw):
    if not raw:
        raise Diagnostic("MISSING_ADDRESS", "No address was provided.")
    if len(raw) > 160 or not raw.isascii() or any(ch.isspace() or ord(ch) < 33 or ord(ch) == 127 for ch in raw):
        raise Diagnostic("UNSAFE_INPUT", "Unexpected whitespace, control character, non-ASCII text or input length.",
                         "Copy the exact address without surrounding whitespace.")
    if "::" in raw:
        if raw.count(":") != 2:
            raise Diagnostic("BAD_SEPARATOR", "Expected one double colon and two address halves.")
        dapp, account = raw.split("::")
        return Address("tvm", hex_id(account, "account_id"), hex_id(dapp, "dapp_id"))
    if ":" in raw:
        if raw.count(":") != 1:
            raise Diagnostic("BAD_SEPARATOR", "Unexpected address separator.")
        head, account = raw.split(":")
        if head == "0":
            return Address("legacy", hex_id(account, "account_id"))
        if len(head) < 64 and re.fullmatch(r"[+-]?[0-9]+", head):
            raise Diagnostic("UNSUPPORTED_WORKCHAIN", "This tool handles only the 0: on-chain ABI form.")
        return Address("avm", hex_id(account, "account_id"), hex_id(head, "dapp_id"))
    if HEX.fullmatch(raw):
        return Address("bare", raw.lower())
    raise Diagnostic("UNKNOWN_FORMAT", "No supported address form recognized.",
                     "Supply a full AVM/TVM address or an exact 64-hex account ID.")


def report(address, profile=None):
    value = {"ok": True, "scope": SCOPE, "input_kind": address.kind, "account_id": address.account_id,
             "dapp_id": address.dapp_id,
             "same_account_and_dapp": None if address.dapp_id is None else address.dapp_id == address.account_id}
    if address.dapp_id is not None:
        value["full_forms"] = {name: address.text(kind) for name, kind in (("avm-sdk", "avm"), ("tvm-cli", "tvm"))}
    if profile:
        value["profile"] = profile
    return value


def validate(address, profile):
    expected, syntax = PROFILES[profile]
    if address.kind == expected:
        value = report(address, profile)
        if expected == "legacy":
            value["notice"] = ("Only the observed faucet form's address syntax matches; no wallet-name, current form, "
                               "funding, or routing check." if profile == "faucet-observed"
                               else "ABI cell syntax only: a separate routing context may be necessary.")
        return value
    if expected == "legacy" and address.dapp_id is not None:
        raise Diagnostic("DAPP_WOULD_BE_LOST", f"{profile} expects {syntax}; that field cannot carry the DApp ID.",
                         "Do not substitute 0: for a full destination; check the destination and wallet ABI.")
    if address.dapp_id is None:
        message = ("The account-only form is missing a DApp ID." if expected != "legacy"
                   else f"This profile expects {syntax}, not bare hex.")
        raise Diagnostic("MISSING_DAPP_ID" if expected != "legacy" else "MISSING_WORKCHAIN",
                         message, "Confirm the complete address or relevant ABI field with its source.")
    raise Diagnostic("WRONG_SEPARATOR", f"{profile} expects {syntax}.",
                     f"Both IDs are present. Use convert --to {profile} to change only the separator.")


def convert(address, target, supplied_dapp):
    if supplied_dapp is not None:
        dapp = hex_id(supplied_dapp, "dapp_id")
        if address.dapp_id is not None and address.dapp_id != dapp:
            raise Diagnostic("DAPP_CONFLICT", "The supplied DApp ID conflicts with the original address.")
        source = "input" if address.dapp_id is not None else "explicit_argument"
    else:
        dapp = address.dapp_id
        source = "input"
    if dapp is None:
        raise Diagnostic("MISSING_DAPP_ID", "Account-only input cannot be converted without a DApp ID.",
                         "Use --dapp-id only when the value is independently known; none is inferred.")
    result = report(Address(PROFILES[target][0], address.account_id, dapp), target)
    result["dapp_id_source"] = source
    result["address"] = result["full_forms"][target]
    return result


def error(e, profile=None):
    return {"ok": False, "scope": SCOPE, "code": e.code, "message": str(e),
            **({"hint": e.hint} if e.hint else {}), **({"profile": profile} if profile else {})}


def emit(value, as_json):
    if as_json:
        print(json.dumps(value, sort_keys=True, ensure_ascii=True))
    elif not value["ok"]:
        print(f'{value["code"]}: {value["message"]}', file=sys.stderr)
        if "hint" in value:
            print(value["hint"], file=sys.stderr)
    elif "address" in value:
        print(value["address"])
    else:
        print(f'{value["profile"] + ": " if "profile" in value else ""}{value["input_kind"]} ({SCOPE})')
        print("account_id: " + value["account_id"])
        print("dapp_id: " + (value["dapp_id"] or "not provided"))
        if "notice" in value:
            print(value["notice"])


def batch(profile):
    bad = False
    line = 0
    while raw := sys.stdin.buffer.readline(LINE_LIMIT + 1):
        line += 1
        if line > BATCH_LIMIT or len(raw) > LINE_LIMIT:
            code = "BATCH_LIMIT"
            msg = "Batch exceeds the supported line count or record length; stopped without processing the remainder."
            emit({"line": line, **error(Diagnostic(code, msg), profile)}, True)
            return 2
        try:
            address = parse((raw[:-1].removesuffix(b"\r") if raw.endswith(b"\n") else raw).decode("ascii"))
            result = validate(address, profile)
        except UnicodeDecodeError:
            result = error(Diagnostic("UNSAFE_INPUT", "Address is not ASCII."), profile)
        except Diagnostic as exc:
            result = error(exc, profile)
        emit({"line": line, **result}, True)
        bad |= not result["ok"]
    if not line:
        emit(error(Diagnostic("MISSING_ADDRESS", "Batch input is empty."), profile), True)
        return 2
    return 2 if bad else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    methods = parser.add_subparsers(dest="action", required=True)
    audit_parser = methods.add_parser("audit", help="compare migration routes from a UTF-8 JSON manifest on stdin")
    audit_parser.add_argument("--deny-shared-account", action="store_true",
                              help="also fail if an account ID occurs in multiple DApps")
    audit_parser.add_argument("--redact", action="store_true",
                              help="omit raw addresses and user-supplied route names")
    for name in ("inspect", "check", "convert", "batch"):
        command = methods.add_parser(name)
        if name != "batch":
            command.add_argument("address")
            command.add_argument("--json", action="store_true")
        if name in ("check", "batch"):
            command.add_argument("--for", dest="profile", choices=PROFILES, required=True)
        if name == "convert":
            command.add_argument("--to", choices=("avm-sdk", "tvm-cli"), required=True)
            command.add_argument("--dapp-id")
    opts = parser.parse_args()
    if opts.action == "audit":
        try:
            result = audit(load_manifest(sys.stdin.buffer), parse, Diagnostic, validate, PROFILES,
                           opts.deny_shared_account)
        except (AuditInputError, OSError) as exc:
            result = error(Diagnostic("INVALID_MANIFEST", str(exc)))
        if opts.redact and "routes" in result:
            for row in result["routes"]:
                for key in ("before", "after", "name"):
                    row.pop(key, None)
            result["shared_account_count"] = len(result.pop("accounts_in_multiple_dapps"))
            result["redacted"] = True
        result["scope"] = SCOPE
        emit(result, True)
        return 0 if result["ok"] else 2
    if opts.action == "batch":
        return batch(opts.profile)
    profile = getattr(opts, "profile", None)
    try:
        address = parse(opts.address)
        if opts.action == "check":
            result = validate(address, profile)
        elif opts.action == "convert":
            result = convert(address, opts.to, opts.dapp_id)
        else:
            result = report(address)
    except Diagnostic as exc:
        result = error(exc, profile)
    emit(result, opts.json)
    return 0 if result["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
