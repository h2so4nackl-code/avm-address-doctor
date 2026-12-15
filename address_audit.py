"""Bounded offline address migration manifest checks."""
import json
import re

MAX_BYTES = 512 * 1024
MAX_ROUTES = 1000


class AuditInputError(ValueError):
    """The input document cannot be evaluated safely."""


def unique_object(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise AuditInputError("Duplicate JSON key.")
        out[key] = value
    return out


def load_manifest(stream):
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise AuditInputError("Manifest exceeds the 512 KiB limit.")
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise AuditInputError("Manifest must be a valid UTF-8 JSON object.") from None


def audit(manifest, parse, diagnostic, validate=None, profiles=(), deny_shared=False):
    if (type(manifest) is not dict or set(manifest) != {"schema", "routes"}
            or type(manifest["schema"]) is not int or manifest["schema"] not in (1, 2)
            or type(manifest["routes"]) is not list
            or not 1 <= len(manifest["routes"]) <= MAX_ROUTES):
        raise AuditInputError("Use schema 1 or 2 with a routes array containing 1–1,000 pairs.")

    schema = manifest["schema"]
    names = set()
    rows = []
    account_dapps = {}
    for index, route in enumerate(manifest["routes"], 1):
        keys = {"before", "after"} | ({"name", "target_profile"} if schema == 2 else set())
        if (type(route) is not dict or set(route) != keys
                or any(type(address) is not str for address in route.values())):
            raise AuditInputError(f"Route {index} has missing, extra or non-string fields.")
        row = {"route": index}
        if schema == 2:
            name = route["name"]
            profile = route["target_profile"]
            if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,64}", name) or name in names:
                raise AuditInputError(f"Route {index} must have a unique, safe name.")
            if profile not in profiles:
                raise AuditInputError(f"Route {index} has an unsupported target profile.")
            names.add(name)
            row.update(name=name, target_profile=profile)
        parsed = {}
        for role in ("before", "after"):
            try:
                addr = parse(route[role])
            except diagnostic as exc:
                row.setdefault("errors", {})[role] = exc.code
                continue
            parsed[role] = addr
            if addr.dapp_id is not None:
                account_dapps.setdefault(addr.account_id, set()).add(addr.dapp_id)
            row[role] = {"account_id": addr.account_id, "dapp_id": addr.dapp_id, "syntax": addr.kind}

        if len(parsed) != 2:
            status = "INVALID_ADDRESS"
        else:
            before, after = parsed["before"], parsed["after"]
            if before.account_id != after.account_id:
                status = "ACCOUNT_CHANGED"
            elif after.dapp_id is None and before.dapp_id is not None:
                status = "DAPP_DROPPED"
            elif before.dapp_id is None or after.dapp_id is None:
                status = "IDENTITY_UNPROVABLE"
            elif before.dapp_id != after.dapp_id:
                status = "DAPP_CHANGED"
            else:
                status = "SAME_FULL_IDENTITY"
                if schema == 2:
                    try:
                        validate(after, profile)
                    except diagnostic as exc:
                        row.setdefault("errors", {})["target_profile"] = exc.code
                        status = "TARGET_PROFILE_MISMATCH"
        row["status"] = status
        rows.append(row)

    ambiguous = [{"account_id": account, "dapp_ids": sorted(dapps)}
                 for account, dapps in sorted(account_dapps.items()) if len(dapps) > 1]
    matches = sum(row["status"] == "SAME_FULL_IDENTITY" for row in rows)
    # A perfectly paired manifest can legitimately contain two distinct DApps
    # sharing an account ID. Surface that condition, but do not conflate it
    # with a failed migration if each pair preserves both address components.
    policy = {"shared_accounts_denied": bool(ambiguous)} if deny_shared else {}
    return {"ok": matches == len(rows) and not policy.get("shared_accounts_denied"),
            "schema": schema, "routes": rows, **policy,
            "matches": matches, "needs_review": len(rows) - matches,
            "accounts_in_multiple_dapps": ambiguous}
