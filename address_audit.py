"""Bounded offline address migration manifest checks."""
import json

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


def audit(manifest, parse, diagnostic):
    if (type(manifest) is not dict or set(manifest) != {"schema", "routes"}
            or type(manifest["schema"]) is not int or manifest["schema"] != 1
            or type(manifest["routes"]) is not list
            or not 1 <= len(manifest["routes"]) <= MAX_ROUTES):
        raise AuditInputError("Use schema 1 with a routes array containing 1–1,000 pairs.")

    rows = []
    account_dapps = {}
    for index, route in enumerate(manifest["routes"], 1):
        if (type(route) is not dict or set(route) != {"before", "after"}
                or any(type(address) is not str for address in route.values())):
            raise AuditInputError(f"Route {index} must contain only before and after strings.")
        row = {"route": index}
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
        row["status"] = status
        rows.append(row)

    ambiguous = [{"account_id": account, "dapp_ids": sorted(dapps)}
                 for account, dapps in sorted(account_dapps.items()) if len(dapps) > 1]
    matches = sum(row["status"] == "SAME_FULL_IDENTITY" for row in rows)
    # A perfectly paired manifest can legitimately contain two distinct DApps
    # sharing an account ID. Surface that condition, but do not conflate it
    # with a failed migration if each pair preserves both address components.
    return {"ok": matches == len(rows), "schema": 1, "routes": rows,
            "matches": matches, "needs_review": len(rows) - matches,
            "accounts_in_multiple_dapps": ambiguous}
