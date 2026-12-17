# AVM Address Doctor v5.0.0

A dependency-free Python 3.10+ CLI for diagnosing Acki Nacki destination
syntax **before** copying an address into another tool. It never signs,
sends, queries a live account, or guesses an omitted DApp.

| Profile | Accepted syntax | Scope |
| --- | --- | --- |
| avm-sdk | dapp_id:account_id | AVM SDK 0.6.8 and its reader's documented full address |
| tvm-cli | dapp_id::account_id | tvm-cli 3.1.0 account/call target, not its ABI argument |
| tvm-abi | 0:account_id | Workchain-zero on-chain ABI cell syntax, not a DApp-aware route |
| faucet-observed | 0:account_id | Previously observed Shellnet form syntax only; no live check or wallet-name resolver |

Both IDs are 64 ASCII hex characters. The same account ID can appear in
different DApps. Equal halves are reported, not used to infer on-chain
state, VM identity, wallet type, or the safety of a route. The tool rejects
address aliases, base64, other workchains, and unfamiliar forms rather
than guessing. It does not convert full addresses to account-only forms.

## Use it

Substitute actual identifiers for the two sample values or copy a full
address from the source. Never feed keys or seed phrases to a CLI.

    DAPP=$(printf 'a%.0s' {1..64})
    ACCOUNT=$(printf 'b%.0s' {1..64})
    python3 address_doctor.py inspect "$DAPP:$ACCOUNT" --json
    python3 address_doctor.py check "$DAPP:$ACCOUNT" --for avm-sdk
    python3 address_doctor.py check "$DAPP:$ACCOUNT" --for tvm-cli
    python3 address_doctor.py convert "$DAPP:$ACCOUNT" --to tvm-cli
    python3 address_doctor.py convert "0:$ACCOUNT" --dapp-id "$DAPP" --to avm-sdk

The third command intentionally reports WRONG_SEPARATOR. The fourth can
change the separator without changing either ID. The fifth accepts an
externally confirmed DApp ID; it does not fetch or prove that value. Batch
mode reads one exact value per line from stdin and emits one JSON object per
line with the original line number. It retains a nonzero exit status if
any line was rejected. Line and total-record limits are 512 bytes and
10,000 records.

    python3 address_doctor.py batch --for avm-sdk < addresses.txt
    python3 -m unittest discover -s tests -v

Exit 0 means syntax passed or the requested conversion was produced; exit
2 means invalid input. A syntactically valid string does not show that an
account exists, a provider supports the route, or a transfer will arrive.
In particular, this tool does not solve test NACKL funding.

## Upstream comparison

Rules are pinned to the documented
[AVM SDK release](https://github.com/gosh-sh/avm-sdk/releases/tag/avm-dev-11451d4a83c8-sdk-072352bac1c6),
[AVM network guide](https://github.com/gosh-sh/avm-sdk/blob/072352bac1c682505625d60ed6b92ce6618db63c/docs/network.md)
and [tvm-cli 3.1.0 migration guide](https://github.com/tvmlabs/tvm-sdk/blob/v3.1.0.an/docs/MIGRATION-3.x.md).
The faucet profile deliberately describes only an observed interface, not a
guarantee that the current service accepts an address.

Optional local comparison (Linux, using only trusted pinned upstream files):

    python3 verify_upstream.py --reader /path/to/avm-sdk/examples/wallet/shellnet_read.py --tvm /path/to/tvm-cli

The AVM SDK reader is loaded with a fake HTTP response to check the query's
two IDs. The TVM CLI targets a closed loopback port using a disposable
configuration and synthetic addresses. That distinguishes reaching the
connection phase from a parser error. The results are in
evidence/upstream-conformance.json. No binaries or public queries are run
by the main CLI. The comparison script imports the reader and executes
the supplied binary, so obtain and verify them from upstream first.

## Audit an address migration (v1.21.0)

`audit` compares the full DApp/account identity of each before/after pair.
Use it before remapping a registry, converting a script from the SDK to
tvm-cli syntax, or approving a list of new destinations. It is offline and
does not check ownership, deployment, account existence or routing.

Pass a UTF-8 JSON object on stdin, using a schema number and an array of
pairs (one to 1,000 pairs; maximum 512 KiB). The full example below also
includes a route that intentionally drops its DApp:

    python3 address_doctor.py audit < examples/migration.json
    python3 address_doctor.py --version

The report uses a 1-based route number and classifies every pair:
`SAME_FULL_IDENTITY`, `DAPP_DROPPED`, `DAPP_CHANGED`,
`ACCOUNT_CHANGED`, `IDENTITY_UNPROVABLE`, or `INVALID_ADDRESS`.
A same-account collision across multiple DApps is listed separately; it
does not fail an audit if each corresponding route preserves its own full
identity. Account-only values cannot establish a full identity. Exit status
2 indicates an invalid manifest or at least one route requiring review.

## Enforce the output profile (v3.0.0)

The opt-in schema 2 migration manifest adds a unique ASCII route name and
a `target_profile` to each pair. A route with both IDs preserved but the
wrong separator for its destination tool returns `TARGET_PROFILE_MISMATCH`.
This separates identity preservation from target syntax compatibility.

    python3 address_doctor.py audit < examples/profile-migration.json

Add `--deny-shared-account` to fail a manifest when the same account ID
occurs in multiple DApps, even if all pairs preserve both IDs. This is a
registry-specific policy, not an AVM requirement. Schema 1 and the default
collision warning are unchanged.


### Optional verification setting (v5.0.0)

Use `audit --redact` for a shareable diagnostic: addresses and route aliases are omitted, while route numbers, error codes, statuses and shared-account count remain. Review the report before sharing. The exit code is unchanged.
