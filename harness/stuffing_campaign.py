"""Credential stuffing with 1,000 generated "leaked" pairs, and guesses per hour (FR-C3).

    python -m harness.stuffing_campaign                1,000 pairs per method
    python -m harness.stuffing_campaign --pairs 100    a short trial run

Writes results/stuffing_campaign.json and docs/results_stuffing.md. Everything is generated:
no real leaked data is used, and only a service started on this machine is attacked.

Per method (password, password + TOTP, passkey under the passkey_only policy):
    one address    all pairs sent from one address: how many are checked before HTTP 429
    address pool   the same pairs spread over many addresses, few per address
    one account    repeated guesses for one account (password, or TOTP code)

A "checked" guess is one the service actually compared (any answer except 429 or 403).
Guesses per hour are CALCULATED, not waited for: the number checked before the block times
the number of 15-minute block periods in an hour (FR-A7)."""
import argparse
import json
import random
import secrets
import time
from pathlib import Path

import httpx

from attacks.conftest import enrol_totp, new_username, register, session_login
from attacks.server import running_service

from . import results
from .report import commit_label

METHODS = ["password", "password+totp", "passkey"]
PAIRS = 1000
VALID_SHARE = 0.05          # share of the pairs that are still correct
BLOCK_SECONDS = 15 * 60     # FR-A7
PER_ADDRESS = 10            # pairs per address in the pool run, below the limit of 20
ACCOUNT_GUESSES = 10
SEED = 495


def make_pairs(count: int, valid_share: float, seed: int) -> list[tuple[str, str, bool]]:
    """(username, password, still_valid). The valid ones are at seeded random positions."""
    rng = random.Random(seed)
    valid = set(rng.sample(range(count), round(count * valid_share)))
    return [(new_username(), secrets.token_urlsafe(12), i in valid) for i in range(count)]


def per_hour(checked_before_block: int) -> int:
    return checked_before_block * 3600 // BLOCK_SECONDS


def is_checked(status: int) -> bool:
    return status not in (403, 429)


def client(service, pool: int, number: int) -> httpx.Client:
    """A client with its own loopback source address 127.<pool>.x.y."""
    address = f"127.{pool}.{number // 250}.{number % 250 + 1}"
    return httpx.Client(base_url=service.base_url, timeout=30,
                        transport=httpx.HTTPTransport(local_address=address))


def set_up_accounts(service, pairs, with_totp: bool) -> None:
    """Creates the accounts whose leaked pair is still correct, each from its own address."""
    for i, (username, password, valid) in enumerate(p for p in pairs if p[2]):
        with client(service, 30, i) as owner:
            register(owner, username, password)
            if with_totp:
                assert session_login(owner, username, password).status_code == 200
                enrol_totp(owner)


def send(api: httpx.Client, username: str, password: str) -> httpx.Response:
    r = api.post("/session/login/password", json={"username": username, "password": password})
    api.cookies.clear()
    return r


def summarise(responses: list[httpx.Response]) -> dict:
    return {
        "sent": len(responses),
        "checked": sum(is_checked(r.status_code) for r in responses),
        "sessions": sum("set-cookie" in r.headers for r in responses),
        "code_prompts": sum(r.status_code == 200 and r.json().get("status") == "totp_required" for r in responses),
    }


def measure(method: str, pairs) -> dict:
    policy = "passkey_only" if method == "passkey" else "default"
    with running_service(policy=policy) as service:
        set_up_accounts(service, pairs, method == "password+totp")

        with client(service, 31, 0) as one:
            one_address = summarise([send(one, u, p) for u, p, _ in pairs])

        responses, start = [], time.monotonic()
        for block in range(0, len(pairs), PER_ADDRESS):
            with client(service, 32, block // PER_ADDRESS) as api:
                responses += [send(api, u, p) for u, p, _ in pairs[block:block + PER_ADDRESS]]
        pool = summarise(responses)
        pool["addresses"] = -(-len(pairs) // PER_ADDRESS)
        pool["seconds"] = round(time.monotonic() - start, 1)

        one_account = guess_one_account(service, method)
    return {"one_address": one_address, "address_pool": pool, "one_account": one_account}


def guess_one_account(service, method: str) -> dict:
    """Repeated guesses for one account, each from a new address, so only the account limit
    can stop them. With TOTP the attacker knows the password and guesses the code."""
    username, password = new_username(), secrets.token_urlsafe(12)
    with client(service, 33, 0) as owner:
        register(owner, username, password)
        if method == "password+totp":
            assert session_login(owner, username, password).status_code == 200
            enrol_totp(owner)
    statuses = []
    if method == "password+totp":
        with client(service, 33, 1) as api:
            pending = send(api, username, password).json()["pending_id"]
    for i in range(ACCOUNT_GUESSES):
        with client(service, 34, i) as api:
            if method == "password+totp":
                r = api.post("/session/login/totp", json={"pending_id": pending, "code": f"{i:06d}"})
            else:
                r = send(api, username, f"wrong guess {i}")
        statuses.append(r.status_code)
    return {"sent": len(statuses), "checked": sum(map(is_checked, statuses))}


def build_table(data: dict) -> str:
    meta, methods = data["metadata"], data["methods"]
    machine = meta["machine"]
    lines = [
        "# Credential stuffing and guesses per hour (FR-C3)",
        "",
        "Generated by `python -m harness.stuffing_campaign`. Do not edit by hand.",
        "",
        f"- Commit: {commit_label(meta)}",
        f"- Machine: {machine['os']}, {machine['cpu_count']} CPUs, Python {machine['python']}",
        f"- Parameters: {meta['parameters']}",
        f"- Guesses per hour are calculated from the guesses checked before the block "
        f"({BLOCK_SECONDS // 60} minute blocks, FR-A7); the hour was not waited out.",
        "",
        "| Method | Pairs | Checked from one address | Sessions | Per hour, one address | "
        "Checked from an address pool | Sessions | Addresses | Checked for one account | Per hour, one account |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for method, m in methods.items():
        one, pool, account = m["one_address"], m["address_pool"], m["one_account"]
        lines.append(f"| {method} | {one['sent']} | {one['checked']} | {one['sessions']} | {per_hour(one['checked'])} | "
                     f"{pool['checked']} | {pool['sessions']} | {pool['addresses']} | {account['checked']} | "
                     f"{per_hour(account['checked'])} |")
    lines += ["", "The address pool run shows what the per-address limit does not stop: an attacker with many "
                  "addresses, trying each account only once or twice, is checked for every pair."]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pairs", type=int, default=PAIRS)
    parser.add_argument("--out-dir", type=Path, help="write both files here (for trial runs)")
    args = parser.parse_args(argv)
    out_json = (args.out_dir or Path("results")) / "stuffing_campaign.json"
    out_table = (args.out_dir or Path("docs")) / "results_stuffing.md"
    parameters = {"pairs": args.pairs, "valid_share": VALID_SHARE, "per_address_in_pool": PER_ADDRESS, "seed": SEED}
    data = {"metadata": results.run_metadata(parameters), "methods": {}}
    for method in METHODS:
        print(f"Method {method}: {args.pairs} pairs")
        data["methods"][method] = measure(method, make_pairs(args.pairs, VALID_SHARE, SEED))
    for path, text in ((out_json, json.dumps(data, indent=1)), (out_table, build_table(data))):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    print(f"Wrote {out_json} and {out_table}")
    if data["metadata"]["dirty"]:
        print("Warning: uncommitted changes, so these results cannot be reproduced from the commit named in them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
