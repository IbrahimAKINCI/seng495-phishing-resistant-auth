"""Friction of the three login methods and of enrolment (FR-C4, Weeks 10 and 11; Sections 7.1 to 7.3).

    python -m harness.friction_campaign            1 warm-up + 20 measured runs per flow
    python -m harness.friction_campaign --runs 3 --out-dir SOME_FOLDER   a short trial run

Writes results/friction_campaign.json (every run, the server timing lines, commit,
parameters, machine), docs/results_friction.md (the tables) and two box plots,
results/friction_boxplot_login.svg and results/friction_boxplot_enrolment.svg.
The server processing time of the measured logins (harness/server_time.py) goes to
docs/results_server_time.md and results/server_time_boxplot.svg.
All of them come from this script.

A real Chromium is driven against a service started on this machine; passkeys use Chrome's
virtual authenticator. This is a slow campaign, so it is a script and not part of CI.

What the numbers do and do not mean: no person takes part. Steps and key presses follow the
rule of Section 7.1. The elapsed time is that of an automated user who types and answers at
once, so it leaves out thinking, reading the code from a phone and touching the key.

Each method gets its own service and browser, so the limits counted per address start from
zero. Recovery flows are not measured by this script."""
import argparse
import json
import secrets
from dataclasses import asdict
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

from attacks.conftest import enrol_totp, new_username, register, session_login
from attacks.server import running_service
from tests_e2e import driver
from tests_e2e.conftest import Env

from . import boxplot, logs, results, server_time, stats
from .report import commit_label

METHODS = ["password", "password+totp", "passkey"]
RUNS = 20
WARM_UP = 1
PASSWORD_BYTES = 12          # gives a 16 character password, so key presses are the same in every run
OUT_JSON = Path("results/friction_campaign.json")
OUT_TABLE = Path("docs/results_friction.md")
OUT_SERVER_TABLE = Path("docs/results_server_time.md")
OUT_PLOTS = Path("results")
ENROLMENTS = {"totp": driver.enrol_totp_in_browser, "passkey": driver.enrol_passkey_in_browser}
# Steps the browser cannot see (Section 7.1): reading the code in the app, answering the prompt
EXTRA_STEPS = {"password": 0, "password+totp": 1, "passkey": 1}


def new_account(service, number: int, with_totp: bool):
    """Made over the API, not measured. Each account comes from its own loopback address,
    because registration is limited per address."""
    username, password = new_username(), secrets.token_urlsafe(PASSWORD_BYTES)
    api_url = service.base_url.replace("localhost", "127.0.0.1")
    transport = httpx.HTTPTransport(local_address=f"127.20.0.{number + 1}")
    with httpx.Client(base_url=api_url, transport=transport, timeout=30) as api:
        register(api, username, password)
        totp = None
        if with_totp:
            assert session_login(api, username, password).status_code == 200
            totp = enrol_totp(api)
    return username, password, totp


def measure(method: str, runs: int, chromium) -> tuple[list[dict], list[dict]]:
    """Returns (one record per measured login, the server times of each of those logins)."""
    with running_service(host="localhost") as service:
        context = chromium.new_context()
        page = context.new_page()
        env = Env(service, page, context.new_cdp_session(page), *new_account(service, 0, method == "password+totp"))
        if method == "passkey":
            driver.add_virtual_authenticator(env)
            driver.enrol_passkey(env)

        timing_file = service.results_dir / "server_timing.jsonl"
        records, server = [], []
        for i in range(-WARM_UP, runs):
            if method == "password+totp" and i > -WARM_UP:
                # a code is accepted once, so every login uses a new account
                env.username, env.password, env.totp = new_account(service, i + WARM_UP, True)
            driver.log_out(env)
            # only the lines written while this login runs: the set-up above also sends requests
            before = len(logs.read_jsonl(timing_file))
            summary = login(env, method)
            if i >= 0:
                records.append(asdict(summary))
                server.append(server_time.one_login(method, logs.read_jsonl(timing_file)[before:]))
        context.close()
    return records, server


def login(env: Env, method: str) -> logs.RunSummary:
    if method == "password":
        return driver.login_with_password(env)
    if method == "password+totp":
        return driver.login_with_password_and_totp(env)
    run_id = driver.new_run_id()
    env.page.goto(f"{env.service.base_url}/?run={run_id}")
    env.page.click("#passkey-btn")
    env.page.wait_for_url("**/home.html")
    return driver.summarize(env, run_id, extra_steps=EXTRA_STEPS["passkey"])


def measure_enrolment(kind: str, runs: int, chromium) -> list[dict]:
    """One record per measured enrolment, each on a new account."""
    with running_service(host="localhost") as service:
        context = chromium.new_context()
        page = context.new_page()
        env = Env(service, page, context.new_cdp_session(page), "", "")
        key = driver.add_virtual_authenticator(env) if kind == "passkey" else None
        records = []
        for i in range(-WARM_UP, runs):
            env.username, env.password, _ = new_account(service, i + WARM_UP, False)
            if key:
                # the virtual device holds only a few passkeys, so every run starts with an empty one
                env.cdp.send("WebAuthn.clearCredentials", {"authenticatorId": key})
            summary = ENROLMENTS[kind](env)
            if i >= 0:
                records.append(asdict(summary))
        context.close()
    return records


def one_value(records: list[dict], field: str) -> str:
    """The count that every run had, or the range if the runs differ."""
    values = [r[field] for r in records]
    return str(values[0]) if min(values) == max(values) else f"{min(values)} to {max(values)}"


def build_table(data: dict) -> str:
    meta, methods = data["metadata"], data["methods"]
    machine = meta["machine"]
    lines = [
        "# Friction per method",
        "",
        "Generated by `python -m harness.friction_campaign`. Do not edit by hand.",
        "",
        f"- Commit: {commit_label(meta)}",
        f"- Machine: {machine['os']}, {machine['cpu_count']} CPUs, Python {machine['python']}",
        f"- Parameters: {meta['parameters']}",
        "- Elapsed time is that of an automated browser, not of a person.",
    ]
    lines += flow_table("Method", methods)
    if data.get("enrolment"):
        lines += ["", "## Enrolment"] + flow_table("Enrolment", data["enrolment"])
    return "\n".join(lines) + "\n"


def flow_table(label: str, flows: dict[str, list[dict]]) -> list[str]:
    lines = [
        "",
        f"| {label} | Runs | Incomplete | Steps | Key presses | Errors | Time median (ms) | 95% interval | 95th percentile (ms) |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    summaries = {}
    for name, records in flows.items():
        times = [r["elapsed_ms"] for r in records if r["complete"]]
        s = summaries[name] = stats.summarize(times)
        lines.append(f"| {name} | {len(records)} | {len(records) - len(times)} | {one_value(records, 'steps')} | "
                     f"{one_value(records, 'keystrokes')} | {sum(r['errors'] for r in records)} | {s.median:.1f} | "
                     f"{s.ci_low:.1f} to {s.ci_high:.1f} | {s.p95:.1f} |")
    lines += ["", "Elapsed time compared (different only if the 95% intervals do not overlap):", ""]
    names = list(summaries)
    for i, a in enumerate(names):
        for b in names[i + 1:]:
            overlap = stats.intervals_overlap((summaries[a].ci_low, summaries[a].ci_high),
                                              (summaries[b].ci_low, summaries[b].ci_high))
            lines.append(f"- {a} and {b}: {'not shown to differ' if overlap else 'different'}")
    return lines


def write_plots(data: dict, folder: Path) -> list[Path]:
    paths = []
    for group, title in (("methods", "Login time"), ("enrolment", "Enrolment time")):
        samples = {name: [r["elapsed_ms"] for r in records if r["complete"]] for name, records in data[group].items()}
        path = folder / f"friction_boxplot_{'login' if group == 'methods' else group}.svg"
        path.write_text(boxplot.svg(f"{title} (automated browser)", samples,
                                    notes=provenance(data["metadata"])), encoding="utf-8")
        paths.append(path)
    return paths


def provenance(meta: dict) -> list[str]:
    """Commit, machine and parameters of a run (NFR-5), as plain lines for tables and plots."""
    machine = meta["machine"]
    return [f"Commit: {commit_label(meta)}",
            f"Machine: {machine['os']}, {machine['processor']}, {machine['cpu_count']} CPUs, Python {machine['python']}",
            f"Parameters: {meta['parameters']}"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--runs", type=int, default=RUNS)
    parser.add_argument("--out-dir", type=Path, help="write all files here (for trial runs)")
    args = parser.parse_args(argv)
    runs = args.runs
    out_json = args.out_dir / OUT_JSON.name if args.out_dir else OUT_JSON
    out_table = args.out_dir / OUT_TABLE.name if args.out_dir else OUT_TABLE
    parameters = {"runs": runs, "warm_up": WARM_UP, "username_length": len(new_username()),
                  "password_length": len(secrets.token_urlsafe(PASSWORD_BYTES)),
                  "bootstrap_resamples": stats.DEFAULT_RESAMPLES, "seed": stats.DEFAULT_SEED}
    data = {"metadata": results.run_metadata(parameters), "methods": {}, "server_timing": {}, "enrolment": {}}
    with sync_playwright() as p:
        chromium = p.chromium.launch(headless=True)
        data["metadata"]["parameters"]["browser"] = f"Chromium {chromium.version}, headless"
        for method in METHODS:
            print(f"Measuring {method}: {WARM_UP} warm-up + {runs} logins")
            data["methods"][method], data["server_timing"][method] = measure(method, runs, chromium)
        for kind in ENROLMENTS:
            print(f"Measuring {kind} enrolment: {WARM_UP} warm-up + {runs}")
            data["enrolment"][kind] = measure_enrolment(kind, runs, chromium)
        chromium.close()
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(data, indent=1), encoding="utf-8")
    out_table.parent.mkdir(parents=True, exist_ok=True)
    out_table.write_text(build_table(data), encoding="utf-8")
    plots = write_plots(data, args.out_dir or OUT_PLOTS)
    server_table = args.out_dir / OUT_SERVER_TABLE.name if args.out_dir else OUT_SERVER_TABLE
    meta = data["metadata"]
    server_table.write_text(server_time.build_table(
        [f"- {line}" for line in provenance(meta)] + ["- One login at a time."],
        data["server_timing"]), encoding="utf-8")
    plots.append(server_table)
    server_plot = (args.out_dir or OUT_PLOTS) / "server_time_boxplot.svg"
    server_plot.write_text(boxplot.svg("Server processing time of a login", {
        m: server_time.totals(v) for m, v in data["server_timing"].items()},
        notes=provenance(data["metadata"])), encoding="utf-8")
    plots.append(server_plot)
    print("Wrote " + ", ".join(map(str, [out_json, out_table, *plots])))
    if data["metadata"]["dirty"]:
        print("Warning: uncommitted changes, so these results cannot be reproduced from the commit named in them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
