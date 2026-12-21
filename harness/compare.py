"""First comparison of the methods: attack outcome next to friction and server time (Week 12; FR-C13, Section 7.3).

    python -m harness.compare            writes docs/results_comparison.md
    python -m harness.compare --out-dir SOME_FOLDER

Reads the raw results of the other scripts and works everything out again, so the table
cannot drift from them (and is never typed by hand):
    results/attack_results.jsonl      from `pytest attacks`
    results/friction_campaign.json    from `python -m harness.friction_campaign`
    results/server_time_repeats.json  from `python -m harness.server_time_repeat`
The three may come from different commits. The table names each source's commit and says
so when they differ; for the report, run all three on one commit first.

What the table does not say: friction time is that of an automated browser, not a person;
server time is for this machine only; "succeeded" is the attacker's success, expected or not."""
import argparse
import json
from pathlib import Path

from . import logs, results, server_time, stats
from .report import commit_label, latest_per_pair

METHODS = ["password", "password+totp", "passkey"]
ENROLMENT_OF = {"password+totp": "totp", "passkey": "passkey"}    # password has no enrolment step to measure
SOURCES = {"attacks": results.RESULTS_DIR / results.ATTACK_FILE,
           "friction": Path("results/friction_campaign.json"),
           "server_time": Path("results/server_time_repeats.json")}
OUT = Path("docs/results_comparison.md")
CELL = {"blocked": "blocked", "succeeded": "SUCCEEDED", "not_applicable": "n/a", "error": "ERROR"}


def cell(row: dict | None) -> str:
    if row is None:
        return "-"
    text = CELL[row["actual"]]
    return text if row["confirmed"] else f"{text} (finding)"


def attack_grid(rows: list[dict]) -> list[str]:
    used = latest_per_pair(rows)
    by_pair = {(r["attack"], r["method"]): r for r in used}
    attacks = list(dict.fromkeys(r["attack"] for r in used))
    lines = ["| Attack | " + " | ".join(METHODS) + " |", "|---|" + "---|" * len(METHODS)]
    for attack in attacks:
        lines.append(f"| {attack} | " + " | ".join(cell(by_pair.get((attack, m))) for m in METHODS) + " |")
    return lines


def common_attacks(rows: list[dict]) -> list[str]:
    """Attacks that have a result for every method: only these can be counted side by side."""
    have = {(r["attack"], r["method"]) for r in latest_per_pair(rows)}
    attacks = dict.fromkeys(r["attack"] for r in latest_per_pair(rows))
    return [a for a in attacks if all((a, m) in have for m in METHODS)]


def attack_counts(rows: list[dict]) -> dict[str, dict[str, int]]:
    """Per method: outcomes over the common attacks, and findings over all of its tests."""
    common = set(common_attacks(rows))
    counts = {m: {"blocked": 0, "succeeded": 0, "not_applicable": 0, "error": 0, "findings": 0} for m in METHODS}
    for r in latest_per_pair(rows):
        if r["method"] not in counts:
            continue
        if r["attack"] in common:
            counts[r["method"]][r["actual"]] += 1
        counts[r["method"]]["findings"] += 0 if r["confirmed"] else 1
    return counts


def friction_summaries(data: dict) -> dict[str, dict]:
    out = {}
    for method in METHODS:
        records = data["methods"][method]
        done = [r for r in records if r["complete"]]
        steps = {r["steps"] for r in records}
        keys = {r["keystrokes"] for r in records}
        enrol = data.get("enrolment", {}).get(ENROLMENT_OF.get(method, ""), [])
        enrol_steps = {r["steps"] for r in enrol}
        out[method] = {"runs": len(records), "incomplete": len(records) - len(done),
                       "steps": steps, "keystrokes": keys, "time": stats.summarize([r["elapsed_ms"] for r in done]),
                       "enrol_steps": enrol_steps}
    return out


def count(values: set) -> str:
    return "-" if not values else (str(min(values)) if len(values) == 1 else f"{min(values)} to {max(values)}")


def source_lines(attack_rows: list[dict], friction: dict, repeats: dict) -> list[str]:
    commits = {}
    commits["attack results"] = sorted({commit_label(r) for r in latest_per_pair(attack_rows)})
    commits["friction campaign"] = [commit_label(friction["metadata"])]
    commits["server time repeats"] = [commit_label(repeats["metadata"])]
    lines = [f"- Source, {name}: {', '.join(c)}" for name, c in commits.items()]
    distinct = {c.split(" ")[0] for c in sum(commits.values(), [])}
    if len(distinct) > 1:
        lines.append("- **The three sources come from different commits.** Run all three on one commit for the report.")
    machine = friction["metadata"]["machine"]
    lines.append(f"- Machine (friction campaign): {machine['os']}, {machine['cpu_count']} CPUs, Python {machine['python']}")
    lines.append(f"- Parameters, friction campaign: {friction['metadata']['parameters']}")
    lines.append(f"- Parameters, server time repeats: {repeats['metadata']['parameters']}")
    return lines


def build_table(attack_rows: list[dict], friction: dict, repeats: dict) -> str:
    counts, fr = attack_counts(attack_rows), friction_summaries(friction)
    totals = [{m: server_time.totals(v) for m, v in one.items()} for one in repeats["repeats"]]
    server = server_time.compare_runs(totals)
    medians = {m: [s[m].median for s in server["summaries"]] for m in METHODS}
    lines = ["# Comparison of the methods: attack outcome, friction and server time", "",
             "Generated by `python -m harness.compare`. Do not edit by hand.", "", *source_lines(attack_rows, friction, repeats), "",
             "## Summary", "",
             "| Method | Blocked | Succeeded | Not applicable | Findings | Login steps | Key presses | Login time median (ms) | Server time median (ms, lowest to highest of repeats) |",
             "|---|---|---|---|---|---|---|---|---|"]
    for m in METHODS:
        c, f = counts[m], fr[m]
        lines.append(f"| {m} | {c['blocked']} | {c['succeeded']} | {c['not_applicable']} | {c['findings']} | {count(f['steps'])} | "
                     f"{count(f['keystrokes'])} | {f['time'].median:.1f} ({f['time'].ci_low:.1f} to {f['time'].ci_high:.1f}) | "
                     f"{min(medians[m]):.1f} to {max(medians[m]):.1f} |")
    lines += ["", f"Attack counts cover the {len(common_attacks(attack_rows))} attacks tested on all three methods "
              f"({', '.join(common_attacks(attack_rows))}), so the methods are counted on the same attacks. "
              "A success is counted even when it was expected: it is the attacker's success. "
              "Findings are counted over all tests of the method: a finding is a result that was not the expected one.", "",
              "## Attack outcome per method", "", *attack_grid(attack_rows), "",
              "`-` = not tested for this method. `n/a` = the attack does not apply "
              "(for example a password login that the policy refuses). `(finding)` = not the expected result.", "",
              "## Friction and enrolment", "",
              "| Method | Runs | Incomplete | Login steps | Key presses | Time median (ms) | 95% interval | 95th percentile (ms) | Enrolment steps |",
              "|---|---|---|---|---|---|---|---|---|"]
    for m in METHODS:
        f = fr[m]
        lines.append(f"| {m} | {f['runs']} | {f['incomplete']} | {count(f['steps'])} | {count(f['keystrokes'])} | {f['time'].median:.1f} | "
                     f"{f['time'].ci_low:.1f} to {f['time'].ci_high:.1f} | {f['time'].p95:.1f} | {count(f['enrol_steps'])} |")
    lines += ["", "Time is that of an automated browser, not of a person. Steps follow Section 7.1.", "",
              "Login time compared (different only if the 95% intervals do not overlap):", ""]
    for i, a in enumerate(METHODS):
        for b in METHODS[i + 1:]:
            overlap = stats.intervals_overlap((fr[a]["time"].ci_low, fr[a]["time"].ci_high),
                                              (fr[b]["time"].ci_low, fr[b]["time"].ci_high))
            lines.append(f"- {a} and {b}: {'not shown to differ' if overlap else 'different'}")
    lines += ["", "## Server processing time", "",
              f"Repeats of the campaign: {len(totals)}. A difference is claimed only if it holds in every repeat.", ""]
    for (a, b), r in server["pairs"].items():
        lines.append(f"- {a} and {b}: " + (f"different, {r['faster'][0]} is faster in every repeat" if r["holds"] else
                                           f"not shown to differ (separate intervals in {r['separate_in']} of {len(totals)} repeats)"))
    findings = [r for r in latest_per_pair(attack_rows) if not r["confirmed"]]
    lines += ["", "## Findings (results that were not the expected ones)", ""]
    lines += [f"- {r['attack']} / {r['method']}: expected {r['expected']}, got {r['actual']}" for r in findings] or ["- none"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out-dir", type=Path)
    args = parser.parse_args(argv)
    missing = [str(p) for p in SOURCES.values() if not p.exists()]
    if missing:
        print("Missing: " + ", ".join(missing) + ". Run pytest attacks, harness.friction_campaign and harness.server_time_repeat first.")
        return 1
    attack_rows = logs.read_jsonl(SOURCES["attacks"])
    friction = json.loads(SOURCES["friction"].read_text(encoding="utf-8"))
    repeats = json.loads(SOURCES["server_time"].read_text(encoding="utf-8"))
    out = (args.out_dir / OUT.name) if args.out_dir else OUT
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(build_table(attack_rows, friction, repeats), encoding="utf-8")
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
