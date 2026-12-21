"""Server processing time, repeated (Issue #63).

    python -m harness.server_time_repeat               5 repeats of 1 warm-up + 20 logins per method
    python -m harness.server_time_repeat --repeats 2 --runs 3 --out-dir SOME_FOLDER   a trial

One campaign measures the logins one after the other, so it cannot see changes that last
longer than the campaign (other programs, power state, caches). Repeating it shows how much
the medians move between campaigns, and a difference between methods is only claimed if it
holds in every repeat (harness/server_time.py, compare_runs). Run it on an idle, plugged-in
machine: close other programs first. It writes docs/results_server_time_repeats.md and
results/server_time_repeats.json. A slow script, not part of CI."""
import argparse
import json
from pathlib import Path

from playwright.sync_api import sync_playwright

from . import results, server_time, stats
from .friction_campaign import METHODS, WARM_UP, measure, provenance

REPEATS = 5
RUNS = 20
OUT_JSON = Path("results/server_time_repeats.json")
OUT_TABLE = Path("docs/results_server_time_repeats.md")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repeats", type=int, default=REPEATS)
    parser.add_argument("--runs", type=int, default=RUNS)
    parser.add_argument("--out-dir", type=Path, help="write all files here (for trial runs)")
    args = parser.parse_args(argv)
    parameters = {"repeats": args.repeats, "runs": args.runs, "warm_up": WARM_UP,
                  "bootstrap_resamples": stats.DEFAULT_RESAMPLES, "seed": stats.DEFAULT_SEED}
    meta = results.run_metadata(parameters)
    repeats = []
    with sync_playwright() as p:
        chromium = p.chromium.launch(headless=True)
        meta["parameters"]["browser"] = f"Chromium {chromium.version}, headless"
        for n in range(args.repeats):
            one = {}
            for method in METHODS:
                print(f"Repeat {n + 1}/{args.repeats}: {method}")
                _, server = measure(method, args.runs, chromium)
                one[method] = server
            repeats.append(one)
        chromium.close()
    out_json = args.out_dir / OUT_JSON.name if args.out_dir else OUT_JSON
    out_table = args.out_dir / OUT_TABLE.name if args.out_dir else OUT_TABLE
    for path in (out_json, out_table):
        path.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps({"metadata": meta, "repeats": repeats}, indent=1), encoding="utf-8")
    totals = [{m: server_time.totals(v) for m, v in one.items()} for one in repeats]
    out_table.write_text(server_time.build_repeat_table([f"- {line}" for line in provenance(meta)], totals),
                         encoding="utf-8")
    print(f"Wrote {out_json}, {out_table}")
    if meta["dirty"]:
        print("Warning: uncommitted changes, so these results cannot be reproduced from the commit named in them.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
