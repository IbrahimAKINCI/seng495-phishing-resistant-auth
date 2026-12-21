"""The comparison table, checked against a small data set worked out by hand."""
from harness import compare


def attack(name, method, actual, confirmed=True, time="2026-01-01T00:00:00+00:00"):
    return {"attack": name, "method": method, "expected": actual if confirmed else "blocked", "actual": actual,
            "confirmed": confirmed, "time": time, "commit": "aaaaaaa1111", "dirty": False}


ROWS = [
    attack("replay", "password", "succeeded"), attack("replay", "password+totp", "blocked"), attack("replay", "passkey", "blocked"),
    attack("phish", "password", "succeeded"), attack("phish", "password+totp", "succeeded"), attack("phish", "passkey", "blocked"),
    attack("brute", "password", "blocked"), attack("brute", "password+totp", "blocked"), attack("brute", "passkey", "not_applicable"),
    attack("enum_only_password", "password", "succeeded", confirmed=False),
]


def run(steps, keys, ms, complete=True):
    return {"steps": steps, "keystrokes": keys, "elapsed_ms": ms, "complete": complete, "errors": 0}


def friction():
    machine = {"os": "T", "cpu_count": 2, "python": "3"}
    meta = {"commit": "bbbbbbb2222", "dirty": False, "machine": machine, "parameters": {"runs": 3}}
    return {"metadata": meta, "methods": {"password": [run(3, 35, 100.0)] * 3, "password+totp": [run(6, 41, 200.0)] * 3,
                                          "passkey": [run(2, 0, 50.0)] * 3},
            "enrolment": {"totp": [run(5, 6, 1.0)], "passkey": [run(2, 0, 1.0)]}}


def repeats():
    one = lambda a, b, c: {"password": [{"/x": a}] * 3, "password+totp": [{"/x": b}] * 3, "passkey": [{"/x": c}] * 3}
    machine = {"os": "T", "cpu_count": 2, "python": "3"}
    return {"metadata": {"commit": "ccccccc3333", "dirty": False, "machine": machine, "parameters": {"repeats": 2}},
            "repeats": [one(20.0, 30.0, 10.0), one(22.0, 33.0, 11.0)]}


def test_counts_use_only_attacks_tested_on_all_methods():
    assert compare.common_attacks(ROWS) == ["replay", "phish", "brute"]
    counts = compare.attack_counts(ROWS)
    assert counts["password"] == {"blocked": 1, "succeeded": 2, "not_applicable": 0, "error": 0, "findings": 1}
    assert counts["password+totp"] == {"blocked": 2, "succeeded": 1, "not_applicable": 0, "error": 0, "findings": 0}
    assert counts["passkey"] == {"blocked": 2, "succeeded": 0, "not_applicable": 1, "error": 0, "findings": 0}


def test_the_latest_result_of_a_pair_is_used():
    rows = [attack("replay", "password", "blocked", time="2026-01-01T00:00:00+00:00"), *ROWS[:1]]
    rows[1]["time"] = "2026-02-01T00:00:00+00:00"
    assert compare.cell(next(r for r in compare.latest_per_pair(rows) if r["method"] == "password")) == "SUCCEEDED"


def test_table_rows_and_claims():
    table = compare.build_table(ROWS, friction(), repeats())
    assert "| password | 1 | 2 | 0 | 1 | 3 | 35 | 100.0 (100.0 to 100.0) | 20.0 to 22.0 |" in table
    assert "| passkey | 2 | 0 | 1 | 0 | 2 | 0 | 50.0 (50.0 to 50.0) | 10.0 to 11.0 |" in table
    assert "| enum_only_password | SUCCEEDED (finding) | - | - |" in table
    assert "| password+totp | 3 | 0 | 6 | 41 | 200.0 | 200.0 to 200.0 | 200.0 | 5 |" in table
    assert "- password and passkey: different, passkey is faster in every repeat" in table
    assert "- enum_only_password / password: expected blocked, got succeeded" in table


def test_sources_from_different_commits_are_flagged():
    assert "different commits" in compare.build_table(ROWS, friction(), repeats())
