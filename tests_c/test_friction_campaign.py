"""The friction table, checked against numbers worked out by hand (no browser needed)."""
from harness.friction_campaign import build_table


def run(steps, keystrokes, elapsed, complete=True, errors=0):
    return {"steps": steps, "keystrokes": keystrokes, "elapsed_ms": elapsed, "complete": complete, "errors": errors}


def data(methods):
    machine = {"os": "TestOS", "cpu_count": 4, "python": "3.14"}
    return {"metadata": {"commit": "abcdef123456", "dirty": False, "machine": machine, "parameters": {"runs": 3}},
            "methods": methods}


def row(table, method):
    return next(line for line in table.splitlines() if line.startswith(f"| {method} |"))


def test_counts_and_times_of_a_method():
    # constant times: median, interval and 95th percentile are all that one number
    table = build_table(data({"password": [run(3, 35, 100.0)] * 3}))
    assert row(table, "password") == "| password | 3 | 0 | 3 | 35 | 0 | 100.0 | 100.0 to 100.0 | 100.0 |"
    assert "- Commit: abcdef1\n" in table


def test_a_failed_run_is_counted_and_left_out_of_the_time():
    records = [run(3, 35, 100.0), run(3, 35, 100.0), run(4, 35, 9000.0, complete=False, errors=1)]
    assert row(build_table(data({"password": records})), "password") == (
        "| password | 3 | 1 | 3 to 4 | 35 | 1 | 100.0 | 100.0 to 100.0 | 100.0 |")


def test_methods_differ_only_when_the_intervals_do_not_overlap():
    table = build_table(data({"password": [run(3, 35, 100.0)] * 3, "password+totp": [run(6, 41, 200.0)] * 3,
                              "passkey": [run(2, 0, 100.0)] * 3}))
    assert "- password and password+totp: different" in table
    assert "- password and passkey: not shown to differ" in table


def test_provenance_names_commit_machine_and_parameters():
    from harness.friction_campaign import provenance
    meta = data({})["metadata"]
    meta["machine"]["processor"] = "TestCPU"
    lines = provenance(meta)
    assert lines[0] == "Commit: abcdef1"
    assert "TestCPU" in lines[1]
    assert lines[2] == "Parameters: {'runs': 3}"
