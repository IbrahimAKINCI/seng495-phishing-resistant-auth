"""Server time numbers, worked out by hand."""
import pytest

from harness import server_time


def line(endpoint, ms, status=200):
    return {"endpoint": endpoint, "server_ms": ms, "status": status}


def test_one_login_takes_only_its_own_requests():
    lines = [line("/auth/credentials", 99.0), line("/session/login/password", 20.0),
             line("/session/login/totp", 5.0), line("/auth/register", 50.0)]
    login = server_time.one_login("password+totp", lines)
    assert login == {"/session/login/password": 20.0, "/session/login/totp": 5.0}
    assert server_time.totals([login]) == [25.0]


@pytest.mark.parametrize("lines", [
    [],                                                                  # missing
    [line("/session/login/password", 1.0)] * 2,                          # a set-up request mixed in
    [line("/session/login/password", 1.0, status=401)],                  # failed
])
def test_a_wrong_set_of_requests_is_refused(lines):
    with pytest.raises(ValueError):
        server_time.one_login("password", lines)


def test_the_table_judges_nfr4_on_the_95th_percentile():
    logins = lambda ms: [{"/session/login/password": ms}] * 20
    table = server_time.build_table(["- Commit: x"], {"password": logins(20.0), "password+totp": logins(301.0)})
    assert "| password | 20 | 20.0 | 20.0 to 20.0 | 20.0 | met |" in table
    assert "| password+totp | 20 | 301.0 | 301.0 to 301.0 | 301.0 | **not met** |" in table
    assert "- password and password+totp: different" in table


def logins(ms_list):
    return [{"/session/login/password": ms} for ms in ms_list]


def totals_of(**methods):
    return {m: server_time.totals(logins(v)) for m, v in methods.items()}


def test_a_difference_that_holds_in_every_repeat_is_claimed():
    runs = [totals_of(a=[10.0] * 20, b=[50.0] * 20), totals_of(a=[12.0] * 20, b=[60.0] * 20)]
    assert server_time.compare_runs(runs)["pairs"][("a", "b")] == {"holds": True, "separate_in": 2, "faster": ["a"]}


def test_a_reversed_order_in_one_repeat_is_not_a_difference():
    # issue #63: both repeats have separate intervals, but the faster method changes
    runs = [totals_of(a=[10.0] * 20, b=[50.0] * 20), totals_of(a=[50.0] * 20, b=[10.0] * 20)]
    pair = server_time.compare_runs(runs)["pairs"][("a", "b")]
    assert pair["holds"] is False and pair["separate_in"] == 2


def test_overlapping_intervals_in_one_repeat_are_not_a_difference():
    wide = [10.0, 30.0] * 10                       # median 10, interval spans 10 to 30
    runs = [totals_of(a=[10.0] * 20, b=[50.0] * 20), totals_of(a=wide, b=[20.0, 40.0] * 10)]
    pair = server_time.compare_runs(runs)["pairs"][("a", "b")]
    assert pair["holds"] is False and pair["separate_in"] == 1


def test_the_repeat_table_shows_medians_per_repeat_and_the_range():
    runs = [totals_of(a=[10.0] * 20, b=[50.0] * 20), totals_of(a=[12.0] * 20, b=[60.0] * 20)]
    table = server_time.build_repeat_table(["- Commit: x"], runs)
    assert "| a | 10.0 | 12.0 | 10.0 to 12.0 |" in table
    assert "- a and b: different, a is faster in every repeat" in table
