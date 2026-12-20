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
