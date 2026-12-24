"""Week 10: the fatigue scenario (FR-C5 set-up: an attacker who knows the password
starts 20 logins within 10 minutes). See app/sessions/fatigue.py."""
from app.auth.clock import clock
from app.sessions.fatigue import FATIGUE_THRESHOLD, FATIGUE_WINDOW

from .conftest import PASSWORD, enrol_totp, login, new_browser, register

ALERT_WORDS = "entered correctly"


def owner_with_totp(app):
    owner = new_browser(app)
    register(owner)
    login(owner)
    totp = enrol_totp(owner)
    return owner, totp


def attack(app, attempts=20, every=29):
    """Someone who knows the password starts login after login, never with the code."""
    attacker = new_browser(app)
    answers = []
    for _ in range(attempts):
        answers.append(attacker.post("/session/login/password", json={"username": "alice", "password": PASSWORD}))
        clock.advance(every)
    return attacker, answers


def alerts(owner):
    return [n for n in owner.get("/recovery/notifications").json() if ALERT_WORDS in n["message"]]


def test_twenty_attempts_never_give_a_session(app):
    owner_with_totp(app)
    attacker, answers = attack(app)
    assert all(r.status_code == 200 and r.json()["status"] == "totp_required" for r in answers)
    assert not any("set-cookie" in r.headers for r in answers)
    assert attacker.get("/session/me").status_code == 401


def test_owner_is_told_once_per_burst(app):
    owner, _ = owner_with_totp(app)
    attack(app)
    assert len(alerts(owner)) == 1   # one notice, not twenty


def test_home_page_lists_the_unfinished_logins(app):
    owner, _ = owner_with_totp(app)
    attack(app, attempts=5)
    listed = owner.get("/session/unfinished-logins").json()
    assert len(listed) == 5 and all(entry["ip"] for entry in listed)


def test_a_few_unfinished_logins_do_not_alert(app):
    owner, _ = owner_with_totp(app)
    attack(app, attempts=FATIGUE_THRESHOLD - 1)
    assert alerts(owner) == []


def test_owner_finishing_their_own_logins_does_not_alert(app):
    owner, totp = owner_with_totp(app)
    for _ in range(FATIGUE_THRESHOLD + 2):
        device = new_browser(app)
        r = device.post("/session/login/password", json={"username": "alice", "password": PASSWORD})
        assert device.post("/session/login/totp", json={"pending_id": r.json()["pending_id"], "code": totp.at(clock.now())}).status_code == 200
        clock.advance(31)  # each code works once
    assert alerts(owner) == []
    assert owner.get("/session/unfinished-logins").json() == []


def test_a_later_burst_alerts_again(app):
    owner, _ = owner_with_totp(app)
    attack(app, attempts=FATIGUE_THRESHOLD)
    clock.advance(FATIGUE_WINDOW + 1)
    attack(app, attempts=FATIGUE_THRESHOLD)
    assert len(alerts(owner)) == 2


def test_module_a_login_route_is_seen_too(app):
    """Issue #46: Module A's /auth/login/password also ends in a TOTP prompt, and the owner
    must be told about it just the same."""
    owner, _ = owner_with_totp(app)
    attacker = new_browser(app)
    for _ in range(FATIGUE_THRESHOLD):
        r = attacker.post("/auth/login/password", json={"username": "alice", "password": PASSWORD})
        assert r.json()["status"] == "totp_required"
        clock.advance(29)
    assert len(alerts(owner)) == 1
    assert len(owner.get("/session/unfinished-logins").json()) == FATIGUE_THRESHOLD


def test_finishing_through_module_a_counts_as_the_owners_login(app):
    owner, totp = owner_with_totp(app)
    device = new_browser(app)
    for _ in range(FATIGUE_THRESHOLD):
        r = device.post("/auth/login/password", json={"username": "alice", "password": PASSWORD})
        assert device.post("/auth/login/totp", json={"pending_id": r.json()["pending_id"],
                                                     "code": totp.at(clock.now())}).status_code == 200
        clock.advance(31)
    assert alerts(owner) == []
