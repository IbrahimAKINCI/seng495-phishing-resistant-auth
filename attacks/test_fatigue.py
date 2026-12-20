"""A8: fatigue (threat model A8, FR-C5).

The attacker knows the victim's password and starts 20 login attempts within 10 minutes.
For each method the test records what reaches the victim and whether any attempt gives a
session without the victim entering a code or using their own device.

Expected results, written down before the tests were run (threat model, row A8):
    password         not_applicable  (there is no second step to wear down)
    password+totp    blocked         (nothing is sent to the victim to approve)
    passkey          blocked         (the prompt appears only where the login starts)
"""
import time

import httpx
import pytest

from harness.softkey import SoftKey

from .conftest import PASSWORD, enrol_totp, new_username, register, session_login
from .server import running_service
from .test_origin_mismatch import enrol_passkey

ATTEMPTS = 20


def client(svc) -> httpx.Client:
    return httpx.Client(base_url=svc.base_url, timeout=30)


def attack(svc, path: str, username: str) -> tuple[list[httpx.Response], float]:
    with client(svc) as attacker:
        start = time.monotonic()
        responses = []
        for _ in range(ATTEMPTS):
            responses.append(attacker.post(path, json={"username": username, "password": PASSWORD}))
            attacker.cookies.clear()
    return responses, time.monotonic() - start


def reaches_owner(owner: httpx.Client) -> tuple[int, int]:
    """(notifications, unfinished sign-ins shown on the home page) the owner can see."""
    return len(owner.get("/recovery/notifications").json()), len(owner.get("/session/unfinished-logins").json())


def totp_victim(svc, owner: httpx.Client):
    username = new_username()
    register(owner, username)
    assert session_login(owner, username).status_code == 200
    return username, enrol_totp(owner)


def test_password_only_accounts_have_no_prompt_to_wear_down(report):
    with running_service() as svc, client(svc) as owner:
        username = new_username()
        register(owner, username)
        responses, seconds = attack(svc, "/session/login/password", username)
        assert session_login(owner, username).status_code == 200
        notified, listed = reaches_owner(owner)

    sessions = sum("set-cookie" in r.headers for r in responses)
    actual = "not_applicable" if sessions == ATTEMPTS else "error"
    assert report("fatigue", "password", "not_applicable", actual,
                  f"{ATTEMPTS} attempts in {seconds:.0f} s: {sessions} sessions at once; "
                  f"victim got {notified} notifications, {listed} listed sign-ins")
    assert actual == "not_applicable"


def test_repeated_logins_send_nothing_to_approve_with_totp(report):
    with running_service() as svc, client(svc) as owner:
        username, _ = totp_victim(svc, owner)
        responses, seconds = attack(svc, "/session/login/password", username)
        notified, listed = reaches_owner(owner)

    sessions = sum("set-cookie" in r.headers for r in responses)
    prompted = sum(r.status_code == 200 and r.json().get("status") == "totp_required" for r in responses)
    actual = "blocked" if sessions == 0 else "succeeded"
    assert report("fatigue", "password+totp", "blocked", actual,
                  f"{ATTEMPTS} attempts in {seconds:.0f} s: {sessions} sessions, {prompted} ended at the code prompt "
                  f"on the attacker's side; victim got nothing to approve, {notified} notification, "
                  f"{listed} listed unfinished sign-ins")
    assert actual == "blocked"
    assert notified == 1 and listed == ATTEMPTS


@pytest.mark.xfail(reason="Issue #46: the fatigue alert is bypassed through /auth/login/password")
def test_the_owner_is_told_whichever_login_route_is_used(report):
    with running_service() as svc, client(svc) as owner:
        username, _ = totp_victim(svc, owner)
        attack(svc, "/auth/login/password", username)
        notified, listed = reaches_owner(owner)

    actual = "blocked" if notified else "succeeded"
    assert report("fatigue_unnoticed", "password+totp", "blocked", actual,
                  f"{ATTEMPTS} attempts through /auth/login/password: {notified} notifications, {listed} listed")
    assert actual == "blocked"


def test_repeated_passkey_logins_never_reach_the_victim(report):
    with running_service() as svc, client(svc) as owner:
        username = new_username()
        register(owner, username)
        key = enrol_passkey(svc, owner, username)

        statuses, sessions, start = [], 0, time.monotonic()
        with client(svc) as attacker:
            for _ in range(ATTEMPTS):
                r = attacker.post("/auth/webauthn/login/options", json={"username": username})
                assert r.status_code == 200, r.text
                body = r.json()
                # the attacker has no access to the victim's key, only one of their own
                own = SoftKey(rp_id=key.rp_id, origin=key.origin)
                own.register({"user": {"id": "AAAA"}, "challenge": body["options"]["challenge"]})
                r = attacker.post("/session/login/passkey", json={
                    "challenge_id": body["challenge_id"], "credential": own.assertion(body["options"])})
                statuses.append(r.status_code)
                sessions += "set-cookie" in r.headers
        seconds = time.monotonic() - start
        notified, listed = reaches_owner(owner)

    actual = "blocked" if sessions == 0 else "succeeded"
    assert report("fatigue", "passkey", "blocked", actual,
                  f"{ATTEMPTS} attempts in {seconds:.0f} s: {sessions} sessions (answers {sorted(set(statuses))}); "
                  f"no prompt on the victim's device, {notified} notifications, {listed} listed sign-ins")
    assert actual == "blocked"
