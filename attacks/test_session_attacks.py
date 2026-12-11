"""A4: session fixation and A5: token reuse (docs/threat_model.md, Week 7 task, FR-B2 to FR-B4).

A4, attacker model: the attacker puts a session cookie of their choice into the victim's
browser before the victim logs in, and later uses the same value. Two values are planted:
    made up     a random string the attacker invented
    own session a real session of the attacker's own account (the stronger case: the
                service knows this ID)
The attack works if, after the victim's login, the planted value opens the victim's account,
or the victim's browser keeps using it.

A5, attacker model: the attacker has copied the victim's cookie and CSRF token. The victim
then ends that session, and the attacker keeps using the copy. Three ways of ending it:
    logout             the victim logs out on the device that was copied
    logout all         the victim logs out of all devices from another device
    ended from list    the victim ends that one session from another device
The attack works if any protected endpoint still accepts the copy.
Not covered here: expiry (30 minutes idle, 12 hours total) and recovery (24 hour wait). They
need a test clock, which an attacker on the HTTP API does not have.

Expected results, written down before the tests were run (threat model, rows A4 and A5):
    password, password+totp, passkey    blocked, for both attacks

Controls: the planted own session works before the victim logs in, the victim's new session
works after it, and the copied cookie works before the session is ended. Without these,
"blocked" could only mean that the test set-up is broken.
"""
import time

import httpx
import pytest

from .conftest import PASSWORD, enrol_totp, new_username, register, session_login
from .server import running_service
from .test_origin_mismatch import enrol_passkey

METHODS = ["password", "password+totp", "passkey"]
COOKIE = "sid"

PROTECTED = [
    ("GET", "/session/me"),
    ("GET", "/session/list"),
    ("GET", "/session/unfinished-logins"),
    ("GET", "/auth/credentials"),
    ("GET", "/recovery/status"),
    ("GET", "/recovery/notifications"),
    ("POST", "/auth/totp/enroll/start"),
    ("POST", "/auth/webauthn/register/options"),
    ("POST", "/recovery/codes"),
    ("POST", "/session/logout-all"),
]


@pytest.fixture(scope="module")
def own_service():
    """Its own server: these tests register many accounts, and registration is limited per address."""
    with running_service() as svc:
        yield svc


def machine(service) -> httpx.Client:
    """A client with an empty cookie jar."""
    return httpx.Client(base_url=service.base_url, timeout=30)


def with_cookie(value: str) -> dict:
    return {"Cookie": f"{COOKIE}={value}"}


def new_account(service, owner: httpx.Client, method: str):
    """Registers a victim who can log in with `method`. `owner` ends up holding a session of
    that account (the victim's other device). Returns (username, login), where
    login(client, headers) logs in with the method and returns the final response."""
    username = new_username()
    register(owner, username)
    assert session_login(owner, username).status_code == 200

    if method == "password":
        def login(client, headers):
            return client.post("/session/login/password", headers=headers,
                               json={"username": username, "password": PASSWORD})
    elif method == "password+totp":
        app = enrol_totp(owner)

        def login(client, headers):
            first = client.post("/session/login/password", headers=headers,
                                json={"username": username, "password": PASSWORD})
            assert first.json()["status"] == "totp_required"
            assert COOKIE not in first.cookies          # half a login must not give a session
            # the next 30 second window, because enrolment used up the current one
            return client.post("/session/login/totp", headers=headers,
                               json={"pending_id": first.json()["pending_id"], "code": app.at(time.time() + 30)})
    else:
        # enrol_passkey logs in with the password again, so `owner` keeps a valid session
        key = enrol_passkey(service, owner, username)

        def login(client, headers):
            options = client.post("/auth/webauthn/login/options", headers=headers,
                                  json={"username": username}).json()
            return client.post("/session/login/passkey", headers=headers, json={
                "challenge_id": options["challenge_id"], "credential": key.assertion(options["options"])})
    return username, login


def whoami(service, cookie: str) -> tuple[int, str | None]:
    with machine(service) as client:
        r = client.get("/session/me", headers=with_cookie(cookie))
    return r.status_code, r.json().get("username")


@pytest.mark.parametrize("method", METHODS)
def test_session_fixation_is_blocked(own_service, report, method):
    with machine(own_service) as owner, machine(own_service) as attacker:
        victim, login = new_account(own_service, owner, method)

        attacker_name = new_username()
        register(attacker, attacker_name)
        own_cookie = session_login(attacker, attacker_name).cookies[COOKIE]
        # control: the planted session is real and works before the victim logs in
        assert whoami(own_service, own_cookie) == (200, attacker_name)

        planted = {"made up": "attacker-chosen-session-id", "own session": own_cookie}
        hits, observed = [], []
        for name, value in planted.items():
            if name == "own session" and method == "password+totp":
                # a code is accepted once, so the second login needs a fresh account
                victim, login = new_account(own_service, owner, method)
            with machine(own_service) as victim_browser:
                r = login(victim_browser, with_cookie(value))
            assert r.status_code == 200, r.text
            issued = r.cookies[COOKIE]
            # control: the session the victim got does open the victim's account
            assert whoami(own_service, issued) == (200, victim)
            status, username = whoami(own_service, value)
            if issued == value or username == victim:
                hits.append(name)
            observed.append(f"{name}: new ID issued {issued != value}, planted value afterwards {status}")

    actual = "succeeded" if hits else "blocked"
    assert report("session_fixation", method, "blocked", actual, "; ".join(observed))
    assert actual == "blocked", f"planted value worked: {hits}"
    # the attacker's own planted session is also ended, so the victim's browser cannot be left in it
    assert whoami(own_service, own_cookie)[0] == 401


def logout(copied_device: httpx.Client, other_device: httpx.Client) -> None:
    assert copied_device.post("/session/logout").status_code == 200


def logout_all(copied_device: httpx.Client, other_device: httpx.Client) -> None:
    assert other_device.post("/session/logout-all").status_code == 200


def end_from_list(copied_device: httpx.Client, other_device: httpx.Client) -> None:
    session_id = copied_device.get("/session/me").json()["session_id"]
    assert other_device.delete(f"/session/{session_id}").status_code == 200


ENDINGS = {"logout": logout, "logout all": logout_all, "ended from list": end_from_list}


@pytest.mark.parametrize("method", METHODS)
def test_ended_session_cannot_be_reused(own_service, report, method):
    hits, observed = [], []
    for name, end_session in ENDINGS.items():
        with machine(own_service) as other_device, machine(own_service) as victim_browser, \
                machine(own_service) as attacker:
            victim, login = new_account(own_service, other_device, method)
            r = login(victim_browser, {})
            assert r.status_code == 200, r.text
            victim_browser.headers["X-CSRF-Token"] = r.json()["csrf_token"]
            stolen = {**with_cookie(r.cookies[COOKIE]), "X-CSRF-Token": r.json()["csrf_token"]}

            # control: the copy works while the session is alive
            assert attacker.get("/session/me", headers=stolen).json()["username"] == victim

            end_session(victim_browser, other_device)

            answers = {f"{verb} {path}": attacker.request(verb, path, headers=stolen).status_code
                       for verb, path in PROTECTED}
        accepted = [endpoint for endpoint, status in answers.items() if status != 401]
        hits += [f"{name}: {endpoint}" for endpoint in accepted]
        observed.append(f"{name}: {len(PROTECTED) - len(accepted)}/{len(PROTECTED)} endpoints answered 401")

    actual = "succeeded" if hits else "blocked"
    assert report("token_reuse", method, "blocked", actual, "; ".join(observed))
    assert actual == "blocked", f"still accepted: {hits}"
