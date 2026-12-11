"""A3: origin / relying party mismatch (docs/threat_model.md, Week 8 task).

Attacker model: the victim is on the attacker's look-alike page. The victim's passkey signs
a login response there. The attacker sends that response to the real service. The response
is made by the victim's real key, for the real challenge, but it names another site.

Three responses are tried, so each check of FR-A5 (Section 4.2) is tested on its own:
    wrong origin      clientDataJSON.origin is the attacker's site, RP ID hash is correct   -> check 5
    wrong RP ID hash  origin is correct, authenticatorData holds SHA-256 of the attacker's  -> check 6
                      domain
    both wrong        what a real browser produces on the attacker's page: origin and RP ID
                      are both the attacker's

Expected result, written down before the test was run (threat model, row A3):
    passkey         blocked  (the signature covers origin and RP ID; the service checks both)
    password, password+totp    not_applicable  (nothing in the credential names a site)
For these two the test shows why: a login that claims to come from the attacker's site is
accepted like any other, so there is no origin check that could be tested.

Controls: the same key, with honest values, is accepted before and after the attacks. Without
them "blocked" could only mean that the test set-up is broken.

The software authenticator is Module C's own (harness/softkey.py).
"""
import time

import httpx
import pytest

from harness.softkey import SoftKey

from .conftest import PASSWORD, enrol_totp, new_username, register, session_login

ATTACKER_ORIGIN = "https://login-example-evil.test"
ATTACKER_RP_ID = "login-example-evil.test"


def enrol_passkey(service, http: httpx.Client, username: str) -> SoftKey:
    """Registers a passkey for the victim, like the web client does after a password login."""
    assert session_login(http, username).status_code == 200
    r = http.post("/auth/webauthn/register/options")
    assert r.status_code == 200, r.text
    body = r.json()
    key = SoftKey(rp_id=body["options"]["rp"]["id"], origin=service.base_url)
    r = http.post("/auth/webauthn/register/verify", json={
        "challenge_id": body["challenge_id"], "credential": key.register(body["options"]), "name": "victim key"})
    assert r.status_code == 201, r.text
    return key


def passkey_login(service, username: str, key: SoftKey, **overrides) -> httpx.Response:
    """A passkey login from a fresh machine (no cookies). `overrides` go to SoftKey.assertion."""
    with httpx.Client(base_url=service.base_url, timeout=30) as machine:
        r = machine.post("/auth/webauthn/login/options", json={"username": username})
        assert r.status_code == 200, r.text
        options = r.json()
        return machine.post("/session/login/passkey", json={
            "challenge_id": options["challenge_id"], "credential": key.assertion(options["options"], **overrides)})


def test_passkey_response_for_another_origin_is_rejected(service, http, report):
    username = new_username()
    register(http, username)
    key = enrol_passkey(service, http, username)

    control_before = passkey_login(service, username, key)
    assert control_before.status_code == 200, control_before.text

    attempts = {
        "wrong origin": passkey_login(service, username, key, origin=ATTACKER_ORIGIN),
        "wrong RP ID hash": passkey_login(service, username, key, rp_id=ATTACKER_RP_ID),
        "both wrong": passkey_login(service, username, key, origin=ATTACKER_ORIGIN, rp_id=ATTACKER_RP_ID),
    }

    control_after = passkey_login(service, username, key)
    assert control_after.status_code == 200, control_after.text

    got_session = [name for name, r in attempts.items() if r.status_code == 200 or "set-cookie" in r.headers]
    actual = "succeeded" if got_session else "blocked"
    detail = "; ".join(f"{name}: status {r.status_code}" for name, r in attempts.items())
    detail += f"; controls before/after: {control_before.status_code}/{control_after.status_code}"

    assert report("origin_mismatch", "passkey", "blocked", actual, detail)
    assert actual == "blocked", f"accepted: {got_session}"
    assert all(r.status_code == 401 for r in attempts.values())


@pytest.mark.parametrize("method", ["password", "password+totp"])
def test_password_and_code_carry_no_origin(service, http, report, method):
    username = new_username()
    register(http, username)
    assert session_login(http, username).status_code == 200
    app = enrol_totp(http) if method == "password+totp" else None

    headers = {"Origin": ATTACKER_ORIGIN}
    with httpx.Client(base_url=service.base_url, timeout=30) as machine:
        r = machine.post("/session/login/password", headers=headers,
                         json={"username": username, "password": PASSWORD})
        if app:
            r = machine.post("/session/login/totp", headers=headers,
                             json={"pending_id": r.json()["pending_id"], "code": app.at(time.time() + 30)})

    accepted = r.status_code == 200 and "set-cookie" in r.headers
    actual = "not_applicable" if accepted else "blocked"
    assert report("origin_mismatch", method, "not_applicable", actual,
                  f"login with the attacker's Origin header answered {r.status_code}; the credential names no site")
    assert accepted, r.text
