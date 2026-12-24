"""Issue #50: after a recovery the account has only a password, which two of the three
policies do not accept on its own. The session the recovery gives tells the user what to
add, and once it is added they can log in again under that policy."""
import pytest

from app.auth.clock import clock
from app.recovery.service import WAITING_PERIOD
from tests.conftest import use_policy

from .conftest import PASSWORD, enrol_totp, login, new_browser, register

NEW_PASSWORD = "a brand new password"


def recovered_session(app, policy):
    owner = new_browser(app)
    register(owner)
    login(owner)                 # set-up under the default policy
    codes = owner.post("/recovery/codes").json()["codes"]
    use_policy(policy)
    rec = new_browser(app).post("/recovery/start", json={"username": "alice", "code": codes[0]}).json()
    clock.advance(WAITING_PERIOD + 1)
    me = new_browser(app)
    r = me.post("/recovery/complete", json={"recovery_id": rec["recovery_id"], "token": rec["token"],
                                             "new_password": NEW_PASSWORD})
    assert r.status_code == 200, r.text
    me.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    return me


def password_login(app):
    return new_browser(app).post("/session/login/password", json={"username": "alice", "password": NEW_PASSWORD})


@pytest.mark.parametrize("policy, needed, answer", [
    ("default", [], 200),
    ("passkey_with_fallback", ["passkey", "totp"], 401),
    ("passkey_only", ["passkey"], 403),
])
def test_recovered_user_is_told_what_to_add(app, policy, needed, answer):
    me = recovered_session(app, policy)
    assert me.get("/session/me").json()["setup_required"] == needed
    assert password_login(app).status_code == answer


def test_adding_totp_under_fallback_policy_allows_login_again(app):
    me = recovered_session(app, "passkey_with_fallback")
    totp = enrol_totp(me)
    assert me.get("/session/me").json()["setup_required"] == []
    clock.advance(31)
    r = password_login(app)
    assert r.json()["status"] == "totp_required"


def test_adding_a_passkey_under_passkey_only_allows_login_again(app, authenticator):
    me = recovered_session(app, "passkey_only")
    opts = me.post("/auth/webauthn/register/options").json()
    cred = authenticator.create(opts["options"])
    assert me.post("/auth/webauthn/register/verify", json={"challenge_id": opts["challenge_id"],
                                                            "credential": cred}).status_code == 201
    assert me.get("/session/me").json()["setup_required"] == []
    device = new_browser(app)
    opts = device.post("/auth/webauthn/login/options", json={}).json()
    r = device.post("/session/login/passkey", json={"challenge_id": opts["challenge_id"],
                                                     "credential": authenticator.get(opts["options"])})
    assert r.status_code == 200
