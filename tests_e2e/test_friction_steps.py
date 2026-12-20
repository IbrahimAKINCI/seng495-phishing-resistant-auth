"""Friction measured in a real browser (Week 5 metric collection, FR-C1, Section 7.1).

The browser (Chromium, driven by Playwright) logs in through the client pages written by
Module B. The client writes friction events; Module C's harness turns them into a step
count, a keystroke count, errors and elapsed time.

Expected step counts come from the definition of a step in the requirements (Section 7.1),
worked out by hand for each login, not from the code under test:
    password        username field, password field, click "Log in"                     = 3
    password+totp   the three above, open the authenticator app and read the code,
                    code field, click "Verify"                                         = 6
    passkey         click "Log in with passkey", answer the authenticator prompt       = 2
Steps outside the browser (reading the code, answering the prompt) cannot be seen by the
client, so the harness adds them (`extra_steps`).
"""

from .driver import (add_virtual_authenticator, enrol_passkey_in_browser, enrol_totp_in_browser, login_with_password,
                     login_with_passkey, login_with_password_and_totp, passkey_login)

EXPECTED_STEPS = {"password": 3, "password+totp": 6, "passkey": 2}


def test_password_login_takes_three_steps(env):
    run = login_with_password(env)
    assert run.method == "password"
    assert run.steps == EXPECTED_STEPS["password"]
    assert run.errors == 0 and run.complete
    assert run.keystrokes == len(env.username) + len(env.password)
    assert run.elapsed_ms is not None and run.elapsed_ms > 0


def test_password_and_totp_login_takes_six_steps(make_env):
    env = make_env(with_totp=True)
    run = login_with_password_and_totp(env)
    assert run.method == "password+totp"
    assert run.steps == EXPECTED_STEPS["password+totp"]
    assert run.errors == 0 and run.complete
    assert run.keystrokes == len(env.username) + len(env.password) + 6


def test_passkey_login_works_in_a_real_browser(env):
    """Control for the passkey friction test: with Chrome's virtual authenticator the login
    really succeeds and gives a session, so a friction number is not taken from a failed run."""
    passkey_login(env)
    me = env.page.request.get(f"{env.service.base_url}/session/me")
    assert me.status == 200 and me.json()["username"] == env.username
    assert me.json()["methods"] == ["passkey"]


def test_passkey_login_takes_two_steps(env):
    run = login_with_passkey(env)
    assert run.method == "passkey"
    assert run.steps == EXPECTED_STEPS["passkey"]
    assert run.errors == 0 and run.complete


def test_totp_enrolment_takes_five_steps(env):
    # click set up, scan the QR code, open the app, fill the code, click confirm
    run = enrol_totp_in_browser(env)
    assert (run.flow, run.steps, run.keystrokes) == ("totp_enrol", 5, 6)
    assert run.errors == 0 and run.complete


def test_passkey_enrolment_takes_two_steps(env):
    # click "Add passkey" (the name is prefilled), answer the authenticator prompt
    add_virtual_authenticator(env)
    run = enrol_passkey_in_browser(env)
    assert (run.flow, run.steps, run.keystrokes) == ("passkey_enrol", 2, 0)
    assert run.errors == 0 and run.complete
