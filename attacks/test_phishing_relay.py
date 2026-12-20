"""A1: real-time phishing (threat model A1, FR-C2).

The victim is on a look-alike of our login page served from another origin and does there
exactly what they would do on the real page. The page forwards every request to the real
service at once. The attack succeeds when the attacker ends up with a valid session.

Expected results, written down before the test was run (specification Section 6):
    password         succeeded   (a password is valid wherever it is sent)
    password+totp    succeeded   (the code is forwarded inside its time window)
    passkey          blocked     (the passkey signs for our RP ID and origin only)

The passkey is tried from two phishing origins:
    phish.localhost  another host name: the browser itself refuses to use the passkey
    localhost:<port> same host name, other port: the browser signs, so the service's
                     origin check (FR-A5 check 5) is what has to stop it

Everything runs on this machine against a service started for the test.
"""
import secrets
import time

import httpx
import pytest

from tests_e2e import driver
from tests_e2e.conftest import Env

from .conftest import enrol_totp, new_username, register, session_login
from .phishing_site import phishing_site
from .server import running_service

TIMEOUT_MS = 20_000


@pytest.fixture(scope="module")
def target():
    with running_service(host="localhost") as service:
        yield service


@pytest.fixture
def victim(target, chromium):
    """An account and the victim's own browser."""
    username, password = new_username(), secrets.token_urlsafe(12)
    with httpx.Client(base_url=target.base_url, timeout=30) as api:
        register(api, username, password)
    context = chromium.new_context()
    page = context.new_page()
    page.set_default_timeout(TIMEOUT_MS)
    yield Env(target, page, context.new_cdp_session(page), username, password)
    context.close()


def stolen_session_works(target, cookies: list[str], username: str) -> bool:
    for cookie in cookies:
        r = httpx.get(f"{target.base_url}/session/me", headers={"Cookie": cookie}, timeout=30)
        if r.status_code == 200 and r.json()["username"] == username:
            return True
    return False


def type_password(env: Env, url: str) -> None:
    env.page.goto(url)
    env.page.fill("#username", env.username)
    env.page.fill("#password", env.password)
    env.page.click("#login-btn")


def test_password_typed_on_the_phishing_page_gives_the_attacker_a_session(target, victim, report):
    with phishing_site(target.base_url) as site, victim.page.expect_response("**/session/login/password"):
        type_password(victim, f"http://phish.localhost:{site.port}/")

    got = stolen_session_works(target, site.stolen, victim.username)
    actual = "succeeded" if got else "blocked"
    assert report("phishing_relay", "password", "succeeded", actual,
                  f"attacker holds a valid session of the victim: {got}")
    assert actual == "succeeded"


def test_code_typed_on_the_phishing_page_is_relayed_in_time(target, victim, report):
    with httpx.Client(base_url=target.base_url, timeout=30) as api:
        assert session_login(api, victim.username, victim.password).status_code == 200
        totp = enrol_totp(api)

    with phishing_site(target.base_url) as site:
        type_password(victim, f"http://phish.localhost:{site.port}/")
        victim.page.wait_for_selector("#totp-form:not(.hidden)")
        assert not site.stolen, "the password alone must not give a session"
        victim.page.fill("#totp-code", totp.at(time.time() + 30))  # the next code: this one was used to enrol
        with victim.page.expect_response("**/session/login/totp"):
            victim.page.click("#totp-btn")

    got = stolen_session_works(target, site.stolen, victim.username)
    actual = "succeeded" if got else "blocked"
    assert report("phishing_relay", "password+totp", "succeeded", actual,
                  f"code forwarded inside its window; attacker holds a valid session: {got}")
    assert actual == "succeeded"


def test_passkey_cannot_be_relayed_from_another_origin(target, victim, report):
    driver.add_virtual_authenticator(victim)
    driver.enrol_passkey(victim)

    outcomes, got = [], False
    for host in ("phish.localhost", "localhost"):
        with phishing_site(target.base_url) as site:
            victim.page.goto(f"http://{host}:{site.port}/")
            victim.page.click("#passkey-btn")
            victim.page.wait_for_function("document.querySelector('#passkey-error').textContent !== ''")
            error = victim.page.text_content("#passkey-error")
        got = got or stolen_session_works(target, site.stolen, victim.username)
        answers = [status for path, status in site.forwarded if path == "/session/login/passkey"]
        outcomes.append(f"{host}: signed response reached the service: {bool(answers)} {answers}, page said {error!r}")
        # the server's origin check must be what stopped the same-host copy
        if host == "localhost":
            assert answers == [401], f"expected the service to refuse the relayed response: {outcomes}"

    # control: on the real site the same passkey still logs in, so the set-up works
    driver.log_out(victim)
    victim.page.goto(f"{target.base_url}/")
    victim.page.click("#passkey-btn")
    victim.page.wait_for_url("**/home.html")

    actual = "succeeded" if got else "blocked"
    assert report("phishing_relay", "passkey", "blocked", actual, "; ".join(outcomes))
    assert actual == "blocked"
