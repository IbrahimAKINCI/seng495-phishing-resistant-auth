"""Issue #51 (FR-B5): one browser test per client flow beyond login. Each test drives the
real pages in Chromium and checks the result over the API, so a page that only looks
right does not pass."""
import secrets

import httpx
import pyotp
from playwright.sync_api import expect

from attacks.conftest import new_username

from .driver import add_virtual_authenticator, fill, open_home_for_enrolment


def api_login(env, password=None):
    with httpx.Client(base_url=env.service.base_url, timeout=30) as api:
        return api.post("/session/login/password", json={"username": env.username, "password": password or env.password})


def test_registration_on_the_register_page(env):
    page, username, password = env.page, new_username(), secrets.token_urlsafe(12)
    page.goto(f"{env.service.base_url}/register.html")
    fill(page, "#username", username)
    fill(page, "#password", password)
    page.click("#register-btn")
    page.wait_for_url("**/?registered=1")
    with httpx.Client(base_url=env.service.base_url, timeout=30) as api:
        r = api.post("/session/login/password", json={"username": username, "password": password})
    assert r.status_code == 200 and r.json()["status"] == "authenticated"


def test_totp_enrolment_on_the_home_page(env):
    page = env.page
    open_home_for_enrolment(env)
    page.click("#totp-start-btn")
    expect(page.locator("#totp-uri")).not_to_have_text("")
    totp = pyotp.TOTP(pyotp.parse_uri(page.text_content("#totp-uri")).secret)
    fill(page, "#totp-code", totp.now())
    page.click("#totp-confirm-btn")
    expect(page.locator("#totp-status")).to_have_text("Active.")
    assert api_login(env).json()["status"] == "totp_required"


def test_passkey_rename_and_delete(env):
    page = env.page
    add_virtual_authenticator(env)
    open_home_for_enrolment(env)
    with page.expect_response("**/auth/webauthn/register/verify") as registered:
        page.click("#add-passkey-btn")
    assert registered.value.status == 201
    page.wait_for_selector("#passkey-list li button")

    page.once("dialog", lambda dialog: dialog.accept("Work laptop"))
    page.click("#passkey-list li >> text=Rename")
    page.wait_for_selector("#passkey-list li >> text=Work laptop")

    page.click("#passkey-list li >> text=Delete")
    page.wait_for_selector("#passkey-list li >> text=No passkeys yet.")
    creds = page.request.get(f"{env.service.base_url}/auth/credentials").json()
    assert creds["passkeys"] == []


def test_ending_another_session(env, chromium):
    other = chromium.new_context()
    try:
        r = other.request.post(f"{env.service.base_url}/session/login/password",
                               data={"username": env.username, "password": env.password})
        assert r.status == 200
        assert other.request.get(f"{env.service.base_url}/session/me").status == 200

        page = env.page
        open_home_for_enrolment(env)
        page.wait_for_selector("#session-list li >> text=Other session")
        page.click("#session-list li >> text=End")
        expect(page.locator("#session-list")).not_to_contain_text("Other session")
        assert other.request.get(f"{env.service.base_url}/session/me").status == 401
    finally:
        other.close()


def test_recovery_start_and_cancel(env, chromium):
    owner = env.page
    open_home_for_enrolment(env)
    owner.click("#codes-btn")
    owner.wait_for_selector("#codes-list li")
    code = owner.text_content("#codes-list li code")

    stranger = chromium.new_context()
    try:
        page = stranger.new_page()
        page.goto(f"{env.service.base_url}/recover.html")
        fill(page, "#username", env.username)
        fill(page, "#code", code)
        page.click("#start-btn")
        page.wait_for_selector("#started-box:not(.hidden)")
        assert page.text_content("#recovery-id-out") and page.text_content("#token-out")
        # completing before the 24-hour wait is refused, and the page says so
        fill(page, "#new-password", "a brand new password")
        page.click("#complete-btn")
        expect(page.locator("#complete-error")).to_contain_text("waiting period")
    finally:
        stranger.close()

    owner.reload()
    owner.wait_for_selector("#pending-box:not(.hidden)")
    owner.click("#cancel-recovery-btn")
    expect(owner.locator("#pending-box")).to_be_hidden()
    notes = owner.request.get(f"{env.service.base_url}/recovery/notifications").json()
    assert any("cancelled" in n["message"] for n in notes)
