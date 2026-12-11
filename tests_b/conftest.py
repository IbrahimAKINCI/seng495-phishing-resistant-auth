"""Module B tests. They reuse the set-up from tests/conftest.py and run the real app
with sessions (no X-Dev-User header). The base URL is https so the client sends
Secure cookies, as a browser would."""
# Issue #13: tests/conftest.py sets the test settings (database, origin, keys) in the
# environment, and app.auth.config reads them once, when it is first imported. It must
# therefore be imported before anything from app. Otherwise, when tests_b runs on its
# own, the app is configured with the defaults (origin http://localhost:8001, ./app.db)
# and passkey registration fails with 400.
from tests.conftest import PASSWORD, authenticator, fresh_state  # noqa: F401, I001  (must come first)

import pyotp  # noqa: E402
import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.auth.clock import clock  # noqa: E402
from app.main import create_app  # noqa: E402


@pytest.fixture
def app():
    return create_app()


@pytest.fixture
def browser(app):
    """One browser (its own cookie jar). Call new_browser() for a second device."""
    return new_browser(app)


def new_browser(app) -> TestClient:
    return TestClient(app, base_url="https://localhost")


def register(c, username="alice", password=PASSWORD) -> int:
    r = c.post("/auth/register", json={"username": username, "password": password})
    assert r.status_code == 201, r.text
    return r.json()["user_id"]


def login(c, username="alice", password=PASSWORD) -> dict:
    r = c.post("/session/login/password", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    body = r.json()
    c.headers["X-CSRF-Token"] = body["csrf_token"]
    return body


def enrol_totp(c) -> pyotp.TOTP:
    r = c.post("/auth/totp/enroll/start")
    assert r.status_code == 200, r.text
    totp = pyotp.TOTP(pyotp.parse_uri(r.json()["otpauth_uri"]).secret)
    assert c.post("/auth/totp/enroll/confirm", json={"code": totp.at(clock.now())}).status_code == 200
    clock.advance(30)
    return totp
