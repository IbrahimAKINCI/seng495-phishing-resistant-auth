"""T-B5 (client pages are served) and T-B6 (friction log and server timing log)."""
import json

from app.friction import logs

from .conftest import login, register


def read(name):
    path = logs.RESULTS_DIR / name
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


def start_run(c, run_id):
    r = c.post("/metrics/runs", json={"run_id": run_id})
    assert r.status_code == 201, r.text
    return r.json()["token"]


def event(run_id, kind="flow_start", t_ms=0):
    return {"run_id": run_id, "flow": "login", "method": "password", "event": kind, "t_ms": t_ms}


def clear():
    for name in (logs.FRICTION_FILE, logs.TIMING_FILE):
        (logs.RESULTS_DIR / name).unlink(missing_ok=True)


def test_client_pages_are_served(browser):
    for page, text in [("/", "Log in"), ("/register.html", "Create an account"), ("/home.html", "Passkeys"),
                       ("/recover.html", "Recover your account"), ("/app.js", "createPasskey"), ("/friction.js", "Friction")]:
        r = browser.get(page)
        assert r.status_code == 200 and text in r.text, page


def test_api_routes_are_not_hidden_by_the_client(browser):
    assert browser.get("/health").json() == {"status": "ok"}
    assert browser.get("/session/me").status_code == 401


def test_friction_events_are_written_in_the_section_8_format(browser):
    clear()
    events = [
        {"run_id": "r1", "flow": "login", "method": "password", "event": "flow_start", "t_ms": 0},
        {"run_id": "r1", "flow": "login", "method": "password", "event": "step", "t_ms": 900, "detail": "field:username"},
        {"run_id": "r1", "flow": "login", "method": "password", "event": "keystroke", "t_ms": 950},
        {"run_id": "r1", "flow": "login", "method": "password", "event": "flow_end", "t_ms": 2400},
    ]
    token = start_run(browser, "r1")
    assert browser.post("/metrics/events", json={"token": token, "events": events}).status_code == 204
    rows = read(logs.FRICTION_FILE)
    assert [r["event"] for r in rows] == ["flow_start", "step", "keystroke", "flow_end"]
    assert set(rows[0]) == {"run_id", "flow", "method", "event", "t_ms", "detail"}


def test_unknown_friction_event_is_rejected(browser):
    bad = {"run_id": "r", "flow": "login", "method": "password", "event": "jump", "t_ms": 1}
    token = start_run(browser, "r")
    assert browser.post("/metrics/events", json={"token": token, "events": [bad]}).status_code == 422


def test_server_timing_log_has_one_line_per_auth_request(browser):
    clear()
    register(browser)
    login(browser)
    browser.get("/session/me")  # not an authentication request, so not logged
    rows = read(logs.TIMING_FILE)
    assert [r["endpoint"] for r in rows] == ["/auth/register", "/session/login/password"]
    assert rows[1]["method"] == "password" and rows[1]["status"] == 200 and rows[1]["server_ms"] > 0
    assert set(rows[0]) == {"request_id", "endpoint", "method", "status", "server_ms"}


# ---------- Issue #11: the friction log only takes events of a registered run ----------

def test_event_without_token_is_rejected(browser):
    clear()
    start_run(browser, "r2")
    assert browser.post("/metrics/events", json={"events": [event("r2")]}).status_code == 403
    assert browser.post("/metrics/events", json={"token": "guess", "events": [event("r2")]}).status_code == 403
    assert browser.post("/metrics/events", json={"token": "x", "events": [event("never-started")]}).status_code == 403
    assert read(logs.FRICTION_FILE) == []


def test_token_of_one_run_cannot_write_to_another(browser):
    clear()
    mine = start_run(browser, "mine")
    start_run(browser, "harness-run")
    assert browser.post("/metrics/events", json={"token": mine, "events": [event("harness-run")]}).status_code == 403
    mixed = [event("mine"), event("harness-run")]
    assert browser.post("/metrics/events", json={"token": mine, "events": mixed}).status_code == 400
    assert read(logs.FRICTION_FILE) == []


def test_run_id_cannot_be_registered_twice(browser):
    start_run(browser, "r3")
    assert browser.post("/metrics/runs", json={"run_id": "r3"}).status_code == 409


def test_new_runs_are_limited_per_address(browser):
    for i in range(logs.RUNS_MAX_PER_IP):
        start_run(browser, f"run-{i}")
    assert browser.post("/metrics/runs", json={"run_id": "one-more"}).status_code == 429


def test_events_per_run_are_limited(browser, monkeypatch):
    monkeypatch.setattr(logs, "MAX_EVENTS_PER_RUN", 3)
    token = start_run(browser, "r4")
    assert browser.post("/metrics/events", json={"token": token, "events": [event("r4")] * 3}).status_code == 204
    assert browser.post("/metrics/events", json={"token": token, "events": [event("r4", "step")]}).status_code == 429


def test_run_stops_taking_events_after_its_time(browser):
    from app.auth.clock import clock

    token = start_run(browser, "r5")
    clock.advance(logs.RUN_TTL_SECONDS + 1)
    assert browser.post("/metrics/events", json={"token": token, "events": [event("r5")]}).status_code == 403


# ---------- Issue #35: security headers ----------

def test_pages_and_api_send_security_headers(browser):
    for path in ("/", "/home.html", "/index.js", "/health", "/session/me"):
        h = browser.get(path).headers
        assert "frame-ancestors 'none'" in h["content-security-policy"], path
        assert "unsafe-inline" not in h["content-security-policy"]
        assert h["x-frame-options"] == "DENY"
        assert h["x-content-type-options"] == "nosniff"
        assert h["referrer-policy"] == "no-referrer"


def test_client_pages_have_no_inline_scripts(browser):
    import re

    for page in ("/", "/register.html", "/home.html", "/recover.html"):
        html = browser.get(page).text
        assert not re.search(r"<script(?![^>]*\bsrc=)[^>]*>", html), page   # every script has a src
        assert not re.search(r"\son[a-z]+=", html), page                    # no inline event handlers
