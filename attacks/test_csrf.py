"""A9: cross-site request forgery (threat model A9, FR-C6).

A page on the attacker's origin makes the logged-in victim's browser send requests that log
out all devices, add a credential and change the recovery settings. All must be rejected and
nothing may change on the account.

Two levels:
    per method   the worst case: the request arrives WITH the victim's session cookie (as if
                 the browser attached it) but without the CSRF token, which another origin
                 cannot read. This isolates the server's own check.
    browser      a real page on another origin does it in Chromium.

Expected result, written down before the test was run (threat model, row A9):
    password, password+totp, passkey    blocked
"""
import secrets
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from .conftest import PASSWORD, enrol_totp, new_username, register, session_login
from .server import running_service
from .test_origin_mismatch import enrol_passkey, passkey_login

ATTACKER_ORIGIN = "https://login-example-evil.test"

FORGED = [
    ("log out of all devices", "/session/logout-all"),
    ("add an authenticator app", "/auth/totp/enroll/start"),
    ("add a passkey", "/auth/webauthn/register/options"),
    ("replace the recovery codes", "/recovery/codes"),
]


def account_state(client: httpx.Client) -> dict:
    def get(path):
        r = client.get(path)
        assert r.status_code == 200, r.text
        return r.json()

    creds = get("/auth/credentials")
    return {
        "sessions": len(get("/session/list")),
        "totp": creds["totp"],
        "passkeys": len(creds["passkeys"]),
        "codes_left": get("/recovery/status")["codes_left"],
    }


def log_in_with(service, client: httpx.Client, method: str) -> None:
    """Leaves `client` holding a session that was made with `method`, with recovery codes."""
    username = new_username()
    register(client, username)
    assert session_login(client, username).status_code == 200
    if method == "password+totp":
        totp = enrol_totp(client)
        client.cookies.clear()
        pending = session_login(client, username).json()["pending_id"]
        r = client.post("/session/login/totp", json={"pending_id": pending, "code": totp.at(time.time() + 30)})
        assert r.status_code == 200, r.text
        client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    elif method == "passkey":
        key = enrol_passkey(service, client, username)
        r = passkey_login(service, username, key)
        assert r.status_code == 200, r.text
        client.cookies.clear()
        client.cookies.update(r.cookies)
        client.headers["X-CSRF-Token"] = r.json()["csrf_token"]
    assert client.post("/recovery/codes").status_code == 200


@pytest.mark.parametrize("method", ["password", "password+totp", "passkey"])
def test_requests_without_the_csrf_token_change_nothing(service, report, method):
    with httpx.Client(base_url=service.base_url, timeout=30) as owner:
        log_in_with(service, owner, method)
        before = account_state(owner)
        cookie = "; ".join(f"{c.name}={c.value}" for c in owner.cookies.jar)

        statuses = {}
        with httpx.Client(base_url=service.base_url, timeout=30) as forged:
            for action, path in FORGED:
                for label, extra in (("no token", {}), ("wrong token", {"X-CSRF-Token": secrets.token_urlsafe(32)})):
                    headers = {"Cookie": cookie, "Origin": ATTACKER_ORIGIN,
                               "Content-Type": "application/x-www-form-urlencoded", **extra}
                    statuses[f"{action}, {label}"] = forged.post(path, headers=headers).status_code
        after = account_state(owner)

        # control: with the token the same kind of request does work
        control = owner.post("/recovery/codes").status_code

    rejected = all(s == 403 for s in statuses.values())
    actual = "blocked" if rejected and after == before else "succeeded"
    assert report("csrf", method, "blocked", actual,
                  f"{len(statuses)} forged requests answered {sorted(set(statuses.values()))}; "
                  f"account unchanged: {after == before}; same request with the token: {control}")
    assert control == 200
    assert actual == "blocked", f"{statuses} before={before} after={after}"


ATTACK_PAGE = """<!doctype html><title>win a prize</title>
<form id="f" method="post" action="{target}/session/logout-all" target="sink"></form>
<iframe name="sink"></iframe>
<script>
const paths = {paths};
Promise.allSettled(paths.map((p) => fetch("{target}" + p, {{method: "POST", mode: "no-cors", credentials: "include"}})))
  .then(() => {{ document.getElementById("f").submit(); setTimeout(() => {{ document.title = "done"; }}, 500); }});
</script>"""


@contextmanager
def attacker_page(html: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        # 127.0.0.1 and localhost are different sites to a browser, like two domains
        yield f"http://127.0.0.1:{server.server_address[1]}/"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


def test_a_page_on_another_origin_changes_nothing_in_a_browser(chromium):
    with running_service(host="localhost") as service:
        context = chromium.new_context()
        try:
            page = context.new_page()
            username = new_username()
            with httpx.Client(base_url=service.base_url, timeout=30) as api:
                register(api, username)
            login = context.request.post(f"{service.base_url}/session/login/password",
                                         data={"username": username, "password": PASSWORD})
            assert login.status == 200
            token = {"X-CSRF-Token": login.json()["csrf_token"]}
            assert context.request.post(f"{service.base_url}/recovery/codes", headers=token).status == 200

            def state():
                return [context.request.get(f"{service.base_url}{p}").json()
                        for p in ("/auth/credentials", "/recovery/status")]

            before = state()
            answers = []
            page.on("response", lambda r: answers.append(r.status) if r.url.startswith(service.base_url) else None)
            html = ATTACK_PAGE.format(target=service.base_url, paths=[path for _, path in FORGED])
            with attacker_page(html) as url:
                page.goto(url)
                page.wait_for_function("document.title === 'done'")
            assert answers, "the attack page sent nothing, so the test would prove nothing"
            assert all(s in (401, 403) for s in answers), answers
            assert state() == before
            assert context.request.get(f"{service.base_url}/session/me").status == 200
        finally:
            context.close()
