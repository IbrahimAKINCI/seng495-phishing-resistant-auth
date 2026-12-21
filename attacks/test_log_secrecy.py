"""NFR-2 (test T-N2): no secret, code or password is written to any log.

One service runs a full set of flows with secrets that are known to this test: passwords
(right and wrong), the TOTP secret and codes, recovery codes, the recovery token, the
session cookie and the CSRF token. Afterwards every file the service wrote (its console
log, timing and friction logs, notification log) is searched for each of them.

The search is checked on its own in tests_c/test_logsearch.py. Here two controls show
that the logs were really read and not empty."""
import secrets as secrets_module

import httpx

from .conftest import enrol_totp, new_username, register, session_login
from .logsearch import find_secrets, log_files
from .server import running_service


def test_no_secret_reaches_a_log():
    with running_service() as service:
        root = service.results_dir.parent
        known: dict[str, str] = {}
        with httpx.Client(base_url=service.base_url, timeout=30) as client:
            name = new_username()
            known["password"] = "pw " + secrets_module.token_urlsafe(12)
            known["wrong password"] = "wrong " + secrets_module.token_urlsafe(12)
            register(client, name, known["password"])

            # wrong guesses, before and after the account has a second factor
            assert session_login(client, name, known["wrong password"]).status_code == 401
            assert session_login(client, name, known["password"]).status_code == 200
            known["csrf token"] = client.headers["X-CSRF-Token"]
            known["session cookie"] = next(iter(client.cookies.jar)).value

            totp = enrol_totp(client)
            known["totp secret"] = totp.secret
            codes = client.post("/recovery/codes")
            assert codes.status_code == 200, codes.text
            recovery_code = codes.json()["codes"][0]
            known["recovery code"] = recovery_code
            known["recovery code, no dashes"] = recovery_code.replace("-", "")

            # a login with password and code, and a wrong code
            with httpx.Client(base_url=service.base_url, timeout=30) as other:
                r = other.post("/session/login/password", json={"username": name, "password": known["password"]})
                assert r.status_code == 200, r.text
                wrong = "000000" if totp.now() != "000000" else "111111"
                known["wrong totp code"] = wrong
                other.post("/session/login/totp", json={"code": wrong})
                known["totp code used"] = totp.now()
                other.post("/session/login/totp", json={"code": known["totp code used"]})

            # recovery: start with a right code, then try to finish before the waiting period ends
            with httpx.Client(base_url=service.base_url, timeout=30) as stranger:
                r = stranger.post("/recovery/start", json={"username": name, "code": recovery_code})
                assert r.status_code == 202, r.text
                known["recovery token"] = r.json()["token"]
                known["new password"] = "new " + secrets_module.token_urlsafe(12)
                stranger.post("/recovery/complete", json={
                    "recovery_id": r.json()["recovery_id"], "token": known["recovery token"],
                    "new_password": known["new password"]})
                known["wrong recovery code"] = "ZZZZ-YYYY-XXXX"
                stranger.post("/recovery/start", json={"username": name, "code": known["wrong recovery code"]})

        # controls: the files were read, and they hold what a log should hold
        files = {p.name for p in log_files(root)}
        assert {"server.log", "server_timing.jsonl", "notifications.log"} <= files, files
        assert "/session/login/password" in (root / "server.log").read_text(encoding="utf-8", errors="replace")
        assert len(known) >= 10

        assert find_secrets(root, known) == []

        # positive control, same code path: a secret planted in that folder is found
        (root / "planted.log").write_text("oops " + known["password"], encoding="utf-8")
        assert find_secrets(root, {"password": known["password"]}) == [("password", "planted.log")]
