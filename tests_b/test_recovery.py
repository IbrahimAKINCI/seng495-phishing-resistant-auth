"""T-B7 and T-B8: recovery codes and the hardened recovery flow."""
from app.auth import config as auth_config
from app.auth.clock import clock
from app.recovery.service import CODE_COUNT, WAITING_PERIOD

from .conftest import PASSWORD, enrol_totp, login, new_browser, register

NEW_PASSWORD = "a brand new password"


def setup_codes(app):
    owner = new_browser(app)
    register(owner)
    login(owner)
    codes = owner.post("/recovery/codes").json()["codes"]
    return owner, codes


def start(app, code, username="alice"):
    return new_browser(app).post("/recovery/start", json={"username": username, "code": code})


# ---------- T-B7 ----------

def test_ten_unique_codes_shown_once(app):
    owner, codes = setup_codes(app)
    assert len(codes) == CODE_COUNT == len(set(codes))
    assert owner.get("/recovery/status").json()["codes_left"] == CODE_COUNT


def test_code_works_once(app):
    _, codes = setup_codes(app)
    assert start(app, codes[0]).status_code == 202
    assert start(app, codes[0]).status_code == 400


def test_codes_accept_lowercase_and_no_dashes(app):
    _, codes = setup_codes(app)
    assert start(app, codes[1].replace("-", "").lower()).status_code == 202


def test_new_codes_replace_old_ones(app):
    owner, old = setup_codes(app)
    owner.post("/recovery/codes")
    assert start(app, old[0]).status_code == 400


def test_wrong_code_and_unknown_user_look_the_same(app):
    setup_codes(app)
    a, b = start(app, "AAAA-BBBB-CCCC"), start(app, "AAAA-BBBB-CCCC", username="nobody")
    assert a.status_code == b.status_code == 400 and a.json() == b.json()


def test_wrong_codes_are_rate_limited_per_address(app):
    # Issue #48: the limit is per address (20 in 15 minutes), not per name
    _, codes = setup_codes(app)
    for _ in range(auth_config.RATE_MAX_FAILURES_IP):
        assert start(app, "AAAA-BBBB-CCCC").status_code == 400
    assert start(app, codes[0]).status_code == 429


def test_codes_are_stored_hashed(app):
    from sqlalchemy import select

    from app.auth.db import SessionLocal
    from app.recovery.models import RecoveryCode

    _, codes = setup_codes(app)
    with SessionLocal() as db:
        stored = db.scalars(select(RecoveryCode.code_hash)).all()
    for code in codes:
        assert all(code.replace("-", "") not in h for h in stored)


# ---------- T-B8 ----------

def test_cannot_complete_during_waiting_period(app):
    _, codes = setup_codes(app)
    r = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD - 60)
    done = new_browser(app).post("/recovery/complete", json={"recovery_id": r["recovery_id"], "token": r["token"], "new_password": NEW_PASSWORD})
    assert done.status_code == 403
    # and the password still works for the owner
    assert new_browser(app).post("/session/login/password", json={"username": "alice", "password": PASSWORD}).status_code == 200


def test_owner_is_notified_and_can_cancel(app):
    owner, codes = setup_codes(app)
    r = start(app, codes[0]).json()
    status = owner.get("/recovery/status").json()
    assert status["pending"][0]["recovery_id"] == r["recovery_id"]
    assert any("recovering your account" in n["message"] for n in owner.get("/recovery/notifications").json())
    assert (auth_config.INSTANCE_DIR / "notifications.log").exists()

    assert owner.post(f"/recovery/cancel/{r['recovery_id']}").status_code == 200
    clock.advance(WAITING_PERIOD + 1)
    done = new_browser(app).post("/recovery/complete", json={"recovery_id": r["recovery_id"], "token": r["token"], "new_password": NEW_PASSWORD})
    assert done.status_code == 400


def test_wrong_token_cannot_complete(app):
    _, codes = setup_codes(app)
    r = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + 1)
    done = new_browser(app).post("/recovery/complete", json={"recovery_id": r["recovery_id"], "token": "guess", "new_password": NEW_PASSWORD})
    assert done.status_code == 400


_TOTP = {}


def totp_now(_app):
    return _TOTP["t"].at(clock.now())


def test_completion_ends_all_sessions_removes_totp_and_sets_new_password(app):
    owner, codes = setup_codes(app)
    _TOTP["t"] = enrol_totp(owner)
    phone = new_browser(app)
    r = phone.post("/session/login/password", json={"username": "alice", "password": PASSWORD})
    assert r.json()["status"] == "totp_required"

    rec = start(app, codes[0]).json()
    # Sessions last at most 12 hours and the wait is 24, so log in again 10 minutes
    # before the end: only the recovery itself can end this session.
    clock.advance(WAITING_PERIOD - 600)
    late = new_browser(app)
    r = late.post("/session/login/password", json={"username": "alice", "password": PASSWORD})
    late.post("/session/login/totp", json={"pending_id": r.json()["pending_id"], "code": totp_now(app)})
    assert late.get("/session/me").status_code == 200
    clock.advance(601)
    recovered = new_browser(app)
    done = recovered.post("/recovery/complete", json={"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD})
    assert done.status_code == 200 and done.json()["methods"] == ["recovery"]

    assert late.get("/session/me").status_code == 401            # old sessions ended
    assert recovered.get("/session/me").json()["username"] == "alice"
    fresh = new_browser(app)
    assert fresh.post("/session/login/password", json={"username": "alice", "password": PASSWORD}).status_code == 401
    r = fresh.post("/session/login/password", json={"username": "alice", "password": NEW_PASSWORD})
    assert r.json()["status"] == "authenticated"                  # TOTP was removed


def test_recovery_cannot_be_completed_twice(app):
    _, codes = setup_codes(app)
    rec = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + 1)
    body = {"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD}
    assert new_browser(app).post("/recovery/complete", json=body).status_code == 200
    assert new_browser(app).post("/recovery/complete", json=body).status_code == 400


# ---------- Issue #12: a request expires 24 hours after the wait ----------

def test_request_expires_after_the_completion_window(app):
    from app.recovery.service import COMPLETE_WINDOW

    owner, codes = setup_codes(app)
    rec = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + COMPLETE_WINDOW + 1)
    body = {"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD}
    assert new_browser(app).post("/recovery/complete", json=body).status_code == 400
    # the owner's password still works and nothing is listed as pending any more
    login(owner)
    assert owner.get("/recovery/status").json()["pending"] == []


def test_request_can_be_completed_just_before_it_expires(app):
    from app.recovery.service import COMPLETE_WINDOW

    _, codes = setup_codes(app)
    rec = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + COMPLETE_WINDOW - 60)
    body = {"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD}
    assert new_browser(app).post("/recovery/complete", json=body).status_code == 200


# ---------- Issue #34: completing cancels the other pending requests ----------

def test_completing_cancels_other_pending_requests(app):
    owner, codes = setup_codes(app)
    attacker = start(app, codes[0]).json()       # a stolen code
    mine = start(app, codes[1]).json()
    clock.advance(WAITING_PERIOD + 5)
    new = {"new_password": NEW_PASSWORD}
    assert new_browser(app).post("/recovery/complete", json={**new, "recovery_id": mine["recovery_id"], "token": mine["token"]}).status_code == 200
    late = new_browser(app).post("/recovery/complete", json={**new, "recovery_id": attacker["recovery_id"], "token": attacker["token"]})
    assert late.status_code == 400 and "set-cookie" not in late.headers


# ---------- Issue #14: completing recovery removes passkeys ----------

def test_completion_removes_passkeys(app, authenticator):
    owner, codes = setup_codes(app)
    opts = owner.post("/auth/webauthn/register/options").json()
    cred = authenticator.create(opts["options"])
    assert owner.post("/auth/webauthn/register/verify", json={"challenge_id": opts["challenge_id"], "credential": cred}).status_code == 201

    rec = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + 1)
    recovered = new_browser(app)
    body = {"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD}
    assert recovered.post("/recovery/complete", json=body).status_code == 200

    # the passkey on the lost device no longer logs in
    device = new_browser(app)
    opts = device.post("/auth/webauthn/login/options", json={}).json()
    r = device.post("/session/login/passkey", json={"challenge_id": opts["challenge_id"], "credential": authenticator.get(opts["options"])})
    assert r.status_code == 401
    assert any("passkey" in n["message"] for n in recovered.get("/recovery/notifications").json())


# ---------- Issue #30: same database work for an unknown name ----------

def test_recovery_start_runs_the_same_queries_for_unknown_names(app):
    from sqlalchemy import event

    from app.auth.db import engine

    setup_codes(app)
    seen = []

    def count(conn, cursor, statement, *args):
        seen.append(statement.split()[0])

    event.listen(engine, "before_cursor_execute", count)
    try:
        start(app, "AAAA-BBBB-CCCC")
        existing = list(seen)
        seen.clear()
        start(app, "AAAA-BBBB-CCCC", username="nobody")
        unknown = list(seen)
    finally:
        event.remove(engine, "before_cursor_execute", count)
    assert existing == unknown



# ---------- Issues #47, #48, #49 ----------

def test_a_stranger_cannot_block_the_owners_recovery(app):
    """Issue #48: wrong codes for a name from one address do not block the owner, who
    comes from another address."""
    from app.auth.db import SessionLocal
    from app.auth.errors import AuthError
    from app.recovery import service

    _, codes = setup_codes(app)
    with SessionLocal() as db:
        for _ in range(auth_config.RATE_MAX_FAILURES_ACCOUNT + 1):
            try:
                service.start(db, "alice", "AAAA-BBBB-CCCC", ip="203.0.113.9")
            except AuthError:
                pass
        recovery_id, token, _ = service.start(db, "alice", codes[0], ip="198.51.100.7")
    assert recovery_id and token


def test_a_code_sent_many_times_at_once_starts_one_recovery(app):
    """Issue #47: requests that arrive together cannot all use one code."""
    import threading

    from app.auth.db import SessionLocal
    from app.auth.errors import AuthError
    from app.recovery import service
    from app.recovery.models import RecoveryRequest

    _, codes = setup_codes(app)
    barrier, accepted, lock = threading.Barrier(10), [], threading.Lock()

    def attempt(i):
        with SessionLocal() as db:
            barrier.wait()
            try:
                service.start(db, "alice", codes[0], ip=f"192.0.2.{i}")
                with lock:
                    accepted.append(i)
            except AuthError:
                pass

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(10)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    with SessionLocal() as db:
        pending = db.query(RecoveryRequest).filter_by(status="pending").count()
    assert len(accepted) == 1 and pending == 1


def test_completing_ends_the_remaining_codes(app):
    """Issue #49: if the codes were stolen, the thief cannot start again with the next one."""
    _, codes = setup_codes(app)
    rec = start(app, codes[0]).json()
    clock.advance(WAITING_PERIOD + 1)
    recovered = new_browser(app)
    body = {"recovery_id": rec["recovery_id"], "token": rec["token"], "new_password": NEW_PASSWORD}
    assert recovered.post("/recovery/complete", json=body).status_code == 200
    assert start(app, codes[1]).status_code == 400
    assert recovered.get("/recovery/status").json()["codes_left"] == 0
    assert any("create new ones" in n["message"] for n in recovered.get("/recovery/notifications").json())
