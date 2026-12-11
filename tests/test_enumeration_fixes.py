"""Issues #28 and #29: account enumeration through Module A responses.

#28  /auth/webauthn/login/options gives the same options for every username, so the
     answer does not show which accounts exist or have a passkey.
#29  Registration does the same database work (one commit) for a taken name and for a
     new name, so the response time does not show which names are taken.
     The timing itself is measured by attacks/test_enumeration.py (Module C)."""
import pytest
from sqlalchemy import event
from sqlalchemy.orm import Session

from app.auth import config

from .conftest import PASSWORD, add_passkey, as_user, passkey_options, passkey_verify, register


# ---------- #28 ----------

def test_passkey_options_look_the_same_for_every_username(client, authenticator):
    alice = register(client, "alice")
    add_passkey(client, authenticator, alice)
    register(client, "bob")  # account without a passkey

    answers = {name: passkey_options(client, name)["options"] for name in ("alice", "bob", "nobody", None)}
    for options in answers.values():
        assert not options.get("allowCredentials")
    # same fields everywhere; only the random challenge differs
    shapes = {name: sorted(k for k in o if k != "challenge") for name, o in answers.items()}
    assert len({tuple(s) for s in shapes.values()}) == 1, shapes


def test_login_with_username_still_works_without_allow_credentials(client, authenticator):
    alice = register(client, "alice")
    add_passkey(client, authenticator, alice)
    opts = passkey_options(client, "alice")
    r = passkey_verify(client, opts["challenge_id"], authenticator.get(opts["options"]))
    assert r.status_code == 200 and r.json()["user_id"] == alice


def test_new_passkeys_must_be_discoverable(client):
    # Without allowCredentials the browser can only offer passkeys stored on the authenticator
    uid = register(client, "alice")
    r = client.post("/auth/webauthn/register/options", headers=as_user(uid))
    assert r.json()["options"]["authenticatorSelection"]["residentKey"] == "required"


# ---------- #29 ----------

@pytest.fixture
def commits():
    seen = []

    def count(session):
        seen.append(session)

    event.listen(Session, "after_commit", count)
    yield seen
    event.remove(Session, "after_commit", count)


def test_taken_and_new_name_each_commit_exactly_once(client, commits):
    register(client, "alice")
    commits.clear()
    taken = client.post("/auth/register", json={"username": "alice", "password": PASSWORD})
    assert taken.status_code == 400
    taken_commits = len(commits)

    commits.clear()
    new = client.post("/auth/register", json={"username": "carol", "password": PASSWORD})
    assert new.status_code == 201
    assert taken_commits == len(commits) == 1


def test_taken_name_attempts_still_count_towards_the_limit(client):
    register(client, "alice")
    for _ in range(config.REGISTER_MAX_PER_IP - 1):
        assert client.post("/auth/register", json={"username": "alice", "password": PASSWORD}).status_code == 400
    assert client.post("/auth/register", json={"username": "dave", "password": PASSWORD}).status_code == 429
