"""Issues #42, #43 and #44: changing the password, refusing easy passwords, and 422 answers
that do not repeat what was sent."""
import pytest

from app.auth import config

from .conftest import PASSWORD, as_user, register

NEW = "a different long phrase"


def password_login(client, username, password):
    return client.post("/auth/login/password", json={"username": username, "password": password})


# ---------- #43: common and predictable passwords ----------

@pytest.mark.parametrize("password", [
    "passwordpassword", "123456789012", "aaaaaaaaaaaa", "abcabcabcabc", "Password2026!", "qwertyuiop12",
    "987654321098", "abcdefghijkl",
])
def test_easy_passwords_are_refused_at_registration(client, password):
    r = client.post("/auth/register", json={"username": "alice", "password": password})
    assert r.status_code == 400


def test_password_containing_the_username_is_refused(client):
    r = client.post("/auth/register", json={"username": "alice_smith", "password": "alice_smith_1990"})
    assert r.status_code == 400
    r = client.post("/auth/register", json={"username": "bobbybobby12", "password": "bobbybobby12"})
    assert r.status_code == 400


def test_a_good_passphrase_is_still_accepted(client):
    assert client.post("/auth/register", json={"username": "alice", "password": "violet kettle on the moor"}).status_code == 201


def test_the_list_is_local_and_large():
    from app.auth import passwords

    common = passwords._common_passwords()
    assert len(common) == 10000 and "password" in common and "123456" in common


# ---------- #42: changing the password ----------

def test_change_password_needs_the_current_one(client):
    uid = register(client)
    r = client.post("/auth/credentials/password", json={"current_password": "not the password", "new_password": NEW},
                    headers=as_user(uid))
    assert r.status_code == 400
    r = client.post("/auth/credentials/password", json={"current_password": PASSWORD, "new_password": NEW},
                    headers=as_user(uid))
    assert r.status_code == 200
    assert password_login(client, "alice", PASSWORD).status_code == 401
    assert password_login(client, "alice", NEW).status_code == 200


def test_new_password_must_meet_the_rules(client):
    uid = register(client)
    r = client.post("/auth/credentials/password", json={"current_password": PASSWORD, "new_password": "passwordpassword"},
                    headers=as_user(uid))
    assert r.status_code == 400 and "common" in r.json()["detail"]


def test_wrong_current_passwords_count_towards_the_limit(client):
    uid = register(client)
    for _ in range(config.RATE_MAX_FAILURES_ACCOUNT):
        client.post("/auth/credentials/password", json={"current_password": "wrong one here", "new_password": NEW},
                    headers=as_user(uid))
    r = client.post("/auth/credentials/password", json={"current_password": PASSWORD, "new_password": NEW},
                    headers=as_user(uid))
    assert r.status_code == 429


def test_password_can_be_set_again_after_removing_it(client, authenticator):
    from .conftest import add_passkey

    uid = register(client)
    add_passkey(client, authenticator, uid)
    assert client.delete("/auth/credentials/password", headers=as_user(uid)).status_code == 200
    r = client.post("/auth/credentials/password", json={"new_password": NEW}, headers=as_user(uid))
    assert r.status_code == 200
    assert password_login(client, "alice", NEW).status_code == 200


def test_change_password_needs_a_login(client):
    assert client.post("/auth/credentials/password", json={"new_password": NEW}).status_code == 401


# ---------- #44: 422 answers do not repeat secrets ----------

@pytest.mark.parametrize("path, body", [
    ("/auth/login/password", {"username": "alice", "password": "S3cret-" * 50}),
    ("/auth/register", {"username": "alice", "password": "S3cret-" * 50}),
    ("/auth/login/totp", {"pending_id": "x", "code": "S3cret-" * 5}),
])
def test_validation_errors_do_not_echo_the_input(client, path, body):
    r = client.post(path, json=body)
    assert r.status_code == 422
    assert "S3cret-" not in r.text
    assert r.json()["detail"][0]["loc"][-1] in body
