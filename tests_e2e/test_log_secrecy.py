"""NFR-2 (test T-N2) for the browser flows: the password and the code that a person types
into the page must not reach any log, including the friction log that the page's own
script writes (it records the id of a field, never its value)."""
from attacks.logsearch import find_secrets, log_files

from .driver import login_with_password_and_totp


def test_typed_password_and_code_are_not_in_any_log(make_env):
    env = make_env(with_totp=True)
    code = env.totp.now()
    login_with_password_and_totp(env)
    root = env.service.results_dir.parent
    assert "friction.jsonl" in {p.name for p in log_files(root)}      # the page did write its log
    secrets = {"password": env.password, "totp secret": env.totp.secret, "totp code": code}
    assert find_secrets(root, secrets) == []
