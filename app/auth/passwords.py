"""FR-A2: password hashing with Argon2id, and the rules a new password must meet."""
import string
from functools import lru_cache
from pathlib import Path
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from . import config

hasher = PasswordHasher(
    time_cost=config.ARGON2_TIME_COST,
    memory_cost=config.ARGON2_MEMORY_KIB,
    parallelism=config.ARGON2_PARALLELISM,
    hash_len=config.ARGON2_HASH_LEN,
    salt_len=config.ARGON2_SALT_LEN,
    type=Type.ID,
)

# Used when the username does not exist, so the response takes as long as for a
# real account and timing does not reveal which accounts exist (NFR-1, FR-C9).
_DUMMY_HASH = hasher.hash("dummy-password-for-timing")


def hash_password(password: str) -> str:
    return hasher.hash(password)


def verify_password(stored_hash: str | None, password: str) -> bool:
    if stored_hash is None:
        _burn_time(password)
        return False
    try:
        return hasher.verify(stored_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def _burn_time(password: str) -> None:
    try:
        hasher.verify(_DUMMY_HASH, password + "x")
    except VerifyMismatchError:
        pass


def needs_rehash(stored_hash: str) -> bool:
    return hasher.check_needs_rehash(stored_hash)


COMMON_PASSWORDS_FILE = Path(__file__).with_name("common_passwords.txt")
TOO_COMMON = "This password is too common or too easy to guess. Choose another one."
CONTAINS_USERNAME = "The password must not contain your username."


@lru_cache(maxsize=1)
def _common_passwords() -> frozenset[str]:
    lines = COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(line.strip() for line in lines if line.strip() and not line.startswith("#"))


def _is_repeated(p: str) -> bool:
    """`aaaaaaaaaaaa`, `passwordpassword`, `abcabcabcabc`: one short part said again."""
    return any(len(p) % n == 0 and p == p[:n] * (len(p) // n) for n in range(1, len(p) // 2 + 1))


def _is_sequence(p: str) -> bool:
    """`123456789012`, `987654321098`, `abcdefghijkl`: each character one step from the last."""
    for alphabet in (string.digits, string.ascii_lowercase):
        if all(c in alphabet for c in p):
            steps = {(alphabet.index(b) - alphabet.index(a)) % len(alphabet) for a, b in zip(p, p[1:])}
            if steps in ({1}, {len(alphabet) - 1}):
                return True
    return False


def check_password_rules(password: str, username: str | None = None) -> str | None:
    """Returns an error message, or None if the password is acceptable.

    Issue #43 (ASVS Level 2, NFR-3): besides the length, a password is refused when it is
    one of the 10,000 most common passwords (also with digits or symbols added before or
    after, as in `Password2026!`), one character or part repeated, a run like `123456789012`,
    or when it contains the username. The list is a local file; no outside service is asked."""
    if len(password) < config.PASSWORD_MIN_LENGTH:
        return f"Password must be at least {config.PASSWORD_MIN_LENGTH} characters."
    if len(password) > config.PASSWORD_MAX_LENGTH:
        return f"Password must be at most {config.PASSWORD_MAX_LENGTH} characters."
    p = password.lower()
    core = p.strip(string.digits + string.punctuation + " ")
    common = _common_passwords()
    if p in common or (len(core) >= 4 and core in common) or _is_repeated(p) or _is_sequence(p):
        return TOO_COMMON
    name = (username or "").strip().lower()
    if len(name) >= 3 and name in p:
        return CONTAINS_USERNAME
    return None
