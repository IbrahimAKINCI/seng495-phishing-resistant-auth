"""Module A business logic. The HTTP routes in router.py call these functions.

Module A never creates sessions or sets cookies (Section 8 of the requirements).
A successful login returns an AuthResult, and Module B turns it into a session."""
import os
import re
import secrets
from dataclasses import dataclass, field

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from . import config, passwords, ratelimit, totp, webauthn_service
from .clock import clock
from .errors import REGISTRATION_FAILED, AuthError, login_failed, too_many
from .models import Challenge, Passkey, TotpSecret, User
from .policy import current_policy

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,64}$")
POLICY_REFUSED = "This login method is not allowed by the current policy."


@dataclass
class AuthResult:
    user_id: int
    username: str
    methods: list[str]          # e.g. ["password"], ["password", "totp"], ["passkey"]
    user_verified: bool = False
    server_ms: float = 0.0      # filled in by the router


@dataclass
class TotpRequired:
    pending_id: str
    next: str = field(default="totp")


# ---------- FR-A1 / FR-A2: registration ----------

def register(db: Session, username: str, password: str, ip: str = "unknown") -> User:
    # Issue #7: every registration runs Argon2id, so limit how many one address can send.
    # Issue #29: the request is recorded without a commit here. Every path below ends with
    # exactly one commit (the request record, plus the new account if there is one), so a
    # new name no longer pays for an extra database write that a taken name skips.
    if not ratelimit.allow(db, f"register:{ip}", config.REGISTER_MAX_PER_IP, commit=False):
        raise too_many()
    username = (username or "").strip().lower()
    # Format errors are answered at once: the rules are public, so this reveals nothing
    # about which accounts exist.
    if not USERNAME_RE.match(username) or passwords.check_password_rules(password or "", username):
        db.commit()
        raise AuthError(400, REGISTRATION_FAILED)
    taken = db.scalar(select(User).where(User.username == username)) is not None
    # Issue #6: hash the password for a taken name too, so both paths take as long.
    password_hash = passwords.hash_password(password)
    if taken:
        db.commit()
        raise AuthError(400, REGISTRATION_FAILED)
    user = User(
        username=username,
        password_hash=password_hash,
        webauthn_user_handle=os.urandom(32),
        created_at=clock.now(),
    )
    db.add(user)
    db.commit()
    return user


def get_user(db: Session, user_id: int) -> User:
    user = db.get(User, user_id)
    if user is None:
        raise AuthError(401, "Not authenticated.")
    return user


def _find_user(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == (username or "").strip().lower()))


# ---------- FR-A2 / FR-A4 / FR-A7 / FR-A11: password login ----------

def login_password(db: Session, username: str, password: str, ip: str) -> AuthResult | TotpRequired:
    username = (username or "").strip().lower()
    policy = current_policy()
    # Issue #7: when the policy allows no password login at all (passkey_only), refuse
    # before the password is checked, so a right and a wrong password get the same answer.
    if not (policy.allows("login", "password") or policy.allows("login", "password+totp")):
        raise AuthError(403, POLICY_REFUSED)
    # Issue #41: the attempt is recorded before the password is checked (see claim_attempt);
    # it stays as the failure unless the login gets past the password.
    attempt = ratelimit.claim_attempt(db, username, ip)
    if attempt is None:
        raise too_many()

    user = _find_user(db, username)
    ok = passwords.verify_password(user.password_hash if user else None, password or "")
    if not ok:
        raise login_failed()

    if passwords.needs_rehash(user.password_hash):
        user.password_hash = passwords.hash_password(password)
        db.commit()

    has_totp = user.totp is not None and user.totp.active
    method = "password+totp" if has_totp else "password"
    if not policy.allows("login", method):
        # Issue #7: the password was right, but this account's method is not allowed
        # (for example a password-only account under passkey_with_fallback). Answer and
        # count it exactly like a wrong password, so neither the response nor the point
        # where the account gets blocked tells an attacker the password was correct.
        raise login_failed()  # the claimed attempt stays as the failure

    ratelimit.release_attempt(db, attempt)

    if has_totp:
        pending = Challenge(
            id=secrets.token_urlsafe(32),
            ceremony="totp_pending",
            user_id=user.id,
            challenge=b"",
            expires_at=clock.now() + config.PENDING_LOGIN_TTL_SECONDS,
        )
        db.add(pending)
        db.commit()
        return TotpRequired(pending_id=pending.id)

    return AuthResult(user_id=user.id, username=user.username, methods=["password"])


def login_totp(db: Session, pending_id: str, code: str, ip: str) -> AuthResult:
    pending = db.get(Challenge, pending_id or "")
    if pending is None or pending.ceremony != "totp_pending" or pending.used or clock.now() > pending.expires_at:
        raise login_failed()
    user = db.get(User, pending.user_id)
    # Issue #41: as for passwords, codes sent together cannot get past the limit
    attempt = ratelimit.claim_attempt(db, user.username, ip)
    if attempt is None:
        raise too_many()
    secret_row = user.totp
    if secret_row is None or not secret_row.active:
        ratelimit.release_attempt(db, attempt)
        raise login_failed()

    step = totp.match_step(totp.decrypt_secret(secret_row.secret_encrypted), (code or "").strip(), clock.now(), secret_row.last_used_step)
    if step is None:
        raise login_failed()  # the claimed attempt stays as the failure
    ratelimit.release_attempt(db, attempt)

    # Same race as the passkey challenge (issue #7): record the code's step and use up the
    # pending login in single UPDATEs, so two requests sent together cannot both succeed.
    code_claimed = db.execute(
        update(TotpSecret).where(TotpSecret.user_id == user.id, TotpSecret.last_used_step < step)
        .values(last_used_step=step)
    ).rowcount == 1
    pending_claimed = db.execute(
        update(Challenge).where(Challenge.id == pending.id, Challenge.used.is_(False)).values(used=True)
    ).rowcount == 1
    if not (code_claimed and pending_claimed):
        db.rollback()
        raise login_failed()
    db.commit()
    return AuthResult(user_id=user.id, username=user.username, methods=["password", "totp"])


# ---------- FR-A3: TOTP enrolment ----------

def totp_enroll_start(db: Session, user: User) -> dict:
    if user.totp is not None and user.totp.active:
        raise AuthError(400, "TOTP is already active. Remove it first to enrol a new one.")
    secret = totp.new_secret()
    if user.totp is None:
        user.totp = TotpSecret(secret_encrypted=totp.encrypt_secret(secret), active=False, last_used_step=-1)
    else:
        user.totp.secret_encrypted = totp.encrypt_secret(secret)
        user.totp.last_used_step = -1
    db.commit()
    uri = totp.provisioning_uri(secret, user.username)
    return {"otpauth_uri": uri, "qr_png_base64": totp.qr_png_base64(uri)}


def totp_enroll_confirm(db: Session, user: User, code: str) -> None:
    row = user.totp
    if row is None or row.active:
        raise AuthError(400, "No TOTP enrolment in progress.")
    step = totp.match_step(totp.decrypt_secret(row.secret_encrypted), (code or "").strip(), clock.now(), row.last_used_step)
    if step is None:
        raise AuthError(400, "Code is not correct.")
    row.active = True
    row.last_used_step = step  # the confirmation code cannot be used to log in
    db.commit()


# ---------- FR-A5: passkeys ----------

def passkey_register_options(db: Session, user: User) -> tuple[dict, str]:
    return webauthn_service.register_options(db, user, current_policy().rule("add_credential").require_uv)


def passkey_register_verify(db: Session, user: User, challenge_id: str, credential: dict, name: str) -> Passkey:
    return webauthn_service.register_verify(
        db, user, challenge_id, credential, name, current_policy().rule("add_credential").require_uv
    )


def passkey_login_options(db: Session, username: str | None, ip: str = "unknown") -> tuple[dict, str]:
    # Issue #7: every call stores a challenge, so limit how many one address can ask for
    if not ratelimit.allow(db, f"passkey-options:{ip}", config.PASSKEY_OPTIONS_MAX_PER_IP):
        raise too_many()
    user = _find_user(db, username) if username else None
    # Issue #28: every username gets the same usernameless options, so the response does not
    # reveal whether the account exists or has a passkey
    return webauthn_service.login_options(db, user, current_policy().rule("login").require_uv)


def passkey_login_verify(db: Session, challenge_id: str, credential: dict, ip: str) -> AuthResult:
    policy = current_policy()
    # A failed passkey login is not tied to an account (the credential may be unknown), so
    # only the per-address limit applies. A shared account key here would let any 5
    # failures block passkey login for every user (Issue #5).
    if ratelimit.is_ip_blocked(db, ip):
        raise too_many()
    if not policy.allows("login", "passkey"):
        raise AuthError(403, POLICY_REFUSED)
    try:
        passkey, uv = webauthn_service.login_verify(db, challenge_id, credential, policy.rule("login").require_uv)
    except AuthError:
        ratelimit.record_failure(db, "(passkey)", ip)
        raise
    user = db.get(User, passkey.user_id)
    return AuthResult(user_id=user.id, username=user.username, methods=["passkey"], user_verified=uv)


# ---------- FR-A6: credential management ----------

def list_credentials(user: User) -> dict:
    return {
        "password": user.password_hash is not None,
        "totp": user.totp is not None and user.totp.active,
        "passkeys": [
            {"id": p.id, "name": p.name, "created_at": p.created_at, "last_used_at": p.last_used_at}
            for p in user.passkeys
        ],
    }


def _primary_count(user: User) -> int:
    """Password and passkeys can each log in on their own. TOTP cannot, so it does not count."""
    return (1 if user.password_hash is not None else 0) + len(user.passkeys)


def _get_own_passkey(db: Session, user: User, passkey_id: int) -> Passkey:
    p = db.get(Passkey, passkey_id)
    if p is None or p.user_id != user.id:
        raise AuthError(404, "Credential not found.")
    return p


def rename_passkey(db: Session, user: User, passkey_id: int, name: str) -> None:
    p = _get_own_passkey(db, user, passkey_id)
    name = (name or "").strip()
    if not 1 <= len(name) <= 64:
        raise AuthError(400, "Name must be 1 to 64 characters.")
    p.name = name
    db.commit()


def delete_passkey(db: Session, user: User, passkey_id: int) -> None:
    p = _get_own_passkey(db, user, passkey_id)
    if _primary_count(user) <= 1:
        raise AuthError(400, "You cannot delete your last credential.")
    db.delete(p)
    db.commit()
    db.refresh(user)


def delete_password(db: Session, user: User) -> None:
    if user.password_hash is None:
        raise AuthError(404, "Credential not found.")
    if _primary_count(user) <= 1:
        raise AuthError(400, "You cannot delete your last credential.")
    user.password_hash = None
    if user.totp is not None:  # TOTP is a second factor for the password, so it goes too
        db.delete(user.totp)
    db.commit()
    db.refresh(user)


def change_password(db: Session, user: User, current_password: str | None, new_password: str, ip: str) -> None:
    """Issue #42 (ASVS Level 2, NFR-3): a logged-in user changes the password, or sets one
    again after removing it. With a password set, the current one must be given; a wrong
    one counts as a failed login (FR-A7), so this route cannot be used to guess it."""
    if user.password_hash is not None:
        attempt = ratelimit.claim_attempt(db, user.username, ip)
        if attempt is None:
            raise too_many()
        if not passwords.verify_password(user.password_hash, current_password or ""):
            raise AuthError(400, "The current password is not correct.")  # the attempt stays as a failure
        ratelimit.release_attempt(db, attempt)
    problem = passwords.check_password_rules(new_password or "", user.username)
    if problem:
        raise AuthError(400, problem)
    user.password_hash = passwords.hash_password(new_password)
    db.commit()


def delete_totp(db: Session, user: User) -> None:
    if user.totp is None:
        raise AuthError(404, "Credential not found.")
    db.delete(user.totp)
    db.commit()
    db.refresh(user)
