"""Week 10: the fatigue scenario (FR-C5), Module B's side.

A fatigue attack sends the user prompt after prompt until they approve one. None of our
methods has a push approval: a TOTP prompt appears only on the screen of whoever typed
the password, and a passkey prompt only on the device where the login starts. So
repeated attempts cannot wear the user down, but they used to reach the user not at
all: someone who knew the password could start login after login and the owner never
learned that the password was known.

Now every correct password that ends in a TOTP prompt is recorded here. When an account
has FATIGUE_THRESHOLD unfinished prompts within FATIGUE_WINDOW, the owner gets ONE
notification for that burst (not one per attempt, which would itself be a flood), and
the home page lists the unfinished sign-ins with their time and address. Nothing is
blocked: a block here would let anyone who knows the password lock the owner out.
Wrong codes are already limited by FR-A7."""
from sqlalchemy import Boolean, Float, ForeignKey, Integer, String, func, select, update
from sqlalchemy.orm import Mapped, Session as DbSession, mapped_column

from app.auth import hooks
from app.auth.clock import clock
from app.auth.db import Base
from app.auth.models import Challenge

FATIGUE_WINDOW = 10 * 60      # the FR-C5 scenario: 20 attempts within 10 minutes
FATIGUE_THRESHOLD = 3         # unfinished prompts in the window before the owner is told
SHOWN_FOR = 24 * 3600         # how long unfinished sign-ins stay listed on the home page

ALERT = ("Your password was entered correctly {n} times in the last 10 minutes, but the "
         "sign-in was not finished with your authenticator code. If this was not you, "
         "someone knows your password: your code stopped them. Remove the password and use "
         "a passkey, or start account recovery to set a new one.")


class LoginPrompt(Base):
    """One TOTP prompt: a correct password that is waiting for its code."""

    __tablename__ = "login_prompts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    pending_id: Mapped[str] = mapped_column(String(64), unique=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    ip: Mapped[str] = mapped_column(String(64))
    at: Mapped[float] = mapped_column(Float, index=True)
    completed: Mapped[bool] = mapped_column(Boolean, default=False)
    alerted: Mapped[bool] = mapped_column(Boolean, default=False)


def _unfinished(user_id: int, since: float):
    return (LoginPrompt.user_id == user_id, LoginPrompt.completed.is_(False), LoginPrompt.at >= since)


def record_prompt(db: DbSession, pending_id: str, ip: str) -> None:
    """Called when a correct password ends in a TOTP prompt."""
    from app.recovery.service import notify  # Module B's owner notification (FR-B8)

    pending = db.get(Challenge, pending_id)
    if pending is None or pending.user_id is None:
        return
    now = clock.now()
    db.add(LoginPrompt(pending_id=pending_id, user_id=pending.user_id, ip=ip, at=now))
    db.commit()
    since = now - FATIGUE_WINDOW
    count = db.scalar(select(func.count()).select_from(LoginPrompt).where(*_unfinished(pending.user_id, since)))
    already = db.scalar(select(func.count()).select_from(LoginPrompt).where(
        LoginPrompt.user_id == pending.user_id, LoginPrompt.at >= since, LoginPrompt.alerted.is_(True)))
    if count >= FATIGUE_THRESHOLD and not already:
        db.execute(update(LoginPrompt).where(*_unfinished(pending.user_id, since)).values(alerted=True))
        db.commit()
        notify(db, pending.user_id, ALERT.format(n=count))


def complete(db: DbSession, pending_id: str) -> None:
    """Called after the code was right: this prompt was the owner's own sign-in."""
    db.execute(update(LoginPrompt).where(LoginPrompt.pending_id == pending_id).values(completed=True))
    db.commit()


def unfinished_for(db: DbSession, user_id: int) -> list[LoginPrompt]:
    return db.scalars(select(LoginPrompt).where(*_unfinished(user_id, clock.now() - SHOWN_FOR))
                      .order_by(LoginPrompt.at.desc())).all()


# Issue #46: Module A's /auth/login/* routes report their TOTP prompts here too, so the
# owner is told whichever login route an attacker uses.
hooks.on_totp_prompt.append(record_prompt)
hooks.on_totp_complete.append(complete)
