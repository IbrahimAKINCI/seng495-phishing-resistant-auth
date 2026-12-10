from sqlalchemy import Float, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.db import Base


class FrictionRun(Base):
    """Issue #11: a run the client registered before sending friction events. Events are
    accepted only with the run's token, for a limited time and up to a limited count."""

    __tablename__ = "friction_runs"

    run_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    token_hash: Mapped[str] = mapped_column(String(64))
    ip: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[float] = mapped_column(Float)
    events: Mapped[int] = mapped_column(Integer, default=0)
