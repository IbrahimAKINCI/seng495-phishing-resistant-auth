"""The two log formats from Section 8 of the requirements. Module C reads these files.

Friction log (results/friction.jsonl), one line per client event:
    run_id, flow, method, event (flow_start | step | keystroke | error | flow_end), t_ms, detail

Issue #11: the friction log is only written for a registered run. The client first calls
POST /metrics/runs with its run_id and gets a token; POST /metrics/events must carry that
token, and every event in it must belong to that run. Limits: RUNS_MAX_PER_IP new runs per
address in 15 minutes, events accepted for RUN_TTL_SECONDS after the run started, at most
MAX_EVENTS_PER_RUN events per run and 500 per request. So a stranger cannot add events to
a run they did not start (the harness's run ids are random) and cannot fill the disk.

Server timing log (results/server_timing.jsonl), one line per authentication request:
    request_id, endpoint, method, status, server_ms
"""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import update
from sqlalchemy.orm import Session as DbSession
from starlette.middleware.base import BaseHTTPMiddleware

from app.auth import ratelimit
from app.auth.clock import clock
from app.auth.db import get_db
from app.auth.errors import AuthError, too_many

from .models import FrictionRun

RESULTS_DIR = Path(os.environ.get("AUTH_RESULTS_DIR", "results"))
FRICTION_FILE = "friction.jsonl"
TIMING_FILE = "server_timing.jsonl"

_lock = threading.Lock()

RUNS_MAX_PER_IP = 60
RUN_TTL_SECONDS = 2 * 3600
MAX_EVENTS_PER_RUN = 5000
RUN_REJECTED = "Friction events rejected."


def _append(name: str, rows: list[dict]) -> None:
    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    with _lock, (RESULTS_DIR / name).open("a", encoding="utf-8") as f:
        for row in rows:
            f.write(json.dumps(row) + "\n")


# ---------- friction events from the client ----------

class FrictionEvent(BaseModel):
    run_id: str = Field(max_length=64)
    flow: str = Field(max_length=64)          # e.g. "login", "register", "totp_enrol"
    method: str = Field(max_length=32)        # "password", "password+totp", "passkey", "recovery"
    event: Literal["flow_start", "step", "keystroke", "error", "flow_end"]
    t_ms: float
    detail: str = Field(default="", max_length=128)


class FrictionBatch(BaseModel):
    token: str = Field(default="", max_length=128)
    events: list[FrictionEvent] = Field(max_length=500)


class NewRun(BaseModel):
    run_id: str = Field(min_length=1, max_length=64)


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


router = APIRouter(prefix="/metrics", tags=["Module B - friction log"])


@router.post("/runs", status_code=201)
def start_run(body: NewRun, request: Request, db: DbSession = Depends(get_db)):
    ip = _ip(request)
    if db.get(FrictionRun, body.run_id) is not None:
        raise AuthError(409, "This run id is already in use.")
    if not ratelimit.allow(db, f"friction-run:{ip}", RUNS_MAX_PER_IP):
        raise too_many()
    token = secrets.token_urlsafe(32)
    db.add(FrictionRun(run_id=body.run_id, token_hash=_hash(token), ip=ip, created_at=clock.now(), events=0))
    db.commit()
    return {"run_id": body.run_id, "token": token}


@router.post("/events", status_code=204)
def friction_events(batch: FrictionBatch, db: DbSession = Depends(get_db)):
    run_ids = {e.run_id for e in batch.events}
    if len(run_ids) != 1:
        raise AuthError(400, RUN_REJECTED)
    run = db.get(FrictionRun, run_ids.pop())
    if run is None or not hmac.compare_digest(run.token_hash, _hash(batch.token)):
        raise AuthError(403, RUN_REJECTED)
    if clock.now() > run.created_at + RUN_TTL_SECONDS:
        raise AuthError(403, RUN_REJECTED)
    # one atomic UPDATE, so two requests at once cannot both pass the limit
    n = len(batch.events)
    counted = db.execute(update(FrictionRun).where(
        FrictionRun.run_id == run.run_id, FrictionRun.events + n <= MAX_EVENTS_PER_RUN
    ).values(events=FrictionRun.events + n)).rowcount
    db.commit()
    if counted != 1:
        raise AuthError(429, RUN_REJECTED)
    _append(FRICTION_FILE, [e.model_dump() for e in batch.events])


# ---------- server timing ----------

TIMED_PREFIXES = ("/auth/", "/session/login/", "/recovery/start", "/recovery/complete")


def _auth_method(path: str) -> str:
    if "passkey" in path or "webauthn" in path:
        return "passkey"
    if "totp" in path:
        return "totp"
    if "recovery" in path:
        return "recovery"
    if "password" in path or "register" in path:
        return "password"
    return "other"


class ServerTimingMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        if not request.url.path.startswith(TIMED_PREFIXES):
            return await call_next(request)
        started = time.perf_counter()
        response = await call_next(request)
        _append(TIMING_FILE, [{
            "request_id": secrets.token_hex(8),
            "endpoint": request.url.path,
            "method": _auth_method(request.url.path),
            "status": response.status_code,
            "server_ms": round((time.perf_counter() - started) * 1000, 3),
        }])
        return response
