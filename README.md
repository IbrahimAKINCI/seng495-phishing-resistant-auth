# Phishing-Resistant Authentication Service

SENG 495/496 Senior Design Project. A web authentication service supporting passwords,
TOTP and passkeys (WebAuthn), together with session management, account recovery and
an automated adversarial test suite.

**Stack:** Python, FastAPI, SQLite, pytest (served with uvicorn).

| Module | Topic | Owner | Folders |
| --- | --- | --- | --- |
| A | Authentication service core | Abdirahman Ahmed HUSSEIN | `app/auth/`, `policy/`, `tests/` |
| B | Sessions, recovery and client | Abdulaziz ALIOGLU | `app/sessions/`, `app/recovery/`, `app/friction/`, `web/`, `tests_b/` |
| C | Adversarial test suite and evaluation | Ibrahim Said AKINCI | `attacks/`, `harness/`, `tests_c/` (see `README_C.md`) |

Shared: `app/main.py`, `tests_e2e/`, `requirements.txt`, `pytest.ini`, `.github/`.

## Getting started

```
git clone https://github.com/IbrahimAKINCI/seng495-phishing-resistant-auth.git
cd seng495-phishing-resistant-auth

python -m venv .venv
# Windows:   .venv\Scripts\activate
# Linux/macOS:  source .venv/bin/activate

pip install -r requirements.txt
python -m playwright install chromium   # once, for the browser tests
cp .env.example .env        # then put your own SECRET_KEY in .env
```

## Start everything with Docker

```
docker compose up --build
```

This starts the service on http://localhost:8001 and runs the whole test suite once in a
second container (look for the `tests` lines in the output). No Python or browser is needed
on the machine. Attack results are written to `results/`. Stop with `Ctrl+C`; the database
stays in a Docker volume (`docker compose down -v` deletes it).

## Run the service

```
uvicorn app.main:app --reload --port 8001
```

- Service (web client): http://localhost:8001
- Health check: http://localhost:8001/health
- Interactive API documentation: http://localhost:8001/docs

Use `localhost`, not `127.0.0.1`: passkeys are bound to `localhost` and the port must
match `AUTH_EXPECTED_ORIGIN` (default `http://localhost:8001`). On Windows a real
passkey works with Windows Hello.

## Run the tests

```
pytest                     # everything
pytest tests               # Module A
pytest tests_b             # Module B
pytest attacks             # Module C attacks
pytest tests_c             # Module C tools (statistics, log readers)
pytest tests_e2e           # real Chrome, all three methods (Week 9 gate)
pytest tests tests_b --cov=app   # coverage of Module A and B (CI requires 80%)
python -m harness.report   # table of attack results (Module C)
python -m harness.friction_campaign   # steps and times per method (Module C)
python -m harness.stuffing_campaign   # 1,000 generated pairs, guesses per hour (Module C)
```

### Continuous integration (CI)

GitHub Actions (`.github/workflows/tests.yml`) runs `pytest -q` on every push and every
pull request. The result shows as a green check or a red cross on the pull request.

- Which folders run is set by `testpaths` in `pytest.ini`. A new test folder must be added there.
- Keep slow measurement campaigns out of CI: they are scripts, run by hand.
- An attack test that exposes a known, still open bug is marked
  `@pytest.mark.xfail(reason="Issue #N")`, so CI stays green and the finding stays on record.
- Merge a pull request only when its CI check is green.

## Repository rules

- Never commit `.env` or any `.db` file.
- Every member commits to this repository from the first week; contribution is assessed from the history.
- Results in reports are produced by scripts, never typed by hand.
- Parts of the code and documentation were written with the help of an AI assistant (Claude Code). The team reviewed all of it and is responsible for it.

## How the modules connect (Section 8 of the requirements)

- Module A checks credentials and returns a result. It never sets cookies.
- Module B's `/session/login/*` routes call Module A, then create the session and set the cookie.
- Module A's protected routes get the logged-in user from Module B through
  `app.dependency_overrides[get_current_user_id] = session_user_id` in `app/main.py`.
- Module B writes `results/friction.jsonl` and `results/server_timing.jsonl`. Module C reads them.

## Status (Semester 1)

| Week | Module A | Module B | Module C |
| --- | --- | --- | --- |
| 5 | Registration, Argon2id password login | Session issue and validation | Results recorder, statistics, log readers |
| 6 | TOTP with time window and reuse prevention | Client screens for registration and login | OTP replay test |
| 7 | Passkey registration, challenge and origin checks | Expiry, revocation, logout across devices | Session fixation and token reuse tests |
| 8 | Passkey login, checked with Chrome's virtual authenticator | Recovery flow and its threat | Origin mismatch test |
| 9 | Origin check shown in a real browser | Revoked session rejected on every endpoint | First results table |
| 10 | Rate limiting | Fatigue scenario | Friction measurements; CSRF, fatigue, phishing relay and credential stuffing tests |
| 11 | Credential management | Recovery hardening | Server time measurements (open: #63, #64, #65) |

Open problems are tracked as [GitHub issues](https://github.com/IbrahimAKINCI/seng495-phishing-resistant-auth/issues).

## Module B decisions

- **Recovery removes passkeys (Issue #14).** Completing a recovery ends every session,
  removes TOTP *and* passkeys, and sets a new password. Recovery is for a lost or stolen
  device, and a passkey on that device would otherwise still log in. The cost: someone who
  only forgot the password must add their passkeys again after recovering.
- **Recovery requests expire (Issue #12).** After the 24-hour wait a request can be
  completed for 24 more hours (`COMPLETE_WINDOW`), then it is marked `expired`.
- **One recovery at a time (Issue #34).** Completing a recovery cancels every other pending
  request of that account, so a code stolen earlier cannot be used afterwards.
- **Recovery limits and codes (Issues #47, #48, #49).** A code is claimed with one atomic
  update, so it starts one recovery even when sent many times at once. Wrong codes are
  limited per address (20 in 15 minutes), not per name, so a stranger cannot block the
  owner's recovery; with about 60 bits per code, guessing from one address is hopeless.
  Completing a recovery also ends the remaining codes; the user creates new ones.
- **Recovery under strict policies (Issue #50).** After a recovery the account has only a
  password. When the policy does not accept that on its own, `/session/me` lists what to
  add (`setup_required`: passkey or TOTP) and the home page asks for it during the
  session the recovery gave.
- **Fatigue scenario (week 10).** None of the methods has a push approval, so repeated
  logins cannot wear the user down; the risk is that the owner never learns the password is
  known. Every correct password that ends in a TOTP prompt is recorded
  (`app/sessions/fatigue.py`), through either login route (Issue #46). Three unfinished prompts within 10 minutes send the owner one
  notification for that burst, and the home page lists unfinished sign-ins of the last 24
  hours with time and address. Nothing is blocked, so knowing the password is not enough to
  lock the owner out.
- **Friction runs (Issue #11).** The client registers its run (`POST /metrics/runs`) and gets
  a token; `POST /metrics/events` only accepts events of that run with that token. New runs
  are limited per address, and each run takes events for 2 hours and at most 5000 events.
- **Security headers (Issue #35).** Every response has `Content-Security-Policy`
  (`default-src 'self'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`,
  `X-Content-Type-Options: nosniff` and `Referrer-Policy: no-referrer`
  (`app/security_headers.py`). The page scripts are in `web/*.js`, so no inline script is
  needed. `/docs` and `/redoc` get no CSP because they load from a CDN; whether they stay
  open in the final delivery is still to be decided.

## Settings

Numbers from the requirements: `app/auth/config.py`, `app/sessions/config.py`,
`app/recovery/service.py`. Environment variables: `DATABASE_URL`, `TOTP_ENC_KEY`,
`AUTH_RP_ID`, `AUTH_EXPECTED_ORIGIN`, `AUTH_POLICY_PATH`, `AUTH_RESULTS_DIR`,
`SESSION_COOKIE_SECURE`.

## Known limits

- **Client address behind a proxy.** Every per-address limit (failed logins, registration,
  passkey options) uses the address of whoever opened the connection
  (`request.client.host`, see `_ip` in `app/auth/router.py`). Behind a reverse proxy or
  load balancer that is the proxy, so all users would share one address and one limit.
  The service does not read `X-Forwarded-For`, because any client can set that header.
  If it is ever deployed behind a proxy, run uvicorn with
  `--proxy-headers --forwarded-allow-ips=<proxy address>` so the real address is used.
- **Passkeys must be discoverable (Issue #28).** Login options never list an account's
  credential ids, because that list showed which usernames exist and have a passkey. The
  browser therefore offers the passkeys stored on the authenticator for our RP ID, and
  registration asks for a discoverable credential (`residentKey: required`). A security
  key that cannot store discoverable credentials cannot be registered. When a username is
  typed, the challenge is still tied to that account on the server (check 11).
- **Registration timing (Issue #29).** A taken name and a new name both run Argon2id and
  both end with one database commit; a new name only adds one INSERT inside that commit.
  The registration *answer* still differs (400 for a taken name, 201 for a new one); that
  is a design decision recorded in the report, not hidden by timing.
