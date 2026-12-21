"""ASVS V7.3.1: log entries cannot be forged. A request that carries line breaks must not
make a log line that looks like a different entry.

Each log is read line by line after hostile requests: the console log must hold only lines
the service itself writes, and the JSON logs must hold one valid JSON object per line."""
import json

import httpx

from .server import running_service

FORGED = "FORGED-ENTRY"
KNOWN_START = ("INFO:", "WARNING:", "ERROR:", "DEBUG:", "CRITICAL:", "Traceback")


def test_line_breaks_in_requests_cannot_forge_log_lines():
    with running_service() as service:
        with httpx.Client(base_url=service.base_url, timeout=30) as client:
            client.get(f"/x%0d%0a{FORGED}%20injected")                        # in the path
            client.get("/health", params={"q": f"a\r\n{FORGED} in query"})    # in the query
            client.post("/auth/login/password", json={"username": f"bob\r\n{FORGED}", "password": "whatever-pass-123"})
            client.post("/recovery/start", json={"username": f"bob\n{FORGED}", "code": "AAAA-BBBB-CCCC"})
            run = client.post("/metrics/runs", json={"run_id": "inj-1"}).json()
            event = {"run_id": "inj-1", "flow": "login", "method": "password", "event": "step", "t_ms": 1.0,
                     "detail": f"x\n{FORGED}"}
            assert client.post("/metrics/events", json={"token": run["token"], "events": [event]}).status_code == 204

        root = service.results_dir.parent
        console = (root / "server.log").read_text(encoding="utf-8", errors="replace").splitlines()
        assert len(console) > 5
        assert [line for line in console if line.strip() and not line.startswith(KNOWN_START + (" ",))] == []
        assert not any(line.startswith(FORGED) for line in console)

        checked = 0
        for path in service.results_dir.glob("*.jsonl"):
            for line in path.read_text(encoding="utf-8").splitlines():
                assert isinstance(json.loads(line), dict), path.name     # every line is one object
                checked += 1
        assert checked >= 2                                              # control: the logs were read
        assert FORGED in (service.results_dir / "friction.jsonl").read_text(encoding="utf-8")   # control: it was logged, escaped
