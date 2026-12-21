"""Searches every log a service wrote for known secrets (NFR-2, test T-N2).

A secret can be written in a log as it is, URL-encoded (a query string) or JSON-escaped
(a log line that holds a request body), so each of these forms is searched. Files that
are not logs (the SQLite database and its journal files) are skipped.

The result names the secret and the file, never the secret itself, so a failing test does
not copy a password into the test report."""
import json
from pathlib import Path
from urllib.parse import quote, quote_plus

NOT_LOGS = (".db", ".db-journal", ".db-wal", ".db-shm", ".sqlite", ".sqlite3")


def forms(secret: str) -> set[bytes]:
    variants = {secret, quote(secret, safe=""), quote_plus(secret), json.dumps(secret)[1:-1]}
    return {v.encode("utf-8") for v in variants if v}


def log_files(root: Path) -> list[Path]:
    return sorted(p for p in root.rglob("*") if p.is_file() and not p.name.endswith(NOT_LOGS))


def find_secrets(root: Path, secrets: dict[str, str]) -> list[tuple[str, str]]:
    """secrets: a label (for the report) -> the secret. Returns (label, file) for every hit."""
    hits = []
    for path in log_files(root):
        data = path.read_bytes()
        for label, secret in secrets.items():
            if any(form in data for form in forms(secret)):
                hits.append((label, str(path.relative_to(root))))
    return hits
