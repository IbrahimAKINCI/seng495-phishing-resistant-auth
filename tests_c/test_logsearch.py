"""The log search is checked on logs whose content is known: a search that cannot find
a planted secret would make 'nothing found' mean nothing (NFR-2)."""
import json
from urllib.parse import quote_plus

from attacks import logsearch

SECRET = 'pa ss"word&1'


def test_a_planted_secret_is_found_in_each_form(tmp_path):
    (tmp_path / "plain.log").write_text(f"login with {SECRET}\n", encoding="utf-8")
    (tmp_path / "query.log").write_text(f"GET /x?p={quote_plus(SECRET)} 200\n", encoding="utf-8")
    (tmp_path / "body.jsonl").write_text(json.dumps({"password": SECRET}) + "\n", encoding="utf-8")
    (tmp_path / "clean.log").write_text("nothing here\n", encoding="utf-8")
    hits = logsearch.find_secrets(tmp_path, {"password": SECRET})
    assert sorted(file for _, file in hits) == ["body.jsonl", "plain.log", "query.log"]


def test_a_secret_in_a_subfolder_is_found_and_other_secrets_are_not_reported(tmp_path):
    (tmp_path / "results").mkdir()
    (tmp_path / "results" / "t.jsonl").write_text("code 123456\n", encoding="utf-8")
    hits = logsearch.find_secrets(tmp_path, {"code": "123456", "other": "999999"})
    assert hits == [("code", str(__import__("pathlib").Path("results") / "t.jsonl"))]


def test_the_database_is_not_a_log(tmp_path):
    (tmp_path / "service.db").write_bytes(b"hash of 123456")
    assert logsearch.find_secrets(tmp_path, {"code": "123456"}) == []
    assert logsearch.log_files(tmp_path) == []
