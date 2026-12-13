"""Integration tests for FastAPI dashboard, report, SARIF, and auditd parsing endpoints."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from runtime_sentinel.api import create_app

REPO_ROOT = Path(__file__).resolve().parents[1]
client = TestClient(create_app(REPO_ROOT / "rules", REPO_ROOT / "datasets"))


def test_dashboard_rules_report_and_sarif() -> None:
    home = client.get("/")
    assert home.status_code == 200
    assert "Container Runtime Sentinel" in home.text

    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    rules = client.get("/api/rules").json()
    assert len(rules) == 7

    rep = client.get("/api/report").json()
    assert rep["ci_passed"] is True
    assert rep["passed_rules"] == 7

    sarif = client.get("/api/sarif").json()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 15


def test_raw_auditd_parsing_endpoint() -> None:
    sample = client.get("/api/sample-auditd").json()["raw_text"]
    assert "type=SYSCALL" in sample

    resp = client.post("/api/parse-auditd", json={"raw_text": sample})
    assert resp.status_code == 200
    data = resp.json()
    assert data["event_count"] == 2
    matched_ids = {m["rule_id"] for ev in data["events"] for m in ev["matched_rules"]}
    assert "FALCO-002" in matched_ids
    assert "FALCO-003" in matched_ids
