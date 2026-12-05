"""Verify that the dashboard refuses altered logs and counts tool calls."""
from types import SimpleNamespace

from starlette.testclient import TestClient

from mybroker import audit
from mybroker.dashboard import create_app


def test_activity_requires_valid_log(monkeypatch, tmp_path):
    log = tmp_path / "activity.jsonl"
    monkeypatch.setattr(audit, "LOG", log)
    monkeypatch.setattr(audit, "KEY", tmp_path / "private.pem")
    call = SimpleNamespace(run_id="run", agent="finance", tool="list_invoices", args={}, resource="finance.invoices", action="read")
    audit.append_event(call, {"decision": "ALLOW", "reason": "permitted", "executed": True})
    client = TestClient(create_app(log, audit.sidecars(log)[0]))
    response = client.get("/api/activity")
    assert response.status_code == 200
    assert response.json()["counts"]["total"] == 1
    assert response.json()["recent"][0]["tool"] == "list_invoices"
    log.write_text(log.read_text().replace("permitted", "modified"))
    assert client.get("/api/activity").status_code == 503
