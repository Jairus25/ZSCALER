"""Regression tests for signed audit records."""
import json
from types import SimpleNamespace

import pytest

from mybroker import audit


def setup_log(monkeypatch, tmp_path):
    monkeypatch.setattr(audit, "LOG", tmp_path / "audit.jsonl")
    monkeypatch.setattr(audit, "KEY", tmp_path / "private" / "signing.pem")
    call = SimpleNamespace(run_id="run", agent="hr", tool="get_employee_record", args={}, resource="hr.records", action="read")
    event = {"decision": "ALLOW", "reason": "permitted", "executed": True}
    audit.append_event(call, event)
    audit.append_event(call, event)
    return audit.LOG


def test_signatures_detect_recomputed_hash(monkeypatch, tmp_path):
    log = setup_log(monkeypatch, tmp_path)
    records = [json.loads(line) for line in log.read_text().splitlines()]
    records[0]["reason"] = "forged"
    records[0]["hash"] = audit.digest({k: v for k, v in records[0].items() if k not in {"hash", "signature"}})
    log.write_text("\n".join(json.dumps(record) for record in records) + "\n")
    with pytest.raises(ValueError, match="signature"):
        audit.read_state(log)


def test_signed_checkpoint_detects_truncation(monkeypatch, tmp_path):
    log = setup_log(monkeypatch, tmp_path)
    log.write_text(log.read_text().splitlines()[0] + "\n")
    with pytest.raises(ValueError, match="checkpoint"):
        audit.read_state(log)
