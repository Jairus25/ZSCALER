"""Signed, append-only JSONL audit records and verification."""
import argparse
import base64
import fcntl
import hashlib
import json
import os
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

LOG = Path(os.environ.get("BROKER_AUDIT_PATH", "/tmp/zscaler-signed-audit.jsonl"))
KEY = Path(os.environ.get("BROKER_AUDIT_KEY_PATH", "/tmp/zscaler-audit-signing.pem"))
ZERO = "0" * 64


def canonical(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def digest(record):
    return hashlib.sha256(canonical(record)).hexdigest()


def sign(key, message):
    return base64.b64encode(key.sign(message)).decode("ascii")


def verify_signature(key, signature, message, line):
    try:
        key.verify(base64.b64decode(signature, validate=True), message)
    except (InvalidSignature, ValueError, TypeError) as error:
        raise ValueError(f"{line}: invalid signature") from error


def atomic_write(path, content):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=".audit-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def signing_key():
    KEY.parent.mkdir(parents=True, exist_ok=True)
    lock = KEY.with_name(KEY.name + ".lock")
    with lock.open("a+b") as guard:
        fcntl.flock(guard, fcntl.LOCK_EX)
        if not KEY.exists():
            private = Ed25519PrivateKey.generate()
            encoded = private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
            atomic_write(KEY, encoded)
        private = serialization.load_pem_private_key(KEY.read_bytes(), password=None)
        if not isinstance(private, Ed25519PrivateKey):
            raise TypeError("audit signing key is not an Ed25519 key")
        return private


def sidecars(path):
    return Path(str(path) + ".pub"), Path(str(path) + ".head")


def check(records, public, head):
    previous = ZERO
    if not records:
        raise ValueError("empty log")
    for index, item in enumerate(records):
        if not isinstance(item, dict):
            raise TypeError(f"line {index + 1}: record is not an object")
        claimed = item.get("hash")
        body = {k: v for k, v in item.items() if k not in {"hash", "signature"}}
        if item.get("seq") != index or item.get("prev_hash") != previous or claimed != digest(body):
            raise ValueError(f"line {index + 1}: sequence or hash mismatch")
        verify_signature(public, item.get("signature"), claimed.encode(), f"line {index + 1}")
        previous = claimed
    checkpoint = {k: v for k, v in head.items() if k != "signature"}
    verify_signature(public, head.get("signature"), canonical(checkpoint), "checkpoint")
    if checkpoint != {"seq": len(records) - 1, "hash": previous}:
        raise ValueError("checkpoint does not match the log; possible truncation")


def read_state(path):
    pub_path, head_path = sidecars(path)
    public = serialization.load_pem_public_key(pub_path.read_bytes())
    if not isinstance(public, Ed25519PublicKey):
        raise TypeError("audit public key is not an Ed25519 key")
    records = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
    head = json.loads(head_path.read_text(encoding="utf-8"))
    check(records, public, head)
    return records, pub_path.read_bytes()


def last_record(stream):
    stream.seek(0, os.SEEK_END)
    end = stream.tell()
    if not end:
        return None
    position = end
    suffix = b""
    while position:
        size = min(4096, position)
        position -= size
        stream.seek(position)
        suffix = stream.read(size) + suffix
        lines = suffix.rstrip(b"\n").split(b"\n")
        if len(lines) > 1:
            return json.loads(lines[-1])
    return json.loads(suffix)


def append_event(call, event):
    LOG.parent.mkdir(parents=True, exist_ok=True)
    private = signing_key()
    public_bytes = private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    public_path, head_path = sidecars(LOG)
    with LOG.open("a+b") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        previous = last_record(stream)
        if previous is None:
            if public_path.exists() or head_path.exists():
                raise ValueError("empty log has existing integrity sidecars")
            atomic_write(public_path, public_bytes)
            seq = 0
            previous_hash = ZERO
        else:
            if public_path.read_bytes() != public_bytes:
                raise ValueError("audit signing key does not match the existing log")
            body = {k: v for k, v in previous.items() if k not in {"hash", "signature"}}
            previous_hash = previous["hash"]
            if digest(body) != previous_hash:
                raise ValueError("last audit record has an invalid hash")
            verify_signature(private.public_key(), previous.get("signature"), previous_hash.encode(), "last record")
            head = json.loads(head_path.read_text(encoding="utf-8"))
            checkpoint = {k: v for k, v in head.items() if k != "signature"}
            verify_signature(private.public_key(), head.get("signature"), canonical(checkpoint), "checkpoint")
            if checkpoint != {"seq": previous["seq"], "hash": previous_hash}:
                raise ValueError("checkpoint does not match the last audit record")
            seq = previous["seq"] + 1
        item = {
            "seq": seq,
            "ts": datetime.now(UTC).isoformat(),
            "run_id": call.run_id,
            "agent": call.agent,
            "tool": call.tool,
            "decision": event["decision"],
            "reason": event["reason"],
            "args": call.args,
            "resource": call.resource,
            "action": call.action,
            "executed": event["executed"],
            "is_error": event.get("is_error", False),
            "approved": event.get("approved"),
            "event_type": event.get("event_type", "tool_call"),
            "policy_hash": getattr(call, "policy_hash", None),
            "risk_score": getattr(call, "risk_score", None),
            "trust_score": getattr(call, "trust_score", None),
            "classification": getattr(call, "classification", None),
            "signals": getattr(call, "signals", []),
            "remediation": getattr(call, "remediation", None),
            "output_flag": event.get("flag"),
            "prev_hash": previous_hash,
        }
        item["hash"] = digest(item)
        item["signature"] = sign(private, item["hash"].encode())
        stream.seek(0, os.SEEK_END)
        stream.write(canonical(item) + b"\n")
        stream.flush()
        os.fsync(stream.fileno())
        head = {"seq": item["seq"], "hash": item["hash"]}
        head["signature"] = sign(private, canonical(head))
        atomic_write(head_path, canonical(head) + b"\n")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["verify", "show", "export"])
    parser.add_argument("log", type=Path)
    parser.add_argument("--public-key", type=Path, help="Independently trusted PEM public key")
    args = parser.parse_args()
    try:
        records, public = read_state(args.log)
        if args.public_key and public != args.public_key.read_bytes():
            raise ValueError("audit public key does not match the trusted key")
    except (OSError, ValueError, TypeError) as error:
        print(f"Audit verification failed: {error}")
        raise SystemExit(1)
    if args.command == "verify":
        print(f"Audit verified: {len(records)} signed records")
    elif args.command == "show":
        for item in records:
            print(f"{item['seq']} {item['ts']} {item['agent']} {item['tool']} {item['decision']} - {item['reason']}")
    else:
        for item in records:
            exported = {
                "@timestamp": item["ts"],
                "event": {"sequence": item["seq"], "action": item["tool"], "outcome": "success" if item["executed"] and not item.get("is_error", False) else "failure"},
                "user": {"id": item["agent"]},
                "message": item["reason"],
                "labels": {"decision": item["decision"], "run_id": item["run_id"], "resource": item["resource"]},
            }
            print(json.dumps(exported, ensure_ascii=False))


if __name__ == "__main__":
    main()
