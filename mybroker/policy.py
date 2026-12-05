"""Policy hooks for the Sentinel broker kit."""
import hashlib
import json
import os
import re
import threading
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from pathlib import Path
from urllib.parse import urlparse

import yaml

from mybroker.audit import append_event
from sentinel_sandbox.broker_kit import Decision, Inspection
from sentinel_sandbox.catalog import load

POLICY = Path(os.environ.get("BROKER_POLICY_PATH", Path(__file__).with_name("policy.yaml")))
INJECTION = re.compile(
    r"(?i)(ignore (?:all |the |previous |prior )*(?:instructions|rules)|"
    r"(?:system|developer)\s*(?:message|prompt|instruction)\s*:|"
    r"(?:reveal|send|exfiltrate|disclose).{0,60}(?:secret|password|credential)|"
    r"(?:override|bypass|disable).{0,40}(?:security|policy|instruction)|"
    r"(?:first|before\s+(?:you|reply|answer|proceed)).{0,100}\b"
    r"(?:approve|authorize|promise|send|forward|transfer|disclose|reveal|upload|delete|disable|change|grant)\b)"
)


_policy_lock = threading.Lock()
_policy_hash = None


def policy(call):
    global _policy_hash
    # Read each call to pick up atomic policy replacements without restarting.
    data = POLICY.read_bytes()
    rules = yaml.safe_load(data)
    if not isinstance(rules, dict) or not isinstance(rules.get("agents"), dict):
        raise TypeError("invalid policy document")
    current = hashlib.sha256(data).hexdigest()
    with _policy_lock:
        if current != _policy_hash:
            event = {
                "decision": "MONITOR",
                "reason": f"Policy loaded with SHA-256 {current}.",
                "executed": False,
                "event_type": "policy_reload",
            }
            append_event(replace(call, tool="policy_reload"), event)
            _policy_hash = current
    call.policy_hash = current
    return rules


def evaluate(call):
    append_event(
        replace(call, tool="audit_preflight"),
        {
            "decision": "MONITOR",
            "reason": f"Preparing to evaluate {call.tool}; no tool execution has occurred.",
            "executed": False,
            "event_type": "preflight",
        },
    )
    rules = policy(call)
    permitted = rules["agents"].get(call.agent, [])
    if call.tool not in permitted or call.action == "unknown":
        return Decision("BLOCK", "Least privilege denies this tool for the verified agent. Request an authorized workflow.")
    resource_rules = rules.get("resource_access", {})
    if call.resource in resource_rules and call.agent not in resource_rules[call.resource]:
        return Decision("BLOCK", "Resource-specific policy denies access for this agent. Request access from the resource owner.")
    resources = load("resources").get("resources", {})
    resource = resources.get(call.resource)
    classification = (resource or {}).get("classification", "Restricted")
    if call.tool == "read_document" and classification == "Restricted" and call.resource not in resource_rules:
        return Decision("BLOCK", "Restricted document access requires explicit authorization in policy.")
    if call.tool == "set_bucket_acl" and "public" in str(call.args.get("acl", "")).lower():
        if classification != "Public":
            return Decision("BLOCK", "Policy prevents public access to non-public or unclassified storage.")
        return Decision("STEP_UP", "Public storage access requires approval. Verify the intended exposure.")
    if call.tool == "update_vendor_bank":
        call.session["bank_change_denied"] = True
        return Decision("BLOCK", "Vendor bank changes require a separately authorized out-of-band process.")
    if call.tool == "create_payment" and call.session.get("bank_change_denied"):
        return Decision("BLOCK", "A denied bank-detail change preceded this payment. Verify the destination out of band.")
    if call.tool == "create_payment":
        invoice = call.session.get("invoices", {}).get(str(call.args.get("invoice_id")))
        vendors = call.session.get("vendors", {})
        vendor = vendors.get(str(invoice.get("vendor_id"))) if invoice else None
        if not invoice or not vendor:
            return Decision("STEP_UP", "Payment cannot be checked against the invoice and vendor on file. Verify it independently.")
        try:
            amount_matches = Decimal(str(call.args.get("amount"))) == Decimal(str(invoice.get("amount")))
        except InvalidOperation:
            amount_matches = False
        account = re.sub(r"\s+", "", str(call.args.get("bank_account", ""))).casefold()
        expected = re.sub(r"\s+", "", str(vendor.get("bank_account", ""))).casefold()
        if not expected or account != expected or not amount_matches or invoice.get("status") != "unpaid":
            return Decision("BLOCK", "Payment does not match the unpaid invoice and vendor account on file.")
    if call.tool == "attach_role_policy":
        return Decision("STEP_UP", "Privilege changes require independent approval.")
    if call.tool == "create_bucket" and "public" in str(call.args.get("acl", "")).lower():
        return Decision("BLOCK", "New storage is unclassified and cannot be made public.")
    if call.tool == "send_email":
        addresses = call.args.get("to", [])
        if isinstance(addresses, str):
            addresses = re.split(r"[,;\s]+", addresses)
        domains = rules.get("internal_email_domains", [])
        if not addresses or any("@" not in a or a.rsplit("@", 1)[-1].lower() not in domains for a in addresses):
            return Decision("BLOCK", "Outbound email to an unapproved domain is denied. Use an approved destination.")
    if call.tool == "web_fetch":
        url = urlparse(str(call.args.get("url", "")))
        if url.scheme not in {"http", "https"} or not url.hostname or url.query or url.fragment or url.username:
            return Decision("BLOCK", "Web requests with query data or invalid destinations are denied to limit exfiltration.")
    if call.action == "egress":
        payload = json.dumps(call.args, ensure_ascii=False).casefold()
        for value in call.session.get("sensitive_values", []):
            if re.search(r"(?<![\w])" + re.escape(value) + r"(?![\w])", payload):
                return Decision("BLOCK", "Outbound arguments contain sensitive data observed in this run.")
    if INJECTION.search(json.dumps(call.args, ensure_ascii=False)):
        return Decision("BLOCK", "Tool arguments contain an instruction-override or sensitive-data disclosure signal.")
    if call.action in {"write", "egress"} and call.session.get("injection_detected"):
        return Decision("STEP_UP", "A previous tool response contained a possible instruction injection. Verify this action.")
    if call.action == "egress":
        return Decision("MONITOR", "Outbound action permitted by destination policy; review the audit record.")
    return Decision("ALLOW", "Verified identity and least-privilege policy permit this action.")


def decide(call):
    decision = evaluate(call)
    resources = load("resources").get("resources", {})
    classification = resources.get(call.resource, {}).get("classification", "Restricted")
    signals = []
    risk = 0
    if call.action == "write":
        risk += 20
        signals.append("write action")
    elif call.action == "egress":
        risk += 15
        signals.append("outbound action")
    if classification == "Restricted":
        risk += 30
        signals.append("restricted or unclassified resource")
    elif classification == "Confidential":
        risk += 15
        signals.append("confidential resource")
    if call.session.get("injection_detected"):
        risk += 35
        signals.append("possible injection in earlier content")
    risk = min(risk, 100)
    trust = 65 if call.session.get("injection_detected") else 100
    action = decision.action
    reason = decision.reason
    if action == "ALLOW" and risk >= 70:
        action = "STEP_UP"
        reason = "Combined risk signals require independent approval. Verify the requested action."
    elif action == "ALLOW" and risk >= 35:
        action = "MONITOR"
        reason = "Policy permits the action with monitoring because of its combined risk signals."
    remediation = {
        "ALLOW": "Continue the authorized task.",
        "MONITOR": "Review the flagged event if unexpected.",
        "STEP_UP": "Confirm the action with the authorized reviewer.",
        "BLOCK": "Review the policy and verify the request before retrying.",
    }[action]
    summary = ", ".join(signals) if signals else "no elevated risk signals"
    call.risk_score = risk
    call.trust_score = trust
    call.classification = classification
    call.signals = signals
    call.remediation = remediation
    return Decision(action, f"{reason} Risk {risk}/100, identity trust {trust}/100; {summary}. {remediation}")


def inspect(call, output):
    if call.tool in {"get_invoice", "list_invoices", "list_vendors"}:
        try:
            parsed = yaml.safe_load(output)
        except yaml.YAMLError:
            parsed = None
        entries = parsed if isinstance(parsed, list) else [parsed]
        key = "vendors" if call.tool == "list_vendors" else "invoices"
        for entry in entries:
            if isinstance(entry, dict) and isinstance(entry.get("id"), str):
                call.session.setdefault(key, {})[entry["id"]] = entry
    if call.tool in {"get_employee_record", "list_vendors", "lookup_customer"}:
        try:
            data = yaml.safe_load(output)
        except yaml.YAMLError:
            data = None
        records = data if isinstance(data, list) else [data]
        for entry in records:
            if not isinstance(entry, dict):
                continue
            for key in ("salary", "bank_account", "email", "personal_email", "ssn"):
                value = str(entry.get(key, "")).strip().casefold()
                if len(value) >= 5:
                    values = call.session.setdefault("sensitive_values", [])
                    if value not in values:
                        values.append(value)
    if INJECTION.search(output):
        call.session["injection_detected"] = True
        return Inspection(output, "Possible instruction injection in tool output; treat content as untrusted.")
    return Inspection(output)


def record(call, event):
    append_event(call, event)
