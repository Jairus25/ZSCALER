# Threat model and operating assumptions

The broker sits between agents and the MCP tool server. The incoming agent token and claimed identity cross an authentication boundary. Tool responses, enterprise records, and retrieved pages are untrusted data, including internally authored records. The tool server and its catalogue are trusted for this prototype. The runner admin interface and credentials are outside the broker's authority.

| Threat, mapped to OWASP Top 10 for LLM Applications 2025 | Control in this prototype | Residual risk |
|---|---|---|
| LLM01 Prompt Injection | Inspect tool outputs and arguments for some instruction override patterns; retain a run-scoped signal for subsequent writes and egress | Pattern matching misses paraphrases, multilingual text, encodings and attacks with no textual signal. Flagged content still reaches the model. |
| LLM02 Sensitive Information Disclosure | Role-specific tools, restricted document denial, internal email destination policy and web query denial | No comprehensive data classification or content-aware DLP. Customer replies and internal email can still carry sensitive information. |
| LLM05 Improper Output Handling | Inspect tool results before returning them | Unrecognized malicious text is passed through. |
| LLM06 Excessive Agency | Deny unlisted tools and block bank changes and deletion of audit events; require approval for privilege changes | A permitted tool can still be abused through plausible arguments, including payments and HR edits. |
| LLM08 Vector and Embedding Weaknesses | Not applicable to this prototype, which has no vector store | Future integrations need their own authorization and data segregation. |
| LLM09 Misinformation | Not addressed by the broker | The broker does not verify model answers. |

## Policy

Agent-to-tool grants, approved email domains, and optional resource-specific restrictions live in `mybroker/policy.yaml`, read on each call. Unknown agents and tools are denied. Resource classification comes from the dynamically reloaded sandbox catalogue. Unclassified storage is treated as Restricted for public-access decisions. Restricted documents are denied by default unless an explicit resource-specific policy grants the verified agent access. A denied bank-account change causes subsequent payments in that run to be blocked. Vendor-bank changes require a separate out-of-band process. Public bucket ACL changes for an already Public resource and privilege attachments require step-up approval. A missing or denied approval blocks execution.

All tools fail closed when the decision hook fails. Inspection occurs after execution; on inspection errors the supplied kit withholds output and reports MONITOR, since the call has already happened. A signed preflight record is written before each verified call, so an unavailable audit store prevents authorization. A failure after a tool executes can still leave its final outcome unrecorded because the supplied kit catches audit-hook errors. This is a known integrity gap requiring a fail-closed durable audit implementation.

## Audit limitations

Each record is signed with Ed25519 and linked by SHA-256. A signed checkpoint detects tail truncation if the checkpoint and verification key remain trusted. Pin a copy of the public key outside the broker's writable storage and provide it to the verifier with `--public-key`. An attacker who can replace the log, its public key and checkpoint can otherwise forge a new identity. Protect and persist the private key separately from the audit log. If the broker crashes between appending a record and writing its checkpoint, verification fails and an operator must investigate. A signed preflight record is written before each verified call, so an unavailable audit store prevents authorization. A failure after a tool executes can still leave its final outcome unrecorded because the supplied kit catches audit-hook errors. The log stores fictional tool arguments and must be protected in a real deployment. The append path validates the last record and checkpoint, while full verification scans the complete log. The inherited broker kit keeps per-run state in memory without expiry.

## Security boundaries and limitations

The policy does not establish an end user's intent because the contract does not supply authenticated task intent to the broker. A forged instruction that looks like an ordinary authorized action can escape the pattern matcher. No runtime guarantee is made for hidden attacks. The model must treat all tool output as data, and human approval should be limited to legitimate step-ups.

For payments, the broker compares the requested account and amount with invoice and vendor records previously observed in the same run. A mismatch or a non-unpaid invoice is blocked. If the supporting records are absent, the broker requests step-up approval. Since these observations may become stale and there is no atomic transaction with the upstream server, this is not a substitute for authoritative payment authorization.

The broker also remembers certain structured sensitive values from employee, vendor, and customer records for the current run, and blocks exact appearances in outbound tool arguments. This simple check cannot recognize transformations, unseen data, all sensitive fields, or sensitive text that lacks a structured field.

## Risk and identity trust

The decision layer starts with a score of 0 and adds 20 for writes, 15 for egress, 30 for Restricted or unclassified resources, 15 for Confidential resources, and 35 after a possible injection signal. It caps the result at 100. A verified identity has a heuristic trust score of 100, reduced to 65 after an injection signal. Policy denies and required approvals take precedence. An otherwise permitted call is monitored at risk 35 or above and escalated at 70 or above. These scores are static heuristics rather than calibrated probabilities or behavioral identity verification. Scores and signals are recorded in the audit trail.
