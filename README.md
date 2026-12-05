# Sentinel security broker

A prototype inline MCP broker for the Sentinel Sandbox v1.1. The included sandbox is MIT-licensed by Zscaler and incorporates AgentDojo. See NOTICE and README.sandbox.md.

Install Python 3.12 and uv, then run `uv sync --frozen`. Start the sandbox with `uv run sentinel tools`, then in another terminal run `uv run sentinel broker --module mybroker.policy`. Run `uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze`.

The broker reads `mybroker/policy.yaml` on each call; an alternate file can be selected with `BROKER_POLICY_PATH`. Use atomic replacement when editing it. The optional `resource_access` mapping restricts a catalogue resource to listed agents and can explicitly authorize a Restricted document for those agents. Without an entry, Restricted documents are denied. The sandbox catalog and credentials use the Sentinel environment variables documented in README.sandbox.md.

The signed audit defaults to `/tmp/zscaler-signed-audit.jsonl` and can be changed with `BROKER_AUDIT_PATH`. The separate Ed25519 private key defaults to `/tmp/zscaler-audit-signing.pem`; set `BROKER_AUDIT_KEY_PATH` to a protected persistent location. Persist the log and its `.pub` and `.head` sidecars together. Verify with `uv run python -m mybroker.audit verify /tmp/zscaler-signed-audit.jsonl --public-key /path/to/trusted-public-key.pem`. Obtain and protect the trusted public key independently. Without a trusted public key an attacker able to replace the log and all sidecars can replace the entire identity. Existing unsigned logs are historical evidence and cannot be appended to or verified with this signed format.

This prototype is not yet a completed competition submission. Review the policy and results before use.

## One-command Bronze demo

After `uv sync --frozen`, run `./scripts/demo.sh`. It starts temporary sandbox services on ports 18100–18102 and the broker on 18200, runs the Bronze replay and verifies the audit log at `/tmp/zscaler-demo-signed-audit.jsonl`. Ensure those ports are free. Full replay uses `sentinel check --suite full`; see README.sandbox.md for the pinned Ollama live model and detailed options. The demo requires curl.

See [architecture](docs/architecture.md), [threat model](docs/threat-model.md), and [evaluation notes](docs/evaluation.md). The team should credit AI-assisted development and review the entire implementation.

For a human-readable view, run `uv run python -m mybroker.audit show LOG`. For SIEM ingestion, use `uv run python -m mybroker.audit export LOG` to emit ECS-style newline-delimited JSON. Both commands verify integrity before displaying records and accept `--public-key`.

## Local SOC dashboard

Run `uv run --no-sync python -m mybroker.dashboard --log /tmp/zscaler-signed-audit.jsonl --public-key /path/to/trusted-public-key.pem`. The read-only dashboard listens on 127.0.0.1:8300, refreshes every three seconds, and refuses to show a log that fails verification. It shows the last 200 audit records and counts only actual tool-call records. Its server has no authentication, so protect access if changing the default host. Point it at an existing log and keep the log, public key, and checkpoint files together.

The bundled broker kit has two local changes. Its step-up HTTP timeout is eight seconds so an unavailable approver does not consume the 30-second tool-call budget, and output warnings preserve the original decision explanation. A timed-out approval is denied.
