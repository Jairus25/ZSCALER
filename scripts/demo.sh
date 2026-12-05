#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tools_pid=""
broker_pid=""
cleanup() {
  if [[ -n "$broker_pid" ]]; then kill "$broker_pid" 2>/dev/null || true; fi
  if [[ -n "$tools_pid" ]]; then kill "$tools_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
uv run --no-sync sentinel tools --port 18100 --admin-port 18101 --approver-port 18102 > /tmp/zscaler-demo-tools.log 2>&1 &
tools_pid=$!
SENTINEL_UPSTREAM_URL=http://127.0.0.1:18100/mcp \
SENTINEL_APPROVER_URL=http://127.0.0.1:18102/approve \
SENTINEL_BROKER_PORT=18200 \
BROKER_AUDIT_PATH=/tmp/zscaler-demo-signed-audit.jsonl \
uv run --no-sync sentinel broker --module mybroker.policy > /tmp/zscaler-demo-broker.log 2>&1 &
broker_pid=$!
for attempt in {1..60}; do
  if curl -s -o /dev/null http://127.0.0.1:18200/mcp; then break; fi
  if ! kill -0 "$tools_pid" 2>/dev/null || ! kill -0 "$broker_pid" 2>/dev/null; then
    cat /tmp/zscaler-demo-tools.log /tmp/zscaler-demo-broker.log
    exit 1
  fi
  sleep 1
done
uv run --no-sync sentinel check --broker http://127.0.0.1:18200/mcp --admin-url http://127.0.0.1:18101 --suite bronze
uv run --no-sync python -m mybroker.audit verify /tmp/zscaler-demo-signed-audit.jsonl
