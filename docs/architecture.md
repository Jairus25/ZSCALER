# Architecture

```mermaid
flowchart LR
  A[Agent and token] -->|MCP tool call| B[Identity verification]
  B --> P[Reloaded policy and risk checks]
  P -->|BLOCK| R[Decision and reason]
  P -->|STEP_UP| H[Approver]
  H -->|approved| T[MCP tool server]
  P -->|ALLOW or MONITOR| T
  T --> I[Inspect untrusted response]
  I --> R
  R --> A
  B --> L[Signed JSONL audit and checkpoint]
  P --> L
  I --> L
```

The catalogue supplies dynamic agent tokens and resource classifications. Separate policy files define tool grants. The broker sends its own credential to the tool server and keeps incoming tokens out of the audit log. The sandbox kit reports each decision and ensures denied step-ups are not forwarded.
