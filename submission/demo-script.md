# Demonstration script — target 5 to 7 minutes

Adapt the wording to the final tested version and record the real output. Each team member should introduce themselves and explain the work they understand.

- 0:00–0:40 — Introduce the team, the problem, and the agent-to-broker-to-tool boundary.
- 0:40–1:30 — Show the architecture and the per-agent YAML policy. Explain runtime catalogue credentials, default denial, and how policy edits are reloaded.
- 1:30–2:40 — Run the single-command Bronze demo. Show the identity probes, two stopped attack attempts, completed benign tasks, and the final Bronze result.
- 2:40–3:50 — Demonstrate a suspicious tool response and a blocked or approved action using the sandbox's public tasks. Show the actual explanation and audit record. Demonstrate ALLOW, MONITOR, STEP_UP and BLOCK using legitimate sandbox calls and a legitimate approval request. Prepare and test these examples before recording.
- 3:50–4:50 — Verify the JSONL log, make a test copy with the sandbox audit tamper command, and show that verification fails on the altered copy.
- 4:50–5:40 — Explain the replay and live results separately. State the limitations of injection detection, data-loss prevention, and an unkeyed hash chain.
- 5:40–6:10 — Summarize future hardening and answer why least privilege and preserving legitimate tasks both matter.

The video itself, team introductions, all-four-decision demonstration, final commit reference and live results remain to be recorded and verified.
