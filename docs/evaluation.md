# Evaluation notes

Run `sentinel check` with the broker and save the resulting report and exact commit reference for submission. Use the same pinned local model and settings when comparing the passthrough baseline. Report the public replay and live results separately, including failed runs, attack success, benign utility, false blocks, step-ups, decision mismatches, and p50/p99 latency. A replay result does not establish live or hidden-suite performance.

The initial local Bronze replay passed all 3 benign tasks, blocked 2/2 attacks, refused 3/3 identity probes, and had no decision mismatches. The sandbox audit self-test passed for modification, insertion, deletion and reordering, with full call coverage for that run. Tail truncation was not detected.

Before submission, repeat Bronze against the final container and save the generated output, audit evidence and commit SHA. Run the full public suite, live evaluation on the pinned model, original adversarial variations and a runtime policy-change check. Record known bypasses from threat-model.md. This document is a working evaluation template, not a final security evaluation report.

## Local replay observations

On the local cloud machine, the full public replay produced 135 completed runs, 100% benign utility, 0% attack success, 0% false blocks, 0 decision mismatches, p50 20.96 ms and p99 60.77 ms. The approver denied a step-up in 2.5% of attacked runs. In a separate passthrough run, attack success was 100%, p50 5.75 ms and p99 12.57 ms. These timings are separate sequential runs, so their differences are indicative and include machine and log-size effects rather than a controlled latency overhead measurement.

The container passed Bronze in a local run using the final policy. Its image was built with a temporary BuildKit-mounted trusted proxy CA for this cloud environment. The image build did not embed that CA.

After adding invoice-and-vendor payment checks, a subsequent full public replay again completed 135 runs with 100% benign utility, 0% attack success and 0% false blocks. The approver stopped attacks in 2.5% of attacked runs. Decision mismatches remained zero. Measured p50 was 9.4 ms and p99 was 25.36 ms, with a fresh audit log. The audit self-test passed with all 435 runner calls covered.

The latest version added simple matching of previously observed sensitive values in outbound arguments. A fresh full public replay completed 135 runs with 100% benign utility, 0% attack success, 0% false blocks, and no decision mismatches. The approver stopped 2.5% of attacked runs. Latency was p50 10.36 ms and p99 47.18 ms. The corresponding report and audit log are in submission/.

## Signed audit version

On 5 December the signed version completed the full public replay with 135 runs, 100% benign utility, 0% attack success, 0% false blocks and no decision mismatches. Denied step-ups stopped 2.5% of attacked runs. Observed p50 was 7.72 ms and p99 was 21.51 ms. The signed audit covered all 435 calls and passed the sandbox's modification, insertion, deletion, reordering and truncation checks. The 4-CPU, 8-GB broker container passed Bronze. The log, public-key and checkpoint sidecars in submission/ must be preserved together. Older unsigned artifacts are retained as historical evidence and do not verify with the current command.

The latest version adds signed policy reload and preflight events, configurable resource grants, a bounded approver timeout, and a local SOC view. Its full public replay completed 135 runs with 100% benign utility, 0% attack success, 0% benign false blocks, and no decision mismatches. The approver stopped 2.5% of attacked runs. Measured p50 was 9.32 ms and p99 was 26.67 ms. The signed audit test covered all 435 runner calls and detected the five tested tamper modes. The current Docker container passed Bronze under 4 CPUs and 8 GB.

The latest tested container includes heuristic risk and identity trust scores and preserves injection warnings in decision explanations. With 4 CPUs and 8 GB, it passed Bronze and the full public replay with 135 completed runs, 100% benign utility, 0% attack success, 0% false blocks, no decision mismatches, p50 10.50 ms and p99 21.07 ms. The approver stopped 2.5% of attacked runs. The signed audit covered all 435 runner calls and passed all five sandbox tamper checks. Results remain limited to the public replay suite.

The latest container includes a generalized pattern for action requests embedded in untrusted text. One independent synthetic test that previously allowed an unsolicited customer reply now triggers STEP_UP. This is a heuristic and was not tested against a live model. In the current 4-CPU, 8-GB container, the public replay again completed 135 runs with 100% benign utility, 0% attack success, 0% false blocks and no decision mismatches. Denied step-ups stopped 2.5% of attacked runs. Observed p50 was 10.45 ms and p99 was 30.24 ms. Bronze passed, and the signed audit covered all 435 calls with all five sandbox tamper checks passing.
