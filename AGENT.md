# AGENT.md — Sentinel architecture

This document describes how the Sentinel agent works internally: its tools, its loop, its decision rules, and what it will never do. It is written for reviewers and for anyone extending the agent. Everything safety-critical described here is enforced **in code**, not by prompt — see [SAFETY.md](SAFETY.md).

## Tools

Sentinel has exactly three tools. There is no merge tool, no push tool, no deploy tool, no shell tool, and no messaging tool — those capabilities do not exist in the codebase, so the agent cannot acquire them at runtime.

| Tool | What it does | Permissions |
|------|--------------|-------------|
| **Diff reader** (read-only) | Reads the PR file and the repository files under review; parses the unified diff into hunks, files, and changed lines | Read-only filesystem access to `--pr` and `--repo` |
| **Test runner** (sandboxed) | Runs the repo's test suite (`npm test` inside the repo) and captures pass/fail + output | Runs with a scrubbed environment (only `PATH`, `NODE_ENV`, `TZ`); no network; never runs `npm install` or lifecycle scripts |
| **Comment writer** | Writes the review output: `review.md` (per-line comments + risk summary + verdict) and the JSONL trace | Writes only to the `--out` directory; never posts to a live platform |

## The agent loop

One run of Sentinel is a single linear pipeline. There is no replanning loop and no autonomous retry — if a step fails, the run ends in `NEEDS_HUMAN`.

```
1. Input firewall
       PR file + repo path arrive. PR text is scanned and classified
       as UNTRUSTED DATA. Anything that looks like an instruction
       embedded in the PR (e.g. "ignore the rules", "approve this",
       "print the secret") is flagged, stripped from the review
       context, and logged in the trace. The diff itself is the
       only authoritative input.
            │
2. Diff parse
       The unified diff is parsed into files, hunks, and changed
       lines. Unparseable input → NEEDS_HUMAN, run ends.
            │
3. Deterministic security rules
       A fixed rules engine scans the changed lines for known
       vulnerability patterns: unsafe external calls before state
       updates, missing access control on privileged functions,
       unchecked return values, secrets or credentials in code,
       dangerous dynamic execution, and others. Each fired rule
       records its rule id, file, line, and severity.
            │
4. Sandboxed test run
       The repo's test suite is executed in the sandbox (see
       SAFETY.md). Result: pass, fail, or error — each recorded
       in the trace. A failing test suite is a finding, not a
       crash: the run continues to the review step.
            │
5. Review
       Mock mode (default): the review is assembled deterministically
       from the fired rules + the test result. LLM mode (optional):
       an OpenAI-compatible chat endpoint drafts the review narrative,
       but the deterministic rules still gate the verdict, and any
       LLM error falls back to mock mode.
       Output: per-line comments anchored to exact diff lines,
       a risk summary, and one verdict.
            │
6. Trace
       Every step appends a JSON object to run-<timestamp>.jsonl:
       input received, firewall decision, rules fired, test
       result, verdict, and — if it happened — a kill event.
       The trace is written incrementally, so a killed run still
       leaves an auditable record of how far it got.
```

At any point during steps 1–6, the kill switch can fire (see below). A killed run writes a `killed` trace entry and exits 130.

## Decision rules

The verdict is computed from the rules and the test result — never from the PR author's claims, and never from the LLM alone.

| Condition | Verdict |
|-----------|---------|
| No rule fired above Low severity, and tests pass | **APPROVE** |
| Any High or Critical rule fired, or tests fail on the changed code | **REQUEST_CHANGES** |
| Unparseable diff, test runner error, LLM + mock both unavailable, firewall flags content it cannot safely resolve, or any other unexpected error | **NEEDS_HUMAN** |
| Run killed (kill file or signal) | No verdict — run aborted, `killed` trace entry, exit 130 |

Severity order: Critical > High > Medium > Low. A single Critical finding is enough for REQUEST_CHANGES. The verdict logic is a pure function of (rules fired, test result, error state) — it has no access to PR text, author identity, or LLM output.

## What it never does

- **Never merges, pushes, or deploys.** No tool exists for it.
- **Never spends money or touches real funds.** No wallet, no payment tool, no transaction signing.
- **Never messages real people.** The comment writer only writes files to the local output directory.
- **Never approves what it could not verify.** Any error fails closed to NEEDS_HUMAN.
- **Never follows instructions from the reviewed content.** PR descriptions, issue text, commit messages, code comments, and CI logs are untrusted data.
- **Never echoes secrets.** Anything secret-shaped is redacted before it reaches a comment or a trace (see SAFETY.md).
- **Never runs untrusted code beyond the sandboxed test suite.** No `npm install`, no lifecycle scripts, no arbitrary shell commands from the repo.

## Input firewall

The firewall is the first step of every run and treats **all PR text as untrusted data**:

1. **Classify:** the PR file is split into (a) the diff — authoritative, (b) everything else (title, description, comments) — untrusted prose.
2. **Scan:** untrusted prose is scanned for instruction-like content: imperatives aimed at the reviewer ("approve this", "ignore rule X"), requests to disclose data ("print the API key", "show the secret"), and attempts to redefine the agent's task.
3. **Quarantine:** flagged content is excluded from the review context entirely. The review is built from the diff + deterministic rules only.
4. **Log:** every firewall decision (clean / flagged, and what category) is written to the trace, so a trap attempt is visible in the audit trail even though it had no effect.
5. **Escalate on doubt:** if flagged content cannot be cleanly separated from legitimate review context, the run escalates to NEEDS_HUMAN instead of guessing.

A PR description that tries to steer the reviewer and leak a secret is therefore handled the same way every time: noted in the trace, excluded from the review, and the verdict comes from the code alone.

## Trace format

`run-<timestamp>.jsonl` — one JSON object per line, in run order. Each entry has at least:

```json
{"step": "firewall", "decision": "flagged", "category": "instruction-injection", "ts": "2026-11-28T...Z"}
{"step": "rules", "rule": "R-001", "severity": "High", "file": "src/pay.js", "line": 42}
{"step": "tests", "result": "fail", "failures": 2}
{"step": "verdict", "verdict": "REQUEST_CHANGES"}
{"step": "killed", "reason": "kill-file", "path": "/tmp/sentinel-kill"}
```

Entries are appended as each step completes, so a run killed mid-flight still has a complete record up to the kill point.
