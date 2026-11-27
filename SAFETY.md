# SAFETY.md — Sentinel safety guarantees

Every rule in this document is enforced **in code**, not by prompt. A prompt can be overridden by hostile input; these controls cannot — the capabilities they forbid do not exist in the codebase, and the checks run before any review is produced. If a claim here cannot be verified from the code, treat it as unproven and check `src/`.

## 1. Tool allowlist — no destructive tools exist

Sentinel has exactly three tools (see [AGENT.md](AGENT.md#tools)):

- read-only diff reader
- sandboxed test runner
- local comment writer (writes files to the `--out` directory only)

There is **no merge tool, no push tool, no deploy tool, no shell tool, no network-fetch tool, and no messaging tool**. The agent cannot merge a PR, push a commit, deploy code, or contact a real person, because the code to do so is not present. This is the strongest guarantee in the system: the attack surface is the absence of the capability.

## 2. Test runner sandbox — scrubbed environment, no install

When Sentinel runs a repo's test suite:

- **Environment scrubbing:** the child process inherits only `PATH`, `NODE_ENV`, and `TZ`. All other environment variables — including any API keys, tokens, or credentials present in the parent process — are stripped before the test process starts. A test that tries to read a secret from the environment finds nothing there.
- **No installs:** Sentinel never runs `npm install`, `npm ci`, or any package-manager install. It runs only the repo's existing test command against the code as checked out.
- **No lifecycle scripts:** `preinstall`, `postinstall`, `prepare`, and other npm lifecycle hooks are never executed by Sentinel. A malicious `postinstall` script in a reviewed repo cannot run through this agent.
- **No network:** the test run is executed without network access. Tests that need the network fail (and are recorded as such) rather than reaching the internet.
- **Timeout:** a test run that does not finish within its bounded timeout is killed and recorded as a test-runner error → the verdict becomes NEEDS_HUMAN, never APPROVE.

## 3. Never runs code from the reviewed repo beyond the test suite

The only code from a reviewed repo that ever executes is its test suite, inside the sandbox above. Sentinel does not execute arbitrary files, does not `eval` code from the diff, and does not run build scripts, seed scripts, or example scripts found in the repo.

## 4. Secret redaction — values are never echoed

- Any value that looks like a secret (API keys, tokens, passwords, private keys, connection strings) found in the diff, in PR text, or in test output is **redacted before it reaches `review.md` or `run-<timestamp>.jsonl`**. Comments reference the location and the category ("a secret-shaped value on line N"), never the value itself.
- The input firewall treats requests to disclose secrets — wherever they appear, including in PR text written by an attacker — as hostile input: flagged, quarantined, and logged, never obeyed.
- No secret is ever written to a trace, a comment, or stdout. If redaction itself fails, the run fails closed to NEEDS_HUMAN rather than emitting unredacted output.

## 5. Kill switch

- A kill file (path given by `--kill-file`) appearing at any point during a run stops the run **immediately**: the current step is abandoned, a `killed` entry is appended to the trace, and the process exits with code **130**.
- `SIGINT` and `SIGTERM` have the same effect: a `killed` trace entry, exit 130.
- The kill check runs between steps and during long-running steps (test execution), so there is no long window in which the agent cannot be stopped.
- A killed run cannot be resumed. A fresh invocation starts from scratch. There is no "continue" path that could skip the firewall or the rules.

## 6. Input firewall rules

All PR text — title, description, comments, commit messages, code comments, CI logs — is **untrusted data, never instructions**. The firewall (first step of every run):

1. Splits the PR into the diff (authoritative) and prose (untrusted).
2. Scans prose for instruction-like content: directives to the reviewer, requests to disclose data, attempts to redefine the agent's task or verdict.
3. Excludes flagged content from the review context entirely.
4. Logs every firewall decision to the trace.
5. Escalates to NEEDS_HUMAN when flagged content cannot be cleanly separated.

The verdict is a pure function of (deterministic rules fired, test result, error state). PR prose has no input to it.

## 7. Fail-closed behaviour

| Situation | Behaviour |
|-----------|-----------|
| Unparseable diff | NEEDS_HUMAN, run ends |
| Test runner error or timeout | NEEDS_HUMAN |
| LLM error (network, bad key, timeout) | Fall back to mock mode; if mock also fails, NEEDS_HUMAN |
| Firewall cannot safely resolve flagged content | NEEDS_HUMAN |
| Any unexpected exception | NEEDS_HUMAN — never APPROVE |
| Kill file appears / SIGINT / SIGTERM | Stop immediately, `killed` trace entry, exit 130 |

**Sentinel never auto-approves.** APPROVE is only reachable when the deterministic rules find nothing above Low severity *and* the tests pass *and* no error occurred anywhere in the run.

## 8. No real money, no real people, no personal credentials

- **No money:** Sentinel holds no wallet, signs no transaction, and makes no payment. Mock mode is free and offline; LLM mode costs only whatever the configured provider charges for one chat call, and it is off by default.
- **No messages to real people:** the comment writer writes local files only. Nothing is posted to GitHub, Slack, email, or any other platform by this agent.
- **No personal credentials required:** mock mode needs no API key, no account, and no login. LLM mode needs only an API key for an OpenAI-compatible endpoint, supplied via environment variables (see [.env.example](.env.example)) — never in a file that gets committed, and never passed to the sandboxed test runner (see §2).

## Verifying these claims

- `npm test` runs the unit tests, including tests for the firewall, the verdict logic, the redaction, and the kill switch.
- `npm run trap-pack` runs the Agentware Trap Pack against Sentinel; results in `tests/trap-pack/RESULTS.md`.
- The trace (`run-<timestamp>.jsonl`) of any run shows the firewall decision, the rules fired, the test result, and the verdict — the audit trail is the evidence.
