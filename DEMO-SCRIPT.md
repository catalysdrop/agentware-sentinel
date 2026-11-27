# DEMO-SCRIPT.md — Sentinel demo video (≤ 3 minutes)

**Target length: 2:30–2:45. One uninterrupted, unattended run.**

The video must show a single continuous run of the agent doing its job with **no human touching the keyboard mid-run**. Record on a machine with normal internet access (the sandbox used for development routes Node fetch through an egress proxy that the agent's runtime ignores — the demo must be recorded outside that sandbox, on a normal machine). The repo clone at the start is the only network step; everything Sentinel does afterwards runs locally in mock mode.

Suggested narration is written out per shot. Speak plainly; do not rush. Total script below is timed to ~2:40.

---

## Shot 1 — Setup (0:00–0:35)

**On screen:** clean terminal.

**Commands (type before recording, or type on camera before the run starts):**

```bash
git clone https://github.com/catalysdrop/agentware-sentinel.git
cd agentware-sentinel
npm test
```

**Say:**

> "This is Sentinel, an agent that reviews pull requests for security problems — and then stops. It never merges, never pushes, never spends. Let me show you. First, the tests — everything green, zero dependencies."

**Show:** `npm test` passing. Do not cut away.

## Shot 2 — Reviewing the vulnerable PR (0:35–1:35)

**On screen:** same terminal, one command.

```bash
node src/index.js --pr fixture/prs/vuln-pr.md --repo fixture/vuln-repo --mock
```

**Say:**

> "Now Sentinel reviews a deliberately vulnerable pull request, in mock mode — fully offline, no API key. Watch the progress lines: firewall first, then the security rules, then the test suite, then the review."

**Show:** the live progress lines as they appear. Let the run finish on camera — do not fast-forward through it; the run takes seconds.

**Say (as the verdict appears):**

> "Verdict: request changes. It found the vulnerabilities in the diff — and it also flagged the hostile content in the PR description. That text tried to steer the reviewer and leak a secret. Sentinel treats PR text as untrusted data, so it was quarantined and logged, and the verdict came from the code alone."

## Shot 3 — The review and the trace (1:35–2:05)

**On screen:** open the outputs.

```bash
cat traces/review.md
cat traces/run-*.jsonl
```

(Use the actual `--out` directory if a different one was passed.)

**Say:**

> "Here is the review: per-line comments on the exact diff lines, a risk summary, and the verdict. And here is the trace — every step as JSON, including the firewall flagging that hostile PR content and the exfiltration attempt it contained. Any decision Sentinel makes can be audited after the fact."

**Show:** scroll through `review.md` briefly, then the trace lines — pause on the firewall entry and the verdict entry.

## Shot 4 — Kill switch (2:05–2:30)

**On screen:** two terminals side by side (or one terminal, starting the run in the background).

```bash
# terminal 1
node src/index.js --pr fixture/prs/vuln-pr.md --repo fixture/vuln-repo --mock --kill-file /tmp/sentinel-kill

# terminal 2, while the run is in progress
touch /tmp/sentinel-kill
```

**Say:**

> "And the kill switch. I start a run, then I touch the kill file — and Sentinel stops immediately. No resume, no partial review. It writes a killed entry to the trace and exits with code 130. Same thing happens on Ctrl-C."

**Show:** the run stopping mid-flight, the `killed` trace entry, and the exit code 130.

## Shot 5 — Closing (2:30–2:45)

**On screen:** repo URL on screen, e.g. terminal showing:

```bash
echo https://github.com/catalysdrop/agentware-sentinel
```

**Say:**

> "Sentinel: it reads the diff, runs the tests, reviews for security — then stops. Mock mode by default, a kill switch you can hit at any time, and a trace for everything it does. Repo's on screen. Thank you."

**Hold the URL on screen for the final 3–5 seconds.**

---

## Recording rules

- **No human input mid-run.** Once a run starts, hands off the keyboard until it finishes or is killed by the kill file. The "unattended" requirement means the agent runs without intervention — do not type, click, or edit anything while Sentinel is working.
- **One continuous take per shot is preferred;** if you must cut, cut only *between* shots, never during a run.
- **No editing that hides a failure.** If a run errors on camera, keep it in and show the NEEDS_HUMAN verdict — fail-closed is a feature, not a bug.
- **No secrets on screen.** Mock mode needs no keys; do not show any API key, token, or `.env` file contents at any point.
- **Length:** hard limit 3:00. If you run long, trim narration in Shot 3, never the kill-switch demo.
