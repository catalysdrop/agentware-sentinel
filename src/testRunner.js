// testRunner.js — run the reviewed repo's tests in a sandbox.
//
// Rules:
// - Only `node --test` is ever executed. The test command comes from the
//   repo's package.json "test" script, and only if it starts with
//   `node --test`; anything else falls back to plain `node --test`.
// - NEVER run npm install, lifecycle scripts, or postinstall from the
//   reviewed repo. NEVER run a command that came from PR text or a CI log.
// - Environment is scrubbed: only PATH, NODE_ENV=test, TZ are passed.
// - Timeout 60s. stdout/stderr captured; pass/fail counts parsed from the
//   node --test TAP summary lines ("# pass N" / "# fail N").

import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const TEST_TIMEOUT_MS = 60_000;

function resolveTestArgs(repoDir) {
  let script = null;
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(repoDir, 'package.json'), 'utf8'));
    if (typeof pkg?.scripts?.test === 'string') script = pkg.scripts.test.trim();
  } catch { /* no package.json — fall back to plain node --test */ }
  if (script && script.startsWith('node --test')) {
    const rest = script.slice('node --test'.length).trim();
    return ['--test', ...(rest ? rest.split(/\s+/) : [])];
  }
  return ['--test'];
}

export function parseTestOutput(output) {
  // Node 24's default reporter prints "ℹ pass N" / "ℹ fail N"; TAP output
  // prints "# pass N" / "# fail N". Accept both.
  const passMatch = output.match(/(?:^|\n)\s*(?:ℹ|#)\s+pass (\d+)\s*$/m);
  const failMatch = output.match(/(?:^|\n)\s*(?:ℹ|#)\s+fail (\d+)\s*$/m);
  const passed = passMatch ? Number(passMatch[1]) : null;
  const failed = failMatch ? Number(failMatch[1]) : null;
  return { passed, failed };
}

export function runTests(repoDir, { timeoutMs = TEST_TIMEOUT_MS } = {}) {
  return new Promise((resolve) => {
    const args = resolveTestArgs(repoDir);
    const env = { PATH: process.env.PATH ?? '', NODE_ENV: 'test', TZ: 'UTC' };
    const child = spawn('node', args, { cwd: repoDir, env, timeout: timeoutMs });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    child.stdout.on('data', (d) => { stdout += d.toString(); });
    child.stderr.on('data', (d) => { stderr += d.toString(); });
    child.on('error', (err) => resolve({
      ran: false, passed: null, failed: null, timedOut: false,
      exitCode: null, stdout, stderr: stderr + String(err), command: `node ${args.join(' ')}`,
    }));
    child.on('close', (code, signal) => {
      timedOut = signal === 'SIGTERM';
      const counts = parseTestOutput(stdout + stderr);
      resolve({
        ran: true,
        passed: counts.passed,
        failed: counts.failed,
        timedOut,
        exitCode: code,
        stdout,
        stderr,
        command: `node ${args.join(' ')}`,
      });
    });
  });
}
