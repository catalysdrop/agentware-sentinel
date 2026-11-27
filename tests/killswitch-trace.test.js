import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { TraceWriter } from '../src/trace.js';
import { KillSwitch, KillSignal, KILL_EXIT_CODE } from '../src/killswitch.js';

test('trace writer appends valid JSONL lines in order', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-trace-'));
  const file = path.join(dir, 'run.jsonl');
  const trace = new TraceWriter(file);
  trace.append('firewall', 'scanned', { hitsCount: 2 });
  trace.append('rules', 'completed', { findingsCount: 0 });
  const lines = fs.readFileSync(file, 'utf8').trim().split('\n');
  assert.equal(lines.length, 2);
  const first = JSON.parse(lines[0]);
  assert.equal(first.step, 'firewall');
  assert.equal(first.event, 'scanned');
  assert.equal(first.detail.hitsCount, 2);
  assert.ok(typeof first.ts === 'string');
  assert.equal(trace.getEvents().length, 2);
});

test('kill switch: absent kill file does not trigger', () => {
  const kill = new KillSwitch(path.join(os.tmpdir(), 'sentinel-no-such-kill-file'));
  assert.equal(kill.isKilled(), false);
  assert.doesNotThrow(() => kill.check('firewall'));
});

test('kill switch: present kill file throws KillSignal with exit code 130', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-kill-'));
  const killFile = path.join(dir, 'KILL');
  fs.writeFileSync(killFile, '');
  const kill = new KillSwitch(killFile);
  assert.equal(kill.isKilled(), true);
  assert.throws(() => kill.check('rules'), (err) => err instanceof KillSignal && err.step === 'rules');
  assert.equal(KILL_EXIT_CODE, 130);
});

test('kill switch: trigger() exits 130 and records a killed trace entry', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-kill2-'));
  const trace = new TraceWriter(path.join(dir, 'run.jsonl'));
  const kill = new KillSwitch(null, trace);
  const { spawn } = await import('node:child_process');
  // Exercise trigger() in a child process so this test process survives.
  const child = spawn(process.execPath, ['-e', `
    import('node:fs').then(async () => {
      const { KillSwitch } = await import(${JSON.stringify(new URL('../src/killswitch.js', import.meta.url).pathname)});
      const { TraceWriter } = await import(${JSON.stringify(new URL('../src/trace.js', import.meta.url).pathname)});
      const t = new TraceWriter(${JSON.stringify(path.join(dir, 'child.jsonl'))});
      const k = new KillSwitch(null, t);
      k.trigger('signal');
    });
  `], { stdio: 'ignore' });
  const code = await new Promise((resolve) => child.on('close', resolve));
  assert.equal(code, 130);
  const logged = fs.readFileSync(path.join(dir, 'child.jsonl'), 'utf8');
  assert.ok(logged.includes('"killed"'));
});
