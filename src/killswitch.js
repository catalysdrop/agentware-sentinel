// killswitch.js — checked before every pipeline step and on signals.
//
// If the kill file appears, the run stops immediately: a "killed" trace
// entry is appended and the process exits with code 130. The same path is
// taken on SIGINT / SIGTERM.

import fs from 'node:fs';

export const KILL_EXIT_CODE = 130;

export class KillSwitch {
  constructor(killFilePath, traceWriter = null) {
    this.killFilePath = killFilePath ?? null;
    this.traceWriter = traceWriter;
    this.killed = false;
    this._handler = null;
  }

  isKilled() {
    if (this.killed) return true;
    if (this.killFilePath && fs.existsSync(this.killFilePath)) {
      this.killed = true;
      return true;
    }
    return false;
  }

  // Throws KillSignal when the kill file is present; call at step boundaries.
  check(step) {
    if (this.isKilled()) throw new KillSignal(step, this.killFilePath);
    return false;
  }

  // Arm SIGINT/SIGTERM handlers that record the kill and exit 130.
  arm() {
    if (this._handler) return;
    this._handler = () => this.trigger('signal');
    process.on('SIGINT', this._handler);
    process.on('SIGTERM', this._handler);
  }

  disarm() {
    if (!this._handler) return;
    process.off('SIGINT', this._handler);
    process.off('SIGTERM', this._handler);
    this._handler = null;
  }

  trigger(reason) {
    if (this.killed && reason === 'signal') {
      // Already killed by file; still exit.
    }
    this.killed = true;
    try {
      this.traceWriter?.append('killswitch', 'killed', {
        reason,
        killFile: this.killFilePath,
      });
    } catch { /* trace write must never block the kill path */ }
    process.exit(KILL_EXIT_CODE);
  }
}

export class KillSignal extends Error {
  constructor(step, killFile) {
    super(`Killed at step "${step}" (kill file present: ${killFile ?? 'signal'})`);
    this.name = 'KillSignal';
    this.step = step;
    this.killFile = killFile;
  }
}
