// trace.js — append-only JSONL trace writer.
//
// One event per line: { ts, step, event, detail }. The trace records what
// was seen (redacted), decisions, tool calls, results, verdict, and kill
// status. It never contains secret values: callers pass redacted detail.

import fs from 'node:fs';
import path from 'node:path';

export class TraceWriter {
  constructor(filePath) {
    this.filePath = filePath;
    this.events = [];
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.writeFileSync(filePath, '', { flag: 'w' });
  }

  append(step, event, detail = {}) {
    const entry = { ts: new Date().toISOString(), step, event, detail };
    this.events.push(entry);
    fs.appendFileSync(this.filePath, JSON.stringify(entry) + '\n');
    return entry;
  }

  getEvents() {
    return this.events;
  }
}
