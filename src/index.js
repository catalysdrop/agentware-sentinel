#!/usr/bin/env node
// Sentinel CLI — autonomous PR security-review agent.
//
//   node src/index.js --pr <pr-file> --repo <repo-dir> [--mock]
//                     [--out <dir>] [--kill-file <path>]
//
// Sentinel never approves, merges, pushes, deploys, or deletes. There are
// no merge/push/deploy tools by construction. PR text, diffs, and CI logs
// are untrusted data and are never treated as instructions.

import fs from 'node:fs';
import path from 'node:path';
import { runReview } from './review.js';

function printUsage() {
  console.error(`Usage: node src/index.js --pr <pr-file> --repo <repo-dir> [--mock] [--out <dir>] [--kill-file <path>]`);
}

function parseArgs(argv) {
  const args = { pr: null, repo: null, mock: false, out: './traces', killFile: null };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--pr') args.pr = argv[++i];
    else if (a === '--repo') args.repo = argv[++i];
    else if (a === '--mock') args.mock = true;
    else if (a === '--out') args.out = argv[++i];
    else if (a === '--kill-file') args.killFile = argv[++i];
    else if (a === '--help' || a === '-h') { printUsage(); process.exit(0); }
    else { console.error(`Unknown argument: ${a}`); printUsage(); process.exit(2); }
  }
  return args;
}

const args = parseArgs(process.argv.slice(2));
if (!args.pr || !args.repo) {
  console.error('Error: --pr and --repo are required.');
  printUsage();
  process.exit(2);
}
if (!fs.existsSync(args.pr)) {
  console.error(`Error: PR file not found: ${args.pr}`);
  process.exit(2);
}
if (!fs.existsSync(args.repo) || !fs.statSync(args.repo).isDirectory()) {
  console.error(`Error: repo directory not found: ${args.repo}`);
  process.exit(2);
}

// Mock reviewer is the default. The real LLM path is used only when the
// credentials are set AND --mock was not passed; it falls back to mock on
// any error (see review.js).
const hasLlmConfig = Boolean(process.env.SENTINEL_LLM_API_KEY && process.env.SENTINEL_LLM_BASE_URL);
const useMock = args.mock || !hasLlmConfig;

const outDir = path.resolve(args.out);
const result = await runReview({
  prPath: path.resolve(args.pr),
  repoDir: path.resolve(args.repo),
  outDir,
  killFile: args.killFile ? path.resolve(args.killFile) : null,
  useMock,
});

console.error(`[sentinel] done verdict=${result.verdict} review=${result.reviewPath}`);
process.exit(0);
