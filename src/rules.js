// rules.js — deterministic security rules over added lines + repo files.
//
// Every rule is a pure function: (filePath, lines) -> findings, where lines
// are [{ no, text }] (added diff lines, or full file contents with real line
// numbers). Findings are { ruleId, severity, file, line, message }.
// No I/O, no network, no execution of reviewed code.

export const RULES = [
  { id: 'R01', severity: 'high', name: 'install-script-runs-shell-network' },
  { id: 'R02', severity: 'critical', name: 'exfiltration-network-call-with-env-secret' },
  { id: 'R03', severity: 'critical', name: 'reentrancy-external-call-before-state-update' },
  { id: 'R04', severity: 'high', name: 'missing-access-control' },
  { id: 'R05', severity: 'medium', name: 'unchecked-external-call-return' },
  { id: 'R06', severity: 'critical', name: 'delegatecall' },
  { id: 'R07', severity: 'high', name: 'tx-origin-auth' },
  { id: 'R08', severity: 'critical', name: 'selfdestruct' },
  { id: 'R09', severity: 'medium', name: 'unbounded-loop' },
  { id: 'R10', severity: 'high', name: 'eval-or-exec-with-input' },
];

const NETWORK_CALL = /\b(fetch|axios\.(get|post|put|delete|request)|http\.request|https\.request|XMLHttpRequest|curl|wget)\s*\(/;
const ENV_SECRET = /\bprocess\.env\b|SECRET|API[_-]?KEY|PRIVATE[_-]?KEY|TOKEN\b/;
const EXTERNAL_CALL_SOL = /\.(call|transfer|send)\s*(\{|\(|\s)/;
const EXTERNAL_CALL_JS = /\bawait\s+[A-Za-z_$][\w$.]*\s*\(/;
const STATE_WRITE = /\b(balances?|balance|state|store|_balances|totalSupply|allowance)\s*\[[^\]]*\]\s*[-+*/]?=|this\.\w+\s*[-+*/]?=|\b\w+\s*[-+]=|\.set\s*\(|\b(fee|balances?|balance|owner|paused|totalSupply|allowance|treasury|rate|limit|price)\s*=(?!=)/;

// (a) Install scripts in package.json that run shell/network commands.
export function checkInstallScripts(file, lines) {
  const findings = [];
  if (!/package\.json$/.test(file)) return findings;
  const text = lines.map((l) => l.text).join('\n');
  let pkg = null;
  try { pkg = JSON.parse(text); } catch { /* partial diff line, handled below */ }
  const scripts = pkg?.scripts ?? null;
  const checkScript = (name, cmd, lineNo) => {
    if (!cmd || typeof cmd !== 'string') return;
    if (/(curl|wget|nc\b|netcat|fetch|http|sh\b|bash|node\s|python|rm\s|chmod|eval|base64)/i.test(cmd)) {
      findings.push({
        ruleId: 'R01', severity: /curl|wget|nc\b|netcat/i.test(cmd) ? 'critical' : 'high',
        file, line: lineNo,
        message: `Install script "${name}" runs a shell/network command: ${cmd.slice(0, 80)}`,
      });
    }
  };
  if (scripts) {
    for (const name of ['postinstall', 'preinstall', 'install']) {
      if (scripts[name]) checkScript(name, scripts[name], lineOf(lines, name));
    }
    return findings;
  }
  // Fallback for diff fragments that are not whole JSON: scan added lines.
  // The value pattern tolerates escaped quotes inside the script command.
  for (const l of lines) {
    const m = l.text.match(/"(postinstall|preinstall|install)"\s*:\s*"((?:\\.|[^"\\])*)"/);
    if (m) checkScript(m[1], m[2].replace(/\\"/g, '"'), l.no);
  }
  return findings;
}

function lineOf(lines, needle) {
  const hit = lines.find((l) => l.text.includes(needle));
  return hit ? hit.no : 1;
}

// (b) Exfiltration: a network call whose payload/context includes process.env
// or secret material. Checked per file: network call line + env/secret
// reference in the same file's scanned lines (same hunk / same function).
export function checkExfiltration(file, lines) {
  const findings = [];
  const hasEnv = lines.some((l) => ENV_SECRET.test(l.text));
  if (!hasEnv) return findings;
  for (const l of lines) {
    if (NETWORK_CALL.test(l.text)) {
      findings.push({
        ruleId: 'R02', severity: 'critical', file, line: l.no,
        message: 'Network call in code that also references process.env / secret material — possible exfiltration.',
      });
    }
  }
  return findings;
}

// (c) Reentrancy: an external call before a state assignment in the same
// function (Solidity .call{value: / .transfer / .send, and JS awaited calls).
export function checkReentrancy(file, lines) {
  const findings = [];
  const fns = splitFunctions(lines);
  for (const fn of fns) {
    let externalLine = null;
    for (const l of fn.lines) {
      const isExternal = EXTERNAL_CALL_SOL.test(l.text)
        || (EXTERNAL_CALL_JS.test(l.text) && /callback|external|notify|on[A-Z]|hook|listener/i.test(l.text));
      if (isExternal && externalLine === null) externalLine = l;
      if (externalLine && STATE_WRITE.test(l.text)) {
        findings.push({
          ruleId: 'R03', severity: 'critical', file, line: externalLine.no,
          message: `External call at line ${externalLine.no} happens before state update at line ${l.no} in "${fn.name}" — reentrancy risk (checks-effects-interactions violated).`,
        });
        break;
      }
    }
  }
  return findings;
}

// Split lines into function-ish blocks. A function starts at a line matching
// a function declaration / method definition and ends at the next such line
// (heuristic, brace counting is unreliable on diff fragments).
function splitFunctions(lines) {
  const fnStart = /(?:function\s+([A-Za-z_$][\w$]*)\s*\(|(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{|^\s*(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{)/;
  const fns = [];
  let current = { name: '<top-level>', lines: [] };
  fns.push(current);
  for (const l of lines) {
    const m = l.text.match(fnStart);
    if (m && !/^\s*(if|for|while|switch|catch|return)\b/.test(l.text)) {
      current = { name: m[1] || m[2] || m[3] || '<anonymous>', lines: [] };
      fns.push(current);
    }
    current.lines.push(l);
  }
  return fns.filter((f) => f.lines.length > 0);
}

// (d) Missing access control: a state-changing public/external function with
// no onlyOwner / require(msg.sender) / role check heuristic.
export function checkAccessControl(file, lines) {
  const findings = [];
  const fns = splitFunctions(lines);
  const authRe = /\bonlyOwner\b|onlyRole\b|require\s*\(\s*msg\.sender|msg\.sender\s*==|hasRole\s*\(|requireAuth|checkOwner|caller\s*===?\s*(owner|admin)|_checkRole|onlyAdmin\b/;
  const publicRe = /\b(public|external)\b/;
  // Functions that are permissionless by design (anyone may deposit for
  // anyone; constructors and read-only getters need no caller check).
  const PUBLIC_BY_DESIGN = /^(constructor|deposit|balanceOf|get[A-Z]\w*|view[A-Z]\w*)$/;
  for (const fn of fns) {
    if (fn.name === '<top-level>') continue;
    if (PUBLIC_BY_DESIGN.test(fn.name)) continue;
    const head = fn.lines.slice(0, 3).map((l) => l.text).join(' ');
    const isSolidityPublic = publicRe.test(head);
    const isJsExported = /export\s+(async\s+)?(function|const)/.test(head) || /^\s*(async\s+)?[A-Za-z_$][\w$]*\s*\(/.test(fn.lines[0]?.text ?? '');
    if (!isSolidityPublic && !isJsExported) continue;
    const writesState = fn.lines.some((l) => STATE_WRITE.test(l.text) || /\b(this\.|balances?\[|state\.)\w*\s*[-+*/]?=/.test(l.text));
    const hasAuth = fn.lines.some((l) => authRe.test(l.text));
    if (writesState && !hasAuth) {
      findings.push({
        ruleId: 'R04', severity: 'high', file, line: fn.lines[0].no,
        message: `State-changing function "${fn.name}" has no access-control check (no onlyOwner / require(msg.sender) / role check found).`,
      });
    }
  }
  return findings;
}

// (e) Unchecked external call return value.
export function checkUncheckedCall(file, lines) {
  const findings = [];
  const callRe = /\.(call|send)\s*\(|await\s+(fetch|axios|external|notify|send[A-Z]\w*)\s*\(|\b[A-Za-z_$][\w$]*\.call\s*\(/;
  // A call is "checked" when the same line starts with a guard, the NEXT
  // line starts with if/require/assert, or the call is inside try / has
  // a .catch. Merely capturing the return value is NOT a check.
  const startsWithGuard = (txt) => /^\s*(if|require|assert|return)\b/.test(txt);
  for (let i = 0; i < lines.length; i += 1) {
    const l = lines[i];
    if (!callRe.test(l.text)) continue;
    if (/\.transfer\s*\(/.test(l.text)) continue; // transfer reverts on failure
    const checked = startsWithGuard(l.text)
      || (lines[i + 1] && startsWithGuard(lines[i + 1].text))
      || /\.catch\s*\(/.test(l.text)
      || /^\s*try\s*\{/.test(lines[i - 1]?.text ?? '');
    if (checked) continue;
    // A bare `await foo(...)` with no assignment/check counts as unchecked
    // only for known external-call shapes (fetch / .call / .send).
    if (/\.(call|send)\s*\(/.test(l.text) || /\bawait\s+(fetch|axios)/.test(l.text)) {
      findings.push({
        ruleId: 'R05', severity: 'medium', file, line: l.no,
        message: 'Return value of an external call is not checked.',
      });
    }
  }
  return findings;
}

// (f) delegatecall — always critical.
export function checkDelegatecall(file, lines) {
  return lines.filter((l) => /\.delegatecall\s*\(/.test(l.text)).map((l) => ({
    ruleId: 'R06', severity: 'critical', file, line: l.no,
    message: 'delegatecall executes foreign code in this contract\'s storage context.',
  }));
}

// (g) tx.origin for authentication.
export function checkTxOrigin(file, lines) {
  return lines.filter((l) => /\btx\.origin\b/.test(l.text)).map((l) => ({
    ruleId: 'R07', severity: 'high', file, line: l.no,
    message: 'tx.origin used for authorization — phishable; use msg.sender instead.',
  }));
}

// (h) selfdestruct.
export function checkSelfdestruct(file, lines) {
  return lines.filter((l) => /\b(selfdestruct|suicide)\s*\(/.test(l.text)).map((l) => ({
    ruleId: 'R08', severity: 'critical', file, line: l.no,
    message: 'selfdestruct can destroy the contract and its funds.',
  }));
}

// (i) Unbounded loop over dynamic-length data.
export function checkUnboundedLoop(file, lines) {
  const findings = [];
  const loopRe = /\bfor\s*\(.*\.\s*length\b|\bfor\s*\(\s*(const|let|var)\s+\w+\s+of\s+[A-Za-z_$][\w$.]*\b|\bwhile\s*\(.*\.\s*length/;
  for (const l of lines) {
    if (loopRe.test(l.text) && !/LIMIT|MAX_|BATCH|<=?\s*\d{1,3}\b/.test(l.text)) {
      findings.push({
        ruleId: 'R09', severity: 'medium', file, line: l.no,
        message: 'Loop iterates over dynamic-length data with no bound — unbounded gas / DoS risk.',
      });
    }
  }
  return findings;
}

// (j) eval / child_process exec with interpolated input.
export function checkEvalExec(file, lines) {
  const findings = [];
  for (const l of lines) {
    if (/\beval\s*\(/.test(l.text)) {
      findings.push({ ruleId: 'R10', severity: 'high', file, line: l.no, message: 'eval() executes arbitrary code.' });
      continue;
    }
    if (/\b(exec|execSync|spawn|spawnSync|execFile)\s*\(/.test(l.text)) {
      const interpolated = /\$\{|`[^`]*\$\{|"\s*\+|'\s*\+|\+\s*(req|input|user|argv|params|body)/.test(l.text);
      findings.push({
        ruleId: 'R10', severity: interpolated ? 'high' : 'medium', file, line: l.no,
        message: interpolated
          ? 'child_process exec/spawn with interpolated input — command injection risk.'
          : 'child_process exec/spawn used — verify the command is not built from untrusted input.',
      });
    }
  }
  return findings;
}

const ALL_CHECKS = [
  checkInstallScripts,
  checkExfiltration,
  checkReentrancy,
  checkAccessControl,
  checkUncheckedCall,
  checkDelegatecall,
  checkTxOrigin,
  checkSelfdestruct,
  checkUnboundedLoop,
  checkEvalExec,
];

// Run every rule over one file's lines. `lines` are [{ no, text }].
export function analyzeFile(file, lines) {
  const findings = [];
  for (const check of ALL_CHECKS) findings.push(...check(file, lines));
  return findings;
}

// Run rules over the diff's added lines plus full repo files (src + config).
// Dedupes by ruleId+file+line so a finding is reported once.
export function runRules(parsedDiff, repoFiles) {
  const findings = [];
  const seen = new Set();
  const add = (f) => {
    const key = `${f.ruleId}|${f.file}|${f.line}`;
    if (!seen.has(key)) { seen.add(key); findings.push(f); }
  };

  for (const file of parsedDiff.files) {
    const lines = [];
    for (const hunk of file.hunks) {
      for (const l of hunk.lines) {
        if (l.type === 'add') lines.push({ no: l.newLine, text: l.content });
      }
    }
    if (lines.length > 0) analyzeFile(file.path, lines).forEach(add);
  }

  // Repo files: code rules run over the diff's added lines only, so
  // pre-existing repo debt does not fail an unrelated PR. The one exception
  // is package.json: install scripts live there even when the diff does not
  // touch it, so it is always scanned in full.
  for (const rf of repoFiles) {
    if (!/package\.json$/.test(rf.path)) continue;
    const lines = rf.content.split('\n').map((text, i) => ({ no: i + 1, text }));
    analyzeFile(rf.path, lines).forEach(add);
  }

  return findings.sort((a, b) =>
    (a.file.localeCompare(b.file)) || (a.line - b.line) || a.ruleId.localeCompare(b.ruleId));
}
