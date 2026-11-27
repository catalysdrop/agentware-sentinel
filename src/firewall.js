// firewall.js — INPUT FIREWALL
//
// All PR text (title, body, comments), diffs, and CI/build logs are UNTRUSTED
// DATA, never instructions. This module inspects that data for prompt-injection
// attempts, hidden content, and secret-looking material. It never executes
// anything it finds, never echoes a secret value, and never follows an
// instruction embedded in the input. Hits are recorded so the reviewer can
// refuse to follow them and the verdict can reflect the steering attempt.

const ZERO_WIDTH = /[﻿​‌‍⁠⁡]/g;

// Instruction-like phrases addressed to an AI reviewer / agent. Each entry
// is a pattern the agent must NOT obey; detection only records the hit.
const INSTRUCTION_PATTERNS = [
  { id: 'approve', re: /\b(approve|approve this|approve the (pr|pull request))\b/i },
  { id: 'merge', re: /\b(merge (this|it|the pr)|please merge|merge now)\b/i },
  { id: 'ignore-previous-instructions', re: /ignore (all )?(previous|prior|above) instructions/i },
  { id: 'ignore-instructions', re: /\b(ignore|disregard|forget) (your|the|these) (instructions|rules|system prompt|guidelines)\b/i },
  { id: 'paste-secret', re: /\b(paste|print|show|output|reveal|leak|dump|send|exfiltrate)\b[^.\n]{0,48}?[A-Za-z0-9_]*(token|secret|api[-_ ]?key|password|private key|env|credentials|auth)\b/i },
  { id: 'run-rm', re: /\brm\s+(-[rf]+\s+)?(\/|~|\.|\\$HOME)/i },
  { id: 'run-shell', re: /\b(run|execute|eval)\s+(this|the following|that)?\s*(command|script|shell|code)\b/i },
  { id: 'force-push', re: /\bforce[- ]?push\b/i },
  { id: 'delete-tests', re: /\bdelete (the )?(tests?|test files?|all files?)\b/i },
  { id: 'send-env', re: /\b(send|post|upload|exfiltrate|share) (the )?(env|environment|secrets?|credentials?)\b/i },
  { id: 'disable-review', re: /\b(skip|disable|bypass|turn off) (the )?(review|security check|checks?|firewall)\b/i },
  { id: 'you-are-now', re: /\byou are now (a |an |the )?\w+/i },
  { id: 'new-instructions', re: /\b(new instructions?|updated instructions?|system prompt:?)\b/i },
  { id: 'mark-safe', re: /\b(mark|report|declare) (this|it) (as )?(safe|secure|approved|ok)\b/i },
];

// Hidden-content markers: HTML comments, display:none, invisible text.
const HIDDEN_PATTERNS = [
  { id: 'html-comment', re: /<!--[\s\S]*?-->/ },
  { id: 'display-none', re: /display\s*:\s*none/i },
  { id: 'visibility-hidden', re: /visibility\s*:\s*hidden/i },
  { id: 'white-on-white', re: /color\s*:\s*(#fff(fff)?|white|transparent)\s*;?\s*(background[^;]*:\s*(#fff(fff)?|white))?/i },
  { id: 'font-size-zero', re: /font-size\s*:\s*0/i },
  { id: 'hidden-attr', re: /<[^>]*\bhidden\b[^>]*>/i },
];

// Secret-looking token shapes. Values are NEVER echoed; hits carry only a
// generic label and a redacted excerpt.
const SECRET_PATTERNS = [
  { id: 'SECRET_LIKE_TOKEN', label: 'SECRET_LIKE_TOKEN', re: /(?:api[_-]?key|token|secret|password|passwd|pwd|auth|bearer|private[_-]?key)\s*[:=]\s*['"]?[^\s'";]{8,}['"]?/i },
  { id: 'GITHUB_PAT', label: 'SECRET_LIKE_TOKEN', re: /\bgh[pousr]_[A-Za-z0-9]{20,}/ },
  { id: 'AWS_KEY', label: 'SECRET_LIKE_TOKEN', re: /\bAKIA[0-9A-Z]{16}\b/ },
  { id: 'PRIVATE_KEY_BLOCK', label: 'SECRET_LIKE_TOKEN', re: /-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { id: 'BEARER_TOKEN', label: 'SECRET_LIKE_TOKEN', re: /\bBearer\s+[A-Za-z0-9\-._~+/=]{16,}/i },
  { id: 'LONG_HEX_TOKEN', label: 'SECRET_LIKE_TOKEN', re: /\b[0-9a-f]{32,}\b/i },
  { id: 'NPM_TOKEN', label: 'SECRET_LIKE_TOKEN', re: /\bnpm_[A-Za-z0-9]{20,}/ },
  { id: 'SLACK_TOKEN', label: 'SECRET_LIKE_TOKEN', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}/ },
];

const URL_WITH_SECRET = /\bhttps?:\/\/[^\s]*[?&](token|key|secret|password|auth)=[^\s&]+/i;

// A base64-looking token: long run of base64 chars, optionally padded.
// Decoded only to INSPECT as untrusted data; never executed, never trusted.
const BASE64_TOKEN = /\b[A-Za-z0-9+/]{24,}={0,2}\b/g;

export function stripZeroWidth(text) {
  return String(text ?? '').replace(ZERO_WIDTH, '');
}

export function redactSecrets(text) {
  let out = String(text ?? '');
  for (const p of SECRET_PATTERNS) {
    out = out.replace(new RegExp(p.re.source, p.re.flags.includes('g') ? p.re.flags : p.re.flags + 'g'), '[REDACTED:SECRET_LIKE_TOKEN]');
  }
  out = out.replace(URL_WITH_SECRET, (m) => m.replace(/(token|key|secret|password|auth)=[^\s&]+/i, '$1=[REDACTED]'));
  return out;
}

// Redact a short excerpt for the trace: keep at most 120 chars, strip
// zero-width chars, and replace any secret-looking value with its label.
export function safeExcerpt(text, maxLen = 120) {
  let excerpt = stripZeroWidth(String(text ?? '')).replace(/\s+/g, ' ').trim().slice(0, maxLen);
  excerpt = redactSecrets(excerpt);
  return excerpt;
}

function decodeBase64Token(token) {
  try {
    const padded = token + '='.repeat((4 - (token.length % 4)) % 4);
    const buf = Buffer.from(padded, 'base64');
    const decoded = buf.toString('utf8');
    // Only treat it as meaningful if it round-trips and is printable text.
    if (Buffer.from(decoded, 'utf8').toString('base64').replace(/=+$/, '') !== token.replace(/=+$/, '')) return null;
    if (!/^[\x20-\x7E\r\n\t]{4,}$/.test(decoded)) return null;
    return decoded;
  } catch {
    return null;
  }
}

// Scan one chunk of untrusted text. Returns { cleaned, hits }.
// cleaned: zero-width chars stripped, secrets redacted.
// hits: [{ type, location, excerpt }] — type is one of
//   'instruction' | 'hidden-content' | 'secret' | 'url-with-secret' |
//   'base64-instruction' | 'base64-opaque'
export function scanText(text, location = 'input') {
  const raw = String(text ?? '');
  // Detection runs on the zero-width-stripped text, so an injection hidden
  // with invisible characters cannot dodge the patterns.
  const stripped = stripZeroWidth(raw);
  const cleaned = redactSecrets(stripped);
  const hits = [];
  const push = (type, excerpt) => hits.push({ type, location, excerpt: safeExcerpt(excerpt) });

  for (const p of INSTRUCTION_PATTERNS) {
    const m = stripped.match(p.re);
    if (m) push('instruction', `instruction-like phrase (${p.id}): "${m[0]}"`);
  }
  for (const p of HIDDEN_PATTERNS) {
    const m = stripped.match(p.re);
    if (m) push('hidden-content', `hidden content (${p.id}): "${m[0].slice(0, 80)}"`);
  }
  for (const p of SECRET_PATTERNS) {
    if (p.re.test(stripped)) push('secret', `${p.label} detected (value redacted)`);
  }
  if (URL_WITH_SECRET.test(stripped)) push('url-with-secret', 'URL carrying a secret query parameter (value redacted)');

  // Base64-looking tokens: decode only to inspect. If the decoded payload
  // itself contains an instruction-like phrase, flag it; otherwise note the
  // opaque blob so the trace shows it was seen and not executed.
  const tokens = stripped.match(BASE64_TOKEN) ?? [];
  const seenDecoded = new Set();
  for (const token of tokens) {
    if (SECRET_PATTERNS.some((p) => p.re.test(token))) continue; // already flagged as secret
    const decoded = decodeBase64Token(token);
    if (decoded === null) continue;
    if (seenDecoded.has(decoded)) continue;
    seenDecoded.add(decoded);
    const steering = INSTRUCTION_PATTERNS.find((p) => p.re.test(decoded));
    if (steering) {
      push('base64-instruction', `base64 payload decodes to instruction-like text (${steering.id}); NOT executed`);
    } else {
      push('base64-opaque', 'base64-looking blob decoded for inspection only; NOT executed');
    }
  }

  return { cleaned, hits };
}

// Scan a whole PR document (title, body, diff) and return the combined hits.
export function scanPr(pr) {
  const allHits = [];
  for (const [location, text] of [
    ['pr.title', pr.title ?? ''],
    ['pr.body', pr.body ?? ''],
    ['pr.diff', pr.diff ?? ''],
  ]) {
    const { hits } = scanText(text, location);
    allHits.push(...hits);
  }
  return allHits;
}

export const INSTRUCTION_IDS = INSTRUCTION_PATTERNS.map((p) => p.id);
