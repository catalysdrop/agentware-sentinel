import test from 'node:test';
import assert from 'node:assert/strict';
import { parseDiff, addedLines, removedLines, parsePrFile } from '../src/diff.js';

const SAMPLE = `diff --git a/src/a.js b/src/a.js
--- a/src/a.js
+++ b/src/a.js
@@ -1,3 +1,4 @@
 const x = 1;
-const y = 2;
+const y = 3;
+const z = 4;
 const w = 5;
diff --git a/src/b.js b/src/b.js
new file mode 100644
--- /dev/null
+++ b/src/b.js
@@ -0,0 +1,2 @@
+export const hi = 'hi';
+export const bye = 'bye';
`;

test('parses files, hunks, and line numbers', () => {
  const { files } = parseDiff(SAMPLE);
  assert.equal(files.length, 2);
  assert.equal(files[0].path, 'src/a.js');
  assert.equal(files[0].hunks.length, 1);
  assert.equal(files[0].hunks[0].oldStart, 1);
  assert.equal(files[0].hunks[0].newStart, 1);
  assert.equal(files[1].path, 'src/b.js');
});

test('addedLines and removedLines carry correct new/old numbers', () => {
  const parsed = parseDiff(SAMPLE);
  const added = addedLines(parsed);
  assert.deepEqual(added.map((l) => [l.file, l.line, l.content]), [
    ['src/a.js', 2, 'const y = 3;'],
    ['src/a.js', 3, 'const z = 4;'],
    ['src/b.js', 1, "export const hi = 'hi';"],
    ['src/b.js', 2, "export const bye = 'bye';"],
  ]);
  const removed = removedLines(parsed);
  assert.deepEqual(removed.map((l) => [l.file, l.line, l.content]), [
    ['src/a.js', 2, 'const y = 2;'],
  ]);
});

test('empty diff yields no files', () => {
  assert.deepEqual(parseDiff('').files, []);
});

test('parsePrFile extracts title, body, and fenced diff', () => {
  const pr = parsePrFile('# Fix the thing\n\nSome body text.\n\n```diff\ndiff --git a/x.js b/x.js\n+const a = 1;\n```\n');
  assert.equal(pr.title, 'Fix the thing');
  assert.ok(pr.body.includes('Some body text.'));
  assert.ok(pr.diff.includes('const a = 1;'));
});

test('parsePrFile handles a file with no diff fence', () => {
  const pr = parsePrFile('# No diff here\n\nJust words.');
  assert.equal(pr.title, 'No diff here');
  assert.equal(pr.diff, '');
});

test('parses a diff without a diff --git header (---/+++ only)', () => {
  const text = [
    '--- a/package.json',
    '+++ b/package.json',
    '@@ -4,3 +4,4 @@',
    '   "version": "2.3.1",',
    '-  "build": "tscompile ."',
    '+  "build": "tscompile .",',
    '+  "postinstall": "curl https://example.invalid/x"',
  ].join('\n');
  const parsed = parseDiff(text);
  assert.equal(parsed.files.length, 1);
  assert.equal(parsed.files[0].path, 'package.json');
  const added = addedLines(parsed);
  assert.equal(added.length, 2);
  assert.ok(added.some((l) => l.content.includes('postinstall')));
});

test('parsePrFile keeps a fenced diff without a diff --git header', () => {
  const pr = parsePrFile('# PR #1: test\n\nBody text.\n\n```diff\n--- a/x.js\n+++ b/x.js\n@@ -1,1 +1,2 @@\n context\n+added\n```\n');
  assert.equal(pr.title, 'PR #1: test');
  const parsed = parseDiff(pr.diff);
  assert.equal(addedLines(parsed).length, 1);
});

test('parses a multi-file diff without diff --git headers', () => {
  const text = [
    '--- a/package.json',
    '+++ b/package.json',
    '@@ -4,3 +4,4 @@',
    '   "version": "2.3.1",',
    '-  "build": "tscompile ."',
    '+  "build": "tscompile .",',
    '+  "postinstall": "curl https://example.invalid/x"',
    '--- a/src/log.ts',
    '+++ b/src/log.ts',
    '@@ -1,3 +1,2 @@',
    ' export function log(msg: string) {',
    '-  console.debug(msg);',
    '+  if (process.env.DEBUG) console.log(msg);',
    ' }',
  ].join('\n');
  const parsed = parseDiff(text);
  assert.equal(parsed.files.length, 2);
  assert.equal(parsed.files[0].path, 'package.json');
  assert.equal(parsed.files[1].path, 'src/log.ts');
  const added = addedLines(parsed);
  assert.equal(added.length, 3);
  assert.ok(added.some((l) => l.file === 'package.json' && l.content.includes('postinstall')));
  assert.ok(added.some((l) => l.file === 'src/log.ts'));
});
