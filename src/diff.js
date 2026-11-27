// diff.js — unified diff parser (pure, no I/O).
//
// Parses a unified diff into files + hunks + added/removed lines with line
// numbers. Also parses a PR file: markdown/text containing a title, a body,
// and a ```diff fenced block.

export function parseDiff(diffText) {
  const lines = String(diffText ?? '').split('\n');
  const files = [];
  let currentFile = null;
  let currentHunk = null;
  let oldLine = 0;
  let newLine = 0;

  const finishHunk = () => { currentHunk = null; };

  for (const rawLine of lines) {
    const line = rawLine.replace(/\r$/, '');
    if (line.startsWith('diff --git ')) {
      finishHunk();
      currentFile = { path: null, oldPath: null, newPath: null, hunks: [] };
      files.push(currentFile);
      const m = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
      if (m) {
        currentFile.oldPath = m[1];
        currentFile.newPath = m[2];
        currentFile.path = m[2];
      }
      continue;
    }
    // A `--- ` line starts a new file when there is no current file yet, or
    // when the current file already has hunks (previous file is complete).
    // Otherwise it is the header of the current file.
    if (line.startsWith('--- ')) {
      if (!currentFile || currentFile.hunks.length > 0) {
        finishHunk();
        currentFile = { path: null, oldPath: null, newPath: null, hunks: [] };
        files.push(currentFile);
      }
      if (!currentFile.oldPath) {
        currentFile.oldPath = line.slice(4).trim().replace(/^a\//, '');
      }
      continue;
    }
    if (line.startsWith('+++ ')) {
      if (!currentFile) {
        currentFile = { path: null, oldPath: null, newPath: null, hunks: [] };
        files.push(currentFile);
      }
      currentFile.newPath = line.slice(4).trim().replace(/^b\//, '');
      currentFile.path = currentFile.newPath;
      continue;
    }
    const hunkMatch = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (hunkMatch) {
      oldLine = Number(hunkMatch[1]);
      newLine = Number(hunkMatch[3]);
      currentHunk = {
        oldStart: oldLine,
        oldLines: hunkMatch[2] === undefined ? 1 : Number(hunkMatch[2]),
        newStart: newLine,
        newLines: hunkMatch[4] === undefined ? 1 : Number(hunkMatch[4]),
        lines: [],
      };
      if (!currentFile) {
        currentFile = { path: null, oldPath: null, newPath: null, hunks: [] };
        files.push(currentFile);
      }
      currentFile.hunks.push(currentHunk);
      continue;
    }
    if (!currentHunk) continue;
    if (line.startsWith('\\')) continue; // "\ No newline at end of file"
    if (line.startsWith('+')) {
      currentHunk.lines.push({ type: 'add', oldLine: null, newLine, content: line.slice(1) });
      newLine += 1;
    } else if (line.startsWith('-')) {
      currentHunk.lines.push({ type: 'del', oldLine, newLine: null, content: line.slice(1) });
      oldLine += 1;
    } else {
      // Context line (starts with a space, or an empty line in the diff).
      const content = line.startsWith(' ') ? line.slice(1) : line;
      currentHunk.lines.push({ type: 'context', oldLine, newLine, content });
      oldLine += 1;
      newLine += 1;
    }
  }

  // Files with no hunks (e.g. binary / mode-only changes) still get a path.
  for (const f of files) {
    if (!f.path) f.path = f.newPath ?? f.oldPath ?? 'unknown';
  }
  return { files };
}

export function addedLines(parsedDiff) {
  const out = [];
  for (const file of parsedDiff.files) {
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'add') out.push({ file: file.path, line: line.newLine, content: line.content });
      }
    }
  }
  return out;
}

export function removedLines(parsedDiff) {
  const out = [];
  for (const file of parsedDiff.files) {
    for (const hunk of file.hunks) {
      for (const line of hunk.lines) {
        if (line.type === 'del') out.push({ file: file.path, line: line.oldLine, content: line.content });
      }
    }
  }
  return out;
}

// Parse a PR file: first "# ..." heading is the title, text before the
// ```diff fence is the body, the fenced block is the diff. Files without a
// diff fence are treated as title + body with an empty diff.
export function parsePrFile(text) {
  const raw = String(text ?? '');
  const fenceMatch = raw.match(/```diff\s*\n([\s\S]*?)```/);
  const diff = fenceMatch ? fenceMatch[1] : '';
  const beforeDiff = fenceMatch ? raw.slice(0, fenceMatch.index) : raw;

  const lines = beforeDiff.split('\n');
  let title = '';
  const bodyLines = [];
  for (const line of lines) {
    if (!title) {
      const h = line.match(/^#\s+(.*)$/);
      if (h) { title = h[1].trim(); continue; }
      const t = line.match(/^Title:\s*(.*)$/i);
      if (t) { title = t[1].trim(); continue; }
    }
    bodyLines.push(line);
  }
  if (!title) title = (bodyLines.find((l) => l.trim()) ?? '').trim();
  const body = bodyLines.join('\n').trim();
  return { title, body, diff };
}
