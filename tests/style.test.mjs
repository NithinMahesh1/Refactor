import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const FOLDERS = ['skills', 'tests', 'tools'];
const MAX_CHARS = 100;
const TAB = '\t';

/**
 * Lists every .mjs file under `dir`, recursively, as paths relative to `root` written with '/'.
 * A symbolic link is not followed.
 * @param {string} root
 * @param {string} dir
 * @returns {string[]}
 */
function listModules(root, dir) {
  const found = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...listModules(root, full));
    } else if (entry.isFile() && entry.name.endsWith('.mjs')) {
      found.push(path.relative(root, full).split(path.sep).join('/'));
    }
  }
  return found;
}

/**
 * The style problems of one text, one message for each: a line of more than MAX_CHARS
 * characters, and a line that holds a tab character. A character is one Unicode code point; the
 * CR of a CR LF line end is not counted. Each message starts with `<file>:<line number>: `.
 * @param {string} file The file name to show in the messages.
 * @param {string} text
 * @returns {string[]}
 */
function styleProblems(file, text) {
  const problems = [];
  text.split(/\r?\n/).forEach((line, index) => {
    const place = `${file}:${index + 1}`;
    const chars = Array.from(line).length;
    if (chars > MAX_CHARS) {
      problems.push(`${place}: ${chars} characters, more than ${MAX_CHARS}`);
    }
    if (line.includes(TAB)) {
      problems.push(`${place}: tab character`);
    }
  });
  return problems;
}

/**
 * The style problems of every .mjs file in the given folders of `root`, file by file, sorted by
 * the path of the file relative to `root` (written with '/').
 * @param {string} root
 * @param {string[]} folders Folder names, relative to `root`.
 * @returns {string[]}
 */
function treeProblems(root, folders) {
  const files = folders.flatMap((folder) => listModules(root, path.join(root, folder))).sort();
  const problems = [];
  for (const file of files) {
    problems.push(...styleProblems(file, fs.readFileSync(path.join(root, file), 'utf8')));
  }
  return problems;
}

/**
 * Calls `fn` with a new temporary folder, and removes the folder at the end.
 * @param {(dir: string) => void} fn
 */
function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Writes `text` to the file `rel` (written with '/') under `root`, and makes its folders.
 * @param {string} root
 * @param {string} rel
 * @param {string} text
 */
function writeFile(root, rel, text) {
  const full = path.join(root, ...rel.split('/'));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, text);
}

test('The style scan covers the skill scripts, the tests and the tools', () => {
  const files = FOLDERS.flatMap((folder) => listModules(ROOT, path.join(ROOT, folder)));
  for (const file of ['skills/rea/scripts/lib/run.mjs', 'tests/style.test.mjs',
    'tools/check-leaks.mjs']) {
    assert.ok(files.includes(file), file + ' is not in the list');
  }
});

test('No .mjs file has a line of more than 100 characters or a tab character', () => {
  const problems = treeProblems(ROOT, FOLDERS);
  assert.deepEqual(problems, [], 'style problems:\n' + problems.join('\n'));
});

test('A line of 100 characters passes and a line of 101 characters fails', () => {
  assert.deepEqual(styleProblems('a.mjs', 'x'.repeat(100)), []);
  assert.deepEqual(styleProblems('a.mjs', 'x'.repeat(101)),
    ['a.mjs:1: 101 characters, more than 100']);
});

test('Each long line is named with its file and its line number', () => {
  const text = ['short', 'y'.repeat(120), '', 'z'.repeat(101), 'end', ''].join('\n');
  assert.deepEqual(styleProblems('lib/b.mjs', text), [
    'lib/b.mjs:2: 120 characters, more than 100',
    'lib/b.mjs:4: 101 characters, more than 100',
  ]);
});

test('A tab character fails in a short line, and a long line with a tab gives two problems',
  () => {
    assert.deepEqual(styleProblems('a.mjs', 'const a = 1;\n' + TAB + 'return a;\n'),
      ['a.mjs:2: tab character']);
    assert.deepEqual(styleProblems('a.mjs', TAB + 'x'.repeat(100)),
      ['a.mjs:1: 101 characters, more than 100', 'a.mjs:1: tab character']);
  });

test('A character is one code point, not one byte and not one UTF-16 unit', () => {
  const eAcute = String.fromCodePoint(0xe9);
  const face = String.fromCodePoint(0x1f600);
  assert.deepEqual(styleProblems('a.mjs', eAcute.repeat(100)), []);
  assert.deepEqual(styleProblems('a.mjs', face.repeat(100)), []);
  assert.deepEqual(styleProblems('a.mjs', face.repeat(101)),
    ['a.mjs:1: 101 characters, more than 100']);
});

test('The CR of a CR LF line end is not counted', () => {
  const line = 'x'.repeat(100);
  assert.deepEqual(styleProblems('a.mjs', line + '\r\n' + line + '\r\n'), []);
});

test('The scan reads .mjs files in nested folders and leaves out other files and folders',
  () => {
    withTempDir((dir) => {
      const long = 'x'.repeat(101) + '\n';
      writeFile(dir, 'skills/rea/scripts/lib/deep.mjs', long);
      writeFile(dir, 'tests/ok.mjs', 'const ok = 1;\n');
      writeFile(dir, 'tests/notes.md', long + TAB + '\n');
      writeFile(dir, 'tools/old.js', long);
      writeFile(dir, 'tools/a.mjs.txt', long);
      writeFile(dir, 'other/outside.mjs', long);
      assert.deepEqual(listModules(dir, path.join(dir, 'tests')), ['tests/ok.mjs']);
      assert.deepEqual(treeProblems(dir, FOLDERS),
        ['skills/rea/scripts/lib/deep.mjs:1: 101 characters, more than 100']);
    });
  });

test('The problems come file by file, sorted by the relative path of the file', () => {
  withTempDir((dir) => {
    for (const rel of ['tests/a/x.mjs', 'tests/a.mjs', 'tests/B.mjs', 'skills/z.mjs']) {
      writeFile(dir, rel, 'ok\n' + TAB + '\n');
    }
    fs.mkdirSync(path.join(dir, 'tools'));
    assert.deepEqual(treeProblems(dir, FOLDERS), [
      'skills/z.mjs:2: tab character',
      'tests/B.mjs:2: tab character',
      'tests/a.mjs:2: tab character',
      'tests/a/x.mjs:2: tab character',
    ]);
  });
});

test('The scan does not follow a symbolic link', { skip: process.platform === 'win32' }, () => {
  withTempDir((dir) => {
    writeFile(dir, 'outside/long.mjs', 'x'.repeat(101) + '\n');
    fs.mkdirSync(path.join(dir, 'tests'));
    fs.symlinkSync(path.join(dir, 'outside'), path.join(dir, 'tests', 'linked'));
    fs.symlinkSync(path.join(dir, 'outside', 'long.mjs'), path.join(dir, 'tests', 'link.mjs'));
    assert.deepEqual(listModules(dir, path.join(dir, 'tests')), []);
  });
});
