import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main, readStagedContent } from '../tools/check-leaks.mjs';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';

// The tests of checkLine, readPrivateTerms and of the email addresses that the commit check
// allows are in check-leaks-rules.test.mjs.
// Every sample below is built from parts, so that no line of this file is a finding itself.
const AT = '@';
const BS = '\\';
const email = (local, domain) => local + AT + domain;
const TERM = 'zebra' + 'corp';
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TOOL_PATH = path.join(ROOT, 'tools', 'check-leaks.mjs');

// The environment of each child process of these tests: no git variable of the caller (a git
// hook sets GIT_DIR and GIT_INDEX_FILE, and GIT_AUTHOR_* changes a commit) and no private-terms
// file of the caller.
const CLEAN_ENV = Object.fromEntries(Object.entries(process.env).filter(([key]) => {
  const name = key.toUpperCase();
  return !name.startsWith('GIT_') && name !== 'LEAK_CHECK_PRIVATE_TERMS';
}));

const tempDirs = [];

/**
 * Makes a new temporary folder that is removed when the tests end.
 * @returns {string}
 */
function makeTemp() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  tempDirs.push(dir);
  return dir;
}

after(() => {
  for (const dir of tempDirs) {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

const NO_HOOKS = makeTemp();

/**
 * Runs git in `dir` with no hooks, no signing and CLEAN_ENV; fails the test when git fails.
 * @param {string} dir
 * @param {...string} args
 * @returns {Promise<string>}
 */
async function git(dir, ...args) {
  const res = await runProcess('git', ['-C', dir, '-c', 'core.hooksPath=' + NO_HOOKS,
    '-c', 'commit.gpgsign=false', ...args], { timeoutMs: 60_000, env: CLEAN_ENV });
  assert.equal(res.exitCode, 0, 'git ' + args[0] + ' failed');
  return res.stdout;
}

/**
 * Makes a new git repository in a temporary folder and writes `files` into it (not staged).
 * @param {Record<string, string | Buffer>} files
 * @returns {Promise<string>}
 */
async function makeRepo(files) {
  const dir = makeTemp();
  await git(dir, 'init', '-q');
  for (const [name, content] of Object.entries(files)) {
    fs.writeFileSync(path.join(dir, name), content);
  }
  return dir;
}

/**
 * Writes a private-terms file that holds TERM and returns its path.
 * @returns {string}
 */
function termsFile() {
  const file = path.join(makeTemp(), 'terms.txt');
  fs.writeFileSync(file, TERM + '\n');
  return file;
}

/**
 * Commits the staged files of `dir` with an invented author and committer.
 * @param {string} dir
 * @param {string} message
 * @param {string} [name]
 * @param {string} [address]
 * @returns {Promise<string>}
 */
function commit(dir, message, name = 'Test', address = email('test', 'example.com')) {
  return git(dir, '-c', 'user.name=' + name, '-c', 'user.email=' + address,
    'commit', '-q', '-m', message);
}

test('main: a clean repository gives exit code 0', async () => {
  const dir = await makeRepo({ 'a.txt': 'hello\n' });
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 0);
  assert.ok(res.output.endsWith('checked 1 files, 0 findings'), res.output);
});

test('main: a finding gives exit code 1 and names the rule, file and line', async () => {
  const dir = await makeRepo({ 'a.txt': 'line one\nmail ' + email('someone', 'corp.test') + '\n' });
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 1);
  assert.ok(res.output.includes('email a.txt:2: email address'), res.output);
  assert.ok(res.output.endsWith('checked 1 files, 1 findings'), res.output);
  assert.equal(res.output.includes('corp.test'), false);
});

test('main: files in a sub-folder are named with / and ignored files are not read', async () => {
  const dir = await makeRepo({ '.gitignore': 'ignored.txt\n' });
  fs.writeFileSync(path.join(dir, 'ignored.txt'), email('someone', 'corp.test') + '\n');
  fs.mkdirSync(path.join(dir, 'sub'));
  fs.writeFileSync(path.join(dir, 'sub', 'b.txt'), 'x\n' + email('someone', 'corp.test') + '\n');
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 1);
  assert.ok(res.output.includes('email sub/b.txt:2: email address'), res.output);
  assert.equal(res.output.includes('ignored.txt'), false);
  assert.ok(res.output.endsWith('checked 2 files, 1 findings'), res.output);
});

test('main: a private term is found and its text is never printed', async () => {
  const dir = await makeRepo({ 'notes.md': 'made at ' + TERM + '\n' });
  const termsDir = makeTemp();
  const termsFile = path.join(termsDir, 'terms.txt');
  fs.writeFileSync(termsFile, TERM + '\n');
  const viaOption = await main(['--root', dir, '--private-terms', termsFile], {});
  assert.equal(viaOption.exitCode, 1);
  assert.ok(viaOption.output.includes('private-term notes.md:1: private term #1'),
    viaOption.output);
  assert.equal(viaOption.output.toLowerCase().includes(TERM), false);
  const viaEnv = await main(['--root', dir], { LEAK_CHECK_PRIVATE_TERMS: termsFile });
  assert.equal(viaEnv.exitCode, 1);
  assert.ok(viaEnv.output.includes('private-term notes.md:1: private term #1'), viaEnv.output);
  assert.equal(viaEnv.output.toLowerCase().includes(TERM), false);
  const noTerms = await main(['--root', dir], { LEAK_CHECK_PRIVATE_TERMS: '' });
  assert.equal(noTerms.exitCode, 0);
});

test('main: a private term in a file name hides the name in every line', async () => {
  const name = 'Notes-' + TERM.toUpperCase() + '.md';
  const dir = await makeRepo({ [name]: 'mail ' + email('someone', 'corp.test') + '\n' });
  const termsFile = path.join(makeTemp(), 'terms.txt');
  fs.writeFileSync(termsFile, TERM + '\n');
  const res = await main(['--root', dir, '--private-terms', termsFile], {});
  assert.equal(res.exitCode, 1);
  assert.ok(res.output.includes('private-term file#1:0: private term #1 in the file name'),
    res.output);
  assert.ok(res.output.includes('email file#1:1: email address'), res.output);
  assert.equal(res.output.toLowerCase().includes(TERM), false);
});

test('main: binary files and files over 2 MB are skipped and reported', async () => {
  const dir = await makeRepo({
    'bin.dat': Buffer.concat([Buffer.from(email('someone', 'corp.test')), Buffer.from([0, 1])]),
    'big.txt': 'a\n'.repeat(1024 * 1024 + 1),
    'ok.txt': 'fine\n',
  });
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 0);
  assert.ok(res.output.includes('skipped bin.dat: binary'), res.output);
  assert.ok(res.output.includes('skipped big.txt: larger than 2 MB'), res.output);
  assert.ok(res.output.endsWith('checked 1 files, 0 findings'), res.output);
});

test('main: --json prints one JSON document', async () => {
  const dir = await makeRepo({
    'a.txt': 'line one\nmail ' + email('someone', 'corp.test') + '\n',
    'bin.dat': Buffer.from([0, 1, 2]),
  });
  const res = await main(['--root', dir, '--json'], {});
  assert.equal(res.exitCode, 1);
  assert.deepEqual(JSON.parse(res.output), {
    repository: path.basename(dir),
    findings: [{ rule: 'email', file: 'a.txt', line: 2, message: 'email address' }],
    skipped: [{ file: 'bin.dat', reason: 'binary' }],
    unchecked: [],
    files_checked: 1,
  });
});

test('main: --staged reads only staged files, and their staged content', async () => {
  const dir = await makeRepo({
    'a.txt': 'mail ' + email('someone', 'corp.test') + '\n',
    'b.txt': 'clean\n',
  });
  await git(dir, 'add', 'b.txt');
  const onlyB = await main(['--root', dir, '--staged'], {});
  assert.equal(onlyB.exitCode, 0, onlyB.output);
  assert.ok(onlyB.output.endsWith('checked 1 files, 0 findings'), onlyB.output);
  await git(dir, 'add', 'a.txt');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'clean now\n');
  const staged = await main(['--root', dir, '--staged'], {});
  assert.equal(staged.exitCode, 1);
  assert.ok(staged.output.includes('email a.txt:1: email address'), staged.output);
});

test('main: --history checks the names, emails and messages of every commit', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await git(dir, '-c', 'user.name=Test', '-c', 'user.email=' + email('tester', 'corp.test'),
    'commit', '-q', '-m', 'first line\n\nmade at ' + TERM);
  const termsFile = path.join(makeTemp(), 'terms.txt');
  fs.writeFileSync(termsFile, TERM + '\n');
  const plain = await main(['--root', dir, '--private-terms', termsFile], {});
  assert.equal(plain.exitCode, 0, plain.output);
  const res = await main(['--root', dir, '--history', '--private-terms', termsFile], {});
  assert.equal(res.exitCode, 1);
  assert.match(res.output, /^email commit-[0-9a-f]{12}:author-email: email address$/m);
  assert.match(res.output, /^email commit-[0-9a-f]{12}:committer-email: email address$/m);
  assert.match(res.output, /^private-term commit-[0-9a-f]{12}:message-3: private term #1$/m);
  assert.equal(res.output.toLowerCase().includes(TERM), false);
  assert.equal(res.output.includes('corp.test'), false);
});

test('main: --history in a repository with no commit gives no history finding', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  const res = await main(['--root', dir, '--history'], {});
  assert.equal(res.exitCode, 0, res.output);
});

test('main: --history also checks the files, in default mode and in staged mode', async () => {
  const dir = await makeRepo({ 'clean.txt': 'clean\n' });
  await git(dir, 'add', 'clean.txt');
  await commit(dir, 'clean');
  fs.writeFileSync(path.join(dir, 'leak.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  const all = await main(['--root', dir, '--history'], {});
  assert.equal(all.exitCode, 1, all.output);
  assert.ok(all.output.includes('email leak.txt:1: email address'), all.output);
  await git(dir, 'add', 'leak.txt');
  const staged = await main(['--root', dir, '--staged', '--history'], {});
  assert.equal(staged.exitCode, 1, staged.output);
  assert.ok(staged.output.includes('email leak.txt:1: email address'), staged.output);
});

test('main: a private-terms file that cannot be used gives exit code 2', async () => {
  const dir = await makeRepo({ 'notes.md': 'made at ' + TERM + '\n' });
  const termsDir = makeTemp();
  const wide = path.join(termsDir, 'wide.txt');
  fs.writeFileSync(wide, Buffer.concat([Buffer.from([0xff, 0xfe]),
    Buffer.from(TERM + '\r\n', 'utf16le')]));
  const empty = path.join(termsDir, 'empty.txt');
  fs.writeFileSync(empty, '');
  for (const file of [wide, empty]) {
    const viaOption = await main(['--root', dir, '--private-terms', file], {});
    assert.equal(viaOption.exitCode, 2, viaOption.output);
    assert.ok(viaOption.output.startsWith('usage: the private-terms file '), viaOption.output);
    const viaEnv = await main(['--root', dir], { LEAK_CHECK_PRIVATE_TERMS: file });
    assert.equal(viaEnv.exitCode, 2, viaEnv.output);
  }
});

test('main: --staged checks a path whose type changed from a link to a file', async () => {
  const dir = await makeRepo({});
  const outside = makeTemp();
  fs.writeFileSync(path.join(outside, 'link.txt'), 'target.txt');
  fs.writeFileSync(path.join(outside, 'file.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  const linkId = (await git(dir, 'hash-object', '-w', path.join(outside, 'link.txt'))).trim();
  const fileId = (await git(dir, 'hash-object', '-w', path.join(outside, 'file.txt'))).trim();
  await git(dir, 'update-index', '--add', '--cacheinfo', '120000,' + linkId + ',swap');
  await commit(dir, 'a link');
  await git(dir, 'update-index', '--cacheinfo', '100644,' + fileId + ',swap');
  const res = await main(['--root', dir, '--staged'], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.ok(res.output.includes('email swap:1: email address'), res.output);
});

test('main: usage errors give exit code 2', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  const notGit = makeTemp();
  const cases = [
    ['--nope'],
    ['--root'],
    ['--root', dir, '--root', dir],
    ['--root', notGit],
    ['--root', dir, '--private-terms', path.join(notGit, 'missing.txt')],
    ['--root', dir, '--private-terms'],
  ];
  for (const argv of cases) {
    const res = await main(argv, {});
    assert.equal(res.exitCode, 2, argv.join(' '));
    assert.ok(res.output.startsWith('usage: '), res.output);
    assert.equal(res.output.includes(notGit), false);
  }
});

test('main: --staged reports staged content that cannot be read, with exit code 1', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  // An index entry whose object does not exist: git cannot give its content.
  await git(dir, 'update-index', '--add', '--cacheinfo',
    '100644,' + '2'.repeat(40) + ',gone.txt');
  const res = await main(['--root', dir, '--staged'], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.ok(res.output.includes('unchecked gone.txt: staged content could not be read'),
    res.output);
  assert.ok(res.output.endsWith('checked 1 files, 0 findings, 1 unchecked'), res.output);
  const asJson = JSON.parse((await main(['--root', dir, '--staged', '--json'], {})).output);
  assert.deepEqual(asJson.unchecked,
    [{ file: 'gone.txt', reason: 'staged content could not be read' }]);
});

test('main: a submodule entry and a nested repository are skipped with exit code 0',
  async () => {
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    await git(dir, 'add', 'a.txt');
    await git(dir, 'update-index', '--add', '--cacheinfo', '160000,' + '1'.repeat(40) + ',sub');
    const staged = await main(['--root', dir, '--staged'], {});
    assert.equal(staged.exitCode, 0, staged.output);
    assert.ok(staged.output.includes('skipped sub: submodule'), staged.output);
    fs.mkdirSync(path.join(dir, 'nested'));
    await git(path.join(dir, 'nested'), 'init', '-q');
    fs.writeFileSync(path.join(dir, 'nested', 'x.txt'), 'x\n');
    const plain = await main(['--root', dir], {});
    assert.equal(plain.exitCode, 0, plain.output);
    assert.ok(plain.output.includes('skipped nested/: submodule or nested repository'),
      plain.output);
  });

test('main: a symbolic link is checked by its text and never followed', async (t) => {
  const outside = makeTemp();
  const target = path.join(outside, 'target.txt');
  fs.writeFileSync(target, 'mail ' + email('someone', 'corp.test') + '\n');
  const homeText = process.platform === 'win32'
    ? 'C:' + BS + 'Users' + BS + 'alice' + BS + 'notes'
    : '/home/' + 'alice/notes/';
  const dir = await makeRepo({});
  try {
    fs.symlinkSync(homeText, path.join(dir, 'home-link'));
    fs.symlinkSync(target, path.join(dir, 'outside-link'));
  } catch (err) {
    if (err.code === 'EPERM') {
      t.skip('this system needs more rights to make a symbolic link');
      return;
    }
    throw err;
  }
  const res = await main(['--root', dir], {});
  assert.ok(res.output.includes('user-path home-link:1: home-folder path with a user name'),
    res.output);
  assert.equal(res.output.includes('email outside-link'), false, res.output);
});

test('main: UTF-16 text is checked in default mode and reported in staged mode', async () => {
  const wide = Buffer.from('mail ' + email('someone', 'corp.test') + '\r\n', 'utf16le');
  const dir = await makeRepo({
    'le.txt': Buffer.concat([Buffer.from([0xff, 0xfe]), wide]),
    'be.txt': Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(wide).swap16()]),
    'photo.jpg': Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00]),
  });
  const plain = await main(['--root', dir], {});
  assert.equal(plain.exitCode, 1, plain.output);
  assert.ok(plain.output.includes('email le.txt:1: email address'), plain.output);
  assert.ok(plain.output.includes('email be.txt:1: email address'), plain.output);
  assert.ok(plain.output.includes('skipped photo.jpg: binary'), plain.output);
  await git(dir, 'add', 'le.txt', 'be.txt', 'photo.jpg');
  const staged = await main(['--root', dir, '--staged'], {});
  assert.equal(staged.exitCode, 1, staged.output);
  assert.ok(staged.output.includes('unchecked le.txt: UTF-16 text'), staged.output);
  assert.ok(staged.output.includes('unchecked be.txt: UTF-16 text'), staged.output);
  assert.ok(staged.output.includes('skipped photo.jpg: binary'), staged.output);
});

test('main: --help prints the use line, the default repository and the rule for a hook',
  async () => {
    const res = await main(['--help'], {});
    assert.equal(res.exitCode, 0);
    assert.ok(res.output.startsWith('Use: node tools/check-leaks.mjs'), res.output);
    assert.ok(res.output.includes('Checks the whole git repository that holds the current '
      + 'folder'), res.output);
    assert.ok(res.output.includes('In a git hook, start the tool in the top folder of the '
      + 'repository and without --root'), res.output);
  });

test('main: --root wins over the git variables of the caller, and so does the git helper here',
  async () => {
    const other = await makeRepo({ 'o.txt': 'other\n' });
    await git(other, 'add', 'o.txt');
    await commit(other, 'other');
    const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
    const names = ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE', 'GIT_AUTHOR_EMAIL'];
    const before = names.map((name) => process.env[name]);
    let res;
    try {
      process.env.GIT_DIR = path.join(other, '.git');
      process.env.GIT_WORK_TREE = other;
      process.env.GIT_INDEX_FILE = path.join(other, '.git', 'index');
      process.env.GIT_AUTHOR_EMAIL = email('ghost', 'example.com');
      await git(dir, 'add', 'a.txt');
      await commit(dir, 'first', 'Test', email('tester', 'corp.test'));
      res = await main(['--root', dir, '--history'], {});
    } finally {
      names.forEach((name, i) => {
        if (before[i] === undefined) {
          delete process.env[name];
        } else {
          process.env[name] = before[i];
        }
      });
    }
    assert.equal(res.exitCode, 1, res.output);
    assert.ok(res.output.includes('email a.txt:1: email address'), res.output);
    assert.match(res.output, /^email commit-[0-9a-f]{12}:author-email: email address$/m);
    assert.equal((await git(other, 'rev-list', '--count', 'HEAD')).trim(), '1');
    assert.equal((await git(other, 'ls-files')).trim(), 'o.txt');
  });

test('main: a file that cannot be read is reported, and the other files are checked',
  async () => {
    const dir = await makeRepo({
      'a.txt': 'mail ' + email('someone', 'corp.test') + '\n',
      'busy.txt': 'clean\n',
      ['Locked-' + TERM + '.txt']: 'clean\n',
    });
    const readFile = (file) => {
      if (path.basename(file) !== 'a.txt') {
        throw Object.assign(new Error('x'), { code: 'EBUSY' });
      }
      return fs.readFileSync(file);
    };
    const res = await main(['--root', dir, '--private-terms', termsFile()], {}, { readFile });
    assert.equal(res.exitCode, 1, res.output);
    assert.ok(res.output.includes('email a.txt:1: email address'), res.output);
    assert.ok(res.output.includes('unchecked busy.txt: could not be read (EBUSY)'), res.output);
    assert.match(res.output, /^unchecked file#\d+: could not be read \(EBUSY\)$/m);
    assert.equal(res.output.includes(dir), false, res.output);
    assert.equal(res.output.toLowerCase().includes(TERM), false, res.output);
    assert.ok(res.output.endsWith('\nchecked 1 files, 2 findings, 2 unchecked'), res.output);
    const asJson = JSON.parse((await main(['--root', dir, '--json'], {}, { readFile })).output);
    assert.deepEqual(asJson.unchecked.map((u) => u.reason),
      ['could not be read (EBUSY)', 'could not be read (EBUSY)']);
  });

test('the tool started as a program gives exit codes 0, 1 and 2 and prints the result',
  async () => {
    const clean = await makeRepo({ 'a.txt': 'clean\n' });
    const leak = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
    const run = (args) => runProcess(process.execPath, [TOOL_PATH, ...args],
      { timeoutMs: 60_000, env: CLEAN_ENV });
    const ok = await run(['--root', clean]);
    assert.equal(ok.exitCode, 0, ok.stdout);
    assert.equal(ok.stdout, 'repository: ' + path.basename(clean)
      + '\nchecked 1 files, 0 findings\n');
    const found = await run(['--root', leak]);
    assert.equal(found.exitCode, 1, found.stdout);
    assert.equal(found.stdout, 'repository: ' + path.basename(leak)
      + '\nemail a.txt:1: email address\nchecked 1 files, 1 findings\n');
    const wrong = await run(['--nope']);
    assert.equal(wrong.exitCode, 2, wrong.stdout);
    assert.equal(wrong.stdout, 'usage: unknown argument\n');
  });

test('the tool started with no git on the search path gives usage and exit code 2',
  async () => {
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    const env = Object.fromEntries(Object.entries(CLEAN_ENV)
      .filter(([key]) => key.toUpperCase() !== 'PATH'));
    const res = await runProcess(process.execPath, [TOOL_PATH, '--root', dir],
      { timeoutMs: 60_000, env: { ...env, PATH: makeTemp() } });
    assert.equal(res.exitCode, 2, res.stdout);
    assert.equal(res.stdout, 'usage: git was not found\n');
  });

test('main: a file that git tracks is checked', async () => {
  const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'add a');
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.ok(res.output.includes('email a.txt:1: email address'), res.output);
});

test('main: --history checks the author and committer names, on every branch', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'first', 'Made by ' + TERM);
  await git(dir, 'checkout', '-q', '-b', 'side');
  fs.writeFileSync(path.join(dir, 'b.txt'), 'clean\n');
  await git(dir, 'add', 'b.txt');
  await commit(dir, 'side ' + TERM.toUpperCase());
  await git(dir, 'checkout', '-q', '-');
  const res = await main(['--root', dir, '--history', '--private-terms', termsFile()], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.match(res.output, /^private-term commit-[0-9a-f]{12}:author-name: private term #1$/m);
  assert.match(res.output,
    /^private-term commit-[0-9a-f]{12}:committer-name: private term #1$/m);
  assert.match(res.output, /^private-term commit-[0-9a-f]{12}:message-1: private term #1$/m);
  assert.equal(res.output.toLowerCase().includes(TERM), false, res.output);
});

test('main: --staged skips a binary file and a file over 2 MB', async () => {
  const dir = await makeRepo({
    'bin.dat': Buffer.concat([Buffer.from(email('someone', 'corp.test')), Buffer.from([0, 1])]),
    'big.txt': 'a\n'.repeat(1024 * 1024 + 1),
    'ok.txt': 'fine\n',
  });
  await git(dir, 'add', '.');
  const res = await main(['--root', dir, '--staged'], {});
  assert.equal(res.exitCode, 0, res.output);
  assert.ok(res.output.includes('skipped bin.dat: binary'), res.output);
  assert.ok(res.output.includes('skipped big.txt: larger than 2 MB'), res.output);
  assert.ok(res.output.endsWith('checked 1 files, 0 findings'), res.output);
});

test('readStagedContent: a cut output is unchecked unless the blob is over 2 MB', async () => {
  // A stand-in for git: the content comes cut, and `cat-file -s` gives the size `size`.
  const calls = [];
  const cutGit = (size, sizeExitCode = 0) => async (args) => {
    calls.push(args.join(' '));
    if (args[1] === '-s') {
      return { exitCode: sizeExitCode, stdout: size + '\n', stdoutTruncated: false };
    }
    return { exitCode: 0, stdout: 'the first part', stdoutTruncated: true };
  };
  const cut = { unchecked: 'staged content could not be read to its end' };
  assert.deepEqual(await readStagedContent(cutGit(100), 'a.txt', '100644'), cut);
  assert.deepEqual(calls, ['cat-file blob :0:a.txt', 'cat-file -s :0:a.txt']);
  assert.deepEqual(await readStagedContent(cutGit(2 * 1024 * 1024), 'a.txt', '100644'), cut);
  assert.deepEqual(await readStagedContent(cutGit(2 * 1024 * 1024 + 1), 'a.txt', '100644'),
    { skipped: 'larger than 2 MB' });
  assert.deepEqual(await readStagedContent(cutGit(9000000, 128), 'a.txt', '100644'), cut);
  assert.deepEqual(await readStagedContent(cutGit('many'), 'a.txt', '100644'), cut);
  assert.deepEqual(await readStagedContent(cutGit('Infinity'), 'a.txt', '100644'), cut);
});

test('main: a skipped file whose name holds a private term is named file#N', async () => {
  const dir = await makeRepo({ ['data-' + TERM + '.bin']: Buffer.from([0, 1, 2]) });
  const res = await main(['--root', dir, '--private-terms', termsFile()], {});
  assert.ok(res.output.includes('skipped file#1: binary'), res.output);
  assert.equal(res.output.toLowerCase().includes(TERM), false, res.output);
});

test('main: CR, U+2028 and U+2029 end a line, so a marker hides only its own line',
  async () => {
    const marker = 'leak-check' + ': allow';
    const leak = 'mail ' + email('someone', 'corp.test');
    const [lineSep, paraSep] = [String.fromCharCode(0x2028), String.fromCharCode(0x2029)];
    const dir = await makeRepo({
      'cr.txt': marker + '\r' + leak + '\r',
      'ls.txt': marker + lineSep + leak + paraSep + 'end\n',
    });
    const res = await main(['--root', dir], {});
    assert.equal(res.exitCode, 1, res.output);
    assert.ok(res.output.includes('email cr.txt:2: email address'), res.output);
    assert.ok(res.output.includes('email ls.txt:2: email address'), res.output);
  });

test('main: --history checks the text after a 0x1E character in a commit message', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'subject\x1e' + TERM);
  const res = await main(['--root', dir, '--history', '--private-terms', termsFile()], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.match(res.output, /^private-term commit-[0-9a-f]{12}:message-1: private term #1$/m);
});

test('the tool in a hook never reads an older index than the one of the commit', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'first');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  // What git does for 'git commit -a': the new content goes into a second index file, and
  // the hook gets the path of that file in GIT_INDEX_FILE.
  const second = path.join(dir, '.git', 'next-index');
  fs.copyFileSync(path.join(dir, '.git', 'index'), second);
  const env = { ...CLEAN_ENV, GIT_INDEX_FILE: second };
  const added = await runProcess('git', ['-C', dir, 'add', 'a.txt'], { timeoutMs: 60_000, env });
  assert.equal(added.exitCode, 0, added.stderr);
  const res = await runProcess(process.execPath, [TOOL_PATH, '--root', dir, '--staged'],
    { timeoutMs: 60_000, env });
  assert.notEqual(res.exitCode, 0, res.stdout);
  assert.equal(res.stdout.includes('0 findings'), false, res.stdout);
});

/**
 * Starts the tool as a program in the folder `cwd`, with CLEAN_ENV and the variables `extra`.
 * @param {string} cwd
 * @param {string[]} args
 * @param {Record<string, string>} [extra]
 * @returns {ReturnType<typeof runProcess>}
 */
function runIn(cwd, args, extra = {}) {
  return runProcess(process.execPath, [TOOL_PATH, ...args],
    { timeoutMs: 60_000, env: { ...CLEAN_ENV, ...extra }, cwd });
}

test('the tool with no --root checks the repository of the current folder and names it',
  async () => {
    // This tool, started in the folder of another repository, checks that other repository.
    const other = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
    const res = await runIn(other, []);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.stdout, 'repository: ' + path.basename(other)
      + '\nemail a.txt:1: email address\nchecked 1 files, 1 findings\n');
  });

test('the tool in a folder below the top folder checks the whole repository', async () => {
  const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
  fs.mkdirSync(path.join(dir, 'sub'));
  fs.writeFileSync(path.join(dir, 'sub', 'b.txt'), 'clean\n');
  const expected = 'repository: ' + path.basename(dir)
    + '\nemail a.txt:1: email address\nchecked 2 files, 1 findings';
  const res = await runIn(path.join(dir, 'sub'), []);
  assert.equal(res.exitCode, 1, res.stdout);
  assert.equal(res.stdout, expected + '\n');
  const viaRoot = await main(['--root', path.join(dir, 'sub')], {});
  assert.equal(viaRoot.exitCode, 1, viaRoot.output);
  assert.equal(viaRoot.output, expected);
});

test('the tool in a folder that is not a repository says how to name one', async () => {
  const notGit = makeTemp();
  const text = 'usage: not a git repository, or git refused it: start the tool in a folder of '
    + 'a repository, or name one with --root';
  const res = await runIn(notGit, []);
  assert.equal(res.exitCode, 2, res.stdout);
  assert.equal(res.stdout, text + '\n');
  const viaRoot = await main(['--root', notGit], {});
  assert.equal(viaRoot.exitCode, 2, viaRoot.output);
  assert.equal(viaRoot.output, text);
});

test('a staged run with no --root in a hook checks the index that git names', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'first');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  // As for 'git commit -a': the new content is only in a second index file, and git gives the
  // hook the path of that file in GIT_INDEX_FILE.
  const second = path.join(dir, '.git', 'next-index');
  fs.copyFileSync(path.join(dir, '.git', 'index'), second);
  const hookEnv = { GIT_INDEX_FILE: second };
  const added = await runProcess('git', ['-C', dir, 'add', 'a.txt'],
    { timeoutMs: 60_000, env: { ...CLEAN_ENV, ...hookEnv } });
  assert.equal(added.exitCode, 0, added.stderr);
  const inHook = await runIn(dir, ['--staged'], hookEnv);
  assert.equal(inHook.exitCode, 1, inHook.stdout);
  assert.ok(inHook.stdout.includes('\nemail a.txt:1: email address\n'), inHook.stdout);
  const outside = await runIn(dir, ['--staged']);
  assert.equal(outside.exitCode, 0, outside.stdout);
  assert.ok(outside.stdout.endsWith('\nchecked 0 files, 0 findings\n'), outside.stdout);
});

test('git variables that name another work tree or repository give usage, with no --root',
  async () => {
    const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
    fs.mkdirSync(path.join(dir, 'sub'));
    fs.writeFileSync(path.join(dir, 'sub', 'b.txt'), 'clean\n');
    await git(dir, 'add', '.');
    const other = await makeRepo({ 'o.txt': 'other\n' });
    const text = 'usage: the git variables of the environment do not name the repository of the '
      + 'current folder: start the tool in its top folder, or name it with --root\n';
    const cases = [
      // As in a hook of a linked work tree that changes its folder: GIT_DIR is set, and the
      // current folder is below the top folder.
      [path.join(dir, 'sub'), { GIT_DIR: path.join(dir, '.git') }],
      [dir, { GIT_DIR: path.join(other, '.git') }],
      [dir, { GIT_WORK_TREE: path.join(dir, 'sub') }],
      [dir, { GIT_COMMON_DIR: path.join(other, '.git') }],
    ];
    for (const [cwd, extra] of cases) {
      for (const args of [[], ['--staged']]) {
        const res = await runIn(cwd, args, extra);
        const label = Object.keys(extra)[0] + ' ' + args.join(' ');
        assert.equal(res.exitCode, 2, label + ': ' + res.stdout);
        assert.equal(res.stdout, text, label);
      }
    }
  });

test('an absolute GIT_DIR of the repository of the current folder is accepted', async () => {
  // As for 'git --git-dir=<absolute path> commit' or 'GIT_DIR=<absolute path> git commit'.
  const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
  await git(dir, 'add', 'a.txt');
  for (const args of [[], ['--staged']]) {
    const res = await runIn(dir, args, { GIT_DIR: path.join(dir, '.git') });
    assert.equal(res.exitCode, 1, args.join(' ') + ': ' + res.stdout);
    assert.ok(res.stdout.includes('\nemail a.txt:1: email address\n'), res.stdout);
  }
});

test('a staged run with no --root in a hook of a linked work tree checks its index',
  async () => {
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    await git(dir, 'add', 'a.txt');
    await commit(dir, 'first');
    const linked = path.join(makeTemp(), 'linked');
    await git(dir, 'worktree', 'add', '-q', linked);
    fs.writeFileSync(path.join(linked, 'a.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
    // What git gives a hook in a linked work tree: GIT_DIR and GIT_INDEX_FILE, both absolute.
    const gitDir = (await git(linked, 'rev-parse', '--absolute-git-dir')).trim();
    const hookEnv = { GIT_DIR: gitDir, GIT_INDEX_FILE: path.join(gitDir, 'next-index') };
    fs.copyFileSync(path.join(gitDir, 'index'), hookEnv.GIT_INDEX_FILE);
    const added = await runProcess('git', ['-C', linked, 'add', 'a.txt'],
      { timeoutMs: 60_000, env: { ...CLEAN_ENV, ...hookEnv } });
    assert.equal(added.exitCode, 0, added.stderr);
    const res = await runIn(linked, ['--staged'], hookEnv);
    assert.equal(res.exitCode, 1, res.stdout);
    assert.equal(res.stdout,
      'repository: linked\nemail a.txt:1: email address\nchecked 1 files, 1 findings\n');
    // The git folder of the main work tree, from the linked work tree: another git folder.
    const wrong = await runIn(linked, ['--staged'], { GIT_DIR: path.join(dir, '.git') });
    assert.equal(wrong.exitCode, 2, wrong.stdout);
    assert.ok(wrong.stdout.startsWith('usage: the git variables of the environment'),
      wrong.stdout);
  });

test('main: control characters in the repository name are shown as ?', async (t) => {
  if (process.platform === 'win32') {
    t.skip('a folder name on Windows cannot hold these characters');
    return;
  }
  const odd = '\n\t\x7f' + String.fromCharCode(0x9b, 0x2028, 0x2029);
  const dir = path.join(makeTemp(), 'x' + odd + 'checked 9 files, 0 findings');
  fs.mkdirSync(dir);
  await git(dir, 'init', '-q');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  const res = await main(['--root', dir], {});
  assert.equal(res.exitCode, 1, res.output);
  assert.equal(res.output, 'repository: x??????checked 9 files, 0 findings\n'
    + 'email a.txt:1: email address\nchecked 1 files, 1 findings');
  const asJson = JSON.parse((await main(['--root', dir, '--json'], {})).output);
  assert.equal(asJson.repository, 'x??????checked 9 files, 0 findings');
});

test('main: a repository name that holds a private term is hidden', async () => {
  const dir = path.join(makeTemp(), 'Repo-' + TERM.toUpperCase());
  fs.mkdirSync(dir);
  await git(dir, 'init', '-q');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'clean\n');
  const res = await main(['--root', dir, '--private-terms', termsFile()], {});
  assert.equal(res.exitCode, 0, res.output);
  assert.ok(res.output.startsWith('repository: name hidden (private term #1)\n'), res.output);
  assert.equal(res.output.toLowerCase().includes(TERM), false, res.output);
  const asJson = JSON.parse((await main(['--root', dir, '--json', '--private-terms',
    termsFile()], {})).output);
  assert.equal(asJson.repository, 'name hidden (private term #1)');
});

test('main: a file list that git cannot give is a usage error, not a clean result', async () => {
  const dir = await makeRepo({ 'a.txt': 'mail ' + email('someone', 'corp.test') + '\n' });
  fs.writeFileSync(path.join(dir, '.git', 'index'), 'not an index\n');
  for (const argv of [['--root', dir], ['--root', dir, '--staged']]) {
    const res = await main(argv, {});
    assert.equal(res.exitCode, 2, res.output);
    assert.equal(res.output, 'usage: could not list the files of the repository');
  }
});

// A source archive has no .git folder or file: then there is no repository to check.
const IN_GIT_REPOSITORY = fs.existsSync(path.join(ROOT, '.git'));

test('main: the repository that holds this tool has no finding',
  { skip: IN_GIT_REPOSITORY ? false : 'not a git repository' }, async () => {
    const res = await main(['--root', ROOT], {});
    assert.equal(res.exitCode, 0, res.output);
  });
