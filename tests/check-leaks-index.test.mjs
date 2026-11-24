import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { main } from '../tools/check-leaks.mjs';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';

// The tests of GIT_INDEX_FILE: the tool checks the index file that git names there, and only
// when that file is in the git folder of the checked repository. The other tests of the
// command line are in check-leaks.test.mjs.
// Every sample below is built from parts, so that no line of this file is a finding itself.
const AT = '@';
const email = (local, domain) => local + AT + domain;
const ROOT = fileURLToPath(new URL('..', import.meta.url));
const TOOL_PATH = path.join(ROOT, 'tools', 'check-leaks.mjs');
// The usage text of the tool for an index file outside the git folder.
const NOT_IN_GIT_FOLDER = 'usage: GIT_INDEX_FILE names an index file that is not in the git '
  + 'folder of the checked repository: in a git hook, start the tool in the top folder of the '
  + 'repository';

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
 * Commits the staged files of `dir` with an invented author and committer.
 * @param {string} dir
 * @param {string} message
 * @returns {Promise<string>}
 */
function commit(dir, message) {
  return git(dir, '-c', 'user.name=Test', '-c', 'user.email=' + email('test', 'example.com'),
    'commit', '-q', '-m', message);
}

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

/**
 * What git does for 'git commit -a': a repository whose a.txt is committed clean; then an email
 * address is written into a.txt and staged only in a second index file .git/next-index. The
 * usual index still holds the clean a.txt.
 * @returns {Promise<{dir: string, second: string}>}
 */
async function stageInSecondIndex() {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'first');
  fs.writeFileSync(path.join(dir, 'a.txt'), 'mail ' + email('someone', 'corp.test') + '\n');
  const second = path.join(dir, '.git', 'next-index');
  fs.copyFileSync(path.join(dir, '.git', 'index'), second);
  const added = await runProcess('git', ['-C', dir, '-c', 'core.hooksPath=' + NO_HOOKS, 'add',
    'a.txt'], { timeoutMs: 60_000, env: { ...CLEAN_ENV, GIT_INDEX_FILE: second } });
  assert.equal(added.exitCode, 0, added.stderr);
  return { dir, second };
}

/**
 * The output of the tool when it checks the second index of stageInSecondIndex (without the
 * line end that the program adds).
 * @param {string} dir
 * @returns {string}
 */
function found(dir) {
  return 'repository: ' + path.basename(dir) + '\nemail a.txt:1: email address'
    + '\nchecked 1 files, 1 findings';
}

test('with --root, --staged checks the index file that GIT_INDEX_FILE names', async () => {
  const { dir, second } = await stageInSecondIndex();
  const viaMain = await main(['--root', dir, '--staged'], { GIT_INDEX_FILE: second });
  assert.equal(viaMain.exitCode, 1, 'viaMain exit code');
  assert.equal(viaMain.output, found(dir), 'viaMain output');
  const viaProgram = await runIn(makeTemp(), ['--root', dir, '--staged'],
    { GIT_INDEX_FILE: second });
  assert.equal(viaProgram.exitCode, 1, 'viaProgram exit code');
  assert.equal(viaProgram.stdout, found(dir) + '\n', 'viaProgram stdout');
  const plain = await main(['--root', dir, '--staged'], {});
  assert.equal(plain.exitCode, 0, 'plain exit code');
  assert.ok(plain.output.endsWith('\nchecked 0 files, 0 findings'), 'plain output');
});

test('a relative GIT_INDEX_FILE is taken from the top folder of the repository', async () => {
  const { dir } = await stageInSecondIndex();
  fs.mkdirSync(path.join(dir, 'sub'));
  const relative = { GIT_INDEX_FILE: '.git/next-index' };
  for (const cwd of [dir, path.join(dir, 'sub')]) {
    const res = await runIn(cwd, ['--staged'], relative);
    assert.equal(res.exitCode, 1, 'runIn exit code');
    assert.equal(res.stdout, found(dir) + '\n', 'runIn stdout');
  }
  const mainRes = await main(['--root', dir, '--staged'], relative);
  assert.equal(mainRes.exitCode, 1, 'main exit code');
  assert.equal(mainRes.output, found(dir), 'main output');
});

test('the index file of another repository gives usage in every mode', async () => {
  const { dir } = await stageInSecondIndex();
  const other = await makeRepo({ 'o.txt': 'other\n' });
  await git(other, 'add', 'o.txt');
  const extra = { GIT_INDEX_FILE: path.join(other, '.git', 'index') };
  for (const args of [['--staged'], [], ['--history']]) {
    const res = await runIn(dir, args, extra);
    assert.equal(res.exitCode, 2, 'runIn exit code');
    assert.equal(res.stdout, NOT_IN_GIT_FOLDER + '\n', 'runIn stdout');
    const mainRes = await main(['--root', dir, ...args], extra);
    assert.equal(mainRes.exitCode, 2, 'main exit code');
    assert.equal(mainRes.output, NOT_IN_GIT_FOLDER, 'main output');
  }
});

test('an index file that is not in the git folder itself gives usage', async () => {
  const { dir } = await stageInSecondIndex();
  const copy = path.join(makeTemp(), 'index');
  fs.copyFileSync(path.join(dir, '.git', 'index'), copy);
  fs.mkdirSync(path.join(dir, '.git', 'below'));
  const below = path.join(dir, '.git', 'below', 'index');
  fs.copyFileSync(path.join(dir, '.git', 'index'), below);
  // Also a missing file and a folder directly in the git folder.
  for (const file of [copy, below, path.join(dir, '.git', 'missing', 'index'),
    path.join(dir, 'next-index'), path.join(dir, '.git', 'missing-index'),
    path.join(dir, '.git', 'below')]) {
    const res = await runIn(dir, ['--staged'], { GIT_INDEX_FILE: file });
    assert.equal(res.exitCode, 2, 'runIn exit code');
    assert.equal(res.stdout, NOT_IN_GIT_FOLDER + '\n', 'runIn stdout');
  }
});

test('in a linked work tree only an index file in its own git folder is accepted', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  await git(dir, 'add', 'a.txt');
  await commit(dir, 'first');
  const linked = path.join(makeTemp(), 'linked');
  await git(dir, 'worktree', 'add', '-q', linked);
  const gitDir = (await git(linked, 'rev-parse', '--absolute-git-dir')).trim();
  const res1 = await runIn(linked, ['--staged'],
    { GIT_INDEX_FILE: path.join(dir, '.git', 'index') });
  assert.equal(res1.exitCode, 2, 'runIn exit code 1');
  assert.equal(res1.stdout, NOT_IN_GIT_FOLDER + '\n', 'runIn stdout 1');
  const res2 = await runIn(linked, ['--staged'], { GIT_INDEX_FILE: path.join(gitDir, 'index') });
  assert.equal(res2.exitCode, 0, 'runIn exit code 2');
  assert.ok(res2.stdout.endsWith('\nchecked 0 files, 0 findings\n'), 'runIn stdout 2');
});

// Windows needs extra rights to make a link.
test('a GIT_INDEX_FILE through a link to the git folder is accepted',
  { skip: process.platform === 'win32' }, async () => {
  const { dir } = await stageInSecondIndex();
  const link = path.join(makeTemp(), 'link');
  fs.symlinkSync(path.join(dir, '.git'), link);
  const res = await runIn(dir, ['--staged'], { GIT_INDEX_FILE: path.join(link, 'next-index') });
  assert.equal(res.exitCode, 1, 'runIn exit code');
  assert.equal(res.stdout, found(dir) + '\n', 'runIn stdout');
});

// The system follows the link dir/l to x/sub first and then the `..`: dir/l/../.git/next-index
// is x/.git/next-index, an old copy of the clean index of dir. Windows needs extra rights to
// make a link.
test('GIT_INDEX_FILE is followed as the system follows it, through links and ..',
  { skip: process.platform === 'win32' }, async () => {
  const { dir } = await stageInSecondIndex();
  const x = makeTemp();
  fs.mkdirSync(path.join(x, 'sub'));
  fs.mkdirSync(path.join(x, '.git'));
  fs.copyFileSync(path.join(dir, '.git', 'index'), path.join(x, '.git', 'next-index'));
  fs.symlinkSync(path.join(x, 'sub'), path.join(dir, 'l'));
  // A link in the git folder to a file in another folder.
  fs.symlinkSync(path.join(x, '.git', 'next-index'), path.join(dir, '.git', 'linked-index'));
  // Joined by hand: path.join would remove the `..` by text.
  for (const file of [dir + '/l/../.git/next-index', 'l/../.git/next-index',
    path.join(dir, '.git', 'linked-index')]) {
    const res = await runIn(dir, ['--staged'], { GIT_INDEX_FILE: file });
    assert.equal(res.exitCode, 2, 'runIn exit code: ' + file);
    assert.equal(res.stdout, NOT_IN_GIT_FOLDER + '\n', 'runIn stdout: ' + file);
    const mainRes = await main(['--root', dir, '--staged'], { GIT_INDEX_FILE: file });
    assert.equal(mainRes.exitCode, 2, 'main exit code: ' + file);
    assert.equal(mainRes.output, NOT_IN_GIT_FOLDER, 'main output: ' + file);
  }
});

// On Linux and macOS, git_index_file is another variable, and git reads only GIT_INDEX_FILE.
test('outside Windows only the name GIT_INDEX_FILE is checked',
  { skip: process.platform === 'win32' }, async () => {
  const { dir } = await stageInSecondIndex();
  const other = await makeRepo({ 'o.txt': 'other\n' });
  await git(other, 'add', 'o.txt');
  // git_index_file comes first: a lookup without letter case would take it.
  const extra = {
    git_index_file: '.git/next-index', GIT_INDEX_FILE: path.join(other, '.git', 'index'),
  };
  const res = await runIn(dir, ['--staged'], extra);
  assert.equal(res.exitCode, 2, 'runIn exit code');
  assert.equal(res.stdout, NOT_IN_GIT_FOLDER + '\n', 'runIn stdout');
  const mainRes = await main(['--root', dir, '--staged'], extra);
  assert.equal(mainRes.exitCode, 2, 'main exit code');
  assert.equal(mainRes.output, NOT_IN_GIT_FOLDER, 'main output');
});

// On Windows a name of the environment has no letter case, so git_index_file there is the
// variable GIT_INDEX_FILE. main gets a plain object here: it keeps the letter case of the name.
test('on Windows the name GIT_INDEX_FILE is found in any letter case',
  { skip: process.platform !== 'win32' }, async () => {
  const { dir, second } = await stageInSecondIndex();
  const res = await main(['--root', dir, '--staged'], { git_index_file: second });
  assert.equal(res.exitCode, 1, 'main exit code');
  assert.equal(res.output, found(dir), 'main output');
});

// With no --root, the tool checks only the GIT_INDEX_FILE of `env`, so git must not read one
// that only process.env names: git reads .git/index (clean), not the second index (a staged
// finding). The GIT_ variables of the caller are removed first (in a git hook they would make
// the tool refuse); the test restores them and the current folder.
test('with no --root, git does not read a GIT_INDEX_FILE that only process.env names', async () => {
  const { dir, second } = await stageInSecondIndex();
  const saved = Object.entries(process.env)
    .filter(([key]) => key.toUpperCase().startsWith('GIT_'));
  const before = process.cwd();
  let res;
  try {
    for (const [key] of saved) {
      delete process.env[key];
    }
    process.env.GIT_INDEX_FILE = second;
    process.chdir(dir);
    res = await main(['--staged'], {});
  } finally {
    process.chdir(before);
    delete process.env.GIT_INDEX_FILE;
    for (const [key, value] of saved) {
      process.env[key] = value;
    }
  }
  assert.equal(res.exitCode, 0, res.output);
  assert.ok(res.output.endsWith('\nchecked 0 files, 0 findings'), res.output);
});
