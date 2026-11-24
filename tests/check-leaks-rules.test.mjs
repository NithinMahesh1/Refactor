import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { checkLine, readPrivateTerms, main } from '../tools/check-leaks.mjs';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';

// The rules of the leak check: checkLine, readPrivateTerms, and the email addresses that the
// commit check allows. The tests of the command line are in check-leaks.test.mjs.
// Every sample below is built from parts, so that no line of this file is a finding itself.
const AT = '@';
const BS = '\\';
const email = (local, domain) => local + AT + domain;
const TERM = 'zebra' + 'corp';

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
 * The rule ids of the findings for one line with no private terms.
 * @param {string} line
 * @returns {string[]}
 */
function rules(line) {
  return checkLine(line, []).map((f) => f.rule);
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

test('email: an address is found; the example domains are allowed', () => {
  assert.deepEqual(checkLine('mail ' + email('someone', 'corp.test') + ' now', []),
    [{ rule: 'email', message: 'email address' }]);
  for (const domain of ['example.com', 'example.org', 'example.net', 'EXAMPLE.COM']) {
    assert.deepEqual(rules('mail ' + email('someone', domain) + ' now'), [], domain);
  }
  assert.deepEqual(rules(email('a', 'example.com') + ' ' + email('b', 'corp.test')), ['email']);
});

test('email: the GitHub no-reply domain is allowed only when the caller allows it', () => {
  const noReply = email('12345+someone', 'users.noreply.github.com');
  assert.deepEqual(rules('mail ' + noReply), ['email']);
  assert.deepEqual(checkLine(noReply, [], { noReplyEmail: true }), []);
  assert.deepEqual(checkLine(noReply.toUpperCase(), [], { noReplyEmail: true }), []);
  // Only a line that is the whole address: text around it, or an address joined to it.
  const found = [{ rule: 'email', message: 'email address' }];
  assert.deepEqual(checkLine('mail ' + noReply, [], { noReplyEmail: true }), found);
  for (const join of ['_', '+', '%', '-']) {
    assert.deepEqual(checkLine(noReply + join + email('someone', 'corp.test'), [],
      { noReplyEmail: true }), found, join);
  }
  const lookAlikes = ['users.noreply.github.com.example.org', 'a.users.noreply.github.com',
    'noreply.github.com', 'users-noreply.github.com'];
  for (const domain of lookAlikes) {
    assert.deepEqual(checkLine(email('someone', domain), [], { noReplyEmail: true }),
      [{ rule: 'email', message: 'email address' }], domain);
  }
  assert.deepEqual(checkLine(noReply + ' ' + email('someone', 'corp.test'), [],
    { noReplyEmail: true }).map((f) => f.rule), ['email']);
});

test('email: the GitHub web committer address is allowed only when the caller allows it', () => {
  const web = email('noreply', 'github.com');
  assert.deepEqual(rules(web), ['email']);
  assert.deepEqual(checkLine(web, [], { noReplyEmail: true }),
    [{ rule: 'email', message: 'email address' }]);
  assert.deepEqual(checkLine(web, [], { webCommitterEmail: true }), []);
  assert.deepEqual(checkLine(email('noreply', 'GitHub.com'), [], { webCommitterEmail: true }),
    []);
  const others = [email('xnoreply', 'github.com'), email('noreply', 'github.com.example.org'),
    email('noreply', 'users.github.com'), email('someone', 'github.com'),
    email('NOREPLY', 'github.com'), email('a.noreply', 'github.com')];
  for (const address of others) {
    assert.deepEqual(checkLine(address, [], { webCommitterEmail: true, noReplyEmail: true }),
      [{ rule: 'email', message: 'email address' }], address);
  }
  // Only a line that is the whole address: text around it, or an address joined to it.
  const joined = ['by ' + web, ...['_', '+', '%', '-'].map((join) => web + join
    + email('someone', 'corp.test'))];
  for (const line of joined) {
    assert.deepEqual(checkLine(line, [], { webCommitterEmail: true }),
      [{ rule: 'email', message: 'email address' }], line);
  }
});

test('user-path: a home folder with a user name is found; the example names are allowed', () => {
  assert.deepEqual(checkLine('C:' + BS + 'Users' + BS + 'alice' + BS + 'file', []),
    [{ rule: 'user-path', message: 'home-folder path with a user name' }]);
  assert.deepEqual(rules('D:/Users/' + 'alice/file'), ['user-path']);
  assert.deepEqual(rules('/home/' + 'alice/x'), ['user-path']);
  assert.deepEqual(rules('/Users/' + 'alice/x'), ['user-path']);
  for (const name of ['you', '<you>', 'USERNAME', 'user', 'example', 'Public', 'runner']) {
    assert.deepEqual(rules('C:' + BS + 'Users' + BS + name + BS + 'x'), [], name);
    assert.deepEqual(rules('/home/' + name + '/x'), [], name);
    assert.deepEqual(rules('/Users/' + name + '/x'), [], name);
  }
});

test('private-ip: the private ranges are found; other addresses are allowed', () => {
  assert.deepEqual(checkLine('host ' + '192.168.' + '1.20' + ' here', []),
    [{ rule: 'private-ip', message: 'private network address' }]);
  for (const ip of ['10.' + '1.2.3', '172.' + '16.0.1', '172.' + '31.255.255',
    '169.' + '254.1.1', '192.' + '168.0.1']) {
    assert.deepEqual(rules('at ' + ip), ['private-ip'], ip);
  }
  for (const ip of ['127.' + '0.0.1', '0.' + '0.0.0', '203.' + '0.113.5', '172.' + '32.0.1',
    '172.' + '15.0.1', '192.' + '169.0.1', '1.' + '2.3.4', '10.' + '1.2.300']) {
    assert.deepEqual(rules('at ' + ip), [], ip);
  }
});

test('mac-address: six pairs of hex digits are found', () => {
  assert.deepEqual(checkLine(['aa', 'bb', 'cc', 'dd', 'ee', 'ff'].join(':'), []),
    [{ rule: 'mac-address', message: 'hardware address' }]);
  assert.deepEqual(rules(['AA', 'BB', 'CC', 'DD', 'EE', '0F'].join('-')), ['mac-address']);
  assert.deepEqual(rules(['aa', 'bb', 'cc'].join(':')), []);
  assert.deepEqual(rules(['aa', 'bb', 'cc', 'dd', 'ee'].join(':')), []);
  assert.deepEqual(rules(['aa', 'bb', 'cc', 'dd', 'ee', 'ff'].join(':-')), []);
});

test('local-hostname: a .local name is found; the example names are allowed', () => {
  assert.deepEqual(checkLine('ping ' + 'desk-box' + '.local now', []),
    [{ rule: 'local-hostname', message: 'local host name' }]);
  assert.deepEqual(rules('ping my-pc.local now'), []);
  assert.deepEqual(rules('ping example.local now'), []);
  assert.deepEqual(rules('ping localhost now'), []);
  assert.deepEqual(rules('read settings' + '.local.json'), []);
});

test('secret: keys, assigned values and token prefixes are found', () => {
  const samples = [
    '-----BEGIN RSA ' + 'PRIVATE KEY-----',
    '-----BEGIN ' + 'PRIVATE KEY-----',
    'password = ' + '"hunter2hunter2"',
    'token: ' + '\'abcdefgh12345678\'',
    'API_KEY=' + '"abcdefgh12345678"',
    'ghp_' + 'a'.repeat(36),
    'github_pat_' + 'a'.repeat(22),
    'AKIA' + 'A'.repeat(16),
    'sk-' + 'a'.repeat(20),
    'xoxb-' + '1'.repeat(10),
    'npm_' + 'a'.repeat(36),
  ];
  for (const sample of samples) {
    assert.deepEqual(checkLine(sample, []), [{ rule: 'secret', message: 'possible secret' }],
      'sample ' + samples.indexOf(sample));
  }
  assert.deepEqual(rules('const token = readToken();'), []);
  assert.deepEqual(rules('password = ' + '"short"'), []);
  assert.deepEqual(rules('ghp_' + 'a'.repeat(10)), []);
});

test('user-path: more forms of a home folder are found', () => {
  const name = 'alice';
  const found = [
    'cd /home/' + name,
    'cd /home/' + name + ' now',
    '"cwd": "/home/' + name + '"',
    'HOME=/home/' + name,
    'it is in /home/' + name + '.',
    'cd /Users/' + name,
    '"cwd": "/Users/' + name + '"',
    'cd /c/Users/' + name,
    'cd /mnt/c/Users/' + name,
    'cd /c/users/' + name + '/x',
  ];
  for (const sample of found) {
    assert.deepEqual(rules(sample), ['user-path'], sample);
  }
  const clean = [
    'cd /home/' + 'user.',
    'cd /home/' + 'you',
    'see /Users/' + '...',
    'C:' + BS + 'Users' + BS + '...' + BS + 'x',
  ];
  for (const sample of clean) {
    assert.deepEqual(rules(sample), [], sample);
  }
});

test('local-hostname: a .local name before a full stop or after an underscore is found', () => {
  assert.deepEqual(rules('The server is desk-box' + '.local.'), ['local-hostname']);
  assert.deepEqual(rules('found desk-box' + '.local. Then more'), ['local-hostname']);
  assert.deepEqual(rules('the host desk_box' + '.local'), ['local-hostname']);
  assert.deepEqual(rules('read settings' + '.local.json'), []);
  assert.deepEqual(rules('copy .env' + '.local'), []);
});

test('secret: a PGP key, names with a prefix and the environment-file form are found', () => {
  const value = '"' + 'abcdefgh12345678' + '"';
  const found = [
    '-----BEGIN PGP ' + 'PRIVATE KEY BLOCK-----',
    'DB_PASSWORD = ' + value,
    'GITHUB_TOKEN=' + value,
    'AWS_SECRET_ACCESS_KEY=' + value,
    'dbPassword: ' + value,
    'secret_key = ' + value,
    'private_key = ' + value,
    'PASSWORD=' + 'hunter2hunter2',
    'export API_KEY=' + 'abcdefgh12345678',
    '  DB_PASSWD=' + 'abcdefgh',
  ];
  for (const sample of found) {
    assert.deepEqual(rules(sample), ['secret'], sample);
  }
  const clean = [
    'PASSWORD=' + 'short',
    'PASSWORD=' + '$OTHER_VALUE',
    'password=' + 'abcdefgh12',
    'x = 1; PASSWORD=' + 'abcdefgh12',
    'TOKEN=' + 'abcd efgh ijkl',
    'const token = readToken();',
  ];
  for (const sample of clean) {
    assert.deepEqual(rules(sample), [], sample);
  }
});

test('checkLine: a line of 2 MiB is checked in a few seconds, for each shape', async () => {
  // In a child process: when a pattern is slow again, the time limit stops the child, and the
  // test fails in place of blocking the test run.
  const code = 'const { checkLine } = await import(process.argv[1]);\n'
    + 'for (const unit of ["a", "7f", "a-", "a.", "1."]) {\n'
    + '  const line = unit.repeat(2 * 1024 * 1024 / unit.length);\n'
    + '  const start = Date.now();\n'
    + '  checkLine(line, []);\n'
    + '  console.log(unit + " " + (Date.now() - start));\n'
    + '}\n';
  const toolUrl = new URL('../tools/check-leaks.mjs', import.meta.url).href;
  const res = await runProcess(process.execPath, ['--input-type=module', '-e', code, toolUrl],
    { timeoutMs: 120_000, env: CLEAN_ENV });
  assert.equal(res.timedOut, false, 'checkLine did not end in 120 seconds');
  assert.equal(res.exitCode, 0, res.stderr);
  const times = res.stdout.trim().split(/\r?\n/);
  assert.equal(times.length, 5, res.stdout);
  for (const line of times) {
    assert.ok(Number(line.split(' ')[1]) < 5000, 'more than 5 seconds: ' + line);
  }
});

test('private-term: the first matching term is found, case ignored, never printed', () => {
  assert.deepEqual(checkLine('made at ' + TERM.toUpperCase() + ' today', [TERM]),
    [{ rule: 'private-term', message: 'private term #1' }]);
  assert.deepEqual(checkLine('the widget co laptop', [TERM, 'widget co']),
    [{ rule: 'private-term', message: 'private term #2' }]);
  assert.deepEqual(checkLine(TERM + ' widget co', [TERM, 'widget co']),
    [{ rule: 'private-term', message: 'private term #1' }]);
  assert.deepEqual(checkLine('nothing here', [TERM]), []);
  const terms = Object.freeze([TERM]);
  const found = checkLine(TERM, terms);
  assert.equal(JSON.stringify(found).includes(TERM), false);
  assert.deepEqual(terms, [TERM]);
});

test('Several rules on one line give one finding each, in rule order', () => {
  const line = TERM + ' ' + '10.' + '0.0.1' + ' ' + email('a', 'corp.test') + ' '
    + email('b', 'corp.test');
  assert.deepEqual(checkLine(line, [TERM]).map((f) => f.rule),
    ['email', 'private-ip', 'private-term']);
});

test('A line with the marker leak-check: allow gives no finding', () => {
  const marker = 'leak-check' + ': allow';
  assert.deepEqual(checkLine(email('someone', 'corp.test') + ' // ' + marker, []), []);
  assert.deepEqual(checkLine(TERM + ' ' + marker, [TERM]), []);
});

test('readPrivateTerms trims, skips empty and comment lines, and lowers the case', () => {
  const dir = makeTemp();
  const file = path.join(dir, 'terms.txt');
  fs.writeFileSync(file, '# comment\n\nAcme\n  Widget Co  \r\n\r\n');
  assert.deepEqual(readPrivateTerms(file), ['acme', 'widget co']);
  assert.throws(() => readPrivateTerms(path.join(dir, 'missing.txt')), { code: 'usage' });
});

test('readPrivateTerms refuses a file that is not UTF-8 text or that holds no term', () => {
  const dir = makeTemp();
  const write = (name, content) => {
    const file = path.join(dir, name);
    fs.writeFileSync(file, content);
    return file;
  };
  const wide = Buffer.from(TERM + '\r\n', 'utf16le');
  const refused = [
    write('le.txt', Buffer.concat([Buffer.from([0xff, 0xfe]), wide])),
    write('be.txt', Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(wide).swap16()])),
    write('zero.txt', Buffer.from(TERM + '\x00\n')),
    write('latin1.txt', Buffer.from([0x63, 0x61, 0x66, 0xe9, 0x0a])),
    write('empty.txt', ''),
    write('comments.txt', '# a comment only\n\n'),
  ];
  for (const file of refused) {
    assert.throws(() => readPrivateTerms(file), { code: 'usage' }, path.basename(file));
  }
  const bom = String.fromCharCode(0xfeff);
  assert.deepEqual(readPrivateTerms(write('bom.txt', bom + TERM + '\n')), [TERM]);
  assert.deepEqual(readPrivateTerms(write('cr.txt', TERM + '\rWidget Co\r')),
    [TERM, 'widget co']);
});

test('main: --history allows the GitHub no-reply address only as author or committer email',
  async () => {
    const noReply = email('12345+someone', 'users.noreply.github.com');
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    await git(dir, 'add', 'a.txt');
    await commit(dir, 'first', 'Someone', noReply);
    const clean = await main(['--root', dir, '--history'], {});
    assert.equal(clean.exitCode, 0, clean.output);
    assert.ok(clean.output.endsWith('\nchecked 1 files, 0 findings'), clean.output);
    // The same address in a file, in staged content and in a commit message is found, also
    // on a line that holds nothing else.
    fs.writeFileSync(path.join(dir, 'b.txt'), 'mail ' + noReply + '\n' + noReply + '\n');
    await git(dir, 'add', 'b.txt');
    const staged = await main(['--root', dir, '--staged'], {});
    assert.equal(staged.exitCode, 1, staged.output);
    assert.ok(staged.output.includes('\nemail b.txt:1: email address\n'
      + 'email b.txt:2: email address\n'), staged.output);
    const message = 'second\n\nCo-authored-by: Someone <' + noReply + '>\n' + noReply;
    await commit(dir, message, 'Someone', noReply);
    const res = await main(['--root', dir, '--history'], {});
    assert.equal(res.exitCode, 1, res.output);
    assert.ok(res.output.includes('\nemail b.txt:1: email address\n'
      + 'email b.txt:2: email address\n'), res.output);
    assert.match(res.output, /^email commit-[0-9a-f]{12}:message-3: email address$/m);
    assert.match(res.output, /^email commit-[0-9a-f]{12}:message-4: email address$/m);
    assert.doesNotMatch(res.output, /:(author|committer)-email: /);
  });

test('main: --history finds a look-alike of the no-reply domain and the address as a name',
  async () => {
    const lookAlike = email('12345+someone', 'users.noreply.github.com.example.org');
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    await git(dir, 'add', 'a.txt');
    await commit(dir, 'first', 'Someone', lookAlike);
    fs.writeFileSync(path.join(dir, 'b.txt'), 'clean\n');
    await git(dir, 'add', 'b.txt');
    await commit(dir, 'second', email('12345+someone', 'users.noreply.github.com'));
    const res = await main(['--root', dir, '--history'], {});
    assert.equal(res.exitCode, 1, res.output);
    for (const field of ['author-email', 'committer-email', 'author-name', 'committer-name']) {
      assert.match(res.output,
        new RegExp('^email commit-[0-9a-f]{12}:' + field + ': email address$', 'm'), field);
    }
  });

test('main: --history allows the GitHub web committer address only as committer email',
  async () => {
    const web = email('noreply', 'github.com');
    const noReply = email('12345+someone', 'users.noreply.github.com');
    const dir = await makeRepo({ 'a.txt': 'clean\n' });
    // As for a commit made on the GitHub web site: the author is the no-reply address of the
    // user, and GitHub writes itself as the committer.
    const webCommit = (author, message) => git(dir, '-c', 'user.name=GitHub',
      '-c', 'user.email=' + web, 'commit', '-q', '--allow-empty', '--author', author,
      '-m', message);
    await webCommit('Someone <' + noReply + '>', 'first');
    const clean = await main(['--root', dir, '--history'], {});
    assert.equal(clean.exitCode, 0, clean.output);
    assert.ok(clean.output.endsWith('\nchecked 1 files, 0 findings'), clean.output);
    // The same address as the author email, in a name, in a message and in a file is found,
    // also on a line that holds nothing else.
    await webCommit('Someone <' + web + '>', 'second');
    await webCommit(web + ' <' + noReply + '>', 'third\n\nmade by ' + web + '\n' + web);
    await git(dir, '-c', 'user.name=' + web, '-c', 'user.email=' + web, 'commit', '-q',
      '--allow-empty', '--author', 'Someone <' + noReply + '>', '-m', 'fourth');
    fs.writeFileSync(path.join(dir, 'b.txt'), 'mail ' + web + '\n' + web + '\n');
    const res = await main(['--root', dir, '--history'], {});
    assert.equal(res.exitCode, 1, res.output);
    const places = ['author-email', 'author-name', 'committer-name', 'message-3', 'message-4'];
    for (const where of places) {
      assert.match(res.output,
        new RegExp('^email commit-[0-9a-f]{12}:' + where + ': email address$', 'm'), where);
    }
    assert.ok(res.output.includes('\nemail b.txt:1: email address\n'
      + 'email b.txt:2: email address\n'), res.output);
    assert.doesNotMatch(res.output, /:committer-email: /);
  });

test('main: --history finds another address at github.com as committer email', async () => {
  const dir = await makeRepo({ 'a.txt': 'clean\n' });
  const others = [email('noreply', 'github.com.example.org'), email('xnoreply', 'github.com'),
    email('someone', 'github.com')];
  for (const address of others) {
    await git(dir, '-c', 'user.name=GitHub', '-c', 'user.email=' + address, 'commit', '-q',
      '--allow-empty', '-m', 'empty');
  }
  const res = await main(['--root', dir, '--history'], {});
  assert.equal(res.exitCode, 1, res.output);
  const lines = res.output.split('\n').filter((line) => line.includes(':committer-email: '));
  assert.equal(lines.length, 3, res.output);
});
