import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  DEFAULT_MAX_CHARS, DEFAULT_TIMEOUT_SEC, main as ghidraQueryMain, MAX_CURSOR, MAX_MAX_CHARS,
  MAX_TIMEOUT_SEC, parseQueryOptions,
} from '../skills/rea/scripts/ghidra-query.mjs';
import {
  analysisTimeoutSec, buildEngineArgs, chooseMode,
} from '../skills/rea/scripts/lib/ghidra-engine.mjs';
import {
  cacheRoot, findJava, isFile, launcherName, readGhidraVersion,
} from '../skills/rea/scripts/lib/ghidra-setup.mjs';
import { DEFAULT_LIMIT, MAX_LIMIT, MIN_LIMIT } from '../skills/rea/scripts/lib/limits.mjs';
import { scrubTail, shortHome } from '../skills/rea/scripts/lib/scrub.mjs';

const input = {
  projectDir: 'P',
  targetPath: 'T/a.bin',
  targetName: 'a.bin',
  scriptDir: 'S',
  queryFile: 'Q',
  analysisSec: 5,
};

test('cacheRoot uses REFACTOR_CACHE_DIR when it is not empty', () => {
  assert.equal(cacheRoot({ REFACTOR_CACHE_DIR: 'X' }, 'linux', '/home/you'), 'X');
  assert.equal(
    cacheRoot({ REFACTOR_CACHE_DIR: '' }, 'linux', '/home/you'),
    '/home/you/.cache/refactor'
  );
});

test('cacheRoot for each system', () => {
  assert.equal(cacheRoot({}, 'linux', '/home/you'), '/home/you/.cache/refactor');
  assert.equal(
    cacheRoot({ XDG_CACHE_HOME: '/c' }, 'linux', '/home/you'),
    '/c/refactor'
  );
  assert.equal(
    cacheRoot({}, 'darwin', '/Users/you'),
    '/Users/you/Library/Caches/refactor'
  );
  assert.equal(
    cacheRoot({ LOCALAPPDATA: 'D:\\Local' }, 'win32', 'C:\\Users\\you'),
    'D:\\Local\\refactor\\cache'
  );
  assert.equal(
    cacheRoot({}, 'win32', 'C:\\Users\\you'),
    'C:\\Users\\you\\AppData\\Local\\refactor\\cache'
  );
});

test('launcherName', () => {
  assert.equal(launcherName('win32'), 'analyzeHeadless.bat');
  assert.equal(launcherName('linux'), 'analyzeHeadless');
  assert.equal(launcherName('darwin'), 'analyzeHeadless');
});

test('analysisTimeoutSec gives three quarters of the time limit, at least 1 second', () => {
  assert.equal(analysisTimeoutSec(600), 450);
  assert.equal(analysisTimeoutSec(8), 6);
  assert.equal(analysisTimeoutSec(86400), 64800);
  assert.equal(analysisTimeoutSec(2), 1);
  assert.equal(analysisTimeoutSec(1), 1);
});

test('buildEngineArgs in import mode', () => {
  assert.deepEqual(
    buildEngineArgs({ ...input, mode: 'import' }),
    [
      'P',
      'p',
      '-import',
      'T/a.bin',
      '-scriptPath',
      'S',
      '-postScript',
      'RefactorQuery.java',
      'Q',
      '-analysisTimeoutPerFile',
      '5',
    ]
  );
});

test('buildEngineArgs in process mode', () => {
  assert.deepEqual(
    buildEngineArgs({ ...input, mode: 'process' }),
    [
      'P',
      'p',
      '-process',
      'a.bin',
      '-noanalysis',
      '-readOnly',
      '-scriptPath',
      'S',
      '-postScript',
      'RefactorQuery.java',
      'Q',
      '-analysisTimeoutPerFile',
      '5',
    ]
  );
});

test('buildEngineArgs refuses a file name that starts with a dash', () => {
  for (const mode of ['import', 'process']) {
    assert.throws(
      () => buildEngineArgs({ ...input, targetName: '-x.bin', mode }),
      (err) => err.code === 'unsafe_path' && !err.message.includes('-x.bin')
    );
  }
  assert.throws(() => buildEngineArgs({ ...input, scriptDir: 'S;T', mode: 'import' }),
    { code: 'unsafe_path' });
});

test('scrubTail replaces the home folder in each form, case ignored', () => {
  assert.equal(scrubTail('a /home/you/x b', { home: '/home/you' }), 'a ~/x b');
  assert.equal(scrubTail('\\home\\you\\x', { home: '/home/you' }), '~\\x');
  assert.equal(
    scrubTail('at C:\\Users\\you\\p and C:/Users/you/q', { home: 'C:\\Users\\you' }),
    'at ~\\p and ~/q'
  );
  assert.equal(scrubTail('C:\\USERS' + '\\YOU\\p', { home: 'C:\\Users\\you' }), '~\\p');
});

test('scrubTail replaces user and host names only as whole words', () => {
  assert.equal(
    scrubTail('user sam, samuel, sam1, xsam, sam', { user: 'sam' }),
    'user <user>, samuel, sam1, xsam, <user>'
  );
  assert.equal(
    scrubTail('on build-pc.corp.example and build-pc', { host: 'build-pc.corp.example' }),
    'on <host> and <host>'
  );
  assert.equal(
    scrubTail('/home/user/x user', { home: '/home/user', user: 'user' }),
    '~/x <user>'
  );
});

test('scrubTail escapes special characters and skips short or missing values', () => {
  assert.equal(
    scrubTail('C:\\Users\\example\\a.b+c (1)\\f', { home: 'C:\\Users\\example\\a.b+c (1)' }),
    '~\\f'
  );
  assert.equal(
    scrubTail('C:\\Users\\example\\aXb+c (1)\\f',
      { home: 'C:\\Users\\example\\a.b+c (1)' }),
    'C:\\Users\\example\\aXb+c (1)\\f'
  );
  assert.equal(scrubTail('a b', { user: 'a' }), 'a b');
  assert.equal(scrubTail('x $1 y', { home: undefined, user: 42, host: 'y' }), 'x $1 y');
});

test('shortHome finds the short spelling of the home folder', () => {
  const home = 'D:\\homes\\long-folder-name';
  const real = home + '\\AppData\\Temp';
  const short = 'D:\\homes\\LONG-F~1';
  assert.equal(shortHome(home, short + '\\AppData\\Temp', real), short);
  assert.equal(shortHome(home, real, real), home);
  assert.equal(shortHome(home, 'E:\\tmp', 'E:\\tmp'), '');
  assert.equal(shortHome('', real, real), '');
  // The real path is below the home folder, but the given path ends with other folders.
  assert.equal(shortHome(home, short + '\\Other\\Temp', real), '');
  // The real path is not below the home folder, but it has a separator at the same place
  // and ends with the same folders.
  const other = 'E:\\' + 'x'.repeat(home.length - 3) + '\\AppData\\Temp';
  assert.equal(shortHome(home, 'E:\\SHORT~1\\AppData\\Temp', other), '');
  // The real path starts with the home folder, but no separator follows it there.
  assert.equal(shortHome(home, 'D:\\homes\\LONG-F~2\\AppData\\Temp',
    home + '2\\AppData\\Temp'), '');
  assert.equal(
    scrubTail('at ' + short + '\\AppData\\q and D:/homes/LONG-F~1/x', { home, homeShort: short }),
    'at ~\\AppData\\q and ~/x'
  );
});

test('scrubTail keeps the end of the text', () => {
  assert.equal(scrubTail('x'.repeat(3000), {}).length, 2000);
  assert.equal(scrubTail('abcdef', {}, 3), 'def');
  assert.equal(scrubTail('ab', {}, 5), 'ab');
});

test('readGhidraVersion', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    fs.mkdirSync(path.join(dir, 'Ghidra'));
    const file = path.join(dir, 'Ghidra', 'application.properties');
    assert.equal(readGhidraVersion(null), null);
    assert.equal(readGhidraVersion(dir), null);
    fs.writeFileSync(
      file,
      'application.name=Ghidra\r\napplication.version = 11.1.2 \r\napplication.version=9\r\n'
    );
    assert.equal(readGhidraVersion(dir), '11.1.2');
    fs.writeFileSync(file, 'application.version=\n');
    assert.equal(readGhidraVersion(dir), null);
    fs.writeFileSync(file, 'application.name=Ghidra\n');
    assert.equal(readGhidraVersion(dir), null);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('findJava uses JAVA_HOME first', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const jhBin = path.join(dir, 'jh', 'bin');
    fs.mkdirSync(jhBin, { recursive: true });
    fs.writeFileSync(path.join(jhBin, 'java'), '');
    fs.writeFileSync(path.join(jhBin, 'java.exe'), '');
    const p1 = path.join(dir, 'p1');
    fs.mkdirSync(p1, { recursive: true });
    fs.writeFileSync(path.join(p1, 'java'), '');

    assert.deepEqual(
      findJava({ JAVA_HOME: path.join(dir, 'jh'), PATH: path.join(dir, 'p1') }, 'linux'),
      { found: true, source: 'JAVA_HOME', path: path.join(dir, 'jh', 'bin', 'java') }
    );
    assert.deepEqual(
      findJava({ JAVA_HOME: path.join(dir, 'jh') }, 'win32'),
      { found: true, source: 'JAVA_HOME', path: path.join(dir, 'jh', 'bin', 'java.exe') }
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('findJava searches PATH, then Path', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const a = path.join(dir, 'a');
    const b = path.join(dir, 'b');
    fs.mkdirSync(a, { recursive: true });
    fs.mkdirSync(b, { recursive: true });
    fs.writeFileSync(path.join(b, 'java'), '');
    const list = ['', a, b].join(path.delimiter);
    const expected = { found: true, source: 'PATH', path: path.join(b, 'java') };
    assert.deepEqual(findJava({ JAVA_HOME: path.join(dir, 'none'), PATH: list }, 'linux'),
      expected);
    assert.deepEqual(findJava({ Path: list }, 'linux'), expected);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('isFile counts only a regular file and never throws', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const file = path.join(dir, 'f');
    fs.writeFileSync(file, '');
    assert.equal(isFile(file), true);
    assert.equal(isFile(dir), false);
    assert.equal(isFile(path.join(dir, 'missing')), false);
    assert.equal(isFile(path.join(file, 'below')), false);
    // A folder name that is longer than the system allows: stat throws ENAMETOOLONG on Linux
    // and macOS.
    assert.equal(isFile(path.join(dir, 'x'.repeat(300), 'java')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('findJava skips a JAVA_HOME and a PATH folder that cannot be checked', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const long = path.join(dir, 'x'.repeat(300));
    const b = path.join(dir, 'b');
    fs.mkdirSync(b);
    fs.writeFileSync(path.join(b, 'java'), '');
    assert.deepEqual(
      findJava({ JAVA_HOME: long, PATH: [long, b].join(path.delimiter) }, 'linux'),
      { found: true, source: 'PATH', path: path.join(b, 'java') }
    );
    assert.deepEqual(findJava({ JAVA_HOME: long, PATH: long }, 'linux'),
      { found: false, source: null, path: null });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('findJava reports not found', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const c = path.join(dir, 'c', 'java');
    fs.mkdirSync(c, { recursive: true });
    const expected = { found: false, source: null, path: null };
    assert.deepEqual(findJava({ PATH: path.join(dir, 'c') }, 'linux'), expected);
    assert.deepEqual(findJava({}, 'linux'), expected);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('parseQueryOptions gives the defaults and the values', () => {
  assert.deepEqual(
    parseQueryOptions('functions', {}),
    {
      limit: 100,
      cursor: '0',
      filter: null,
      name: null,
      address: null,
      maxChars: 20000,
      timeoutSec: 600,
    }
  );
  assert.deepEqual(
    parseQueryOptions('strings', Object.freeze({
      limit: '5',
      cursor: '10',
      filter: 'abc',
      'max-chars': '1',
      'timeout-sec': '86400',
    })),
    {
      limit: 5,
      cursor: '10',
      filter: 'abc',
      name: null,
      address: null,
      maxChars: 1,
      timeoutSec: 86400,
    }
  );
});

test('parseQueryOptions for decompile', () => {
  assert.deepEqual(
    parseQueryOptions('decompile', { name: 'main' }),
    {
      limit: 100,
      cursor: '0',
      filter: null,
      name: 'main',
      address: null,
      maxChars: 20000,
      timeoutSec: 600,
    }
  );
  assert.deepEqual(
    parseQueryOptions('decompile', { address: '0x401000', 'max-chars': '200000' }),
    {
      limit: 100,
      cursor: '0',
      filter: null,
      name: null,
      address: '0x401000',
      maxChars: 200000,
      timeoutSec: 600,
    }
  );
});

test('parseQueryOptions refuses bad values', () => {
  const cases = [
    ['functions', { limit: '0' }, 'limit must be a whole number from 1 to 1000'],
    ['functions', { cursor: '-1' }, 'cursor must be a text of digits'],
    ['functions', { cursor: '1000000001' }, 'cursor must be a whole number from 0 to 1000000000'],
    ['strings', { cursor: '00001000000001' },
      'cursor must be a whole number from 0 to 1000000000'],
    ['functions', { cursor: '99999999999999999999' },
      'cursor must be a whole number from 0 to 1000000000'],
    ['functions', { cursor: '1e10' }, 'cursor must be a text of digits'],
    ['strings', { cursor: '0x77359401' }, 'cursor must be a text of digits'],
    ['functions', { 'max-chars': '0' }, 'max-chars must be a whole number from 1 to 200000'],
    ['functions', { 'max-chars': '200001' }, 'max-chars must be a whole number from 1 to 200000'],
    ['functions', { 'max-chars': 'abc' }, 'max-chars must be a whole number from 1 to 200000'],
    ['strings', { 'timeout-sec': '0' }, 'timeout-sec must be a whole number from 1 to 86400'],
    ['strings', { 'timeout-sec': '86401' }, 'timeout-sec must be a whole number from 1 to 86400'],
    ['strings', { 'timeout-sec': '1.5' }, 'timeout-sec must be a whole number from 1 to 86400'],
    ['decompile', {}, 'decompile needs exactly one of --name and --address'],
    ['decompile', { name: '' }, 'decompile needs exactly one of --name and --address'],
    ['decompile', { name: 'a', address: '0x1' },
      'decompile needs exactly one of --name and --address'],
    ['decompile', { address: 'xyz' }, 'address must be hex digits, for example 0x401000'],
    ['decompile', { address: '0x' + '1'.repeat(17) },
      'address must be hex digits, for example 0x401000'],
    ['functions', { name: 'main' }, '--name and --address are only for decompile'],
    ['strings', { address: '0x1' }, '--name and --address are only for decompile'],
  ];
  for (const [command, options, message] of cases) {
    assert.throws(() => parseQueryOptions(command, options), { code: 'usage', message });
  }
});

test('parseQueryOptions accepts a cursor up to MAX_CURSOR of the Ghidra script', () => {
  const java = fs.readFileSync(
    new URL('../skills/rea/scripts/ghidra/RefactorQuery.java', import.meta.url), 'utf8');
  const match = /MAX_CURSOR = ([0-9]+)L;/.exec(java);
  assert.ok(match, 'RefactorQuery.java has no MAX_CURSOR');
  assert.equal(MAX_CURSOR, Number(match[1]));
  assert.equal(MAX_CURSOR, 1000000000);
  assert.equal(parseQueryOptions('functions', { cursor: '1000000000' }).cursor, '1000000000');
  assert.equal(parseQueryOptions('strings', { cursor: '0001000000000' }).cursor, '1000000000');
  assert.equal(parseQueryOptions('functions', { cursor: '999999999' }).cursor, '999999999');
});

test('the --help text gives the range and the default of each number option', async () => {
  const { exitCode, output } = await ghidraQueryMain(['--help'], {});
  assert.equal(exitCode, 0);
  const ranges = Object.fromEntries(output.split('\n')
    .map((line) => line.match(/^\s*(--[a-z-]+) <\w+>.*?\b(\d+) to (\d+)\b.*\(default (\d+)\)/))
    .filter((match) => match !== null)
    .map(([, option, from, to, value]) => [option, [Number(from), Number(to), Number(value)]]));
  assert.deepEqual(ranges, {
    '--limit': [MIN_LIMIT, MAX_LIMIT, DEFAULT_LIMIT],
    '--cursor': [0, MAX_CURSOR, 0],
    '--max-chars': [1, MAX_MAX_CHARS, DEFAULT_MAX_CHARS],
    '--timeout-sec': [1, MAX_TIMEOUT_SEC, DEFAULT_TIMEOUT_SEC],
  });
});

test('--help and troubleshooting.md say that a waiting query can take twice the time', async () => {
  const { output } = await ghidraQueryMain(['--help'], {});
  const help = output.slice(output.indexOf('--timeout-sec <n>'), output.indexOf('--no-cache'))
    .replace(/\s+/g, ' ');
  assert.match(help, /\(a query that waits .* can take about twice as long\)/);
  const doc = fs.readFileSync(new URL('../docs/troubleshooting.md', import.meta.url), 'utf8')
    .replace(/\s+/g, ' ');
  // The message of the lock wait comes from the source, with <n> for the number of seconds.
  const source = fs.readFileSync(
    new URL('../skills/rea/scripts/ghidra-query.mjs', import.meta.url), 'utf8');
  const lock = source.match(/message: `([^`$]*)[$]\{query\.timeoutSec\}([^`]*)`/);
  assert.ok(lock, 'the lock message was not read from the source of ghidra-query.mjs');
  const start = doc.indexOf('`' + lock[1] + '<n>' + lock[2] + '`');
  assert.ok(start >= 0, 'troubleshooting.md does not list the message of the lock wait');
  const part = doc.slice(start, doc.indexOf('### ', start));
  assert.ok(part.includes('can take about twice `--timeout-sec`'),
    'troubleshooting.md does not give the time of a waiting query');
});

test('troubleshooting.md lists each usage message of parseQueryOptions', () => {
  const text = fs.readFileSync(new URL('../docs/troubleshooting.md', import.meta.url), 'utf8');
  const start = text.indexOf('### `usage`');
  assert.ok(start !== -1, 'troubleshooting.md has no usage section');
  const doc = text.slice(start, text.indexOf('\n### ', start + 1)).replace(/\s+/g, ' ');
  const usageMessage = (command, options) => {
    try {
      parseQueryOptions(command, options);
    } catch (err) {
      assert.equal(err.code, 'usage');
      return err.message;
    }
    throw new Error('no usage error for ' + command + ' ' + JSON.stringify(options));
  };
  const cases = [
    ['functions', { limit: '0' }],
    ['functions', { cursor: '-1' }],
    ['functions', { cursor: '1000000001' }],
    ['functions', { 'max-chars': '0' }],
    ['functions', { 'timeout-sec': '0' }],
    ['decompile', {}],
    ['decompile', { address: 'xyz' }],
    ['functions', { name: 'main' }],
  ];
  const messages = cases.map(([command, options]) => usageMessage(command, options));
  assert.equal(new Set(messages).size, cases.length, 'two cases give the same message');
  // Each usage message in the source of parseQueryOptions, parseLimit and parseCursor needs a
  // case above. A message in a form that this test cannot read (not one quoted text) makes the
  // test fail. Limit: a message of another function that parseQueryOptions calls is not read.
  const source = fs.readFileSync(
    new URL('../skills/rea/scripts/ghidra-query.mjs', import.meta.url), 'utf8');
  const from = source.indexOf('export function parseQueryOptions');
  const body = source.slice(from, source.indexOf('\n}', from));
  const quoted = /codedError\('usage',\s+'([^']+)'\)/g;
  const inSource = [...body.matchAll(quoted)].map((match) => match[1]);
  assert.ok(inSource.length > 0, 'no usage message was read from the source of parseQueryOptions');
  const rest = body.replace(quoted, '').replace(/codedError\('usage', err\.message\)/g, '');
  assert.ok(!rest.includes('codedError('),
    'a message of parseQueryOptions is in a form that this test cannot read');
  for (const literal of inSource) {
    assert.ok(messages.includes(literal), 'no case for the usage message: ' + literal);
  }
  // parseQueryOptions passes the messages of parseLimit and parseCursor on as usage messages.
  const limits = fs.readFileSync(
    new URL('../skills/rea/scripts/lib/limits.mjs', import.meta.url), 'utf8');
  for (const name of ['parseLimit', 'parseCursor']) {
    const at = limits.indexOf('export function ' + name + '(');
    assert.ok(at !== -1, 'lib/limits.mjs has no function ' + name);
    const part = limits.slice(at, limits.indexOf('\n}', at));
    const coded = /codedError\('\w+',\s+'([^']+)'\)/g;
    const found = [...part.matchAll(coded)].map((match) => match[1]);
    assert.ok(found.length > 0, 'no message was read from the source of ' + name);
    assert.ok(!part.replace(coded, '').includes('codedError('),
      'a message of ' + name + ' is in a form that this test cannot read');
    for (const literal of found) {
      assert.ok(messages.includes(literal),
        'no case for the message of ' + name + ': ' + literal);
    }
  }
  for (const message of messages) {
    assert.ok(doc.includes('`' + message + '`'),
      'the usage section of troubleshooting.md does not list: ' + message);
  }
});

test('chooseMode', () => {
  const sha = 'a'.repeat(64);
  const marker = {
    sha256: sha,
    program_name: 'a.bin',
    ghidra_version: '11.0',
  };
  assert.equal(chooseMode(null, sha, null), 'import');
  assert.equal(chooseMode(marker, sha, null), 'process');
  assert.equal(chooseMode(marker, sha, '11.0'), 'process');
  assert.equal(chooseMode(marker, sha, '11.1'), 'import');
  assert.equal(chooseMode({ ...marker, sha256: 'b'.repeat(64) }, sha, null), 'import');
  assert.equal(chooseMode({ ...marker, program_name: '' }, sha, null), 'import');
  assert.equal(chooseMode({ sha256: sha }, sha, null), 'import');
  assert.equal(chooseMode([], sha, null), 'import');
  assert.equal(chooseMode('text', sha, null), 'import');
});
