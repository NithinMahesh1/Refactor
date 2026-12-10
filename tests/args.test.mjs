import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { parseArgs, buildWindowsBatCommand } from '../skills/rea/scripts/lib/args.mjs';
import { runProcess, windowsSystemProgram } from '../skills/rea/scripts/lib/run.mjs';

const spec = { flags: ['show-path', 'pretty'], values: ['limit', 'filter'] };

// An absolute batch file path: every test that is not about the batch file path uses it.
const BAT = 'C:\\tools\\run.bat';

const NOT_AN_OPTION = ' is not a known option; to give a path that starts with -, write ./ '
  + 'in front of it';
const LAUNCHER = ' cannot be passed to the Windows launcher: ';
const ASCII_CAUSE = 'it holds a character outside printable ASCII.';
const CMD_CAUSE = 'it holds one of the characters " % ^ & | < > !, which cmd.exe reads in a '
  + 'special way.';
const BACKSLASH_CAUSE = 'it ends with a backslash, so the started program would merge it with '
  + 'the next argument. End the path with a name, not with a backslash.';
const EXAMPLES = ' (for example: set REFACTOR_CACHE_DIR and TEMP, or copy the file).';

/**
 * Every printable ASCII character (U+0020 to U+007E) except " % ^ & | < > !, in order.
 * @returns {string}
 */
function printableText() {
  let text = '';
  for (let code = 0x20; code <= 0x7e; code++) {
    const ch = String.fromCharCode(code);
    if (!'"%^&|<>!'.includes(ch)) {
      text += ch;
    }
  }
  return text;
}

test('parseArgs positionals and options', () => {
  const res = parseArgs(['a.bin', '--pretty', '--limit', '5'], spec);
  assert.deepEqual(res, { positionals: ['a.bin'], options: { pretty: true, limit: '5' } });
});

test('parseArgs = form', () => {
  const res = parseArgs(['--filter=main'], spec);
  assert.strictEqual(res.options.filter, 'main');
});

test('parseArgs -- ends options', () => {
  const res = parseArgs(['--', '--pretty'], spec);
  assert.deepEqual(res, { positionals: ['--pretty'], options: {} });
});

test('parseArgs errors', () => {
  assert.throws(() => parseArgs(['--nope'], spec), { code: 'usage' });
  assert.throws(() => parseArgs(['--limit'], spec), { code: 'usage' });
  assert.throws(() => parseArgs(['--pretty=1'], spec), { code: 'usage' });
  assert.throws(() => parseArgs(['--pretty', '--pretty'], spec), { code: 'usage' });
});

test('buildWindowsBatCommand quotes each argument', () => {
  const res = buildWindowsBatCommand('C:\\tools\\run.bat', ['a', 'b c']);
  assert.deepEqual(res, ['/d', '/s', '/c', '""C:\\tools\\run.bat" "a" "b c""']);
});

test('A path with spaces is accepted', () => {
  const res = buildWindowsBatCommand(
    'C:\\Program Files\\tool\\run.bat',
    ['C:\\My Files\\sample file.bin'],
  );
  assert.strictEqual(
    res[3],
    '""C:\\Program Files\\tool\\run.bat" "C:\\My Files\\sample file.bin""',
  );
});

test('Each unsafe character is refused', () => {
  const chars = ['"', '%', '^', '&', '|', '<', '>', '!', '\n', '\r', '\t', '\u0000', '\u001b'];
  for (const ch of chars) {
    assert.throws(
      () => buildWindowsBatCommand(BAT, ['a' + ch + 'b']),
      { code: 'unsafe_path', message: /^argument 1 cannot be passed / },
    );
  }
});

test('An unsafe batPath is refused', () => {
  assert.throws(() => buildWindowsBatCommand('C:\\tools\\run&.bat', []),
    { code: 'unsafe_path', message: /^the batch file path cannot be passed / });
});

test('The error message does not repeat the bad text', () => {
  try {
    buildWindowsBatCommand(BAT, ['secret%value']);
    assert.fail('Should have thrown');
  } catch (e) {
    assert.strictEqual(e.code, 'unsafe_path');
    assert.strictEqual(e.message.includes('secret'), false);
    assert.strictEqual(e.message.includes('1'), true);
  }
});

test('No arguments', () => {
  const res = buildWindowsBatCommand(BAT, []);
  assert.deepEqual(res, ['/d', '/s', '/c', '""C:\\tools\\run.bat""']);
});

test('A name of an Object method is an unknown option', () => {
  for (const name of ['constructor', 'toString', '__proto__']) {
    assert.throws(() => parseArgs(['--' + name], spec),
      { code: 'usage', message: 'unknown option --' + name });
  }
});

test('A value that ends with a backslash is refused', () => {
  assert.throws(() => buildWindowsBatCommand('C:\\tools\\', []),
    { code: 'unsafe_path', message: /ends with a backslash/ });
  assert.throws(() => buildWindowsBatCommand(BAT, ['D:\\work dir\\', 'second']),
    { code: 'unsafe_path', message: /ends with a backslash/ });
  assert.throws(() => buildWindowsBatCommand(BAT, ['D:\\']),
    { code: 'unsafe_path', message: /ends with a backslash/ });
  assert.deepEqual(buildWindowsBatCommand(BAT, ['C:\\dir\\file.bin']),
    ['/d', '/s', '/c', '""C:\\tools\\run.bat" "C:\\dir\\file.bin""']);
});

test('A value option does not take a following option as its value', () => {
  assert.throws(() => parseArgs(['--filter', '--pretty'], spec),
    { code: 'usage', message: 'option --filter needs a value' });
  assert.throws(() => parseArgs(['--limit', '--'], spec), { code: 'usage' });
  assert.deepEqual(parseArgs(['--filter=--pretty'], spec).options, { filter: '--pretty' });
  assert.deepEqual(parseArgs(['--limit', '-1'], spec).options, { limit: '-1' });
});

test('Each unsafe-path message names the position, the cause and the advice for it', () => {
  const rows = [
    ['run.bat', [], 'the batch file path' + LAUNCHER
      + 'it is not an absolute path, so cmd.exe would search for it. Give the full path.'],
    ['C:\\tools\\r\u00e9n.bat', [], 'the batch file path' + LAUNCHER + ASCII_CAUSE
      + ' Use a batch file path with printable ASCII characters only.'],
    ['C:\\tools\\run&.bat', [], 'the batch file path' + LAUNCHER + CMD_CAUSE
      + ' Use a batch file path without them.'],
    ['C:\\tools\\', [], 'the batch file path' + LAUNCHER + BACKSLASH_CAUSE],
    [BAT, ['a', 'C:\\D\u00e9j\u00e0\\x.bin'], 'argument 2' + LAUNCHER + ASCII_CAUSE
      + ' Use paths with printable ASCII characters only' + EXAMPLES],
    [BAT, ['tab\there'], 'argument 1' + LAUNCHER + ASCII_CAUSE
      + ' Use paths with printable ASCII characters only' + EXAMPLES],
    [BAT, ['a', 'b', 'x|y'], 'argument 3' + LAUNCHER + CMD_CAUSE + ' Use paths without them'
      + EXAMPLES],
    [BAT, ['C:\\dir\\', 'p'], 'argument 1' + LAUNCHER + BACKSLASH_CAUSE],
  ];
  for (const [batPath, args, message] of rows) {
    assert.throws(() => buildWindowsBatCommand(batPath, args), { code: 'unsafe_path', message });
  }
});

test('The batch file path must be absolute', () => {
  for (const batPath of ['', 'run.bat', 'tools\\run.bat', '.\\run.bat', 'C:run.bat']) {
    assert.throws(() => buildWindowsBatCommand(batPath, []),
      { code: 'unsafe_path', message: /^the batch file path .* not an absolute path/ });
  }
});

test('A character outside printable ASCII is refused', () => {
  const chars = ['\u001f', '\u007f', '\u0080', '\u00a0', '\u00a5', '\u00e9', '\u20a9', '\uff02',
    '\uff3c', '\ud83d\ude00', '\ud800'];
  for (const ch of chars) {
    assert.throws(() => buildWindowsBatCommand(BAT, ['a' + ch + 'b']),
      { code: 'unsafe_path', message: /^argument 1 .* outside printable ASCII/ });
    assert.throws(() => buildWindowsBatCommand('C:\\tools\\' + ch + '.bat', []),
      { code: 'unsafe_path', message: /^the batch file path .* outside printable ASCII/ });
  }
});

test('Every other printable ASCII character is passed unchanged', () => {
  const text = printableText();
  assert.strictEqual(text.length, 87);
  assert.deepEqual(buildWindowsBatCommand(BAT, [text]),
    ['/d', '/s', '/c', '""C:\\tools\\run.bat" "' + text + '""']);
  assert.deepEqual(buildWindowsBatCommand('C:\\a ~b\\run.bat', []),
    ['/d', '/s', '/c', '""C:\\a ~b\\run.bat""']);
});

test('A network or device batch file path is refused before any other check', () => {
  const refused = {
    code: 'unsafe_path',
    message: 'network and device paths are not allowed; install Ghidra on a local drive',
  };
  // The 4 forms, two mixes of slash and backslash, and 3 paths that other rules also refuse.
  const paths = [
    '\\\\host\\share\\run.bat',
    '//host/share/run.bat',
    '\\\\?\\C:\\tools\\run.bat',
    '\\\\.\\C:\\tools\\run.bat',
    '\\/host/share/run.bat',
    '/\\host\\share\\run.bat',
    '\\\\host\\share\\run&.bat',
    '\\\\host\\share\\',
    '\\\\host\\share\\r' + String.fromCharCode(0xe9) + 'n.bat',
  ];
  for (const batPath of paths) {
    assert.throws(() => buildWindowsBatCommand(batPath, ['a&b']), refused);
  }
  // One backslash at the start, or two later in the path, is not this rule.
  assert.deepEqual(buildWindowsBatCommand('\\tools\\run.bat', []),
    ['/d', '/s', '/c', '""\\tools\\run.bat""']);
  assert.deepEqual(buildWindowsBatCommand('C:\\tools\\\\run.bat', []),
    ['/d', '/s', '/c', '""C:\\tools\\\\run.bat""']);
});

test('A value that is not text throws TypeError', () => {
  assert.throws(() => buildWindowsBatCommand(42, []),
    { name: 'TypeError', message: 'batPath must be a string' });
  assert.throws(() => buildWindowsBatCommand(BAT, 'a b'),
    { name: 'TypeError', message: 'args must be an array' });
  assert.throws(() => buildWindowsBatCommand(BAT, [], 'a'),
    { name: 'TypeError', message: 'labels must be an array' });
  assert.throws(() => buildWindowsBatCommand(BAT, ['a', 7]),
    { name: 'TypeError', message: 'argument 2 must be a string' });
  assert.throws(() => buildWindowsBatCommand(BAT, [null]),
    { name: 'TypeError', message: 'argument 1 must be a string' });
});

test('A label names the refused argument in place of its number', () => {
  const labels = ['the project folder', 'the skill folder', '', null];
  const rows = [
    [['C:\\pr\u00f6j', 'b'], 'the project folder' + LAUNCHER + ASCII_CAUSE
      + ' Use paths with printable ASCII characters only' + EXAMPLES],
    [['a', 'C:\\s&k'], 'the skill folder' + LAUNCHER + CMD_CAUSE + ' Use paths without them'
      + EXAMPLES],
    [['a', 'b', 'C:\\dir\\'], 'argument 3' + LAUNCHER + BACKSLASH_CAUSE],
    [['a', 'b', 'c', 'x|y'], 'argument 4' + LAUNCHER + CMD_CAUSE + ' Use paths without them'
      + EXAMPLES],
    [['a', 'b', 'c', 'd', 'C:\\e\\'], 'argument 5' + LAUNCHER + BACKSLASH_CAUSE],
  ];
  for (const [args, message] of rows) {
    assert.throws(() => buildWindowsBatCommand(BAT, args, labels),
      { code: 'unsafe_path', message });
  }
  assert.throws(() => buildWindowsBatCommand('run.bat', ['a'], ['the skill folder']),
    { code: 'unsafe_path', message: /^the batch file path cannot be passed / });
});

test('An unknown option is repeated only when it looks like an option name', () => {
  assert.throws(() => parseArgs(['--bogus'], spec),
    { code: 'usage', message: 'unknown option --bogus' });
  assert.throws(() => parseArgs(['a.bin', '--Big_one-2=dir/file.bin'], spec),
    { code: 'usage', message: 'unknown option --Big_one-2' });
  const rows = [
    [['--some/dir/file.bin'], 1],
    [['a.bin', '--dir\\file.bin'], 2],
    [['--pretty', '--file.bin'], 2],
    [['--two words'], 1],
    [['---x'], 1],
    [['--=dir/file.bin'], 1],
    [['--d\u00e9j\u00e0'], 1],
  ];
  for (const [argv, position] of rows) {
    assert.throws(() => parseArgs(argv, spec),
      { code: 'usage', message: 'argument ' + position + NOT_AN_OPTION });
  }
});

test('A word that starts with one dash is an unknown option', () => {
  assert.throws(() => parseArgs(['-h'], spec), { code: 'usage', message: 'unknown option -h' });
  assert.throws(() => parseArgs(['a.bin', '-x'], spec),
    { code: 'usage', message: 'unknown option -x' });
  for (const argv of [['-'], ['-dir/file.bin'], ['--pretty', '-a.bin']]) {
    assert.throws(() => parseArgs(argv, spec),
      { code: 'usage', message: 'argument ' + argv.length + NOT_AN_OPTION });
  }
  assert.deepEqual(parseArgs(['--', '-h', '-'], spec), { positionals: ['-h', '-'], options: {} });
  assert.deepEqual(parseArgs(['--filter', '-h', '--limit', '-1'], spec).options,
    { filter: '-h', limit: '-1' });
});

test('The command line reaches the program unchanged through cmd.exe and a batch file', {
  skip: process.platform !== 'win32',
  timeout: 30000,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    // The batch file starts its arguments as one command line, as a launcher passes them on.
    const bat = path.join(dir, 'launch.bat');
    fs.writeFileSync(bat, '@echo off\r\n%*\r\n');
    const echo = path.join(dir, 'echo.cjs');
    fs.writeFileSync(echo, 'process.stdout.write(JSON.stringify(process.argv.slice(2)));\n');
    const values = ['plain', 'with space', 'C:\\dir\\sub dir\\file.bin', '', '-import',
      'a;b,c=d', '(x) [y] {z}', 'two  spaces', 'a\\\\b', printableText()];
    const r = await runProcess(windowsSystemProgram('cmd.exe'),
      buildWindowsBatCommand(bat, [process.execPath, echo, ...values]),
      { timeoutMs: 20000, windowsVerbatimArguments: true });
    assert.strictEqual(r.exitCode, 0, r.stderr);
    assert.deepEqual(JSON.parse(r.stdout), values);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
