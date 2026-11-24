import { test } from 'node:test';
import assert from 'node:assert/strict';
import { constants } from 'node:buffer';
import {
  runProcess,
  windowsSystemProgram,
  MAX_OUTPUT_BYTES_LIMIT,
} from '../skills/rea/scripts/lib/run.mjs';

/**
 * Stops a left-over test process; it may have ended already.
 * @param {number} pid
 */
function stopPid(pid) {
  try {
    process.kill(pid);
  } catch {
    // already gone
  }
}

test('windowsSystemProgram reads the names in any letter case', () => {
  assert.strictEqual(windowsSystemProgram('taskkill.exe', { SYSTEMROOT: 'D:\\Win' }),
    'D:\\Win\\System32\\taskkill.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { WINDIR: 'E:\\W' }),
    'E:\\W\\System32\\cmd.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { WINDIR: 'E:\\W', systemroot: 'D:\\Win' }),
    'D:\\Win\\System32\\cmd.exe');
});

test('windowsSystemProgram uses only an absolute root with a drive letter', () => {
  assert.strictEqual(windowsSystemProgram('cmd.exe', { SystemRoot: '.' }),
    'C:\\Windows\\System32\\cmd.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { SystemRoot: '\\Win' }),
    'C:\\Windows\\System32\\cmd.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { SystemRoot: 'D:Win' }),
    'C:\\Windows\\System32\\cmd.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { SystemRoot: '.', windir: 'E:\\W' }),
    'E:\\W\\System32\\cmd.exe');
  assert.strictEqual(windowsSystemProgram('cmd.exe', { SystemRoot: 'D:/Win' }),
    'D:\\Win\\System32\\cmd.exe');
  const env = Object.freeze({ SystemRoot: '.' });
  windowsSystemProgram('cmd.exe', env);
  assert.deepStrictEqual(env, { SystemRoot: '.' });
});

test('maxOutputBytes has an upper limit', async () => {
  assert.strictEqual(MAX_OUTPUT_BYTES_LIMIT, 134217728);
  await assert.rejects(
    runProcess(process.execPath, ['-e', ''], { maxOutputBytes: MAX_OUTPUT_BYTES_LIMIT + 1 }),
    { code: 'usage' }
  );
  await assert.rejects(
    runProcess(process.execPath, ['-e', ''], { maxOutputBytes: 1e300 }),
    { code: 'usage' }
  );
  const atLimit = await runProcess(process.execPath, ['-e', ''],
    { maxOutputBytes: MAX_OUTPUT_BYTES_LIMIT });
  assert.strictEqual(atLimit.exitCode, 0);
});

test('The upper limit of maxOutputBytes fits in one text of Node.js', () => {
  // With a larger limit the output of one stream could not become a text, and the result
  // would never come. The longest text has 268435440 characters in a 32-bit build of
  // Node.js; this Node.js reports its own value.
  const longest = Math.min(constants.MAX_STRING_LENGTH, 268435440);
  assert.ok(MAX_OUTPUT_BYTES_LIMIT <= longest, MAX_OUTPUT_BYTES_LIMIT + ' > ' + longest);
});

test('A cut inside a character leaves that character out', async () => {
  // The euro sign is 3 bytes in UTF-8; the face is 4 bytes.
  const euros = 'process.stdout.write("\\u20ac".repeat(10))';
  for (const limit of [3, 4, 5]) {
    const r = await runProcess(process.execPath, ['-e', euros], { maxOutputBytes: limit });
    assert.strictEqual(r.stdout, '\u20ac', 'limit ' + limit);
    assert.strictEqual(r.stdoutTruncated, true);
  }
  const faces = 'process.stderr.write("\\u{1F600}".repeat(3))';
  const r = await runProcess(process.execPath, ['-e', faces], { maxOutputBytes: 7 });
  assert.strictEqual(r.stderr, '\u{1F600}');
  assert.strictEqual(r.stderrTruncated, true);
  const none = await runProcess(process.execPath, ['-e', euros], { maxOutputBytes: 2 });
  assert.strictEqual(none.stdout, '');
});

test('A split character at the end of output that was not cut stays as U+FFFD', async () => {
  // "ab" and the first 2 of the 3 bytes of the euro sign; the output ends there.
  const script = 'process.stdout.write(Buffer.from([0x61, 0x62, 0xe2, 0x82]))';
  const r = await runProcess(process.execPath, ['-e', script]);
  assert.strictEqual(r.stdout, 'ab\ufffd');
  assert.strictEqual(r.stdoutTruncated, false);
});

test('Output that the stop wait ends is flagged, and a split character is left out', {
  timeout: 30000,
}, async () => {
  // The child starts a detached grandchild that keeps both output pipes for 15 s, prints the
  // grandchild's process number on stderr, writes "ab" and the first 2 of the 3 bytes of the
  // euro sign on stdout, and ends. So only the stop wait ends the reading.
  const script = 'const { spawn } = require("node:child_process");'
    + 'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"],'
    + ' { stdio: "inherit", detached: true });'
    + 'g.unref(); process.stderr.write(String(g.pid));'
    + 'process.stdout.write(Buffer.from([0x61, 0x62, 0xe2, 0x82]));'
    + 'setTimeout(() => process.exit(0), 100);';
  const r = await runProcess(process.execPath, ['-e', script], { timeoutMs: 10000 });
  if (/^[0-9]+$/.test(r.stderr)) {
    stopPid(Number(r.stderr));
  }
  assert.match(r.stderr, /^[0-9]+$/);
  assert.strictEqual(r.stdout, 'ab');
  assert.strictEqual(r.stdoutTruncated, true);
  assert.strictEqual(r.stderrTruncated, true);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});
