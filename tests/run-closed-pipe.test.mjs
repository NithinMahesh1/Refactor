import { test } from 'node:test';
import assert from 'node:assert/strict';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';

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

test('A pipe that closed before the stop wait ends the wait is not flagged', {
  timeout: 30000,
}, async () => {
  // The child starts a detached grandchild that keeps only stderr for 15 s, prints the
  // grandchild's process number on stdout and ends. Its stdout closes with it; only stderr
  // is open when the stop wait ends the wait.
  const script = 'const { spawn } = require("node:child_process");'
    + 'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"],'
    + ' { stdio: ["ignore", "ignore", "inherit"], detached: true });'
    + 'g.unref(); process.stdout.write(String(g.pid));'
    + 'setTimeout(() => process.exit(0), 100);';
  const r = await runProcess(process.execPath, ['-e', script], { timeoutMs: 10000 });
  if (/^[0-9]+$/.test(r.stdout)) {
    stopPid(Number(r.stdout));
  }
  assert.match(r.stdout, /^[0-9]+$/);
  assert.strictEqual(r.stdoutTruncated, false);
  assert.strictEqual(r.stderrTruncated, true);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});

test('A stderr that closed before the stop wait ends the wait is not flagged', {
  timeout: 30000,
}, async () => {
  // The same with the roles of the two pipes changed: the grandchild keeps only stdout.
  const script = 'const { spawn } = require("node:child_process");'
    + 'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"],'
    + ' { stdio: ["ignore", "inherit", "ignore"], detached: true });'
    + 'g.unref(); process.stderr.write(String(g.pid));'
    + 'setTimeout(() => process.exit(0), 100);';
  const r = await runProcess(process.execPath, ['-e', script], { timeoutMs: 10000 });
  if (/^[0-9]+$/.test(r.stderr)) {
    stopPid(Number(r.stderr));
  }
  assert.match(r.stderr, /^[0-9]+$/);
  assert.strictEqual(r.stderrTruncated, false);
  assert.strictEqual(r.stdoutTruncated, true);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});
