import { test } from 'node:test';
import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
import { runProcess, STOP_WAIT_MS } from '../skills/rea/scripts/lib/run.mjs';

// Faults that a real program does not make on demand. runProcess reads spawn through its
// import of node:child_process; a change of that module reaches the import through
// syncBuiltinESMExports. Each test file runs in its own process, so no other file sees it.
const realSpawn = childProcess.spawn;

// Each call has its own time limit: after a fault in runProcess its timer would keep this file
// running for the default time limit (10 minutes).
const LIMIT_MS = 10000;

/**
 * Runs `body`; the next process start of runProcess calls `start` in place of spawn. The real
 * spawn is back after that start, and in any case when `body` ends. Then the output pipes of
 * that child are closed: after a fault in runProcess an open pipe would keep this file running.
 * @param {(file: string, args: string[], options: object) => object} start
 * @param {() => Promise<object>} body
 * @returns {Promise<object>}
 */
async function withNextStart(start, body) {
  let child = null;
  childProcess.spawn = (file, args, options) => {
    childProcess.spawn = realSpawn;
    syncBuiltinESMExports();
    child = start(file, args, options);
    return child;
  };
  syncBuiltinESMExports();
  try {
    return await body();
  } finally {
    childProcess.spawn = realSpawn;
    syncBuiltinESMExports();
    child?.stdout?.destroy();
    child?.stderr?.destroy();
  }
}

/**
 * A start that gives the child the `stdio` value in place of the one of runProcess.
 * @param {string | string[]} stdio
 * @returns {(file: string, args: string[], options: object) => object}
 */
function startWith(stdio) {
  return (file, args, options) => realSpawn(file, args, { ...options, stdio });
}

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

test('A missing output pipe gives an empty text', async () => {
  const script = 'process.stderr.write("warn"); process.exit(4)';
  const noStdout = await withNextStart(startWith(['ignore', 'ignore', 'pipe']),
    () => runProcess(process.execPath, ['-e', script], { timeoutMs: LIMIT_MS }));
  assert.strictEqual(noStdout.exitCode, 4);
  assert.strictEqual(noStdout.stdout, '');
  assert.strictEqual(noStdout.stderr, 'warn');
  assert.strictEqual(noStdout.stdoutTruncated, false);
  const noPipes = await withNextStart(startWith('ignore'),
    () => runProcess(process.execPath, ['-e', script], { timeoutMs: LIMIT_MS }));
  assert.strictEqual(noPipes.exitCode, 4);
  assert.strictEqual(noPipes.stdout, '');
  assert.strictEqual(noPipes.stderr, '');
  assert.strictEqual(noPipes.stderrTruncated, false);
});

test('A missing output pipe also gives an empty text when the stop wait ends the wait', {
  timeout: 30000,
}, async () => {
  // The child has no stdout. It starts a detached grandchild that keeps stderr for 15 s,
  // prints the grandchild's process number on stderr and ends.
  const script = 'const { spawn } = require("node:child_process");'
    + 'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 15000)"],'
    + ' { stdio: "inherit", detached: true });'
    + 'g.unref(); process.stderr.write(String(g.pid));'
    + 'setTimeout(() => process.exit(0), 100);';
  const r = await withNextStart(startWith(['ignore', 'ignore', 'pipe']),
    () => runProcess(process.execPath, ['-e', script], { timeoutMs: LIMIT_MS }));
  if (/^[0-9]+$/.test(r.stderr)) {
    stopPid(Number(r.stderr));
  }
  assert.match(r.stderr, /^[0-9]+$/);
  assert.strictEqual(r.stdout, '');
  assert.strictEqual(r.stdoutTruncated, false);
  assert.strictEqual(r.stderrTruncated, true);
  assert.strictEqual(r.exitCode, 0);
});

test('An error event of a child that did start does not reject the promise', async () => {
  // Node.js gives such an event for example when a stop fails (child.kill() with EPERM).
  const script = 'setTimeout(() => process.exit(5), 300)';
  const r = await withNextStart((file, args, options) => {
    const child = realSpawn(file, args, options);
    process.nextTick(() => {
      child.emit('error', Object.assign(new Error('kill EPERM'), { code: 'EPERM' }));
    });
    return child;
  }, () => runProcess(process.execPath, ['-e', script], { timeoutMs: LIMIT_MS }));
  assert.strictEqual(r.exitCode, 5);
  assert.strictEqual(r.timedOut, false);
});

test('The end of the child during the stop wait does not start the stop wait again', {
  skip: process.platform === 'win32',
  timeout: 30000,
}, async () => {
  // The signal to the process group at the time limit has no effect at first (process.kill is
  // changed for that one call); this test sends it 1500 ms later. A detached grandchild keeps
  // the output pipes, so only the stop wait ends the wait: STOP_WAIT_MS after the stop, not
  // STOP_WAIT_MS after the end of the child.
  const realKill = process.kill;
  let stopAt = 0;
  process.kill = (pid, signal) => {
    if (stopAt === 0 && pid < 0) {
      stopAt = Date.now();
      setTimeout(() => {
        try {
          realKill.call(process, pid, signal);
        } catch {
          // already gone
        }
      }, 1500);
      return true;
    }
    return realKill.call(process, pid, signal);
  };
  let grandchild = 0;
  try {
    const script = 'const { spawn } = require("node:child_process");'
      + 'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 30000)"],'
      + ' { stdio: "inherit", detached: true });'
      + 'g.unref(); process.stdout.write(String(g.pid));'
      + 'setTimeout(() => {}, 30000);';
    const r = await runProcess(process.execPath, ['-e', script], { timeoutMs: 5000 });
    const waited = Date.now() - stopAt;
    grandchild = /^[0-9]+$/.test(r.stdout) ? Number(r.stdout) : 0;
    assert.ok(grandchild > 0, 'the child did not print the process number of its child');
    assert.strictEqual(r.timedOut, true);
    assert.strictEqual(r.signal, 'SIGKILL', 'the child did not end during the stop wait');
    assert.ok(waited < STOP_WAIT_MS + 1000, 'the result came ' + waited + ' ms after the stop');
  } finally {
    process.kill = realKill;
    if (grandchild > 0) {
      stopPid(grandchild);
    }
  }
});
