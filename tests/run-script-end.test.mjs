import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runProcess, windowsSystemProgram } from '../skills/rea/scripts/lib/run.mjs';

const RUN_URL = new URL('../skills/rea/scripts/lib/run.mjs', import.meta.url).href;

// A stand-in for a helper script: it waits for one runProcess result, prints it and lets
// Node.js end by itself (it sets process.exitCode and does not call process.exit).
// 'no-effect': the child runs 60 s, the time limit is 5000 ms, and the stop at the time
// limit has no effect: on Windows <dir>/System32/taskkill.exe is a program that ends with 0
// and stops nothing; elsewhere the script makes its first signal to a process group do
// nothing.
// 'pipes': the child ends after 100 ms; its detached grandchild keeps the pipes for 60 s.
const SCRIPT = [
  `import { runProcess } from ${JSON.stringify(RUN_URL)};`,
  'const [mode, dir] = process.argv.slice(2);',
  'const sleeper = \'process.stdout.write(String(process.pid)); setTimeout(() => {}, 60000)\';',
  'const parent = \'const { spawn } = require("node:child_process");\'',
  '  + \'const g = spawn(process.execPath, ["-e", "setTimeout(() => {}, 60000)"],\'',
  '  + \' { stdio: "inherit", detached: true });\'',
  '  + \'g.unref(); process.stdout.write(String(g.pid));\'',
  '  + \'setTimeout(() => process.exit(0), 100);\';',
  'let pending;',
  'if (mode === \'no-effect\') {',
  '  if (process.platform !== \'win32\') {',
  '    const kill = process.kill;',
  '    let first = true;',
  '    process.kill = (pid, signal) => {',
  '      if (first && pid < 0) {',
  '        first = false;',
  '        return true;',
  '      }',
  '      return kill.call(process, pid, signal);',
  '    };',
  '  }',
  '  pending = runProcess(process.execPath, [\'-e\', sleeper], { timeoutMs: 5000 });',
  '  process.env.SystemRoot = dir;',
  '} else {',
  '  pending = runProcess(process.execPath, [\'-e\', parent], { timeoutMs: 20000 });',
  '}',
  'const r = await pending;',
  'process.stdout.write(JSON.stringify({ timedOut: r.timedOut, exitCode: r.exitCode,',
  '  signal: r.signal, stdout: r.stdout }));',
  'process.exitCode = 3;',
  '',
].join('\n');

/**
 * True when a process with this number runs.
 * @param {number} pid
 * @returns {boolean}
 */
function alive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * Runs the stand-in script in `mode`; returns the result of the script, the result that the
 * script printed, the process number in that result and whether that process still runs.
 * @param {string} mode
 * @param {(dir: string) => void} prepare
 * @returns {Promise<{outer: object, inner: object, pid: number, stillAlive: boolean}>}
 */
async function runScript(mode, prepare) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  let pid = 0;
  try {
    fs.writeFileSync(path.join(dir, 'script.mjs'), SCRIPT);
    prepare(dir);
    const outer = await runProcess(process.execPath, [path.join(dir, 'script.mjs'), mode, dir],
      { timeoutMs: 20000 });
    const inner = outer.stdout.startsWith('{') ? JSON.parse(outer.stdout) : {};
    pid = /^[0-9]+$/.test(inner.stdout ?? '') ? Number(inner.stdout) : 0;
    let stillAlive = pid > 0 && alive(pid);
    for (let i = 0; i < 20 && stillAlive && mode === 'no-effect'; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      stillAlive = alive(pid);
    }
    return { outer, inner, pid, stillAlive };
  } finally {
    if (pid > 0 && alive(pid)) {
      process.kill(pid);
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

test('The script ends when the stop at the time limit has no effect', {
  timeout: 60000,
}, async () => {
  const r = await runScript('no-effect', (dir) => {
    if (process.platform === 'win32') {
      // A stand-in taskkill.exe: a copy of cmd.exe. With the taskkill arguments and no
      // input it ends at once with exit code 0 and stops nothing.
      fs.mkdirSync(path.join(dir, 'System32'));
      fs.copyFileSync(windowsSystemProgram('cmd.exe'),
        path.join(dir, 'System32', 'taskkill.exe'));
    }
  });
  assert.strictEqual(r.outer.timedOut, false, 'the script did not end by itself');
  assert.strictEqual(r.outer.exitCode, 3);
  assert.strictEqual(r.inner.timedOut, true);
  assert.strictEqual(r.inner.exitCode, null);
  assert.strictEqual(r.inner.signal, null);
  assert.ok(r.pid > 0, 'the child did not print its process number');
  assert.strictEqual(r.stillAlive, false, 'the child still runs after the end of the script');
});

test('The script ends when a grandchild keeps the pipes after its parent ended', {
  timeout: 60000,
}, async () => {
  const r = await runScript('pipes', () => {});
  assert.strictEqual(r.outer.timedOut, false, 'the script did not end by itself');
  assert.strictEqual(r.outer.exitCode, 3);
  assert.strictEqual(r.inner.timedOut, false);
  assert.strictEqual(r.inner.exitCode, 0);
  assert.ok(r.pid > 0, 'the child did not print the process number of its child');
});
