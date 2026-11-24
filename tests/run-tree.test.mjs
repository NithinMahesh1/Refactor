import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';

const RUN_URL = new URL('../skills/rea/scripts/lib/run.mjs', import.meta.url).href;
const ARGS_URL = new URL('../skills/rea/scripts/lib/args.mjs', import.meta.url).href;

// A stand-in for a helper script. It starts a long program as a grandchild (on Windows
// through cmd.exe and a batch file, elsewhere through a Node.js launcher), waits until the
// program has written its process number, and then ends in the way that argv[2] names:
// 'exit', 'SIGTERM', 'SIGINT', 'own-SIGINT' or 'own-SIGTERM' (that signal, and the script
// has its own listener for it), 'exit-two' (two such programs, then exit), or
// 'exit-no-taskkill' (the program is the child itself, and at the end taskkill.exe cannot be
// found, so on Windows only child.kill() can stop it).
// The script has other work (an interval that never ends), so nothing but that way ends it.
const SCRIPT = [
  `import { runProcess, windowsSystemProgram } from ${JSON.stringify(RUN_URL)};`,
  `import { buildWindowsBatCommand } from ${JSON.stringify(ARGS_URL)};`,
  'import fs from \'node:fs\';',
  'import path from \'node:path\';',
  'const [mode, dir] = process.argv.slice(2);',
  'const engine = path.join(dir, \'engine.cjs\');',
  'const pidFiles = [path.join(dir, \'engine.pid\')];',
  'if (mode === \'exit-two\') {',
  '  pidFiles.push(path.join(dir, \'engine2.pid\'));',
  '}',
  'const own = mode.startsWith(\'own-\') ? mode.slice(4) : null;',
  'let calls = 0;',
  'if (own !== null) {',
  '  process.on(own, () => {',
  '    calls += 1;',
  '    if (calls === 1) {',
  '      setTimeout(() => process.exit(40 + calls), 500);',
  '    }',
  '  });',
  '}',
  'for (const pidFile of pidFiles) {',
  '  if (mode === \'exit-no-taskkill\') {',
  '    runProcess(process.execPath, [engine, pidFile], { timeoutMs: 60000 });',
  '  } else if (process.platform === \'win32\') {',
  '    const bat = path.join(dir, \'launch.bat\');',
  '    runProcess(windowsSystemProgram(\'cmd.exe\'),',
  '      buildWindowsBatCommand(bat, [process.execPath, engine, pidFile]),',
  '      { windowsVerbatimArguments: true, timeoutMs: 60000 });',
  '  } else {',
  '    runProcess(process.execPath, [path.join(dir, \'launcher.cjs\'), engine, pidFile],',
  '      { timeoutMs: 60000 });',
  '  }',
  '}',
  'setInterval(() => {}, 1000);',
  'const written = (file) => fs.existsSync(file) && fs.readFileSync(file, \'utf8\') !== \'\';',
  'const timer = setInterval(() => {',
  '  if (!pidFiles.every(written)) {',
  '    return;',
  '  }',
  '  clearInterval(timer);',
  '  // From here on a program with a bare name cannot be found.',
  '  process.env.PATH = dir;',
  '  if (mode === \'exit-no-taskkill\') {',
  '    // From here on <SystemRoot>/System32/taskkill.exe does not exist.',
  '    process.env.SystemRoot = dir;',
  '  }',
  '  const signal = own ?? mode;',
  '  if (mode.startsWith(\'exit\')) {',
  '    process.exit(0);',
  '  } else if (process.platform === \'win32\') {',
  '    process.emit(signal, signal);',
  '  } else {',
  '    process.kill(process.pid, signal);',
  '  }',
  '}, 50);',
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
 * Runs the stand-in script in `mode`. Returns how the script ended, what it wrote on stderr,
 * the process numbers of its long programs and if one of them still runs after that.
 * @param {string} mode
 * @returns {Promise<{enginePids: number[], stillAlive: boolean, exitCode: number | null,
 *   signal: string | null, timedOut: boolean, stderr: string}>}
 */
async function runScript(mode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  let enginePids = [];
  try {
    fs.writeFileSync(path.join(dir, 'script.mjs'), SCRIPT);
    fs.writeFileSync(path.join(dir, 'engine.cjs'), 'require("node:fs").writeFileSync('
      + 'process.argv[2], String(process.pid)); setTimeout(() => {}, 30000);\n');
    fs.writeFileSync(path.join(dir, 'launch.bat'), '@echo off\r\n"%~1" "%~2" "%~3"\r\n');
    fs.writeFileSync(path.join(dir, 'launcher.cjs'), 'require("node:child_process").spawn('
      + 'process.execPath, process.argv.slice(2), { stdio: "inherit" });'
      + ' setTimeout(() => {}, 30000);\n');
    const r = await runProcess(process.execPath, [path.join(dir, 'script.mjs'), mode, dir],
      { timeoutMs: 10000 });
    enginePids = ['engine.pid', 'engine2.pid']
      .filter((name) => fs.existsSync(path.join(dir, name)))
      .map((name) => Number(fs.readFileSync(path.join(dir, name), 'utf8')))
      .filter((pid) => Number.isInteger(pid) && pid > 0);
    let stillAlive = enginePids.some((pid) => alive(pid));
    for (let i = 0; i < 20 && stillAlive; i++) {
      await new Promise((resolve) => setTimeout(resolve, 100));
      stillAlive = enginePids.some((pid) => alive(pid));
    }
    return { enginePids, stillAlive, exitCode: r.exitCode, signal: r.signal,
      timedOut: r.timedOut, stderr: r.stderr };
  } finally {
    for (const pid of enginePids) {
      if (alive(pid)) {
        process.kill(pid);
      }
    }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

test('The child tree stops when the script ends', { timeout: 30000 }, async () => {
  const r = await runScript('exit');
  assert.strictEqual(r.enginePids.length, 1);
  assert.strictEqual(r.stillAlive, false);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});

test('Every running child tree stops when the script ends', { timeout: 30000 }, async () => {
  const r = await runScript('exit-two');
  assert.strictEqual(r.enginePids.length, 2);
  assert.strictEqual(r.stillAlive, false);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});

test('At the end of the script, child.kill() follows a taskkill that cannot start', {
  timeout: 30000,
}, async () => {
  // On Windows only child.kill() can stop the program here. Elsewhere its process group
  // gets SIGKILL, as at every end of the script.
  const r = await runScript('exit-no-taskkill');
  assert.strictEqual(r.enginePids.length, 1);
  assert.strictEqual(r.stillAlive, false);
  assert.strictEqual(r.timedOut, false);
  assert.strictEqual(r.exitCode, 0);
});

for (const signal of ['SIGTERM', 'SIGINT']) {
  test(`The child tree stops when the script gets ${signal}, and the signal ends the script`, {
    timeout: 30000,
  }, async () => {
    const r = await runScript(signal);
    assert.strictEqual(r.enginePids.length, 1);
    assert.strictEqual(r.stillAlive, false);
    assert.strictEqual(r.timedOut, false);
    // The signal ends the script, not an error: the script writes nothing on stderr.
    assert.strictEqual(r.stderr, '');
    if (process.platform === 'win32') {
      // Node.js ends a Windows process that sends itself a signal with exit code 1.
      assert.strictEqual(r.exitCode, 1);
    } else {
      assert.strictEqual(r.signal, signal);
    }
  });
}

for (const signal of ['SIGINT', 'SIGTERM']) {
  test(`A script with its own ${signal} listener is not ended by the listener of runProcess`, {
    timeout: 30000,
  }, async () => {
    const r = await runScript('own-' + signal);
    assert.strictEqual(r.enginePids.length, 1);
    assert.strictEqual(r.stillAlive, false);
    assert.strictEqual(r.timedOut, false);
    // The own listener ran one time and ended the script 500 ms later with 40 + 1.
    assert.strictEqual(r.exitCode, 41);
  });
}

test('The listeners are added with the first running child and removed with the last', {
  timeout: 30000,
}, async () => {
  const count = () => ['exit', 'SIGINT', 'SIGTERM'].map((name) => process.listenerCount(name));
  const before = count();
  const more = before.map((n) => n + 1);
  const quick = runProcess(process.execPath, ['-e', '']);
  assert.deepStrictEqual(count(), more);
  const long = runProcess(process.execPath, ['-e', 'setTimeout(() => {}, 60000)'],
    { timeoutMs: 2500 });
  assert.deepStrictEqual(count(), more);
  await quick;
  assert.deepStrictEqual(count(), more);
  await long;
  assert.deepStrictEqual(count(), before);
  await assert.rejects(runProcess('refactor-no-such-program-0000', []), { code: 'spawn_failed' });
  assert.deepStrictEqual(count(), before);
});
