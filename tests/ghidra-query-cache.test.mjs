import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  breakLock, isStale, LOCK_TEXT_GRACE_MS, PID_SPACE, releaseLock, takeLock,
} from '../skills/rea/scripts/lib/project-lock.mjs';
import { runProcess } from '../skills/rea/scripts/lib/run.mjs';
import { argAfter, makeGhidraFolder, readLog, run, setup } from './support/ghidra-harness.mjs';

const DIGEST = createHash('sha256').update(Buffer.alloc(64, 0x41)).digest('hex');
const CACHE_NOT_WRITABLE = 'the cache folder cannot be written: set REFACTOR_CACHE_DIR to a '
  + 'folder that you can write';
// The space of a lock that another process-number namespace or another system made.
const OTHER_SPACE = 'pid:[1] another-boot';

/**
 * The process number of a program that has ended.
 * @returns {Promise<number>}
 */
async function endedPid() {
  const r = await runProcess(process.execPath, ['-e', 'process.stdout.write(String(process.pid))']);
  return Number(r.stdout);
}

/**
 * The project folder of the harness target in the cache of `s`, and its lock file.
 * @param {{tmp: string}} s
 * @returns {{projectDir: string, lockFile: string}}
 */
function cachePaths(s) {
  const projectDir = path.join(s.tmp, 'cache', 'ghidra', DIGEST.slice(0, 16));
  return { projectDir, lockFile: projectDir + '.lock' };
}

/**
 * How each run of the stand-in opened the project (its third argument): '-import' or
 * '-process'.
 * @param {string} log
 * @returns {string[]}
 */
function modes(log) {
  return readLog(log).map((entry) => entry.args[2]);
}

test('takeLock makes the lock file, and releaseLock removes only its own lock', {
  timeout: 30000,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    const before = Date.now();
    const text = await takeLock(lockFile, { waitMs: 1000, holdMs: 5000, message: 'busy' });
    assert.equal(fs.readFileSync(lockFile, 'utf8'), text);
    const value = JSON.parse(text);
    assert.equal(value.pid, process.pid);
    assert.ok(value.until >= before + 5000 && value.until <= Date.now() + 5000);
    releaseLock(lockFile, 'another text');
    assert.equal(fs.readFileSync(lockFile, 'utf8'), text);
    releaseLock(lockFile, text);
    assert.equal(fs.existsSync(lockFile), false);
    releaseLock(lockFile, text);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('takeLock waits for a lock that is held, and ends with engine_timeout', {
  timeout: 30000,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    const held = JSON.stringify({ pid: process.pid, until: Date.now() + 60000 });
    fs.writeFileSync(lockFile, held);
    const started = Date.now();
    await assert.rejects(takeLock(lockFile, { waitMs: 500, holdMs: 1000, message: 'busy' }),
      { code: 'engine_timeout', message: 'busy' });
    assert.ok(Date.now() - started >= 500);
    assert.equal(fs.readFileSync(lockFile, 'utf8'), held);
    setTimeout(() => {
      releaseLock(lockFile, held);
    }, 300);
    const text = await takeLock(lockFile, { waitMs: 5000, holdMs: 1000, message: 'busy' });
    assert.equal(JSON.parse(text).pid, process.pid);
    assert.notEqual(text, held);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('takeLock removes a stale lock and leaves no other file', { timeout: 30000 }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    const old = new Date(Date.now() - LOCK_TEXT_GRACE_MS - 60000);
    const rows = [
      [JSON.stringify({ pid: await endedPid(), until: Date.now() + 60000 }), null],
      [JSON.stringify({ pid: process.pid, until: Date.now() - 1000 }), null],
      ['not a lock', old],
      [JSON.stringify({ pid: 0, until: Date.now() + 60000 }), old],
    ];
    for (const [stale, changed] of rows) {
      fs.writeFileSync(lockFile, stale);
      if (changed !== null) {
        fs.utimesSync(lockFile, changed, changed);
      }
      const text = await takeLock(lockFile, { waitMs: 2000, holdMs: 1000, message: 'busy' });
      assert.equal(fs.readFileSync(lockFile, 'utf8'), text);
      assert.deepEqual(fs.readdirSync(dir), ['p.lock']);
      releaseLock(lockFile, text);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('takeLock leaves a new lock file whose text is not written yet', {
  timeout: 30000,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    fs.writeFileSync(lockFile, '');
    await assert.rejects(takeLock(lockFile, { waitMs: 500, holdMs: 1000, message: 'busy' }),
      { code: 'engine_timeout' });
    assert.equal(fs.readFileSync(lockFile, 'utf8'), '');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('isStale', async () => {
  const now = Date.now();
  assert.equal(isStale({ pid: process.pid, until: now + 1000, ageMs: 0 }, now), false);
  assert.equal(isStale({ pid: process.pid, until: now - 1, ageMs: 0 }, now), true);
  assert.equal(isStale({ pid: await endedPid(), until: now + 1000, ageMs: 0 }, now), true);
  assert.equal(isStale({ pid: null, until: null, ageMs: LOCK_TEXT_GRACE_MS + 1 }, now), true);
  assert.equal(isStale({ pid: null, until: null, ageMs: 10 }, now), false);
  if (process.platform !== 'win32') {
    // Process 1 always runs; a user who may not signal it gets EPERM, which counts as running.
    assert.equal(isStale({ pid: 1, until: now + 1000, ageMs: 0 }, now), false);
  }
});

test('breakLock removes only the lock text that it was given', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    fs.writeFileSync(lockFile, 'new lock');
    breakLock(lockFile, 'stale lock');
    assert.equal(fs.readFileSync(lockFile, 'utf8'), 'new lock');
    assert.deepEqual(fs.readdirSync(dir), ['p.lock']);
    breakLock(lockFile, 'new lock');
    assert.deepEqual(fs.readdirSync(dir), []);
    breakLock(lockFile, 'new lock');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('two first calls for one file at the same time both get an answer', {
  timeout: 60000,
}, async () => {
  const s = setup({ FAKE_GHIDRA_DELAY_MS: '1500' });
  try {
    const [r1, r2] = await Promise.all([
      run(['functions', s.target], s.env),
      run(['strings', s.target], s.env),
    ]);
    assert.equal(r1.status, 0, r1.stdout);
    assert.equal(r2.status, 0, r2.stdout);
    assert.deepEqual(modes(s.log).sort(), ['-import', '-process']);
    assert.deepEqual(fs.readdirSync(path.join(s.tmp, 'cache', 'ghidra')), [DIGEST.slice(0, 16)]);
  } finally {
    s.cleanup();
  }
});

test('two later calls for one file at the same time both get an answer', {
  timeout: 60000,
}, async () => {
  const s = setup();
  try {
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    const env = { ...s.env, FAKE_GHIDRA_DELAY_MS: '1500' };
    const [r1, r2] = await Promise.all([
      run(['functions', s.target], env),
      run(['strings', s.target], env),
    ]);
    assert.equal(r1.status, 0, r1.stdout);
    assert.equal(r2.status, 0, r2.stdout);
    assert.deepEqual(modes(s.log), ['-import', '-process', '-process']);
  } finally {
    s.cleanup();
  }
});

test('a call waits for the lock of a running call up to its time limit', {
  timeout: 60000,
}, async () => {
  const s = setup();
  try {
    const { lockFile } = cachePaths(s);
    fs.mkdirSync(path.dirname(lockFile), { recursive: true });
    const held = JSON.stringify({ pid: process.pid, until: Date.now() + 600000 });
    fs.writeFileSync(lockFile, held);
    const started = Date.now();
    const r = await run(['functions', s.target, '--timeout-sec', '1'], s.env);
    assert.equal(r.status, 3);
    assert.equal(r.json.error.code, 'engine_timeout');
    assert.equal(r.json.error.message,
      'another query for the same file did not end within 1 seconds');
    assert.ok(Date.now() - started >= 1000);
    assert.deepEqual(readLog(s.log), []);
    assert.equal(fs.readFileSync(lockFile, 'utf8'), held);
    const r2 = await run(['functions', s.target, '--no-cache', '--timeout-sec', '1'], s.env);
    assert.equal(r2.status, 0, r2.stdout);
  } finally {
    s.cleanup();
  }
});

test('the lock of a call that has ended does not stop the next call', {
  timeout: 60000,
}, async () => {
  const s = setup();
  try {
    const { lockFile } = cachePaths(s);
    fs.mkdirSync(path.dirname(lockFile), { recursive: true });
    const pid = await endedPid();
    fs.writeFileSync(lockFile, JSON.stringify({ pid, until: Date.now() + 600000 }));
    const r = await run(['functions', s.target, '--timeout-sec', '5'], s.env);
    assert.equal(r.status, 0, r.stdout);
    assert.equal(fs.existsSync(lockFile), false);
  } finally {
    s.cleanup();
  }
});

test('a later call whose project does not open removes the marker', async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    // The project file of the stand-in is gone: its next -process run fails.
    fs.rmSync(path.join(projectDir, 'p.gpr'));
    const r2 = await run(['functions', s.target], s.env);
    assert.equal(r2.status, 3);
    assert.equal(r2.json.error.code, 'engine_failed');
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), false);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.deepEqual(modes(s.log), ['-import', '-process', '-import']);
  } finally {
    s.cleanup();
  }
});

test('a later call without a result file removes the marker', async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    const r2 = await run(['functions', s.target], { ...s.env, FAKE_GHIDRA_MODE: 'noresult' });
    assert.equal(r2.json.error.code, 'bad_engine_output');
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), false);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.deepEqual(modes(s.log), ['-import', '-process', '-import']);
  } finally {
    s.cleanup();
  }
});

test('a later call that the Ghidra script answers with an error keeps the marker', async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    const r2 = await run(['functions', s.target], { ...s.env, FAKE_GHIDRA_MODE: 'scripterror' });
    assert.equal(r2.json.error.code, 'engine_failed');
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), true);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.deepEqual(modes(s.log), ['-import', '-process', '-process']);
  } finally {
    s.cleanup();
  }
});

test('a later call that reaches the time limit keeps the marker', { timeout: 60000 }, async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    const r2 = await run(['functions', s.target, '--timeout-sec', '1'],
      { ...s.env, FAKE_GHIDRA_MODE: 'sleep' });
    assert.equal(r2.json.error.code, 'engine_timeout');
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), true);
  } finally {
    s.cleanup();
  }
});

test('a new Ghidra version imports the file again', async () => {
  const s = setup();
  try {
    const g = makeGhidraFolder(s.tmp, '11.0-test');
    assert.equal((await run(['functions', s.target, '--ghidra', g], s.env)).status, 0);
    assert.equal((await run(['functions', s.target, '--ghidra', g], s.env)).status, 0);
    fs.writeFileSync(path.join(g, 'Ghidra', 'application.properties'),
      'application.version=11.1-test\n');
    assert.equal((await run(['functions', s.target, '--ghidra', g], s.env)).status, 0);
    assert.deepEqual(modes(s.log), ['-import', '-process', '-import']);
  } finally {
    s.cleanup();
  }
});

test('the folder of an import that did not finish is removed before a new import', async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    fs.mkdirSync(projectDir, { recursive: true });
    fs.writeFileSync(path.join(projectDir, 'left-over'), '');
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.equal(fs.existsSync(path.join(projectDir, 'left-over')), false);
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), true);
  } finally {
    s.cleanup();
  }
});

test('the analysis gets three quarters of the time limit', async () => {
  const s = setup();
  try {
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.equal((await run(['functions', s.target, '--timeout-sec', '8'], s.env)).status, 0);
    const log = readLog(s.log);
    assert.equal(argAfter(log[0].args, '-analysisTimeoutPerFile'), '450');
    assert.equal(argAfter(log[1].args, '-analysisTimeoutPerFile'), '6');
  } finally {
    s.cleanup();
  }
});

test('a timed-out analysis writes no marker, so the next call imports again', async () => {
  const s = setup();
  try {
    const { projectDir } = cachePaths(s);
    const env = { ...s.env, FAKE_GHIDRA_MODE: 'analysistimeout' };
    const r1 = await run(['functions', s.target], env);
    assert.equal(r1.status, 0);
    assert.ok(r1.json.coverage.not_examined.includes(
      'the analysis timed out, so the program is only partly analysed'));
    assert.equal(fs.existsSync(path.join(projectDir, 'imported.json')), false);
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    assert.deepEqual(modes(s.log), ['-import', '-import']);
  } finally {
    s.cleanup();
  }
});

test('takeLock ends with engine_timeout when a stale lock cannot be removed', {
  skip: process.platform === 'win32' || process.getuid?.() === 0,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  const lockFile = path.join(dir, 'p.lock');
  const lockModule = new URL('../skills/rea/scripts/lib/project-lock.mjs', import.meta.url);
  try {
    const stale = { pid: await endedPid(), until: Date.now() + 60000 };
    fs.writeFileSync(lockFile, JSON.stringify(stale));
    fs.chmodSync(dir, 0o555);
    // In a child process, so that a wait without an end cannot keep this test file running.
    const r = await runProcess(process.execPath, ['--input-type=module', '-e',
      `import { takeLock } from ${JSON.stringify(lockModule.href)};\n`
      + `takeLock(${JSON.stringify(lockFile)}, { waitMs: 500, holdMs: 1000, message: 'busy' })`
      + '.catch((err) => process.stdout.write(err.code));'], { timeoutMs: 20000 });
    assert.equal(r.timedOut, false);
    assert.equal(r.stdout, 'engine_timeout');
  } finally {
    fs.chmodSync(dir, 0o755);
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('isStale counts a process that may not be signalled as running', () => {
  const kill = process.kill;
  const now = Date.now();
  const lock = { pid: 12345, until: now + 1000, ageMs: 0 };
  try {
    process.kill = () => {
      throw Object.assign(new Error('not permitted'), { code: 'EPERM' });
    };
    assert.equal(isStale(lock, now), false);
    process.kill = () => {
      throw Object.assign(new Error('no such process'), { code: 'ESRCH' });
    };
    assert.equal(isStale(lock, now), true);
  } finally {
    process.kill = kill;
  }
});

test('isStale counts the lock of another namespace as held until its time', async () => {
  const now = Date.now();
  const pid = await endedPid();
  assert.equal(isStale({ pid, until: now + 1000, space: OTHER_SPACE, ageMs: 0 }, now), false);
  assert.equal(isStale({ pid, until: now - 1, space: OTHER_SPACE, ageMs: 0 }, now), true);
  assert.equal(isStale({ pid, until: now + 1000, space: PID_SPACE, ageMs: 0 }, now), true);
  assert.equal(isStale({ pid, until: now + 1000, space: null, ageMs: 0 }, now), true);
  if (process.platform === 'linux') {
    assert.match(PID_SPACE, /^pid:\[\d+\] \S+$/);
  }
});

test('takeLock writes its space and waits for a lock of another space', {
  timeout: 30000,
}, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    const lockFile = path.join(dir, 'p.lock');
    const text = await takeLock(lockFile, { waitMs: 1000, holdMs: 5000, message: 'busy' });
    assert.equal(JSON.parse(text).space, PID_SPACE);
    releaseLock(lockFile, text);
    const other = JSON.stringify({ pid: await endedPid(), until: Date.now() + 60000,
      space: OTHER_SPACE });
    fs.writeFileSync(lockFile, other);
    await assert.rejects(takeLock(lockFile, { waitMs: 500, holdMs: 1000, message: 'busy' }),
      { code: 'engine_timeout', message: 'busy' });
    assert.equal(fs.readFileSync(lockFile, 'utf8'), other);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a cache root that is a file gives usage', async () => {
  const s = setup();
  try {
    const file = path.join(s.tmp, 'a-file');
    fs.writeFileSync(file, '');
    const r = await run(['functions', s.target], { ...s.env, REFACTOR_CACHE_DIR: file });
    assert.equal(r.status, 2);
    assert.equal(r.json.error.code, 'usage');
    assert.equal(r.json.error.message, CACHE_NOT_WRITABLE);
    assert.deepEqual(readLog(s.log), []);
  } finally {
    s.cleanup();
  }
});

test('a later call in a cache folder that cannot be written gives usage', {
  skip: process.platform === 'win32' || process.getuid?.() === 0,
}, async () => {
  const s = setup();
  const ghidraRoot = path.join(s.tmp, 'cache', 'ghidra');
  try {
    assert.equal((await run(['functions', s.target], s.env)).status, 0);
    fs.chmodSync(ghidraRoot, 0o555);
    const r = await run(['functions', s.target], s.env);
    assert.equal(r.status, 2);
    assert.equal(r.json.error.code, 'usage');
    assert.equal(r.json.error.message, CACHE_NOT_WRITABLE);
  } finally {
    if (fs.existsSync(ghidraRoot)) {
      fs.chmodSync(ghidraRoot, 0o755);
    }
    s.cleanup();
  }
});

test('the test helper clears the delay setting of the stand-in', () => {
  const saved = process.env.FAKE_GHIDRA_DELAY_MS;
  process.env.FAKE_GHIDRA_DELAY_MS = '2500';
  const s = setup();
  try {
    assert.equal(s.env.FAKE_GHIDRA_DELAY_MS, undefined);
  } finally {
    if (saved === undefined) {
      delete process.env.FAKE_GHIDRA_DELAY_MS;
    } else {
      process.env.FAKE_GHIDRA_DELAY_MS = saved;
    }
    s.cleanup();
  }
});
