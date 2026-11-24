import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { readLog, run, SCRIPT, setup } from './support/ghidra-harness.mjs';

// The answers for a network or device path. The path itself is never in the answer.
const GHIDRA_REFUSED = {
  schema: 'refactor.error/1',
  error: {
    code: 'unsafe_path',
    message: 'network and device paths are not allowed; install Ghidra on a local drive',
  },
};
const CACHE_REFUSED = {
  schema: 'refactor.error/1',
  error: {
    code: 'unsafe_path',
    message: 'network and device paths are not allowed; set REFACTOR_CACHE_DIR to a local folder',
  },
};

/**
 * Starts the script with `args` and `env`. `stdout` is 'pipe' for a pipe whose reading end
 * this function closes at once, or a file descriptor. Returns the exit code and the stderr
 * text of the script.
 * @param {string[]} args
 * @param {NodeJS.ProcessEnv} env
 * @param {'pipe' | number} stdout
 * @returns {Promise<{code: number | null, stderr: string}>}
 */
function runWithStdout(args, env, stdout) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [SCRIPT, ...args],
      { env, stdio: ['ignore', stdout, 'pipe'] });
    if (stdout === 'pipe') {
      child.stdout.destroy();
    }
    let stderr = '';
    child.stderr.setEncoding('utf8');
    child.stderr.on('data', (text) => {
      stderr += text;
    });
    child.on('error', reject);
    child.on('close', (code) => {
      resolve({ code, stderr });
    });
  });
}

test('a reader that closes stdout early changes no exit code and gets no stack trace', {
  timeout: 60000,
}, async () => {
  const s = setup();
  try {
    assert.deepEqual(await runWithStdout(['check'], s.env, 'pipe'), { code: 0, stderr: '' });
    assert.deepEqual(await runWithStdout(['nope'], s.env, 'pipe'), { code: 2, stderr: '' });
  } finally {
    s.cleanup();
  }
});

test('a stdout that cannot be written gives exit code 1 and prints nothing', {
  timeout: 60000,
}, async () => {
  const s = setup();
  const file = path.join(s.tmp, 'read-only.txt');
  fs.writeFileSync(file, '');
  const fd = fs.openSync(file, 'r');
  try {
    assert.deepEqual(await runWithStdout(['check'], s.env, fd), { code: 1, stderr: '' });
    assert.equal(fs.readFileSync(file, 'utf8'), '');
  } finally {
    fs.closeSync(fd);
    s.cleanup();
  }
});

test('a folder that cannot be checked is not an internal error', async () => {
  const s = setup({ REFACTOR_ENGINE_COMMAND: undefined });
  try {
    // A folder name that is longer than the system allows: stat throws ENAMETOOLONG on Linux
    // and macOS.
    const long = path.join(s.tmp, 'x'.repeat(300));
    const env = { ...s.env, JAVA_HOME: long, PATH: long };
    const r1 = await run(['check', '--ghidra', long], env);
    assert.equal(r1.status, 0);
    assert.deepEqual(r1.json.ghidra, { found: false, version: null });
    assert.deepEqual(r1.json.java, { found: false, source: null });
    const r2 = await run(['functions', s.target, '--ghidra', long], env);
    assert.equal(r2.status, 3);
    assert.equal(r2.json.error.code, 'engine_not_found');
  } finally {
    s.cleanup();
  }
});

test('a network or device Ghidra folder gives unsafe_path before any other check', async () => {
  const s = setup();
  const missing = path.join(s.tmp, 'missing.bin');
  try {
    const r1 = await run(['check', '--ghidra', '//host/share/ghidra'], s.env);
    assert.equal(r1.status, 2, 'check --ghidra');
    assert.deepEqual(r1.json, GHIDRA_REFUSED, 'check --ghidra');
    const r2 = await run(['check'], { ...s.env, GHIDRA_INSTALL_DIR: '\\\\host\\share\\ghidra' });
    assert.equal(r2.status, 2, 'check');
    assert.deepEqual(r2.json, GHIDRA_REFUSED, 'check');
    const r3 = await run(['functions', missing, '--ghidra', '\\\\?\\C:\\ghidra'], s.env);
    assert.equal(r3.status, 2, 'functions --ghidra');
    assert.deepEqual(r3.json, GHIDRA_REFUSED, 'functions --ghidra');
    const r4 = await run(['strings', s.target], { ...s.env, GHIDRA_INSTALL_DIR: '/\\host\\share' });
    assert.equal(r4.status, 2, 'strings');
    assert.deepEqual(r4.json, GHIDRA_REFUSED, 'strings');
    assert.deepEqual(readLog(s.log), []);
  } finally {
    s.cleanup();
  }
});

test('a network REFACTOR_CACHE_DIR gives unsafe_path; check and --no-cache work', async () => {
  for (const cacheDir of ['//host/share/cache', '\\\\host\\share\\cache']) {
    const s = setup({ REFACTOR_CACHE_DIR: cacheDir });
    try {
      const r1 = await run(['functions', path.join(s.tmp, 'missing.bin')], s.env);
      assert.equal(r1.status, 2, cacheDir);
      assert.deepEqual(r1.json, CACHE_REFUSED, cacheDir);
      const r2 = await run(['strings', s.target], s.env);
      assert.equal(r2.status, 2, cacheDir);
      assert.deepEqual(r2.json, CACHE_REFUSED, cacheDir);
      assert.deepEqual(readLog(s.log), [], cacheDir);
      const r3 = await run(['check'], s.env);
      assert.equal(r3.status, 0, cacheDir);
      const r4 = await run(['functions', s.target, '--no-cache'], s.env);
      assert.equal(r4.status, 0, cacheDir);
      assert.equal(readLog(s.log).length, 1, cacheDir);
    } finally {
      s.cleanup();
    }
  }
});

test('a network default cache folder (LOCALAPPDATA) gives unsafe_path on Windows',
  { skip: process.platform !== 'win32' }, async () => {
    const s = setup({ REFACTOR_CACHE_DIR: undefined, LOCALAPPDATA: '\\\\host\\share\\local' });
    try {
      const r = await run(['functions', s.target], s.env);
      assert.equal(r.status, 2);
      assert.deepEqual(r.json, CACHE_REFUSED);
      assert.deepEqual(readLog(s.log), []);
    } finally {
      s.cleanup();
    }
  });
