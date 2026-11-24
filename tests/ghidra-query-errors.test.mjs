import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { run, SCRIPT, setup } from './support/ghidra-harness.mjs';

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
