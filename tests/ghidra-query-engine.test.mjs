import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  argAfter, FAKE, holdsPath, makeGhidraFolder, readLog, run, setup,
} from './support/ghidra-harness.mjs';
import { buildWindowsBatCommand } from '../skills/rea/scripts/lib/args.mjs';
import {
  buildEngineArgs, engineArgLabels, QUERY_SCRIPT, startEngine,
} from '../skills/rea/scripts/lib/ghidra-engine.mjs';

const JAVA_FILE = fileURLToPath(
  new URL('../skills/rea/scripts/ghidra/RefactorQuery.java', import.meta.url));

test('the engine gets the folder and the name of the Ghidra script', async () => {
  const s = setup();
  try {
    const r = await run(['functions', s.target], s.env);
    assert.equal(r.status, 0);
    const [entry] = readLog(s.log);
    assert.equal(argAfter(entry.args, '-scriptPath'), path.dirname(JAVA_FILE));
    assert.equal(argAfter(entry.args, '-postScript'), path.basename(JAVA_FILE));
  } finally {
    s.cleanup();
  }
});

const ENGINE_INPUT = {
  projectDir: 'C:\\cache\\proj', targetPath: 'C:\\in\\a&b.exe', targetName: 'a&b.exe',
  scriptDir: 'C:\\skill\\ghidra', queryFile: 'C:\\temp\\q.json', analysisSec: 60,
};

test('engineArgLabels names each path argument and gives null for a fixed text', () => {
  const project = 'the project folder (in the cache folder, or in TEMP with --no-cache)';
  const tail = [null, 'the skill folder', null, null, 'the query file (in TEMP)', null, null];
  assert.deepEqual(engineArgLabels(buildEngineArgs({ ...ENGINE_INPUT, mode: 'import' })),
    [project, null, null, 'the path of the file', ...tail]);
  assert.deepEqual(engineArgLabels(buildEngineArgs({ ...ENGINE_INPUT, mode: 'process' })),
    [project, null, null, 'the name of the file', null, null, ...tail]);
  // A file name that equals a key of the label table is a value, not a key.
  const named = { ...ENGINE_INPUT, targetName: QUERY_SCRIPT, mode: 'process' };
  assert.deepEqual(engineArgLabels(buildEngineArgs(named)),
    [project, null, null, 'the name of the file', null, null, ...tail]);
});

test('the Windows launcher message names the refused path and never shows it', async () => {
  const args = buildEngineArgs({ ...ENGINE_INPUT, mode: 'import' });
  const names = { home: 'C:\\h', homeShort: 'C:\\h', user: 'u', host: 'h' };
  for (const prefix of [[], ['C:\\x']]) {
    const engine = { program: 'C:\\ghidra\\support\\analyzeHeadless.bat', prefix, useBat: true };
    await assert.rejects(
      startEngine(engine, args, { timeoutSec: 60, cwd: 'C:\\', env: {}, names }),
      (err) => {
        assert.equal(err.code, 'unsafe_path');
        assert.match(err.message,
          /^the path of the file cannot be passed to the Windows launcher: /);
        assert.ok(!err.message.includes('a&b'));
        return true;
      });
  }
});

test('the documents name each label of the Windows launcher message', () => {
  // The label of the batch file path comes from the message for a relative batch file path.
  let refused = '';
  try {
    buildWindowsBatCommand('launcher.bat', []);
  } catch (err) {
    refused = err.message;
  }
  const cut = refused.indexOf(' cannot be passed to the Windows launcher');
  assert.ok(cut > 0, 'a relative batch file path gave no Windows launcher message');
  const labels = new Set([refused.slice(0, cut), ...['import', 'process']
    .flatMap((mode) => engineArgLabels(buildEngineArgs({ ...ENGINE_INPUT, mode })))
    .filter((label) => label !== null)]);
  assert.equal(labels.size, 6,
    'the number of launcher labels changed: update this test and the two documents');
  // Only the item of the launcher message counts: from its first words to the words after it.
  const items = [
    ['../docs/troubleshooting.md', 'cannot be passed to the Windows launcher', '- Cause:'],
    ['../skills/rea/references/ghidra.md', 'The message names the part that it refused',
      'It never repeats the path'],
  ];
  for (const [file, first, after] of items) {
    const doc = fs.readFileSync(new URL(file, import.meta.url), 'utf8').replace(/\s+/g, ' ');
    const start = doc.indexOf(first);
    assert.ok(start !== -1, file + ' has no item for the Windows launcher message');
    const end = doc.indexOf(after, start);
    assert.ok(end !== -1, file + ' has no end for the item of the Windows launcher message');
    const item = doc.slice(start, end);
    for (const label of labels) {
      assert.ok(item.includes('`' + label + '`'), file + ' does not name: ' + label);
    }
  }
});

test('a launcher file on Linux and macOS is started as a program', {
  skip: process.platform === 'win32',
}, async () => {
  const s = setup({ REFACTOR_ENGINE_COMMAND: undefined });
  try {
    const g = makeGhidraFolder(s.tmp);
    const launcher = path.join(g, 'support', 'analyzeHeadless');
    const quote = (text) => '\'' + text.replace(/'/g, '\'\\\'\'') + '\'';
    fs.writeFileSync(launcher,
      '#!/bin/sh\nexec ' + quote(process.execPath) + ' ' + quote(FAKE) + ' "$@"\n');
    fs.chmodSync(launcher, 0o755);
    const r = await run(['functions', s.target, '--ghidra', g], s.env);
    assert.equal(r.status, 0);
    assert.equal(r.json.tool.engine.version, '11.0-test');
    const [entry] = readLog(s.log);
    assert.equal(argAfter(entry.args, '-import'), s.target);
    assert.equal(entry.cwd_is_query_dir, true);
  } finally {
    s.cleanup();
  }
});

test('an engine program that cannot be started gives engine_not_found', async () => {
  const s = setup();
  try {
    const missing = path.join(s.tmp, 'no-such-program');
    const env = { ...s.env, REFACTOR_ENGINE_COMMAND: JSON.stringify([missing]) };
    const r = await run(['functions', s.target], env);
    assert.equal(r.status, 3);
    assert.equal(r.json.error.code, 'engine_not_found');
    assert.equal(r.json.error.message, 'Ghidra could not be started');
    assert.equal(holdsPath(r.stdout, s.tmp), false);
  } finally {
    s.cleanup();
  }
});

test('bad_address gives exit code 2 and decompile_failed gives exit code 3', async () => {
  const s = setup();
  try {
    const rows = [['badaddress', 'bad_address', 2], ['decompilefailed', 'decompile_failed', 3]];
    for (const [mode, code, status] of rows) {
      const r = await run(['decompile', s.target, '--address', '0x401000'],
        { ...s.env, FAKE_GHIDRA_MODE: mode });
      assert.equal(r.status, status);
      assert.equal(r.json.error.code, code);
      assert.equal(r.json.error.message, 'the Ghidra script reported an error');
      assert.equal(r.json.error.details.engine_error.code, code);
    }
  } finally {
    s.cleanup();
  }
});

test('a result file without next_cursor or code reads them as null', async () => {
  const s = setup();
  try {
    const r1 = await run(['functions', s.target], { ...s.env, FAKE_GHIDRA_MODE: 'nonextcursor' });
    assert.equal(r1.status, 0);
    assert.equal(r1.json.coverage.next_cursor, null);
    assert.equal(r1.json.coverage.truncated, false);
    const r2 = await run(['decompile', s.target, '--name', 'main'],
      { ...s.env, FAKE_GHIDRA_MODE: 'nocode' });
    assert.equal(r2.status, 0);
    assert.equal(r2.json.result.code, null);
  } finally {
    s.cleanup();
  }
});

test('the stand-in writes name_truncated where the Ghidra script writes it', async () => {
  const s = setup();
  try {
    const r1 = await run(['decompile', s.target, '--name', 'main'], s.env);
    assert.equal(r1.status, 0);
    assert.deepEqual(r1.json.result.function,
      { name: 'main', name_truncated: false, address: '00101000' });
    const r2 = await run(['decompile', s.target, '--name', 'run'],
      { ...s.env, FAKE_GHIDRA_MODE: 'candidates' });
    assert.equal(r2.status, 0);
    assert.deepEqual(r2.json.result.candidates.map((c) => c.name_truncated), [false, false]);
  } finally {
    s.cleanup();
  }
});

test('a cursor over 1000000000 gives usage before the engine starts', async () => {
  const s = setup();
  try {
    const r = await run(['functions', s.target, '--cursor', '1000000001'], s.env);
    assert.equal(r.status, 2);
    assert.equal(r.json.error.code, 'usage');
    assert.equal(r.json.error.message, 'cursor must be a whole number from 0 to 1000000000');
    assert.equal(r.json.error.details, undefined);
    assert.deepEqual(readLog(s.log), []);
    const r2 = await run(['functions', s.target, '--cursor', '1000000000'], s.env);
    assert.equal(r2.status, 0);
    assert.equal(r2.json.parameters.cursor, '1000000000');
  } finally {
    s.cleanup();
  }
});

test('the message of a script error never shows the home folder', async () => {
  const s = setup();
  try {
    const r = await run(['functions', s.target], { ...s.env, FAKE_GHIDRA_MODE: 'scripterrorhome' });
    assert.equal(r.status, 3);
    assert.equal(r.json.error.code, 'engine_failed');
    assert.equal(r.json.error.details.engine_error.message,
      'IllegalStateException near ' + path.join('~', 'q.json'));
    assert.equal(holdsPath(r.stdout, os.homedir()), false);
  } finally {
    s.cleanup();
  }
});

test('GHIDRA_INSTALL_DIR names the Ghidra folder, and --ghidra wins over it', async () => {
  const s = setup();
  try {
    const g = makeGhidraFolder(s.tmp, '11.0.3');
    const other = makeGhidraFolder(path.join(s.tmp, 'other'), '12.0-test');
    const env = { ...s.env, GHIDRA_INSTALL_DIR: g };
    const r1 = await run(['check'], env);
    assert.equal(r1.status, 0);
    assert.deepEqual(r1.json.ghidra, { found: true, version: '11.0.3' });
    const r2 = await run(['check', '--ghidra', other], env);
    assert.deepEqual(r2.json.ghidra, { found: true, version: '12.0-test' });
  } finally {
    s.cleanup();
  }
});

test('a list of candidates that is cut sets coverage.truncated', async () => {
  const s = setup();
  try {
    const r = await run(['decompile', s.target, '--name', 'run'],
      { ...s.env, FAKE_GHIDRA_MODE: 'manycandidates' });
    assert.equal(r.status, 0);
    assert.equal(r.json.result.candidates.length, 50);
    assert.equal(r.json.result.candidates_total, 60);
    assert.equal(r.json.coverage.truncated, true);
  } finally {
    s.cleanup();
  }
});
