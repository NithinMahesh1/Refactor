#!/usr/bin/env node
// Asks Ghidra (in headless mode) about one program file and prints one JSON document:
// an Evidence record on success, an error record on failure.
// Use: node ghidra-query.mjs <check|functions|strings|decompile> [<path>] [options]
// It never downloads or installs anything, and it never runs the target.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { parseArgs } from './lib/args.mjs';
import { codedError, makeError, makeEvidence, TOOL_VERSION } from './lib/evidence.mjs';
import {
  analysisTimeoutSec, buildEngineArgs, chooseMode, engineCommand, readMarker, readResultFile,
  startEngine,
} from './lib/ghidra-engine.mjs';
import { cacheRoot, checkReport, readGhidraVersion } from './lib/ghidra-setup.mjs';
import { parseCursor, parseLimit } from './lib/limits.mjs';
import { refuseNetworkPath } from './lib/local-path.mjs';
import { releaseLock, takeLock } from './lib/project-lock.mjs';
import { localNames, scrubTail } from './lib/scrub.mjs';
import { resolveTarget, sha256File } from './lib/target.mjs';

export const COMMANDS = Object.freeze(['check', 'functions', 'strings', 'decompile']);
export const SCRIPT_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'ghidra');
export const DEFAULT_MAX_CHARS = 20000;
export const MAX_MAX_CHARS = 200000;
export const DEFAULT_TIMEOUT_SEC = 600;
export const MAX_TIMEOUT_SEC = 86400;
// The largest cursor that the Ghidra script RefactorQuery.java accepts (its MAX_CURSOR). A
// larger --cursor gives usage here, before Ghidra starts.
export const MAX_CURSOR = 1000000000;
// How much longer than its time limit a call can hold the lock of a cached project: the wait
// for the output after a stop (STOP_WAIT_MS of lib/run.mjs) and the work on files before and
// after the engine run.
const LOCK_EXTRA_MS = 60000;
const CACHE_NOT_WRITABLE = 'the cache folder cannot be written: set REFACTOR_CACHE_DIR to a '
  + 'folder that you can write';

// Error codes that this script prints. USAGE_CODES mean "change the command or the file" and
// give exit code 2; ENGINE_CODES give exit code 3. Any other error becomes internal_error.
const USAGE_CODES = Object.freeze(['usage', 'not_found', 'is_directory', 'unreadable',
  'unsafe_path', 'function_not_found', 'bad_address']);
const ENGINE_CODES = Object.freeze(['engine_not_found', 'engine_failed', 'engine_timeout',
  'bad_engine_output', 'decompile_failed']);

const HELP_TEXT = [
  'Use: node ghidra-query.mjs <check|functions|strings|decompile> [<path>] [options]',
  'Asks Ghidra (in headless mode) about one program file and prints one JSON document.',
  '  check               report whether Ghidra and Java are found (starts no program)',
  '  functions <path>    list the functions, in address order',
  '  strings <path>      list the defined strings, in address order',
  '  decompile <path>    decompile one function (give --name or --address)',
  'Options:',
  '  --ghidra <folder>   the Ghidra folder (else the variable GHIDRA_INSTALL_DIR)',
  '  --limit <n>         items on one page, 1 to 1000 (default 100)',
  '  --cursor <c>        the next_cursor of the page before, 0 to 1000000000 (default 0)',
  '  --filter <text>     only names or texts that hold this text (case ignored)',
  '  --name <name>       decompile: the exact name of the function',
  '  --address <hex>     decompile: an address inside the function, for example 0x401000',
  '  --max-chars <n>     decompile: most characters of code, 1 to 200000 (default 20000)',
  '  --timeout-sec <n>   time limit for Ghidra, 1 to 86400 seconds (default 600)',
  '                      (a query that waits for another query for the same file can',
  '                      take about twice as long)',
  '  --no-cache          use a new project folder and remove it at the end',
  '  --show-path         also print full paths (by default only base names)',
  '  --pretty            print the JSON on several lines',
  'Exit codes: 0 success, 1 the answer could not be written to stdout,',
  '  2 command or file error, 3 Ghidra error.',
].join('\n');

/**
 * Checks the options of functions, strings and decompile. Every failure throws
 * codedError('usage', message).
 * - limit = parseLimit(options.limit); cursor = String(parseCursor(options.cursor)). Their
 *   errors (codes bad_limit and bad_cursor) become usage errors with the same message. First,
 *   a cursor of digits above MAX_CURSOR (also one with too many digits for parseCursor) gives
 *   'cursor must be a whole number from 0 to 1000000000'.
 * - filter = options.filter, or null when not given.
 * - maxChars: DEFAULT_MAX_CHARS when options['max-chars'] is not given; else it must match
 *   /^[0-9]+$/ and be from 1 to MAX_MAX_CHARS; message
 *   'max-chars must be a whole number from 1 to 200000'.
 * - timeoutSec: DEFAULT_TIMEOUT_SEC when options['timeout-sec'] is not given; else it must match
 *   /^[0-9]+$/ and be from 1 to MAX_TIMEOUT_SEC; message
 *   'timeout-sec must be a whole number from 1 to 86400'.
 * - name = options.name and address = options.address, each null when not given or ''.
 *   decompile: exactly one of them must be set; message
 *   'decompile needs exactly one of --name and --address'. address must match
 *   /^(0[xX])?[0-9a-fA-F]{1,16}$/; message 'address must be hex digits, for example 0x401000'.
 *   functions and strings: neither may be set; message
 *   '--name and --address are only for decompile'.
 * @param {string} command  'functions', 'strings' or 'decompile'
 * @param {Record<string, string | boolean>} options  the options object from parseArgs
 * @returns {{limit: number, cursor: string, filter: string | null, name: string | null,
 *   address: string | null, maxChars: number, timeoutSec: number}}
 */
export function parseQueryOptions(command, options) {
  let limit, cursor, filter, maxChars, timeoutSec;

  try {
    limit = parseLimit(options.limit);
  } catch (err) {
    if (err.code === 'bad_limit') {
      throw codedError('usage', err.message);
    }
    throw err;
  }

  if (typeof options.cursor === 'string' && /^[0-9]+$/.test(options.cursor) &&
      Number(options.cursor) > MAX_CURSOR) {
    throw codedError('usage', 'cursor must be a whole number from 0 to 1000000000');
  }
  try {
    cursor = String(parseCursor(options.cursor));
  } catch (err) {
    if (err.code === 'bad_cursor') {
      throw codedError('usage', err.message);
    }
    throw err;
  }

  filter = options.filter || null;

  if (options['max-chars'] === undefined || options['max-chars'] === '') {
    maxChars = DEFAULT_MAX_CHARS;
  } else {
    const s = String(options['max-chars']);
    if (!/^[0-9]+$/.test(s) || parseInt(s, 10) < 1 || parseInt(s, 10) > MAX_MAX_CHARS) {
      throw codedError('usage', 'max-chars must be a whole number from 1 to 200000');
    }
    maxChars = parseInt(s, 10);
  }

  if (options['timeout-sec'] === undefined || options['timeout-sec'] === '') {
    timeoutSec = DEFAULT_TIMEOUT_SEC;
  } else {
    const s = String(options['timeout-sec']);
    if (!/^[0-9]+$/.test(s) || parseInt(s, 10) < 1 || parseInt(s, 10) > MAX_TIMEOUT_SEC) {
      throw codedError('usage', 'timeout-sec must be a whole number from 1 to 86400');
    }
    timeoutSec = parseInt(s, 10);
  }

  let name = options.name || null;
  let address = options.address || null;

  if (command === 'decompile') {
    if ((name && address) || (!name && !address)) {
      throw codedError('usage', 'decompile needs exactly one of --name and --address');
    }
    if (address && !/^(0[xX])?[0-9a-fA-F]{1,16}$/.test(address)) {
      throw codedError('usage', 'address must be hex digits, for example 0x401000');
    }
  } else {
    if (name || address) {
      throw codedError('usage', '--name and --address are only for decompile');
    }
  }

  return { limit, cursor, filter, name, address, maxChars, timeoutSec };
}

/**
 * Builds the Evidence record (makeEvidence) for a result file with ok === true.
 * - subject: { name: target.name, sha256, size_bytes: target.size }, plus
 *   path: target.absPath only when showPath.
 * - tool: { name: 'ghidra-query', version: TOOL_VERSION,
 *   engine: { name: 'ghidra', version: String(file.ghidra_version ?? 'unknown') } }.
 * - operation: command. confidence: 'derived' for decompile, else 'observed'.
 * - parameters: functions and strings { limit, cursor, filter }; decompile
 *   { name, address, max_chars: maxChars } (from query).
 * - result: { program: file.program ?? null, ...file.result }; for decompile also
 *   code: file.result.code ?? null (a missing key reads as null).
 * - coverage, functions and strings: next = file.result.next_cursor == null ? null :
 *   String(file.result.next_cursor); { examined: <text below>, not_examined: <list below>,
 *   truncated: next !== null, next_cursor: next }. examined: functions 'functions that
 *   Ghidra found in its analysis, in address order'; strings 'strings that Ghidra defined,
 *   in address order'. not_examined, in this order: first, for functions 'imports that
 *   Ghidra holds only as external locations are not listed', for strings 'strings inside
 *   structures and arrays are not listed'; then 'items after this page' when next !== null.
 * - coverage, decompile with several candidates (file.result.candidates is an array):
 *   { examined: 'function names only: several functions have the given name',
 *   not_examined: ['the code of every candidate: no function was decompiled'],
 *   truncated: file.result.candidates.length < Number(file.result.candidates_total),
 *   next_cursor: null }.
 * - coverage, decompile of one function: { examined: 'one function, decompiled by Ghidra',
 *   not_examined: ['all other functions'], truncated: file.result.truncated === true,
 *   next_cursor: null }.
 * - For every command, when analysisTimedOut is true: add 'the analysis timed out, so the
 *   program is only partly analysed' as the last item of not_examined.
 * - limits: functions ['Ghidra finds functions by its own analysis. It can miss a function or
 *   split one in two.']; strings ['Only strings that Ghidra defined are listed. A text longer
 *   than 200 characters is cut and flagged.']; decompile ['Decompiler output is a
 *   reconstruction. It is not the original source code.', 'Names and types that the program
 *   does not hold are guessed by Ghidra.'].
 * @param {{command: string, target: {absPath: string, name: string, size: number},
 *   sha256: string, showPath: boolean, query: ReturnType<typeof parseQueryOptions>,
 *   file: object, analysisTimedOut: boolean}} input
 * @returns {Readonly<object>}
 */
function buildRecord({ command, target, sha256, showPath, query, file, analysisTimedOut }) {
  const subject = { name: target.name, sha256, size_bytes: target.size };
  if (showPath) {
    subject.path = target.absPath;
  }

  const tool = {
    name: 'ghidra-query',
    version: TOOL_VERSION,
    engine: { name: 'ghidra', version: String(file.ghidra_version ?? 'unknown') },
  };

  const operation = command;
  const confidence = command === 'decompile' ? 'derived' : 'observed';

  let parameters;
  if (command === 'functions' || command === 'strings') {
    parameters = { limit: query.limit, cursor: query.cursor, filter: query.filter };
  } else {
    parameters = { name: query.name, address: query.address, max_chars: query.maxChars };
  }

  const result = { program: file.program ?? null, ...file.result };
  if (command === 'decompile') {
    result.code = file.result.code ?? null;
  }

  let coverage;
  if (command === 'functions' || command === 'strings') {
    const next = file.result.next_cursor == null ? null : String(file.result.next_cursor);
    const examined = command === 'functions'
      ? 'functions that Ghidra found in its analysis, in address order'
      : 'strings that Ghidra defined, in address order';
    const not_examined = [];
    if (command === 'functions') {
      not_examined.push('imports that Ghidra holds only as external locations are not listed');
    } else {
      not_examined.push('strings inside structures and arrays are not listed');
    }
    if (next !== null) {
      not_examined.push('items after this page');
    }
    coverage = {
      examined,
      not_examined,
      truncated: next !== null,
      next_cursor: next,
    };
  } else if (Array.isArray(file.result.candidates)) {
    coverage = {
      examined: 'function names only: several functions have the given name',
      not_examined: ['the code of every candidate: no function was decompiled'],
      truncated: file.result.candidates.length < Number(file.result.candidates_total),
      next_cursor: null,
    };
  } else {
    coverage = {
      examined: 'one function, decompiled by Ghidra',
      not_examined: ['all other functions'],
      truncated: file.result.truncated === true,
      next_cursor: null,
    };
  }

  if (analysisTimedOut) {
    if (Array.isArray(coverage.not_examined)) {
      coverage.not_examined.push(
        'the analysis timed out, so the program is only partly analysed');
    }
  }

  const limits = [];
  if (command === 'functions') {
    limits.push('Ghidra finds functions by its own analysis. '
      + 'It can miss a function or split one in two.');
  } else if (command === 'strings') {
    limits.push('Only strings that Ghidra defined are listed. '
      + 'A text longer than 200 characters is cut and flagged.');
  } else if (command === 'decompile') {
    limits.push('Decompiler output is a reconstruction. It is not the original source code.');
    limits.push('Names and types that the program does not hold are guessed by Ghidra.');
  }

  return makeEvidence({
    subject, tool, operation, parameters, confidence, result, coverage, limits,
  });
}

/**
 * Removes a temporary folder of this script. A failure never changes the answer of the
 * query: on Windows a folder cannot be removed while a process uses it as its current
 * folder, and runProcess can end its wait while a process of the engine still runs. One
 * more try follows when the script ends; after that the folder stays where it is.
 * @param {string} dir
 */
function removeFolder(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {
    process.once('exit', () => {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {
        // still in use
      }
    });
  }
}

/**
 * Runs functions, strings or decompile and returns the Evidence record. Steps:
 * 1. query = parseQueryOptions(command, options). Then each of query.filter, query.name and
 *    query.address that is a string longer than 500 characters gives codedError('usage',
 *    '--filter, --name and --address hold at most 500 characters'). Then, unless
 *    options['no-cache'], refuseNetworkPath(cacheRoot(env, process.platform, os.homedir()),
 *    'set REFACTOR_CACHE_DIR to a local folder'), before any file system call.
 * 2. target = await resolveTarget(targetArg); sha256 = await sha256File(target.absPath).
 * 3. engine = engineCommand(env, ghidraDir, process.platform);
 *    ghidraVersion = readGhidraVersion(ghidraDir); names = localNames().
 * 4. With options['no-cache']: projectDir = fs.mkdtempSync(path.join(path.resolve(
 *    os.tmpdir()), 'refactor-ghidra-')); return queryProject in mode 'import' with no
 *    marker, and finally removeFolder(projectDir).
 * 5. Else the project folder of the cache: ghidraRoot = path.join(path.resolve(cacheRoot(env,
 *    process.platform, os.homedir())), 'ghidra'), made with fs.mkdirSync (recursive), and
 *    projectDir = path.join(ghidraRoot, sha256.slice(0, 16)). Take the lock
 *    projectDir + '.lock' with takeLock (waitMs: query.timeoutSec * 1000; holdMs:
 *    query.timeoutSec * 1000 + LOCK_EXTRA_MS; message: 'another query for the same file did
 *    not end within <query.timeoutSec> seconds'), so that a second call for the same file
 *    waits until the first one has ended. An error of the mkdirSync or of takeLock, other
 *    than the engine_timeout of the wait, gives codedError('usage', CACHE_NOT_WRITABLE).
 *    While the lock is held (releaseLock in finally): marker = readMarker(projectDir);
 *    mode = chooseMode(marker, sha256, ghidraVersion); in mode 'import' first remove
 *    projectDir (fs.rmSync with recursive and force: it holds no valid marker for this
 *    Ghidra version, so it can hold an import that did not finish or whose analysis timed
 *    out, a project whose marker a failed later run removed, or the project of another
 *    Ghidra version), then fs.mkdirSync(projectDir, { recursive: true }); then return
 *    queryProject.
 * @param {string} command  'functions', 'strings' or 'decompile'
 * @param {string} targetArg  the path that the user gave
 * @param {Record<string, string | boolean>} options  the options object from parseArgs
 * @param {string | null} ghidraDir  an absolute folder, or null
 * @param {NodeJS.ProcessEnv} env
 * @returns {Promise<Readonly<object>>}
 */
async function runQuery(command, targetArg, options, ghidraDir, env) {
  const query = parseQueryOptions(command, options);
  if (query.filter?.length > 500 || query.name?.length > 500 || query.address?.length > 500) {
    throw codedError('usage', '--filter, --name and --address hold at most 500 characters');
  }
  if (!options['no-cache']) {
    refuseNetworkPath(cacheRoot(env, process.platform, os.homedir()),
      'set REFACTOR_CACHE_DIR to a local folder');
  }

  const target = await resolveTarget(targetArg);
  const sha256 = await sha256File(target.absPath);
  const engine = engineCommand(env, ghidraDir, process.platform);
  const ghidraVersion = readGhidraVersion(ghidraDir);
  const names = localNames();
  const job = { command, options, query, target, sha256, engine, env, names };

  if (options['no-cache']) {
    const projectDir = fs.mkdtempSync(path.join(path.resolve(os.tmpdir()), 'refactor-ghidra-'));
    try {
      return await queryProject(job, { projectDir, mode: 'import', marker: null });
    } finally {
      removeFolder(projectDir);
    }
  }

  const ghidraRoot = path.join(path.resolve(cacheRoot(env, process.platform, os.homedir())),
    'ghidra');
  const projectDir = path.join(ghidraRoot, sha256.slice(0, 16));
  const lockFile = projectDir + '.lock';
  let lock;
  try {
    fs.mkdirSync(ghidraRoot, { recursive: true });
    lock = await takeLock(lockFile, {
      waitMs: query.timeoutSec * 1000,
      holdMs: query.timeoutSec * 1000 + LOCK_EXTRA_MS,
      message: `another query for the same file did not end within ${query.timeoutSec} seconds`,
    });
  } catch (err) {
    if (err.code === 'engine_timeout') {
      throw err;
    }
    throw codedError('usage', CACHE_NOT_WRITABLE);
  }
  try {
    const marker = readMarker(projectDir);
    const mode = chooseMode(marker, sha256, ghidraVersion);
    if (mode === 'import') {
      fs.rmSync(projectDir, { recursive: true, force: true });
      fs.mkdirSync(projectDir, { recursive: true });
    }
    return await queryProject(job, { projectDir, mode, marker });
  } finally {
    releaseLock(lockFile, lock);
  }
}

/**
 * Runs the engine once for runQuery, on the project folder projectDir, and returns the
 * Evidence record. Steps:
 * 1. queryDir = fs.mkdtempSync(path.join(path.resolve(os.tmpdir()), 'refactor-query-'));
 *    queryFile = path.join(queryDir, 'query.json'); outFile = path.join(queryDir,
 *    'result.json'). Steps 2 to 7 run in try, with finally removeFolder(queryDir) (a folder
 *    that is still in use changes no answer).
 * 2. Write queryFile: JSON.stringify({ op: command, out: outFile, limit, cursor, filter, name,
 *    address, max_chars: maxChars }) (values from query). The filter, the name and the
 *    address reach the engine ONLY through this file.
 * 3. args = buildEngineArgs({ mode, projectDir, targetPath: target.absPath,
 *    targetName: mode === 'process' ? marker.program_name : target.name,
 *    scriptDir: SCRIPT_DIR, queryFile, analysisSec: analysisTimeoutSec(query.timeoutSec) }).
 * 4. output = await startEngine(engine, args, { timeoutSec: query.timeoutSec, cwd: queryDir,
 *    env, names }) (the engine starts in queryDir, a new empty folder); then file =
 *    readResultFile(outFile, output). In mode 'process', an error with the code
 *    engine_failed or bad_engine_output from these two calls first removes
 *    path.join(projectDir, 'imported.json') (the project did not open, or the script did not
 *    run in it: the next call imports the file again); then the error is thrown.
 * 5. analysisTimedOut = output.includes('Analysis timed out'). In mode 'import' without
 *    options['no-cache'], and only when analysisTimedOut is false: write path.join(projectDir,
 *    'imported.json') with JSON.stringify({ sha256, ghidra_version:
 *    String(file.ghidra_version ?? 'unknown'), program_name: target.name }). (A valid result
 *    file proves that the import worked, also when ok is false. After a timed-out analysis
 *    the next call imports again, so that its answer also says what was not analysed.)
 * 6. file.ok === false: engineCode = String(file.error?.code ?? 'unknown'); throw
 *    codedError(<code>, 'the Ghidra script reported an error', { engine_error: {
 *    code: engineCode, message: scrubTail(String(file.error?.message ?? ''), names,
 *    500) } }), where <code> is 'usage' for engineCode 'bad_query'; engineCode itself
 *    for 'function_not_found', 'bad_address' and 'decompile_failed'; else
 *    'engine_failed' (also for 'script_error').
 * 7. Return buildRecord({ command, target, sha256, showPath: options['show-path'] ===
 *    true, query, file, analysisTimedOut }).
 * @param {{command: string, options: Record<string, string | boolean>,
 *   query: ReturnType<typeof parseQueryOptions>,
 *   target: {absPath: string, name: string, size: number}, sha256: string,
 *   engine: {program: string, prefix: string[], useBat: boolean}, env: NodeJS.ProcessEnv,
 *   names: ReturnType<typeof localNames>}} job
 * @param {{projectDir: string, mode: 'import' | 'process', marker: object | null}} project
 * @returns {Promise<Readonly<object>>}
 */
async function queryProject(job, { projectDir, mode, marker }) {
  const { command, options, query, target, sha256, engine, env, names } = job;
  const queryDir = fs.mkdtempSync(path.join(path.resolve(os.tmpdir()), 'refactor-query-'));
  const queryFile = path.join(queryDir, 'query.json');
  const outFile = path.join(queryDir, 'result.json');

  try {
    fs.writeFileSync(queryFile, JSON.stringify({
      op: command,
      out: outFile,
      limit: query.limit,
      cursor: query.cursor,
      filter: query.filter,
      name: query.name,
      address: query.address,
      max_chars: query.maxChars,
    }));

    const args = buildEngineArgs({
      mode,
      projectDir,
      targetPath: target.absPath,
      targetName: mode === 'process' ? marker.program_name : target.name,
      scriptDir: SCRIPT_DIR,
      queryFile,
      analysisSec: analysisTimeoutSec(query.timeoutSec),
    });

    let output;
    let file;
    try {
      output = await startEngine(engine, args, {
        timeoutSec: query.timeoutSec,
        cwd: queryDir,
        env,
        names,
      });
      file = readResultFile(outFile, output);
    } catch (err) {
      if (mode === 'process' &&
          (err.code === 'engine_failed' || err.code === 'bad_engine_output')) {
        try {
          fs.rmSync(path.join(projectDir, 'imported.json'), { force: true });
        } catch {
          // the next call reads the marker again and fails in the same way
        }
      }
      throw err;
    }

    const analysisTimedOut = output.includes('Analysis timed out');
    if (mode === 'import' && !options['no-cache'] && !analysisTimedOut) {
      fs.writeFileSync(path.join(projectDir, 'imported.json'), JSON.stringify({
        sha256,
        ghidra_version: String(file.ghidra_version ?? 'unknown'),
        program_name: target.name,
      }));
    }

    if (file.ok === false) {
      const engineCode = String(file.error?.code ?? 'unknown');
      let code;
      if (engineCode === 'bad_query') {
        code = 'usage';
      } else if (['function_not_found', 'bad_address', 'decompile_failed'].includes(engineCode)) {
        code = engineCode;
      } else {
        code = 'engine_failed';
      }
      throw codedError(code, 'the Ghidra script reported an error', {
        engine_error: {
          code: engineCode,
          message: scrubTail(String(file.error?.message ?? ''), names, 500),
        },
      });
    }

    return buildRecord({
      command,
      target,
      sha256,
      showPath: options['show-path'] === true,
      query,
      file,
      analysisTimedOut,
    });
  } finally {
    removeFolder(queryDir);
  }
}

/**
 * Turns an error into { exitCode, output }. When err.code is in USAGE_CODES or ENGINE_CODES:
 * record = makeError(err.code, err.message, err.details), exit code 2 for USAGE_CODES and 3
 * for ENGINE_CODES. Any other error (a bug, or a file system error whose message can hold a
 * path): record = makeError('internal_error', 'an unexpected error stopped the script'), exit
 * code 3; err.message is never shown. output: JSON.stringify(record), or
 * JSON.stringify(record, null, 2) when pretty.
 * @param {unknown} err
 * @param {boolean} pretty
 * @returns {{exitCode: number, output: string}}
 */
function errorOutput(err, pretty) {
  let code = 'internal_error';
  let message = 'an unexpected error stopped the script';
  let details;

  if (err && typeof err === 'object' && typeof err.code === 'string' &&
      (USAGE_CODES.includes(err.code) || ENGINE_CODES.includes(err.code))) {
    code = err.code;
    message = err.message;
    details = err.details;
  }

  let exitCode = 3;
  if (USAGE_CODES.includes(code)) {
    exitCode = 2;
  }

  const errorRecord = makeError(code, message, details);
  const output = pretty ? JSON.stringify(errorRecord, null, 2) : JSON.stringify(errorRecord);
  return { exitCode, output };
}

/**
 * Runs the command line and returns { exitCode, output }; output is the text to print.
 * Never calls process.exit and never writes to stdout itself. Steps:
 * 1. { positionals, options } = parseArgs(argv, { flags: ['show-path', 'pretty', 'no-cache',
 *    'help'], values: ['ghidra', 'limit', 'cursor', 'filter', 'name', 'address', 'max-chars',
 *    'timeout-sec'] }). When it throws: return errorOutput(err, false).
 * 2. options.help: return { exitCode: 0, output: HELP_TEXT }.
 * 3. pretty = options.pretty === true. Steps 4 to 7 run in try; catch (err) returns
 *    errorOutput(err, pretty).
 * 4. command = positionals[0]; it must be in COMMANDS, else codedError('usage',
 *    'give one of: check, functions, strings, decompile').
 * 5. ghidraDir = options.ghidra, else env.GHIDRA_INSTALL_DIR; an empty text or a missing value
 *    gives null; a folder that is given goes through refuseNetworkPath(ghidraDir, 'install
 *    Ghidra on a local drive') before any file system call, and is then made absolute with
 *    path.resolve.
 * 6. check: more than 2 positionals gives codedError('usage', 'too many arguments for check')
 *    (a second positional, a file path, is ignored). Return { exitCode: 0,
 *    output: JSON.stringify(checkReport(ghidraDir, env, options['show-path'] === true)) }
 *    (with JSON.stringify(value, null, 2) when pretty).
 * 7. functions, strings, decompile: no positionals[1] gives codedError('usage', 'give the path
 *    of the program file'); more than 2 positionals gives codedError('usage', 'give only one
 *    program file'). record = await runQuery(command, positionals[1], options, ghidraDir,
 *    env). Return { exitCode: 0, output: JSON.stringify(record) } (with
 *    JSON.stringify(record, null, 2) when pretty).
 * @param {string[]} argv  the arguments after the script name
 * @param {NodeJS.ProcessEnv} env
 * @returns {Promise<{exitCode: number, output: string}>}
 */
export async function main(argv, env) {
  let positionals, options;
  try {
    ({ positionals, options } = parseArgs(argv, {
      flags: ['show-path', 'pretty', 'no-cache', 'help'],
      values: ['ghidra', 'limit', 'cursor', 'filter', 'name', 'address', 'max-chars',
        'timeout-sec'],
    }));
  } catch (err) {
    return errorOutput(err, false);
  }

  if (options.help) {
    return { exitCode: 0, output: HELP_TEXT };
  }

  const pretty = options.pretty === true;

  try {
    const command = positionals[0];
    if (!COMMANDS.includes(command)) {
      throw codedError('usage', 'give one of: check, functions, strings, decompile');
    }

    let ghidraDir = options.ghidra || env.GHIDRA_INSTALL_DIR || null;
    if (typeof ghidraDir === 'string' && ghidraDir.length > 0) {
      refuseNetworkPath(ghidraDir, 'install Ghidra on a local drive');
      ghidraDir = path.resolve(ghidraDir);
    }

    if (command === 'check') {
      if (positionals.length > 2) {
        throw codedError('usage', 'too many arguments for check');
      }
      const report = checkReport(ghidraDir, env, options['show-path'] === true);
      const output = pretty ? JSON.stringify(report, null, 2) : JSON.stringify(report);
      return { exitCode: 0, output };
    } else {
      if (positionals.length < 2) {
        throw codedError('usage', 'give the path of the program file');
      }
      if (positionals.length > 2) {
        throw codedError('usage', 'give only one program file');
      }
      const result = await runQuery(command, positionals[1], options, ghidraDir, env);
      const output = pretty ? JSON.stringify(result, null, 2) : JSON.stringify(result);
      return { exitCode: 0, output };
    }
  } catch (err) {
    return errorOutput(err, pretty);
  }
}

/**
 * True when this file is the script that Node.js started (not imported by a test).
 * @returns {boolean}
 */
function isMainModule() {
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch (err) {
    return false;
  }
}

if (isMainModule()) {
  const { exitCode, output } = await main(process.argv.slice(2), process.env);
  process.exitCode = exitCode;
  // A reader that closes stdout early (error code EPIPE, for example `| head`) is not an error
  // of this script: the exit code stays. Any other write error means that the answer was lost:
  // exit code 1, and nothing is printed.
  process.stdout.on('error', (err) => {
    if (err.code !== 'EPIPE') {
      process.exitCode = 1;
    }
  });
  process.stdout.write(output + '\n');
}
