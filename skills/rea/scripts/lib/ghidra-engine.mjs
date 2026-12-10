// Starts Ghidra in headless mode (analyzeHeadless) for one query of ghidra-query.mjs, and
// reads the result file that the Ghidra script RefactorQuery.java writes.

import fs from 'node:fs';
import path from 'node:path';
import { buildWindowsBatCommand } from './args.mjs';
import { codedError } from './evidence.mjs';
import { isFile, launcherName } from './ghidra-setup.mjs';
import { runProcess, windowsSystemProgram } from './run.mjs';
import { scrubTail } from './scrub.mjs';

export const QUERY_SCRIPT = 'RefactorQuery.java';
export const MAX_RESULT_BYTES = 5 * 1024 * 1024;
export const ENGINE_MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
// A cause is named only when a line of the engine output names the script: a message of the
// Java compiler ("RefactorQuery.java:12: error: ...") or a stack frame
// ("at RefactorQuery.run("). Single words do not count: the normal log of an import holds
// "Compiler", "Decompiler" and "Exception Handlers".
const SCRIPT_COMPILE_ERROR = /RefactorQuery\.java:\d+:\s*error\b/;
const SCRIPT_STACK_FRAME = /\bat RefactorQuery\.[\w$<>]+\(/;
const USAGE_REFACTOR_ENGINE_COMMAND = 'REFACTOR_ENGINE_COMMAND must be a JSON array of texts '
  + 'that starts with an absolute program path';
const ENGINE_NOT_FOUND_GHIDRA = 'Ghidra was not found: pass --ghidra <folder> or set '
  + 'GHIDRA_INSTALL_DIR';

/**
 * The time limit for Ghidra's analysis of a new file (-analysisTimeoutPerFile): three quarters
 * of the time limit of the whole run, and at least 1 second. So when Ghidra stops a long
 * analysis, the run still has time for the query script, and the answer says that the
 * program is only partly analysed; the time limit of the run would stop it with no answer.
 * @param {number} timeoutSec  the time limit of the whole run, in seconds
 * @returns {number}
 */
export function analysisTimeoutSec(timeoutSec) {
  return Math.max(1, Math.floor(timeoutSec * 3 / 4));
}

/**
 * Builds the analyzeHeadless argument list (without the launcher itself).
 * mode 'import':  [projectDir, 'p', '-import', targetPath, ...tail]
 * mode 'process': [projectDir, 'p', '-process', targetName, '-noanalysis', '-readOnly',
 *   ...tail] (-readOnly: Ghidra never saves the project after a later query)
 * tail: ['-scriptPath', scriptDir, '-postScript', QUERY_SCRIPT, queryFile,
 *   '-analysisTimeoutPerFile', String(analysisSec)]
 * Throws codedError('unsafe_path', 'the file name starts with "-", so Ghidra would read it as
 * an option: copy the file to a name that does not start with "-"') when targetName starts
 * with '-' (in both modes). Also throws unsafe_path when scriptDir holds ';' (Ghidra
 * reads it as a separator of folders). The messages never repeat the name or the folder.
 * @param {{mode: 'import' | 'process', projectDir: string, targetPath: string,
 *   targetName: string, scriptDir: string, queryFile: string, analysisSec: number}} input
 * @returns {string[]}
 */
export function buildEngineArgs({ mode, projectDir, targetPath, targetName, scriptDir,
  queryFile, analysisSec }) {
  if (targetName.startsWith('-')) {
    throw codedError(
      'unsafe_path',
      'the file name starts with "-", so Ghidra would read it as an option: ' +
        'copy the file to a name that does not start with "-"'
    );
  }
  if (scriptDir.includes(';')) {
    throw codedError('unsafe_path', 'the skill folder path holds ";", which Ghidra reads as '
      + 'a separator: move the skill to a folder without ";"');
  }
  const tail = ['-scriptPath', scriptDir, '-postScript', QUERY_SCRIPT, queryFile,
    '-analysisTimeoutPerFile', String(analysisSec)];
  if (mode === 'import') {
    return [projectDir, 'p', '-import', targetPath, ...tail];
  } else {
    return [projectDir, 'p', '-process', targetName, '-noanalysis', '-readOnly', ...tail];
  }
}

// The label of an argument of buildEngineArgs, by the argument before it. A message names a
// refused argument by its label and never shows its value.
const LABEL_AFTER = new Map([
  ['-import', 'the path of the file'],
  ['-process', 'the name of the file'],
  ['-scriptPath', 'the skill folder'],
  [QUERY_SCRIPT, 'the query file (in TEMP)'],
]);

/**
 * Names the arguments of buildEngineArgs for a message of buildWindowsBatCommand, so that the
 * user learns which path to change. args[0] gets 'the project folder (in the cache folder, or
 * in TEMP with --no-cache)'; an argument after '-import', '-process', '-scriptPath' or
 * QUERY_SCRIPT gets the label of LABEL_AFTER, but only when the argument before it has no
 * label (a path value is never read as a key); any other argument (a fixed text) gets null.
 * @param {string[]} args  from buildEngineArgs
 * @returns {(string | null)[]}
 */
export function engineArgLabels(args) {
  return args.reduce((labels, _arg, i) => {
    if (i === 0) {
      return ['the project folder (in the cache folder, or in TEMP with --no-cache)'];
    }
    const after = labels[i - 1] === null ? (LABEL_AFTER.get(args[i - 1]) ?? null) : null;
    return [...labels, after];
  }, []);
}

/**
 * Chooses how analyzeHeadless opens the target. Returns 'process' when all of these hold:
 * marker is an object (not null, not an array); marker.sha256 === sha256;
 * marker.program_name is a non-empty string; and ghidraVersion is null or
 * marker.ghidra_version === ghidraVersion. Else returns 'import'.
 * @param {unknown} marker  the parsed imported.json of the project folder, or null
 * @param {string} sha256  the digest of the target
 * @param {string | null} ghidraVersion  the version of the Ghidra folder, when known
 * @returns {'import' | 'process'}
 */
export function chooseMode(marker, sha256, ghidraVersion) {
  if (marker && typeof marker === 'object' && !Array.isArray(marker)) {
    if (marker.sha256 === sha256 &&
        typeof marker.program_name === 'string' && marker.program_name.length > 0 &&
        (ghidraVersion === null || marker.ghidra_version === ghidraVersion)) {
      return 'process';
    }
  }
  return 'import';
}

/**
 * Finds the program that runs the engine.
 * - When env.REFACTOR_ENGINE_COMMAND is a non-empty string (TEST ONLY: the tests use it to
 *   start a stand-in program in place of Ghidra; it is not a user setting): JSON.parse it.
 *   It must be a non-empty array of strings whose first item is an absolute path
 *   (path.isAbsolute), else codedError('usage', 'REFACTOR_ENGINE_COMMAND must be a JSON array
 *   of texts that starts with an absolute program path'). Return
 *   { program: arr[0], prefix: arr.slice(1), useBat: false }.
 * - Else ghidraDir must not be null and the launcher path.join(ghidraDir, 'support',
 *   launcherName(platform)) must be a file (isFile), else codedError('engine_not_found',
 *   'Ghidra was not found: pass --ghidra <folder> or set GHIDRA_INSTALL_DIR'). Return
 *   { program: <the launcher path>, prefix: [], useBat: platform === 'win32' }.
 * @param {NodeJS.ProcessEnv} env
 * @param {string | null} ghidraDir  an absolute folder, or null
 * @param {string} platform  a value of process.platform
 * @returns {{program: string, prefix: string[], useBat: boolean}}
 */
export function engineCommand(env, ghidraDir, platform) {
  if (env.REFACTOR_ENGINE_COMMAND && env.REFACTOR_ENGINE_COMMAND.length > 0) {
    let arr;
    try {
      arr = JSON.parse(env.REFACTOR_ENGINE_COMMAND);
    } catch {
      throw codedError('usage', USAGE_REFACTOR_ENGINE_COMMAND);
    }
    if (!Array.isArray(arr) || arr.length === 0
      || !arr.every((item) => typeof item === 'string') || !path.isAbsolute(arr[0])) {
      throw codedError('usage', USAGE_REFACTOR_ENGINE_COMMAND);
    }
    return { program: arr[0], prefix: arr.slice(1), useBat: false };
  }

  if (!ghidraDir) {
    throw codedError('engine_not_found', ENGINE_NOT_FOUND_GHIDRA);
  }
  const launcher = path.join(ghidraDir, 'support', launcherName(platform));
  if (!isFile(launcher)) {
    throw codedError('engine_not_found', ENGINE_NOT_FOUND_GHIDRA);
  }
  return { program: launcher, prefix: [], useBat: platform === 'win32' };
}

/**
 * Starts the engine with the arguments [...engine.prefix, ...args] and waits for it.
 * - engine.useBat: runProcess(windowsSystemProgram('cmd.exe', env),
 *   buildWindowsBatCommand(engine.program, [...engine.prefix, ...args],
 *   [...engine.prefix.map(() => null), ...engineArgLabels(args)]),
 *   { timeoutMs, maxOutputBytes: ENGINE_MAX_OUTPUT_BYTES, cwd, env,
 *   windowsVerbatimArguments: true }). Node.js cannot start a .bat file without cmd.exe, and
 *   cmd.exe is started by its full path only. The labels name a refused argument in the
 *   unsafe_path error of buildWindowsBatCommand, which is thrown as it is.
 * - Else: runProcess(engine.program, [...engine.prefix, ...args],
 *   { timeoutMs, maxOutputBytes: ENGINE_MAX_OUTPUT_BYTES, cwd, env }).
 * - timeoutMs is timeoutSec * 1000.
 * - A rejection with code spawn_failed becomes codedError('engine_not_found',
 *   'Ghidra could not be started'). Any other rejection is thrown as it is.
 * - result.timedOut: throw codedError('engine_timeout',
 *   `Ghidra did not finish within ${timeoutSec} seconds`).
 * - result.exitCode !== 0: throw codedError('engine_failed',
 *   `Ghidra ended with exit code ${result.exitCode}`, { exit_code: result.exitCode,
 *   output: scrubTail(result.stdout + '\n' + result.stderr, names) }).
 * - Else return scrubTail(result.stdout + '\n' + result.stderr, names, ENGINE_MAX_OUTPUT_BYTES)
 *   (all of the engine's output, scrubbed; queryProject looks for messages in it).
 * @param {{program: string, prefix: string[], useBat: boolean}} engine
 * @param {string[]} args  from buildEngineArgs
 * @param {{timeoutSec: number, cwd: string, env: NodeJS.ProcessEnv,
 *   names: {home: string, homeShort: string, user: string, host: string}}} options
 * @returns {Promise<string>}
 */
export async function startEngine(engine, args, { timeoutSec, cwd, env, names }) {
  const timeoutMs = timeoutSec * 1000;
  let result;
  try {
    if (engine.useBat) {
      result = await runProcess(windowsSystemProgram('cmd.exe', env),
        buildWindowsBatCommand(engine.program, [...engine.prefix, ...args],
          [...engine.prefix.map(() => null), ...engineArgLabels(args)]),
        { timeoutMs, maxOutputBytes: ENGINE_MAX_OUTPUT_BYTES, cwd, env,
          windowsVerbatimArguments: true });
    } else {
      result = await runProcess(engine.program, [...engine.prefix, ...args],
        { timeoutMs, maxOutputBytes: ENGINE_MAX_OUTPUT_BYTES, cwd, env });
    }
  } catch (err) {
    if (err.code === 'spawn_failed') {
      throw codedError('engine_not_found', 'Ghidra could not be started');
    }
    throw err;
  }

  if (result.timedOut) {
    throw codedError('engine_timeout', `Ghidra did not finish within ${timeoutSec} seconds`);
  }

  if (result.exitCode !== 0) {
    throw codedError('engine_failed',
      `Ghidra ended with exit code ${result.exitCode}`, { exit_code: result.exitCode,
      output: scrubTail(result.stdout + '\n' + result.stderr, names) });
  }

  return scrubTail(result.stdout + '\n' + result.stderr, names, ENGINE_MAX_OUTPUT_BYTES);
}

/**
 * Reads the imported.json marker of a project folder. Returns the parsed value, or null when
 * the file is missing or is not JSON.
 * @param {string} projectDir
 * @returns {unknown}
 */
export function readMarker(projectDir) {
  const markerFile = path.join(projectDir, 'imported.json');
  if (!fs.existsSync(markerFile)) {
    return null;
  }
  try {
    const content = fs.readFileSync(markerFile, 'utf8');
    return JSON.parse(content);
  } catch {
    return null;
  }
}

/**
 * Reads and checks the result file that the Ghidra script wrote. Throws
 * codedError('bad_engine_output', 'Ghidra did not write a valid result file') when the file is
 * larger than MAX_RESULT_BYTES (check the size with fs.statSync before reading), is not JSON,
 * is not an object (null and arrays do not count), or has no boolean `ok`; and also when ok
 * is true and `result` is not an object (null and arrays do not count).
 * When the file is missing, the message names the cause found in engineOutput (the scrubbed
 * output of the engine): when SCRIPT_COMPILE_ERROR matches it (a Java compiler line for the
 * script), 'Ghidra did not write a result file: the Ghidra script did not compile'; else when
 * SCRIPT_STACK_FRAME matches it (a stack frame of the script), 'Ghidra did not write a result
 * file: the Ghidra script stopped with an exception'; else 'Ghidra did not write a valid result
 * file'. The code is always bad_engine_output and there are no details.
 * @param {string} outFile
 * @param {string} engineOutput
 * @returns {object}
 */
export function readResultFile(outFile, engineOutput) {
  if (!fs.existsSync(outFile)) {
    let message = 'Ghidra did not write a valid result file';
    if (SCRIPT_COMPILE_ERROR.test(engineOutput)) {
      message = 'Ghidra did not write a result file: the Ghidra script did not compile';
    } else if (SCRIPT_STACK_FRAME.test(engineOutput)) {
      message = 'Ghidra did not write a result file: the Ghidra script stopped with an exception';
    }
    throw codedError('bad_engine_output', message);
  }

  if (fs.statSync(outFile).size > MAX_RESULT_BYTES) {
    throw codedError('bad_engine_output', 'Ghidra did not write a valid result file');
  }

  let file;
  try {
    file = JSON.parse(fs.readFileSync(outFile, 'utf8'));
  } catch {
    throw codedError('bad_engine_output', 'Ghidra did not write a valid result file');
  }

  if (file === null || typeof file !== 'object' || Array.isArray(file)) {
    throw codedError('bad_engine_output', 'Ghidra did not write a valid result file');
  }

  if (file.ok === undefined || typeof file.ok !== 'boolean') {
    throw codedError('bad_engine_output', 'Ghidra did not write a valid result file');
  }

  const result = file.result;
  if (file.ok === true
    && (result === null || typeof result !== 'object' || Array.isArray(result))) {
    throw codedError('bad_engine_output', 'Ghidra did not write a valid result file');
  }

  return file;
}
