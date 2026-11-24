// Finds the Ghidra folder, the Java program and the cache folder for ghidra-query.mjs.
// Nothing here starts a program.

import fs from 'node:fs';
import path from 'node:path';

/**
 * True when `file` names a regular file. Never throws: a path that cannot be checked (it does
 * not exist, a part of it is a file and not a folder, or the user may not read a folder of it)
 * counts as no file.
 * @param {string} file
 * @returns {boolean}
 */
export function isFile(file) {
  try {
    return fs.statSync(file, { throwIfNoEntry: false })?.isFile() === true;
  } catch {
    return false;
  }
}

/**
 * Returns the cache root folder (runQuery in ghidra-query.mjs makes it absolute with
 * path.resolve).
 * - env.REFACTOR_CACHE_DIR when it is a non-empty string;
 * - win32: path.win32.join(env.LOCALAPPDATA || path.win32.join(home, 'AppData', 'Local'),
 *   'refactor', 'cache');
 * - darwin: path.posix.join(home, 'Library', 'Caches', 'refactor');
 * - other: path.posix.join(env.XDG_CACHE_HOME || path.posix.join(home, '.cache'), 'refactor').
 * @param {NodeJS.ProcessEnv} env
 * @param {string} platform  a value of process.platform
 * @param {string} home  the user's home folder
 * @returns {string}
 */
export function cacheRoot(env, platform, home) {
  if (env.REFACTOR_CACHE_DIR && env.REFACTOR_CACHE_DIR.length > 0) {
    return env.REFACTOR_CACHE_DIR;
  }
  if (platform === 'win32') {
    return path.win32.join(
      env.LOCALAPPDATA || path.win32.join(home, 'AppData', 'Local'),
      'refactor',
      'cache'
    );
  }
  if (platform === 'darwin') {
    return path.posix.join(home, 'Library', 'Caches', 'refactor');
  }
  return path.posix.join(env.XDG_CACHE_HOME || path.posix.join(home, '.cache'), 'refactor');
}

/**
 * The file name of the Ghidra launcher: 'analyzeHeadless.bat' when platform is 'win32',
 * else 'analyzeHeadless'.
 * @param {string} platform  a value of process.platform
 * @returns {string}
 */
export function launcherName(platform) {
  return platform === 'win32' ? 'analyzeHeadless.bat' : 'analyzeHeadless';
}

/**
 * Reads the Ghidra version from path.join(ghidraDir, 'Ghidra', 'application.properties'):
 * the value of the first line (lines split on /\r?\n/) that matches
 * /^application\.version\s*=\s*(.*)$/, trimmed. Returns null when ghidraDir is null, when
 * the file cannot be read, when no line matches, or when the value is empty.
 * @param {string | null} ghidraDir
 * @returns {string | null}
 */
export function readGhidraVersion(ghidraDir) {
  if (!ghidraDir) {
    return null;
  }
  try {
    const file = path.join(ghidraDir, 'Ghidra', 'application.properties');
    const content = fs.readFileSync(file, 'utf8');
    const lines = content.split(/\r?\n/);
    for (const line of lines) {
      const match = line.match(/^application\.version\s*=\s*(.*)$/);
      if (match) {
        const val = match[1].trim();
        return val === '' ? null : val;
      }
    }
    return null;
  } catch (err) {
    return null;
  }
}

/**
 * Looks for a java program without starting it. The name is 'java.exe' when platform is
 * 'win32', else 'java'. A candidate counts only when isFile(candidate) is true.
 * 1. When env.JAVA_HOME is a non-empty string: path.join(env.JAVA_HOME, 'bin', name); when it
 *    counts, return { found: true, source: 'JAVA_HOME', path: candidate }.
 * 2. Else each non-empty folder of (env.PATH || env.Path || '').split(path.delimiter), in
 *    order: path.join(folder, name); the first that counts gives
 *    { found: true, source: 'PATH', path: candidate }.
 * 3. Else { found: false, source: null, path: null }.
 * @param {NodeJS.ProcessEnv} env
 * @param {string} platform  a value of process.platform
 * @returns {{found: boolean, source: 'JAVA_HOME' | 'PATH' | null, path: string | null}}
 */
export function findJava(env, platform) {
  const name = platform === 'win32' ? 'java.exe' : 'java';
  if (env.JAVA_HOME && env.JAVA_HOME.length > 0) {
    const candidate = path.join(env.JAVA_HOME, 'bin', name);
    if (isFile(candidate)) {
      return { found: true, source: 'JAVA_HOME', path: candidate };
    }
  }

  const pathStr = env.PATH || env.Path || '';
  const folders = pathStr.split(path.delimiter);
  for (const folder of folders) {
    if (folder.length > 0) {
      const candidate = path.join(folder, name);
      if (isFile(candidate)) {
        return { found: true, source: 'PATH', path: candidate };
      }
    }
  }

  return { found: false, source: null, path: null };
}

/**
 * Runs `check`. Starts no process. Returns, with the keys in this order:
 * { schema: 'refactor.check/1', ghidra: { found, version }, java: { found, source }, ready }.
 * - ghidra.found: ghidraDir is not null and isFile(path.join(ghidraDir, 'support',
 *   launcherName(process.platform))). ghidra.version: readGhidraVersion(ghidraDir).
 * - java: found and source from findJava(env, process.platform).
 * - ready: ghidra.found && java.found.
 * - showPath: also ghidra.path = ghidraDir (only when ghidraDir is not null) and
 *   java.path = the path from findJava (only when found), each as the last key of its object.
 * @param {string | null} ghidraDir  an absolute folder, or null when none was given
 * @param {NodeJS.ProcessEnv} env
 * @param {boolean} showPath
 * @returns {object}
 */
export function checkReport(ghidraDir, env, showPath) {
  const launcher = ghidraDir
    ? path.join(ghidraDir, 'support', launcherName(process.platform))
    : null;
  const ghidraFound = ghidraDir !== null && isFile(launcher);
  const ghidraVersion = readGhidraVersion(ghidraDir);
  const ghidra = { found: ghidraFound, version: ghidraVersion };
  if (showPath && ghidraDir !== null) {
    ghidra.path = ghidraDir;
  }

  const java = findJava(env, process.platform);
  const javaObj = { found: java.found, source: java.source };
  if (showPath && java.found) {
    javaObj.path = java.path;
  }

  const ready = ghidra.found && java.found;

  return {
    schema: 'refactor.check/1',
    ghidra,
    java: javaObj,
    ready,
  };
}
