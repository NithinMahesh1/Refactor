// Makes text from Ghidra safe to show: the home folder, the user name and the machine name
// are replaced before the text reaches the output of ghidra-query.mjs.

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export const ERROR_TAIL_CHARS = 2000;

/**
 * Makes engine output safe to show, then keeps its end.
 * 1. The replacements, in this order: names.home -> '~', names.home with every '\'
 *    changed to '/' -> '~', names.home with every '/' changed to '\' -> '~',
 *    names.homeShort -> '~', names.homeShort with every '\' changed to '/' -> '~',
 *    names.user -> '<user>', names.host -> '<host>', and the part of names.host before
 *    its first '.' (only when the host holds a '.') -> '<host>'. Skip a value that is
 *    not a string or is shorter than 2 characters, and skip a value that is already in
 *    the list (case ignored).
 * 2. Sort them by the length of the value, longest first (a stable sort, so equal lengths
 *    keep the order of step 1). Replace each value in turn, case ignored. A home value is
 *    replaced wherever it is. A user or host value is replaced only where the character
 *    before it and the character after it (when there is one) is not one of [A-Za-z0-9].
 *    Build each pattern from the value with every character of .*+?^${}()|[]\ escaped.
 * 3. Return the last maxChars characters of the result (all of it when it is shorter).
 * @param {string} text
 * @param {{home?: string, homeShort?: string, user?: string, host?: string}} names
 * @param {number} [maxChars]
 * @returns {string}
 */
export function scrubTail(text, names, maxChars = ERROR_TAIL_CHARS) {
  const { home, homeShort, user, host } = names;
  const replacements = [];

  const addRepl = (v, type) => {
    if (typeof v !== 'string' || v.length < 2) {
      return;
    }
    if (replacements.some(r => r.v.toLowerCase() === v.toLowerCase())) {
      return;
    }
    replacements.push({ v, type });
  };

  if (home) {
    addRepl(home, 'home');
    addRepl(home.replace(/\\/g, '/'), 'home');
    addRepl(home.replace(/\//g, '\\'), 'home');
  }
  if (homeShort) {
    addRepl(homeShort, 'home');
    addRepl(homeShort.replace(/\\/g, '/'), 'home');
  }
  addRepl(user, 'user');
  addRepl(host, 'host');
  if (host && typeof host === 'string' && host.includes('.')) {
    addRepl(host.split('.')[0], 'host');
  }

  replacements.sort((a, b) => b.v.length - a.v.length);

  let result = text;
  for (const { v, type } of replacements) {
    const escaped = v.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    if (type === 'home') {
      const re = new RegExp(escaped, 'gi');
      result = result.replace(re, () => '~');
    } else {
      const pattern = '(?<![A-Za-z0-9])' + escaped + '(?![A-Za-z0-9])';
      const re = new RegExp(pattern, 'gi');
      const replacement = (type === 'user') ? '<user>' : '<host>';
      result = result.replace(re, () => replacement);
    }
  }

  return result.slice(-maxChars);
}

/**
 * The user's home folder, its short (8.3) spelling (shortHome, from the temporary folder and
 * its real path), the user name and the machine name, for scrubTail. Never throws: each value
 * that cannot be read (os.homedir(), os.userInfo().username, os.hostname(), os.tmpdir() and
 * its real path) is '', and homeShort is '' when there is no short spelling to find.
 * @returns {{home: string, homeShort: string, user: string, host: string}}
 */
export function localNames() {
  let home = '';
  try {
    home = os.homedir() || '';
  } catch {
  }
  let user = '';
  try {
    user = os.userInfo().username || '';
  } catch {
  }
  let host = '';
  try {
    host = os.hostname() || '';
  } catch {
  }
  let tmpGiven = '';
  let tmpReal = '';
  try {
    tmpGiven = path.resolve(os.tmpdir());
    tmpReal = fs.realpathSync.native(tmpGiven);
  } catch {
  }
  return { home, homeShort: shortHome(home, tmpGiven, tmpReal), user, host };
}

/**
 * The short (8.3) spelling of the home folder on Windows, or '' when there is none to find.
 * tmpGiven is os.tmpdir() and tmpReal is its real path: when tmpReal is below home and
 * tmpGiven ends with the same folders, the start of tmpGiven is the other spelling of the
 * home folder (a folder name such as LONGNA~1 in place of the long name).
 * @param {string} home
 * @param {string} tmpGiven
 * @param {string} tmpReal
 * @returns {string}
 */
export function shortHome(home, tmpGiven, tmpReal) {
  if (typeof home !== 'string' || home.length < 2 ||
      !tmpReal.toLowerCase().startsWith(home.toLowerCase())) {
    return '';
  }
  const tail = tmpReal.slice(home.length);
  if (!/^[\\/]/.test(tail) || tmpGiven.length <= tail.length ||
      !tmpGiven.toLowerCase().endsWith(tail.toLowerCase())) {
    return '';
  }
  return tmpGiven.slice(0, tmpGiven.length - tail.length);
}
