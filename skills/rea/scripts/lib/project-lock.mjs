// A lock file for one cached Ghidra project, so that only one call of ghidra-query.mjs at a
// time uses it: a first call removes the folder of an import that did not finish, and Ghidra
// opens a project for one process at a time.

import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import { codedError } from './evidence.mjs';

export const LOCK_POLL_MS = 200;
// A lock text that is not valid is left alone for this long: the call that made the file can
// be between the creation and the write.
export const LOCK_TEXT_GRACE_MS = 5000;
// The process-number namespace of this process and the boot of the system, or '' where the
// system does not show them (not Linux). A container or a sandbox can give each command its
// own namespace, and there the number of a running process of another namespace is unknown.
export const PID_SPACE = pidSpace();

/**
 * The text of PID_SPACE: the link /proc/self/ns/pid (for example 'pid:[4026531836]'), one
 * space, and the text of /proc/sys/kernel/random/boot_id without its line end; '' when one of
 * them cannot be read. Never throws.
 * @returns {string}
 */
function pidSpace() {
  try {
    return fs.readlinkSync('/proc/self/ns/pid') + ' '
      + fs.readFileSync('/proc/sys/kernel/random/boot_id', 'utf8').trim();
  } catch {
    return '';
  }
}

/**
 * Takes the lock file `lockFile`. It is made with the flag 'wx', so only one call can make it,
 * and it holds JSON.stringify({ pid: process.pid, until: Date.now() + holdMs,
 * space: PID_SPACE }).
 * - When the file is there already and the lock is stale (isStale), the lock is removed
 *   (breakLock) and the next try follows after LOCK_POLL_MS.
 * - When the lock is held, the call waits: one try every LOCK_POLL_MS. When waitMs have
 *   passed since the start and the lock is not taken (it is held, or it is stale but could
 *   not be removed), it throws codedError('engine_timeout', message).
 * - Any other error of the file system is thrown as it is.
 * @param {string} lockFile
 * @param {{waitMs: number, holdMs: number, message: string}} options
 * @returns {Promise<string>} the text of the lock, for releaseLock
 */
export async function takeLock(lockFile, { waitMs, holdMs, message }) {
  const deadline = Date.now() + waitMs;
  for (;;) {
    const text = JSON.stringify({ pid: process.pid, until: Date.now() + holdMs,
      space: PID_SPACE });
    try {
      fs.writeFileSync(lockFile, text, { flag: 'wx' });
      return text;
    } catch (err) {
      if (err.code !== 'EEXIST') {
        throw err;
      }
    }
    const held = readLock(lockFile);
    if (held !== null && isStale(held, Date.now())) {
      breakLock(lockFile, held.text);
    }
    if (Date.now() >= deadline) {
      throw codedError('engine_timeout', message);
    }
    await new Promise((resolve) => {
      setTimeout(resolve, LOCK_POLL_MS);
    });
  }
}

/**
 * Removes the lock file when it still holds `text` (the value that takeLock returned). Never
 * throws: a lock file that stays is stale once this process has ended.
 * @param {string} lockFile
 * @param {string} text
 */
export function releaseLock(lockFile, text) {
  try {
    if (fs.readFileSync(lockFile, 'utf8') === text) {
      fs.rmSync(lockFile, { force: true });
    }
  } catch {
    // gone already, or it cannot be read: a later call finds it stale
  }
}

/**
 * True when a lock (from readLock) no longer protects a running call: its text is not valid
 * and the file is older than LOCK_TEXT_GRACE_MS; or its `until` time is before `now`; or its
 * space is the PID_SPACE of this process (or it has none) and no process with its pid runs
 * (process.kill(pid, 0) fails with a code other than EPERM). A lock with another space comes
 * from another namespace or another system: its pid cannot be checked here, so only its
 * `until` time counts.
 * @param {{pid: number | null, until: number | null, space?: string | null, ageMs: number}} lock
 * @param {number} now  the time in milliseconds (Date.now())
 * @returns {boolean}
 */
export function isStale(lock, now) {
  if (lock.pid === null) {
    return lock.ageMs > LOCK_TEXT_GRACE_MS;
  }
  if (lock.until < now) {
    return true;
  }
  if (typeof lock.space === 'string' && lock.space !== PID_SPACE) {
    return false;
  }
  try {
    process.kill(lock.pid, 0);
    return false;
  } catch (err) {
    return err.code !== 'EPERM';
  }
}

/**
 * Reads a lock file. Returns null when the file is gone. Else { text, pid, until, space,
 * ageMs }: pid and until come from the JSON text, and both are null when the text is not an
 * object with a whole number pid above 0 and a finite number until. space is the text of the
 * key space, or null (also for a lock without it). ageMs is the time since the last change of
 * the file.
 * @param {string} lockFile
 * @returns {{text: string, pid: number | null, until: number | null, space: string | null,
 *   ageMs: number} | null}
 */
function readLock(lockFile) {
  let text;
  let changed;
  try {
    text = fs.readFileSync(lockFile, 'utf8');
    changed = fs.statSync(lockFile).mtimeMs;
  } catch (err) {
    if (err.code === 'ENOENT') {
      return null;
    }
    throw err;
  }
  let value = null;
  try {
    value = JSON.parse(text);
  } catch {
    // not a valid lock text
  }
  const valid = value !== null && typeof value === 'object' &&
    Number.isSafeInteger(value.pid) && value.pid > 0 && Number.isFinite(value.until);
  return {
    text,
    pid: valid ? value.pid : null,
    until: valid ? value.until : null,
    space: valid && typeof value.space === 'string' ? value.space : null,
    ageMs: Date.now() - changed,
  };
}

/**
 * Removes a stale lock, but never a lock that another call made after it was read. The file
 * gets a new name of this call first (one step of the file system), and then its text is
 * compared with `staleText`. A different text is the lock of a call that runs: it is written
 * back with the flag 'wx', so that it never replaces a lock that was made in the meantime.
 * Never throws.
 * @param {string} lockFile
 * @param {string} staleText  the text that was read and found stale
 */
export function breakLock(lockFile, staleText) {
  const aside = `${lockFile}.${randomUUID()}.stale`;
  try {
    fs.renameSync(lockFile, aside);
  } catch {
    return;
  }
  let text = null;
  try {
    text = fs.readFileSync(aside, 'utf8');
  } catch {
    // nothing to put back
  }
  if (text !== null && text !== staleText) {
    try {
      fs.writeFileSync(lockFile, text, { flag: 'wx' });
    } catch {
      // a new lock is there already
    }
  }
  try {
    fs.rmSync(aside, { force: true });
  } catch {
    // it stays; it is never read as a lock
  }
}
