// Read-only access to the target file: checks and digest.
// Nothing here runs, changes or deletes the target.

import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import path from 'node:path';
import { codedError } from './evidence.mjs';
import { refuseNetworkPath } from './local-path.mjs';

/**
 * Checks that `filePath` names a readable file.
 * Throws codedError with code `usage` (an empty path), `unsafe_path` (a network or device
 * path), `not_found`, `is_directory` or `unreadable`.
 * A path that starts with two slashes or backslashes in any mix is refused on every system
 * before any file system call, and so is a path whose absolute form starts that way
 * (refuseNetworkPath in local-path.mjs, with the advice 'copy the file to a local folder').
 * No message repeats the path.
 * @param {string} filePath
 * @returns {Promise<{absPath: string, name: string, size: number}>}
 */
export async function resolveTarget(filePath) {
  if (filePath === '') {
    throw codedError('usage', 'the file path is empty');
  }
  refuseNetworkPath(filePath, 'copy the file to a local folder');
  const absPath = path.resolve(filePath);
  let info;
  try {
    info = await stat(absPath);
  } catch (err) {
    if (err.code === 'ENOENT' || err.code === 'ENOTDIR') {
      throw codedError('not_found', 'no file at the given path');
    }
    throw codedError('unreadable', 'the file cannot be read');
  }
  if (info.isDirectory()) {
    throw codedError('is_directory', 'the path is a folder, not a file');
  }
  if (!info.isFile()) {
    throw codedError('unreadable', 'the path is not a regular file');
  }
  return { absPath, name: path.basename(absPath), size: info.size };
}

/**
 * Streams the whole file through SHA-256. Never loads the whole file into memory.
 * The promise settles only after the file is closed again.
 * Throws codedError('unreadable', ...) when the file cannot be read.
 * @param {string} absPath
 * @returns {Promise<string>}  64 lower-case hex characters
 */
export function sha256File(absPath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(absPath);
    let digest = null;
    stream.on('error', () => {
      reject(codedError('unreadable', 'the file cannot be read'));
    });
    stream.on('data', (chunk) => {
      hash.update(chunk);
    });
    stream.on('end', () => {
      digest = hash.digest('hex');
    });
    stream.on('close', () => {
      if (digest === null) {
        reject(codedError('unreadable', 'the file cannot be read'));
      } else {
        resolve(digest);
      }
    });
  });
}
