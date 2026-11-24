// The one rule for network and device paths (decision 7: no network). The program file, the
// Ghidra folder and the cache folder go through refuseNetworkPath before any file system call.
// Not checked: the temporary folder of the system, JAVA_HOME, the folders of PATH and the
// test-only engine command.

import path from 'node:path';
import { codedError } from './evidence.mjs';

// Two slashes or backslashes in any mix at the start: a network path (\\host\share\...,
// //host/share/...) or a device path (\\?\..., \\.\...). On Windows the system connects to the
// other computer for such a path, and logs in there with the user's account.
const NETWORK_OR_DEVICE_START = /^[\\/]{2}/;

/**
 * Throws codedError('unsafe_path', 'network and device paths are not allowed; ' + advice) when
 * `text` starts with two slashes or backslashes in any mix, or when its absolute form
 * (path.resolve) starts that way (for example a relative path while the current folder is on a
 * network share). The message never repeats the path. Makes no file system call. Not covered:
 * a drive letter that is mapped to a network share, and a link or junction that points to one.
 * @param {string} text  a path
 * @param {string} advice  what the user can do, for example 'copy the file to a local folder'
 * @returns {void}
 */
export function refuseNetworkPath(text, advice) {
  if (NETWORK_OR_DEVICE_START.test(text) || NETWORK_OR_DEVICE_START.test(path.resolve(text))) {
    throw codedError('unsafe_path', `network and device paths are not allowed; ${advice}`);
  }
}
