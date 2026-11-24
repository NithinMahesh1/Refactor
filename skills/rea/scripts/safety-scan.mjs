#!/usr/bin/env node
// Looks for warning signs in one file before the work on it starts. Prints one JSON document:
// an Evidence record with the verdict and the findings on success, an error record on failure.
// Use: node safety-scan.mjs <path> [--show-path] [--pretty]
// It only reads the file: it never runs it, starts no process, opens no network connection and
// writes no file. The verdict never says that a file is safe.

import { createHash } from 'node:crypto';
import { constants, realpathSync } from 'node:fs';
import { open } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from './lib/args.mjs';
import { makeEvidence, makeError, TOOL_VERSION, codedError } from './lib/evidence.mjs';
import { identifyBytes, HEAD_BYTES } from './lib/magic.mjs';
import { resolveTarget } from './lib/target.mjs';
import { limitFindings } from './lib/scan-common.mjs';
import { BLOCK_BYTES, createContentScanner } from './lib/scan-content.mjs';
import { isCompressedFormat, nameFindings, typeFindings } from './lib/scan-type.mjs';
import { scanZipArchive } from './lib/scan-zip.mjs';

// Rules (c), (d) and (e) read at most the first SCAN_LIMIT_BYTES bytes (64 MiB).
export const SCAN_LIMIT_BYTES = 64 * 1024 * 1024;

// The sentence of `limits`.
export const LIMIT_SENTENCE =
  'The scan looks for warning signs only. It cannot prove that a file is safe.';

// File types that are compressed by design: very high entropy is normal for them (a fact).
// scan-type.mjs isCompressedFormat adds formats that lib/magic.mjs does not know.
const COMPRESSED_TYPES = ['zip', 'gzip', 'png', 'jpeg', 'pdf'];

// Read only. O_NONBLOCK (where the system has it) makes the open return at once when the path
// was changed to a named pipe after the checks of resolveTarget; the stat check then refuses it.
const READ_FLAGS = constants.O_RDONLY | (constants.O_NONBLOCK ?? 0);

const CHANGED = 'the file changed while it was read';

// File types whose content is examined for hidden characters (rule e).
const TEXT_TYPES = ['text', 'script', 'empty'];

const HELP_TEXT = `Use: node safety-scan.mjs <path> [--show-path] [--pretty]
Looks for warning signs in one file and prints one JSON document: an Evidence record with the
verdict (no-signs or warnings) and the findings, or an error record. The scan only reads the
file: it never runs it, starts no process, opens no network connection and writes no file.
The verdict never says that a file is safe.
  --show-path  also print the full path of the file (by default only its base name)
  --pretty     print the JSON on several lines
Exit codes: 0 success (also with warnings), 1 the output could not be written, 2 error.`;

/**
 * Reads up to `length` bytes at `position`; fewer only at the end of the file.
 * @param {import('node:fs/promises').FileHandle} handle
 * @param {number} position
 * @param {number} length
 * @returns {Promise<Buffer>}
 */
async function readAt(handle, position, length) {
  const buffer = Buffer.alloc(length);
  let filled = 0;
  while (filled < length) {
    const { bytesRead } = await handle.read(buffer, filled, length - filled, position + filled);
    if (bytesRead === 0) {
      break;
    }
    filled += bytesRead;
  }
  return buffer.subarray(0, filled);
}

/**
 * Reads the file once from its start: the same bytes give the digest, the type and the
 * content findings. Then reads the central directory of a ZIP archive. The file is open for
 * reading only, and it is closed again before the promise settles.
 * Throws codedError('unreadable', ...) when the file cannot be read, and with the message
 * CHANGED when the open file is not a regular file of the size that resolveTarget found, or
 * when more bytes come than that size (the read stops at once).
 * @param {{absPath: string, name: string, size: number}} target  from resolveTarget
 * @returns {Promise<{sha256: string, type: string, findings: object[], leftOut: object,
 *   notExamined: string[], zipRead: boolean}>}
 */
async function scanFile(target) {
  let handle;
  try {
    handle = await open(target.absPath, READ_FLAGS);
  } catch {
    throw codedError('unreadable', 'the file cannot be read');
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size !== target.size) {
      throw codedError('unreadable', CHANGED);
    }
    const hash = createHash('sha256');
    let type = null;
    let details = null;
    let scanner = null;
    let position = 0;
    for (;;) {
      const block = await readAt(handle, position, BLOCK_BYTES);
      if (block.length === 0) {
        break;
      }
      if (position + block.length > target.size) {
        throw codedError('unreadable', CHANGED);
      }
      hash.update(block);
      if (scanner === null) {
        const head = block.subarray(0, HEAD_BYTES);
        ({ type, details } = identifyBytes(head, target.size));
        scanner = createContentScanner({
          text: TEXT_TYPES.includes(type),
          compressed: COMPRESSED_TYPES.includes(type) || isCompressedFormat(head),
        });
      }
      const examined = Math.min(block.length, SCAN_LIMIT_BYTES - position);
      if (examined > 0) {
        scanner.add(block.subarray(0, examined));
      }
      position += block.length;
    }
    if (position !== target.size) {
      throw codedError('unreadable', CHANGED);
    }
    if (scanner === null) {
      ({ type, details } = identifyBytes(Buffer.alloc(0), 0));
      scanner = createContentScanner({ text: true, compressed: false });
    }
    const content = scanner.finish();
    const findings = [...typeFindings(target.name, type, details), ...nameFindings(target.name),
      ...content.findings];
    const notExamined = ['compressed, encrypted or encoded content was not decoded'];
    if (!TEXT_TYPES.includes(type)) {
      notExamined.push('the content was not examined for hidden characters, because it is not '
        + 'UTF-8 text');
    }
    if (target.size > SCAN_LIMIT_BYTES) {
      notExamined.push('the bytes after the first 64 MiB (67108864 bytes) were not examined for '
        + 'entropy, strings and hidden characters');
    }
    for (const line of content.notExamined) {
      notExamined.push(line);
    }
    let leftOut = {};
    let zipRead = false;
    if (type === 'zip') {
      // At most a few findings come back: the rest of each rule is only counted (leftOut), so
      // an archive with many unsafe entries needs little memory.
      const archive = await scanZipArchive((at, length) => readAt(handle, at, length),
        target.size);
      for (const finding of archive.findings) {
        findings.push(finding);
      }
      leftOut = archive.leftOut;
      zipRead = archive.read;
      notExamined.push('the files inside the ZIP archive were not extracted or examined');
      if (archive.problem !== null) {
        notExamined.push(archive.problem);
      }
    }
    return { sha256: hash.digest('hex'), type, findings, leftOut, notExamined, zipRead };
  } catch (err) {
    if (err.code === 'unreadable') {
      throw err;
    }
    throw codedError('unreadable', 'the file cannot be read');
  } finally {
    await handle.close();
  }
}

/**
 * Runs the command line and returns { exitCode, output } where output is the text to print
 * (JSON, or the help text for --help). Never calls process.exit and never writes to stdout.
 * @param {string[]} argv  arguments after the script name
 * @returns {Promise<{exitCode: number, output: string}>}
 */
export async function main(argv) {
  let positionals;
  let options;
  try {
    ({ positionals, options } = parseArgs(argv,
      { flags: ['show-path', 'pretty', 'help'], values: [] }));
  } catch (err) {
    // The options were not parsed: look for --pretty in the arguments as typed, before a
    // lone -- (which ends the options).
    const end = argv.indexOf('--');
    const pretty = (end === -1 ? argv : argv.slice(0, end)).includes('--pretty');
    const out = makeError('usage', err.message);
    return {
      exitCode: 2,
      output: pretty ? JSON.stringify(out, null, 2) : JSON.stringify(out),
    };
  }

  if (options.help) {
    return { exitCode: 0, output: HELP_TEXT };
  }

  try {
    if (positionals.length !== 1) {
      throw codedError('usage', 'give exactly one file path');
    }

    const target = await resolveTarget(positionals[0]);
    const { sha256, type, findings, leftOut, notExamined, zipRead } = await scanFile(target);
    const limited = limitFindings(findings, leftOut);
    const warning = findings.some((finding) => finding.kind === 'warning');

    const record = makeEvidence({
      subject: {
        name: target.name,
        sha256,
        size_bytes: target.size,
        ...(options['show-path'] ? { path: target.absPath } : {}),
      },
      tool: { name: 'safety-scan', version: TOOL_VERSION, engine: null },
      operation: 'scan',
      parameters: {},
      confidence: 'inferred',
      result: {
        verdict: warning ? 'warnings' : 'no-signs',
        type,
        size_bytes: target.size,
        findings: limited.findings,
      },
      coverage: {
        examined: 'first 4096 bytes for the type; all bytes for the digest; the first 64 MiB '
          + (TEXT_TYPES.includes(type)
            ? 'for entropy, strings and hidden characters'
            : 'for entropy and strings')
          + '; the file name' + (zipRead ? '; the central directory of the ZIP archive' : ''),
        not_examined: notExamined,
        truncated: limited.truncated,
        next_cursor: null,
      },
      limits: [LIMIT_SENTENCE],
    });

    return {
      exitCode: 0,
      output: options.pretty ? JSON.stringify(record, null, 2) : JSON.stringify(record),
    };
  } catch (err) {
    let code = err.code;
    let msg = err.message;
    if (!['usage', 'not_found', 'is_directory', 'unreadable', 'unsafe_path'].includes(code)) {
      code = 'unreadable';
      msg = 'the file cannot be read';
    }
    const out = makeError(code, msg);
    return {
      exitCode: 2,
      output: options.pretty ? JSON.stringify(out, null, 2) : JSON.stringify(out),
    };
  }
}

/**
 * True when this file is the script that Node.js started (not imported by a test).
 * @returns {boolean}
 */
function isMainModule() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const { exitCode, output } = await main(process.argv.slice(2));
  // A reader that closes stdout early (for example `| head -c 0`) makes the write fail with
  // EPIPE. That is not an error of this script: print nothing on stderr (no stack trace with
  // the path of this script) and keep the exit code. Any other write error means that the
  // output is lost: exit code 1, and nothing on stderr either.
  process.stdout.on('error', (err) => {
    if (err.code !== 'EPIPE') {
      process.exitCode = 1;
    }
  });
  process.stdout.write(output + '\n');
  process.exitCode = exitCode;
}
