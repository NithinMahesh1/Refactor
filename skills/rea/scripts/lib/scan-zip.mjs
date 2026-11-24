// Rule (f) of the safety scan: unsafe entries and very high compression ratios in a ZIP
// archive, read from its central directory only. Nothing is extracted or decompressed, and
// nothing here opens a file: the caller gives a function that reads bytes at a position.

import {
  MAX_FINDINGS_PER_RULE, isControlCodePoint, isHiddenCodePoint, makeFinding,
} from './scan-common.mjs';

// A central directory larger than this is not read.
export const MAX_DIRECTORY_BYTES = 16 * 1024 * 1024;

// An entry has a very high compression ratio when it claims at least MIN_RATIO_BYTES bytes and
// at least MIN_RATIO times the bytes that it stores.
export const MIN_RATIO_BYTES = 1024 * 1024;
export const MIN_RATIO = 100;

const END_SIGNATURE = 0x06054b50;
const END_BYTES = 22;
const MAX_COMMENT_BYTES = 65535;
const LOCATOR_SIGNATURE = 0x07064b50;
const LOCATOR_BYTES = 20;
const ZIP64_END_SIGNATURE = 0x06064b50;
const ZIP64_END_BYTES = 56;
const ENTRY_SIGNATURE = 0x02014b50;
const ENTRY_BYTES = 46;
const ZIP64_EXTRA_ID = 0x0001;
const UNICODE_PATH_ID = 0x7075;
const UTF8_NAME_FLAG = 0x0800;
const NO_SIZE = 0xffffffff;
const NO_COUNT = 0xffff;
// The host system of "version made by" (its high byte) that keeps Unix modes in the high 16
// bits of the external attributes, and the mode of a symbolic link.
const UNIX_HOST = 3;
const LINK_MODE = 0o120000;
const MODE_TYPE_BITS = 0o170000;

const NOT_FOUND = 'the ZIP central directory was not found';
const TOO_LARGE = 'the ZIP central directory is larger than 16 MiB and was not read';
const OUTSIDE = 'so extracting it can write outside the target folder';

/**
 * Reads exactly `length` bytes at `position` through `readAt`; null when fewer come back.
 * @param {(position: number, length: number) => Promise<Uint8Array>} readAt
 * @param {number} position
 * @param {number} length
 * @returns {Promise<Buffer | null>}
 */
async function readExactly(readAt, position, length) {
  const bytes = await readAt(position, length);
  if (bytes.length !== length) {
    return null;
  }
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

/**
 * A 64-bit little-endian number as a Number, or null when it is larger than
 * Number.MAX_SAFE_INTEGER.
 * @param {Buffer} bytes
 * @param {number} at
 * @returns {number | null}
 */
function safeUint64(bytes, at) {
  const value = bytes.readBigUInt64LE(at);
  return value > BigInt(Number.MAX_SAFE_INTEGER) ? null : Number(value);
}

/**
 * The data of the first field with header `id` in an extra field, or null.
 * @param {Buffer} extra
 * @param {number} id
 * @returns {Buffer | null}
 */
function extraField(extra, id) {
  let at = 0;
  while (at + 4 <= extra.length) {
    const length = extra.readUInt16LE(at + 2);
    if (extra.readUInt16LE(at) === id) {
      return extra.subarray(at + 4, Math.min(extra.length, at + 4 + length));
    }
    at += 4 + length;
  }
  return null;
}

/**
 * The sizes of one entry. A 32-bit size of 0xFFFFFFFF means that the 64-bit size is in the
 * ZIP64 extra field (header 0x0001: the size of the data, then the stored size, each 8 bytes
 * and each only when its 32-bit field is 0xFFFFFFFF). A size that is not there is null.
 * @param {Buffer} extra  the extra field of the entry
 * @param {number} uncompressed  the 32-bit size of the data
 * @param {number} compressed  the 32-bit stored size
 * @returns {{uncompressed: number | null, compressed: number | null}}
 */
function entrySizes(extra, uncompressed, compressed) {
  if (uncompressed !== NO_SIZE && compressed !== NO_SIZE) {
    return { uncompressed, compressed };
  }
  const sizes = {
    uncompressed: uncompressed === NO_SIZE ? null : uncompressed,
    compressed: compressed === NO_SIZE ? null : compressed,
  };
  const data = extraField(extra, ZIP64_EXTRA_ID);
  if (data !== null) {
    let field = 0;
    if (uncompressed === NO_SIZE && field + 8 <= data.length) {
      sizes.uncompressed = safeUint64(data, field);
      field += 8;
    }
    if (compressed === NO_SIZE && field + 8 <= data.length) {
      sizes.compressed = safeUint64(data, field);
    }
  }
  return sizes;
}

/**
 * The name of the Info-ZIP Unicode Path extra field (header 0x7075: version 1, the CRC-32 of
 * the main name, then the name in UTF-8), or null. Other programs (Info-ZIP unzip, Python
 * zipfile) extract the entry under this name, so it is examined too. The CRC-32 is not
 * checked: a name that some program can use is enough.
 * @param {Buffer} extra  the extra field of the entry
 * @returns {string | null}
 */
function unicodePathName(extra) {
  const data = extraField(extra, UNICODE_PATH_ID);
  if (data === null || data.length < 5 || data[0] !== 1) {
    return null;
  }
  return data.subarray(5).toString('utf8');
}

/**
 * Finds the position and the values of the central directory. The end record is the last one
 * whose comment reaches exactly to the end of the file; when there is none, the last one whose
 * comment fits in the file (as Python zipfile reads it: bytes after the archive are allowed).
 * When a value of the end record is too large for it, the ZIP64 end record gives the values;
 * without a ZIP64 locator, the values of the end record are used when its size and offset are
 * real values (an archive of exactly 65535 entries).
 * @param {(position: number, length: number) => Promise<Uint8Array>} readAt
 * @param {number} fileSize
 * @returns {Promise<{total: number, size: number, offset: number} | null>}
 */
async function findDirectory(readAt, fileSize) {
  if (fileSize < END_BYTES) {
    return null;
  }
  const tailLength = Math.min(fileSize, END_BYTES + MAX_COMMENT_BYTES);
  const tailStart = fileSize - tailLength;
  const tail = await readExactly(readAt, tailStart, tailLength);
  if (tail === null) {
    return null;
  }
  let at = -1;
  for (let i = tailLength - END_BYTES; i >= 0; i--) {
    if (tail.readUInt32LE(i) === END_SIGNATURE) {
      const end = i + END_BYTES + tail.readUInt16LE(i + 20);
      if (end === tailLength) {
        at = i;
        break;
      }
      if (end < tailLength && at === -1) {
        at = i;
      }
    }
  }
  if (at === -1) {
    return null;
  }
  const endPosition = tailStart + at;
  const total = tail.readUInt16LE(at + 10);
  const size = tail.readUInt32LE(at + 12);
  const offset = tail.readUInt32LE(at + 16);
  const plain = size !== NO_SIZE && offset !== NO_SIZE && offset + size <= endPosition
    ? { total, size, offset }
    : null;
  if (total !== NO_COUNT && size !== NO_SIZE && offset !== NO_SIZE) {
    return plain;
  }
  const locatorPosition = endPosition - LOCATOR_BYTES;
  const locator = locatorPosition < 0
    ? null
    : await readExactly(readAt, locatorPosition, LOCATOR_BYTES);
  if (locator === null || locator.readUInt32LE(0) !== LOCATOR_SIGNATURE) {
    return plain;
  }
  const recordPosition = safeUint64(locator, 8);
  if (recordPosition === null || recordPosition + ZIP64_END_BYTES > locatorPosition) {
    return null;
  }
  const record = await readExactly(readAt, recordPosition, ZIP64_END_BYTES);
  if (record === null || record.readUInt32LE(0) !== ZIP64_END_SIGNATURE) {
    return null;
  }
  const total64 = safeUint64(record, 32);
  const size64 = safeUint64(record, 40);
  const offset64 = safeUint64(record, 48);
  if (total64 === null || size64 === null || offset64 === null
    || offset64 + size64 > recordPosition) {
    return null;
  }
  return { total: total64, size: size64, offset: offset64 };
}

/**
 * Reads the central directory of a ZIP archive and gives each entry to `onEntry`, in the order
 * of the directory. Nothing is extracted, and no list of the entries is kept.
 * The entries are read until the directory size is used up, also when the end record gives
 * another count (other programs read them all).
 * Each entry: `index` (1 for the first); `name` (decoded as UTF-8 when the entry sets flag
 * 0x0800, else one character for each byte); `rawName` (one character for each byte); `utf8`
 * (the flag); `extraName` (the Info-ZIP Unicode Path name, or null); `link` (true for a Unix
 * symbolic link); `uncompressed` and `compressed` (null when the size is not known).
 * Result: `count` (the entries read); `read` (true when the directory bytes were read);
 * `problem` (null, or the fixed text for coverage.not_examined: the directory was not found, is
 * larger than MAX_DIRECTORY_BYTES, could not be read after entry <n>, or holds another count
 * than its end record says).
 * @param {(position: number, length: number) => Promise<Uint8Array>} readAt  reads `length`
 *   bytes at `position` (fewer only at the end of the file)
 * @param {number} fileSize
 * @param {(entry: object) => void} onEntry
 * @returns {Promise<{count: number, read: boolean, problem: string | null}>}
 */
export async function readZipDirectory(readAt, fileSize, onEntry) {
  const directory = await findDirectory(readAt, fileSize);
  if (directory === null) {
    return { count: 0, read: false, problem: NOT_FOUND };
  }
  if (directory.size > MAX_DIRECTORY_BYTES) {
    return { count: 0, read: false, problem: TOO_LARGE };
  }
  const bytes = await readExactly(readAt, directory.offset, directory.size);
  if (bytes === null) {
    return { count: 0, read: false, problem: NOT_FOUND };
  }
  let count = 0;
  let at = 0;
  let cut = false;
  while (at < bytes.length) {
    if (at + ENTRY_BYTES > bytes.length || bytes.readUInt32LE(at) !== ENTRY_SIGNATURE) {
      cut = true;
      break;
    }
    const nameStart = at + ENTRY_BYTES;
    const extraStart = nameStart + bytes.readUInt16LE(at + 28);
    const extraEnd = extraStart + bytes.readUInt16LE(at + 30);
    const next = extraEnd + bytes.readUInt16LE(at + 32);
    if (next > bytes.length) {
      cut = true;
      break;
    }
    const nameBytes = bytes.subarray(nameStart, extraStart);
    const extra = bytes.subarray(extraStart, extraEnd);
    const utf8 = (bytes.readUInt16LE(at + 8) & UTF8_NAME_FLAG) !== 0;
    const sizes = entrySizes(extra, bytes.readUInt32LE(at + 24), bytes.readUInt32LE(at + 20));
    count += 1;
    onEntry({
      index: count,
      name: nameBytes.toString(utf8 ? 'utf8' : 'latin1'),
      rawName: nameBytes.toString('latin1'),
      utf8,
      extraName: unicodePathName(extra),
      link: bytes[at + 5] === UNIX_HOST
        && ((bytes.readUInt32LE(at + 38) >>> 16) & MODE_TYPE_BITS) === LINK_MODE,
      uncompressed: sizes.uncompressed,
      compressed: sizes.compressed,
    });
    at = next;
  }
  let problem = null;
  if (cut) {
    problem = `the ZIP central directory could not be read after entry ${count}`;
  } else if (count !== directory.total) {
    problem = `the ZIP central directory holds ${count} entries, but its end record says `
      + `${directory.total}`;
  }
  return { count, read: true, problem };
}

/**
 * Why an entry name is unsafe to extract, or null: it starts with a drive letter (C:), it is
 * an absolute path (it starts with / or \), or one of its parts between / or \ is `..`.
 * @param {string} name  the name; for the main name one character for each byte
 * @returns {string | null}  the fixed note
 */
function unsafePathNote(name) {
  if (/^[A-Za-z]:/.test(name)) {
    return `the name starts with a drive letter, ${OUTSIDE}`;
  }
  if (/^[\\/]/.test(name)) {
    return `the name is an absolute path, ${OUTSIDE}`;
  }
  if (name.split(/[\\/]/).includes('..')) {
    return `the name holds a .. part, ${OUTSIDE}`;
  }
  return null;
}

/**
 * True when a name read as UTF-8 holds a control character or a hidden character
 * (scan-common.mjs HIDDEN_RANGES).
 * @param {string} name
 * @returns {boolean}
 */
function hasHiddenCharacter(name) {
  for (const char of name) {
    const codePoint = char.codePointAt(0);
    if (isControlCodePoint(codePoint) || isHiddenCodePoint(codePoint)) {
      return true;
    }
  }
  return false;
}

/**
 * The bytes of a name read as UTF-8. Info-ZIP unzip on Linux and the macOS tools write UTF-8
 * names without the UTF-8 flag, and a program that shows a name as UTF-8 shows each valid
 * sequence in it, also next to bytes that are not valid. Bytes that are not part of a valid
 * sequence become U+FFFD, which is neither a control character nor a hidden character. So in a
 * name of an old code page, where the bytes 0x80 to 0xFF can be letters, such a byte counts
 * only as part of a valid sequence.
 * @param {string} rawName  one character for each byte of the name
 * @returns {string}
 */
function utf8Reading(rawName) {
  return Buffer.from(rawName, 'latin1').toString('utf8');
}

/**
 * The findings of rule (f) for one entry of readZipDirectory, all warnings with the place
 * `entry <index>` and an entry name as text:
 * - `zip-path`, at most one: an unsafe path in the main name, else in the Unicode Path name;
 *   else a symbolic link; else a control or hidden character in the main name or in the
 *   Unicode Path name. The main name is read as UTF-8, also without the UTF-8 flag
 *   (utf8Reading). The text is the name that has the sign, in that reading.
 * - `zip-ratio`: the entry claims at least MIN_RATIO_BYTES bytes and at least MIN_RATIO times
 *   its stored bytes (skipped when a size is not known).
 * @param {object} entry
 * @returns {object[]}  findings (makeFinding)
 */
export function entryFindings(entry) {
  const findings = [];
  const place = `entry ${entry.index}`;
  const extraName = typeof entry.extraName === 'string' ? entry.extraName : null;
  let note = unsafePathNote(entry.rawName);
  let shown = entry.name;
  if (note === null && extraName !== null) {
    note = unsafePathNote(extraName);
    shown = extraName;
  }
  if (note === null && entry.link) {
    note = 'the entry is a symbolic link, so extracting it can make a link to a place outside '
      + 'the target folder';
    shown = entry.name;
  }
  if (note === null) {
    const readable = entry.utf8 ? entry.name : utf8Reading(entry.rawName);
    const inMain = hasHiddenCharacter(readable);
    if (inMain || (extraName !== null && hasHiddenCharacter(extraName))) {
      note = 'the name holds a hidden character or a control character, which can make it look '
        + 'like another name';
      shown = inMain ? readable : extraName;
    }
  }
  if (note !== null) {
    findings.push(makeFinding('zip-path', 'warning', place, 1, note, shown));
  }
  const { uncompressed, compressed } = entry;
  if (uncompressed !== null && compressed !== null && uncompressed >= MIN_RATIO_BYTES
    && uncompressed >= MIN_RATIO * compressed) {
    const ratio = Math.floor(uncompressed / Math.max(compressed, 1));
    findings.push(makeFinding('zip-ratio', 'warning', place, 1,
      `the entry claims ${uncompressed} bytes from ${compressed} stored bytes, a ratio of `
        + `${ratio} to 1: a sign of an archive that fills the disk when it is extracted`,
      entry.name));
  }
  return findings;
}

/**
 * Rule (f) for a whole archive with little memory: reads the directory (readZipDirectory),
 * keeps the first MAX_FINDINGS_PER_RULE findings of each rule (entryFindings) and counts the
 * rest. All findings of rule (f) are warnings.
 * @param {(position: number, length: number) => Promise<Uint8Array>} readAt
 * @param {number} fileSize
 * @returns {Promise<{findings: object[], leftOut: Record<string, number>, count: number,
 *   read: boolean, problem: string | null}>}  leftOut: the number of findings left out, for
 *   each rule that has more
 */
export async function scanZipArchive(readAt, fileSize) {
  const findings = [];
  const kept = new Map();
  const leftOut = {};
  const directory = await readZipDirectory(readAt, fileSize, (entry) => {
    for (const finding of entryFindings(entry)) {
      const size = kept.get(finding.rule) ?? 0;
      if (size < MAX_FINDINGS_PER_RULE) {
        kept.set(finding.rule, size + 1);
        findings.push(finding);
      } else {
        leftOut[finding.rule] = (leftOut[finding.rule] ?? 0) + 1;
      }
    }
  });
  return { findings, leftOut, ...directory };
}
