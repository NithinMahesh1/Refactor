// Rules of the safety scan that use the name and the type of the file: (a) the type from the
// first bytes does not match the name ending, (b) the file is a program or a script (a fact,
// not a warning), and (e) hidden characters in the name. Pure functions; nothing here reads a
// file.

import { hiddenNote, isControlCodePoint, isHiddenCodePoint, makeFinding } from './scan-common.mjs';

// The types (from lib/magic.mjs) that a file with this name ending should have.
const EXPECTED_TYPES = new Map([
  ...['pdf'].map((ending) => [ending, ['pdf']]),
  ...['png'].map((ending) => [ending, ['png']]),
  ...['jpg', 'jpeg'].map((ending) => [ending, ['jpeg']]),
  ...['gz', 'tgz'].map((ending) => [ending, ['gzip']]),
  ...['zip', 'jar', 'apk', 'docx', 'xlsx', 'pptx', 'odt', 'epub']
    .map((ending) => [ending, ['zip']]),
  ...['sqlite', 'sqlite3'].map((ending) => [ending, ['sqlite']]),
  ...['class'].map((ending) => [ending, ['java-class']]),
  ...['exe', 'dll', 'sys', 'scr', 'efi', 'ocx', 'cpl'].map((ending) => [ending, ['pe', 'mz']]),
  ...['so'].map((ending) => [ending, ['elf']]),
  ...['dylib'].map((ending) => [ending, ['macho', 'macho-universal']]),
  ...['sh', 'bash', 'py', 'pl', 'rb', 'js', 'mjs', 'cjs', 'ps1']
    .map((ending) => [ending, ['script', 'text']]),
  ...['txt', 'md', 'csv', 'json', 'xml', 'html', 'htm', 'svg', 'yml', 'yaml', 'ini', 'log',
    'css', 'bat', 'cmd', 'vbs'].map((ending) => [ending, ['text']]),
]);

// Name endings of data files whose type lib/magic.mjs does not know. Such a file must not be a
// program or a script.
const DATA_ENDINGS = new Set(['gif', 'bmp', 'webp', 'tif', 'tiff', 'ico', 'mp3', 'mp4', 'm4a',
  'wav', 'avi', 'mov', 'mkv', 'flac', 'ogg', 'doc', 'xls', 'ppt', 'rtf', '7z', 'rar', 'tar',
  'iso', 'xz', 'bz2']);

// The types of programs and scripts, with the fixed text of their fact line (rule b).
const PROGRAM_NOTES = new Map([
  ['pe', 'the file is a Windows program or library (PE)'],
  ['mz', 'the file is a DOS or Windows program (MZ)'],
  ['elf', 'the file is a Linux or Unix program or library (ELF)'],
  ['macho', 'the file is a macOS program or library (Mach-O)'],
  ['macho-universal', 'the file is a macOS program or library for more than one processor '
    + '(Mach-O)'],
  ['java-class', 'the file is compiled Java code (a class file)'],
  ['script', 'the file is a script: its first line names the program that runs it'],
]);

// Compressed formats whose type lib/magic.mjs does not know, by their first bytes (a byte
// array at an offset): very high entropy is normal for them.
const COMPRESSED_STARTS = [
  [0, [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]], // 7z
  [0, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00]], // xz
  [0, [0x42, 0x5a, 0x68]], // bzip2
  [0, [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07]], // rar
  [0, [0x28, 0xb5, 0x2f, 0xfd]], // zstd
  [0, [0x04, 0x22, 0x4d, 0x18]], // lz4
  [0, [0x4d, 0x53, 0x43, 0x46]], // cab
  [0, [0x47, 0x49, 0x46, 0x38]], // gif
  [8, [0x57, 0x45, 0x42, 0x50]], // webp (after RIFF and a size)
  [4, [0x66, 0x74, 0x79, 0x70]], // mp4, mov, heic and avif (ftyp)
  [0, [0x1a, 0x45, 0xdf, 0xa3]], // mkv and webm
  [0, [0x4f, 0x67, 0x67, 0x53]], // ogg
  [0, [0x66, 0x4c, 0x61, 0x43]], // flac
  [0, [0x49, 0x44, 0x33]], // mp3 with a tag
  [0, [0x77, 0x4f, 0x46, 0x46]], // woff
  [0, [0x77, 0x4f, 0x46, 0x32]], // woff2
];

/**
 * True when the first bytes show a compressed format that lib/magic.mjs does not know (7z,
 * xz, bzip2, rar, zstd, lz4, cab, gif, webp, mp4 and other ftyp files, mkv, ogg, flac, mp3
 * with a tag, woff and woff2). For webp the first bytes must also be RIFF.
 * @param {Uint8Array} head  the first bytes of the file
 * @returns {boolean}
 */
export function isCompressedFormat(head) {
  return COMPRESSED_STARTS.some(([offset, bytes]) => {
    const riff = offset !== 8 || (head[0] === 0x52 && head[1] === 0x49 && head[2] === 0x46
      && head[3] === 0x46);
    return riff && bytes.every((value, i) => head[offset + i] === value);
  });
}

/**
 * The name ending in lower case: the text after the last full stop of the name, after white
 * space (also a no-break space) and full stops at the end of the name are left out (a person
 * reads `report.pdf ` as a .pdf file, and Windows removes them). A name without a full stop,
 * or with a full stop at its end only, has no ending (null).
 * @param {string} name  the base name of the file
 * @returns {string | null}
 */
export function nameEnding(name) {
  const trimmed = name.replace(/[\s.]+$/u, '');
  const dot = trimmed.lastIndexOf('.');
  if (dot < 0 || dot === trimmed.length - 1) {
    return null;
  }
  return trimmed.slice(dot + 1).toLowerCase();
}

/**
 * The findings of rules (a) and (b).
 * (a) `type-mismatch` (a warning): the name ending is in EXPECTED_TYPES, the type is not
 * `unknown` or `empty`, and the type is not one of the expected types; or the name ending is
 * in DATA_ENDINGS and the type is a program or a script.
 * (b) `program` (a fact): the type is a program or a script (pe, mz, elf, macho,
 * macho-universal, java-class, script). For a script the finding shows the interpreter text.
 * @param {string} name  the base name of the file
 * @param {string} type  the type from identifyBytes
 * @param {object} details  the details from identifyBytes
 * @returns {object[]}  findings (makeFinding)
 */
export function typeFindings(name, type, details) {
  const findings = [];
  const ending = nameEnding(name);
  const expected = ending === null ? undefined : EXPECTED_TYPES.get(ending);
  const knownType = type !== 'unknown' && type !== 'empty';
  const mismatch = (expected !== undefined && knownType && !expected.includes(type))
    || (ending !== null && DATA_ENDINGS.has(ending) && PROGRAM_NOTES.has(type));
  if (mismatch) {
    findings.push(makeFinding('type-mismatch', 'warning', 'file', 1,
      `the name ends in .${ending}, but the first bytes show the type ${type}`));
  }
  if (PROGRAM_NOTES.has(type)) {
    const interpreter = type === 'script' && typeof details.interpreter === 'string'
      ? details.interpreter
      : null;
    findings.push(makeFinding('program', 'fact', 'file', 1, PROGRAM_NOTES.get(type),
      interpreter));
  }
  return findings;
}

/**
 * The findings of rule (e) for the name: one `hidden-character` warning (place 'name') for
 * each different hidden character or control character in the name, in the order of their
 * first place, with the number of times it is there.
 * @param {string} name  the base name of the file
 * @returns {object[]}  findings (makeFinding)
 */
export function nameFindings(name) {
  const counts = new Map();
  for (const char of name) {
    const codePoint = char.codePointAt(0);
    if (isControlCodePoint(codePoint) || isHiddenCodePoint(codePoint)) {
      counts.set(codePoint, (counts.get(codePoint) ?? 0) + 1);
    }
  }
  return [...counts].map(([codePoint, count]) =>
    makeFinding('hidden-character', 'warning', 'name', count, hiddenNote(codePoint)));
}
