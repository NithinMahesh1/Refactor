// Tests of rule (f) of safety-scan.mjs: unsafe entries and very high compression ratios in a
// ZIP archive, read from its central directory. The other rules: safety-scan.test.mjs and
// safety-scan-content.test.mjs.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { main } from '../skills/rea/scripts/safety-scan.mjs';
import { limitFindings, makeFinding } from '../skills/rea/scripts/lib/scan-common.mjs';
import {
  entryFindings, readZipDirectory, scanZipArchive,
} from '../skills/rea/scripts/lib/scan-zip.mjs';

const MIB = 1024 * 1024;
const NOT_DECODED = 'compressed, encrypted or encoded content was not decoded';
const NOT_TEXT = 'the content was not examined for hidden characters, because it is not UTF-8 text';
const NOT_EXTRACTED = 'the files inside the ZIP archive were not extracted or examined';
const NOT_FOUND = 'the ZIP central directory was not found';
const EXAMINED_ZIP = 'first 4096 bytes for the type; all bytes for the digest; the first 64 MiB '
  + 'for entropy and strings; the file name; the central directory of the ZIP archive';
const OUTSIDE = 'so extracting it can write outside the target folder';
const DOTS = `the name holds a .. part, ${OUTSIDE}`;
const ABSOLUTE = `the name is an absolute path, ${OUTSIDE}`;
const DRIVE = `the name starts with a drive letter, ${OUTSIDE}`;
const LINK = 'the entry is a symbolic link, so extracting it can make a link to a place outside '
  + 'the target folder';
const HIDDEN = 'the name holds a hidden character or a control character, which can make it look '
  + 'like another name';

/**
 * Calls `fn` with a new temporary folder and removes the folder afterwards.
 * @param {(dir: string) => Promise<void> | void} fn
 * @returns {Promise<void>}
 */
async function withTempDir(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'refactor-test-'));
  try {
    await fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Writes `bytes` to a file named `name` in `dir`, scans it with main() and returns the record.
 * @param {string} dir
 * @param {string} name
 * @param {Uint8Array} bytes
 * @returns {Promise<object>}
 */
async function scanFile(dir, name, bytes) {
  const filePath = path.join(dir, name);
  fs.writeFileSync(filePath, bytes);
  const { exitCode, output } = await main([filePath]);
  assert.strictEqual(exitCode, 0, output);
  return JSON.parse(output);
}

/**
 * Builds a ZIP archive. The local headers hold no data: the scan reads the central directory
 * only. Entry options: `utf8` (flag 0x0800), `extra` (a Buffer added to the extra field),
 * `mode` (a Unix mode in the external attributes, with the Unix host in "version made by").
 * Archive options: `zip64` (every entry keeps its sizes in a ZIP64 extra field, and the archive
 * has a ZIP64 end record and locator); `only` (with zip64: the one end record field that is
 * set to its "see ZIP64" value: 'count', 'size' or 'offset'; default all three); `total` (the
 * count of the end records); `comment` (the archive comment).
 * @param {{name: string, compressed: number, uncompressed: number, utf8?: boolean,
 *   extra?: Buffer, mode?: number}[]} entries
 * @param {{zip64?: boolean, only?: string, total?: number, comment?: string}} [options]
 * @returns {Buffer}
 */
function buildZip(entries, { zip64 = false, only = 'all', total = entries.length,
  comment = '' } = {}) {
  const parts = [];
  const centrals = [];
  let offset = 0;
  for (const entry of entries) {
    const name = Buffer.from(entry.name, entry.utf8 ? 'utf8' : 'latin1');
    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(name.length, 26);
    parts.push(local, name);
    const sizes = Buffer.alloc(zip64 ? 20 : 0);
    if (zip64) {
      sizes.writeUInt16LE(0x0001, 0);
      sizes.writeUInt16LE(16, 2);
      sizes.writeBigUInt64LE(BigInt(entry.uncompressed), 4);
      sizes.writeBigUInt64LE(BigInt(entry.compressed), 12);
    }
    const extra = Buffer.concat([sizes, entry.extra ?? Buffer.alloc(0)]);
    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(entry.mode === undefined ? 45 : 0x0300 + 45, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(entry.utf8 ? 0x0800 : 0, 8);
    central.writeUInt16LE(8, 10);
    central.writeUInt32LE(zip64 ? 0xffffffff : entry.compressed, 20);
    central.writeUInt32LE(zip64 ? 0xffffffff : entry.uncompressed, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(extra.length, 30);
    central.writeUInt32LE(entry.mode === undefined ? 0 : (entry.mode << 16) >>> 0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name, extra);
    offset += local.length + name.length;
  }
  const directory = Buffer.concat(centrals);
  parts.push(directory);
  if (zip64) {
    const record = Buffer.alloc(56);
    record.writeUInt32LE(0x06064b50, 0);
    record.writeBigUInt64LE(44n, 4);
    record.writeUInt16LE(45, 12);
    record.writeUInt16LE(45, 14);
    record.writeBigUInt64LE(BigInt(total), 24);
    record.writeBigUInt64LE(BigInt(total), 32);
    record.writeBigUInt64LE(BigInt(directory.length), 40);
    record.writeBigUInt64LE(BigInt(offset), 48);
    const locator = Buffer.alloc(20);
    locator.writeUInt32LE(0x07064b50, 0);
    locator.writeBigUInt64LE(BigInt(offset + directory.length), 8);
    locator.writeUInt32LE(1, 16);
    parts.push(record, locator);
  }
  const big = (field) => zip64 && (only === 'all' || only === field);
  const commentBytes = Buffer.from(comment, 'latin1');
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(big('count') ? 0xffff : total, 8);
  end.writeUInt16LE(big('count') ? 0xffff : total, 10);
  end.writeUInt32LE(big('size') ? 0xffffffff : directory.length, 12);
  end.writeUInt32LE(big('offset') ? 0xffffffff : offset, 16);
  end.writeUInt16LE(commentBytes.length, 20);
  parts.push(end, commentBytes);
  return Buffer.concat(parts);
}

/**
 * A reader for readZipDirectory over the bytes in memory.
 * @param {Buffer} bytes
 * @returns {(position: number, length: number) => Promise<Buffer>}
 */
function readerOf(bytes) {
  return async (position, length) => bytes.subarray(position, position + length);
}

/**
 * Reads the directory of an archive in memory; the result also holds the list of entries.
 * @param {Buffer} bytes
 * @returns {Promise<{count: number, read: boolean, problem: string | null, entries: object[]}>}
 */
async function readEntries(bytes) {
  const entries = [];
  const result = await readZipDirectory(readerOf(bytes), bytes.length,
    (entry) => entries.push(entry));
  return { ...result, entries };
}

/**
 * An entry as readZipDirectory gives it, with a plain name and no other sign.
 * @param {number} index
 * @param {string} name
 * @param {number | null} [uncompressed]
 * @param {number | null} [compressed]
 * @returns {object}
 */
function plainEntry(index, name, uncompressed = 1, compressed = 1) {
  return { index, name, rawName: name, utf8: false, extraName: null, link: false, uncompressed,
    compressed };
}

/**
 * An Info-ZIP Unicode Path extra field (0x7075): version 1, a CRC-32 (here 0), the name.
 * @param {string} name
 * @returns {Buffer}
 */
function unicodePath(name) {
  const text = Buffer.from(name, 'utf8');
  const head = Buffer.alloc(9);
  head.writeUInt16LE(0x7075, 0);
  head.writeUInt16LE(5 + text.length, 2);
  head.writeUInt8(1, 4);
  return Buffer.concat([head, text]);
}

test('readZipDirectory gives each entry of the central directory with its names and sizes',
  async () => {
    const bytes = buildZip([
      { name: 'a.txt', compressed: 10, uncompressed: 20 },
      { name: 'dir/\u00e9.txt', compressed: 1, uncompressed: 1, utf8: true },
      { name: 'old\u00e9', compressed: 3, uncompressed: 3, extra: unicodePath('new.txt') },
    ]);
    assert.deepStrictEqual(await readEntries(bytes), {
      count: 3,
      read: true,
      problem: null,
      entries: [
        { ...plainEntry(1, 'a.txt', 20, 10) },
        { ...plainEntry(2, 'dir/\u00e9.txt'), rawName: 'dir/\u00c3\u00a9.txt', utf8: true },
        { ...plainEntry(3, 'old\u00e9', 3, 3), extraName: 'new.txt' },
      ],
    });
  });

test('entry names with .., an absolute path or a drive letter are warnings', () => {
  const names = ['../evil.txt', 'a/../../b.txt', 'a\\..\\b.txt', '/etc/x', '\\windows\\x',
    'C:/x.txt', 'c:\\x', 'safe/dir/file.txt', '..foo/bar', 'a..b', 'dir/..txt'];
  const found = names.flatMap((name, i) => entryFindings(plainEntry(i + 1, name)));
  assert.deepStrictEqual(found, [
    makeFinding('zip-path', 'warning', 'entry 1', 1, DOTS, '../evil.txt'),
    makeFinding('zip-path', 'warning', 'entry 2', 1, DOTS, 'a/../../b.txt'),
    makeFinding('zip-path', 'warning', 'entry 3', 1, DOTS, 'a\\..\\b.txt'),
    makeFinding('zip-path', 'warning', 'entry 4', 1, ABSOLUTE, '/etc/x'),
    makeFinding('zip-path', 'warning', 'entry 5', 1, ABSOLUTE, '\\windows\\x'),
    makeFinding('zip-path', 'warning', 'entry 6', 1, DRIVE, 'C:/x.txt'),
    makeFinding('zip-path', 'warning', 'entry 7', 1, DRIVE, 'c:\\x'),
  ]);
});

test('links, hidden characters and the Unicode Path name of an entry are examined', () => {
  const cases = [
    [{ ...plainEntry(1, 'link'), link: true }, LINK, 'link'],
    [{ ...plainEntry(2, 'invoice\u202etxt.exe'), utf8: true }, HIDDEN, 'invoice\ufffdtxt.exe'],
    [plainEntry(3, 'bell\u0007.txt'), HIDDEN, 'bell\ufffd.txt'],
    [{ ...plainEntry(4, 'safe.txt'), extraName: '../../evil.txt' }, DOTS, '../../evil.txt'],
    [{ ...plainEntry(5, 'safe.txt'), extraName: 'a\u200bb.txt' }, HIDDEN, 'a\ufffdb.txt'],
  ];
  for (const [entry, note, text] of cases) {
    assert.deepStrictEqual(entryFindings(entry),
      [makeFinding('zip-path', 'warning', `entry ${entry.index}`, 1, note, text)], text);
  }
  // A name that is not marked as UTF-8 can be in an old code page, where the bytes 0x80 to 0xFF
  // can be letters (0x82 and 0xAD are letters there). Such a lone byte is not valid UTF-8, so it
  // does not count; 0x00 to 0x1F and 0x7F do.
  for (const name of ['caf\u00ad', 'caf\u0082', 'caf\u009b']) {
    assert.deepStrictEqual(entryFindings(plainEntry(6, name)), [], name);
  }
  assert.deepStrictEqual(entryFindings(plainEntry(8, 'del\u007f')).map((f) => f.note), [HIDDEN]);
  // A name without the flag is read as UTF-8 too (unzip on Linux and the macOS tools write
  // names so). A byte that is not valid UTF-8 does not hide a valid sequence, and a byte order
  // mark at the start counts.
  const raw = Buffer.from('invoice\u202etxt.exe', 'utf8').toString('latin1');
  assert.deepStrictEqual(entryFindings(plainEntry(9, raw)),
    [makeFinding('zip-path', 'warning', 'entry 9', 1, HIDDEN, 'invoice\ufffdtxt.exe')]);
  assert.deepStrictEqual(entryFindings(plainEntry(10, `${raw}\u00ff`)),
    [makeFinding('zip-path', 'warning', 'entry 10', 1, HIDDEN, 'invoice\ufffdtxt.exe\ufffd')]);
  const bom = Buffer.from('\ufeffc.txt', 'utf8').toString('latin1');
  assert.deepStrictEqual(entryFindings(plainEntry(11, bom)),
    [makeFinding('zip-path', 'warning', 'entry 11', 1, HIDDEN, '\ufffdc.txt')]);
  assert.deepStrictEqual(entryFindings({ ...plainEntry(7, 'safe.txt'), extraName: 'b.txt' }), []);
});

test('an entry that claims 1 MiB or more at 100 times its stored size is a warning', () => {
  const sizes = [[10 * MIB, 1024], [MIB, 10485], [MIB, 10486], [MIB - 1, 0], [MIB, 0],
    [null, 5], [5 * MIB, null]];
  const found = sizes.flatMap(([uncompressed, compressed], i) =>
    entryFindings(plainEntry(i + 1, `f${i}`, uncompressed, compressed)));
  assert.deepStrictEqual(found.map((f) => [f.rule, f.place, f.text]),
    [['zip-ratio', 'entry 1', 'f0'], ['zip-ratio', 'entry 2', 'f1'],
      ['zip-ratio', 'entry 5', 'f4']]);
  assert.strictEqual(found[0].note, 'the entry claims 10485760 bytes from 1024 stored bytes, a '
    + 'ratio of 10240 to 1: a sign of an archive that fills the disk when it is extracted');
  assert.ok(found[2].note.includes('a ratio of 1048576 to 1'));
});

test('the files of a real archive: links and hidden names come from the directory', async () => {
  const bytes = buildZip([
    { name: 'link', compressed: 4, uncompressed: 4, mode: 0o120777 },
    { name: 'file', compressed: 4, uncompressed: 4, mode: 0o100644 },
    { name: 'invoice\u202etxt.exe', compressed: 4, uncompressed: 4, utf8: true },
    { name: 'safe.txt', compressed: 5, uncompressed: 5, extra: unicodePath('../../evil.txt') },
    { name: '\ufeffa.txt', compressed: 5, uncompressed: 5, utf8: true },
    { name: 'b.txt', compressed: 5, uncompressed: 5, extra: unicodePath('\ufeffb.txt') },
  ]);
  const { entries } = await readEntries(bytes);
  assert.deepStrictEqual(entries.map((e) => [e.link, e.utf8, e.extraName]),
    [[true, false, null], [false, false, null], [false, true, null],
      [false, false, '../../evil.txt'], [false, true, null], [false, false, '\ufeffb.txt']]);
  // A byte order mark at the start of a name, also of a Unicode Path name, stays in it: it is a
  // hidden character.
  assert.strictEqual(entries[4].name, '\ufeffa.txt');
  await withTempDir(async (dir) => {
    const out = await scanFile(dir, 'u.zip', bytes);
    assert.deepStrictEqual(out.result.findings.map((f) => [f.rule, f.place, f.note, f.text]), [
      ['zip-path', 'entry 1', LINK, 'link'],
      ['zip-path', 'entry 3', HIDDEN, 'invoice\ufffdtxt.exe'],
      ['zip-path', 'entry 4', DOTS, '../../evil.txt'],
      ['zip-path', 'entry 5', HIDDEN, '\ufffda.txt'],
      ['zip-path', 'entry 6', HIDDEN, '\ufffdb.txt'],
    ]);
  });
});

test('ZIP64 sizes and the ZIP64 end record are read, also when only the offset needs it',
  async () => {
    const entries = [{ name: 'big.bin', compressed: 1000, uncompressed: 5 * 1024 * MIB },
      { name: 'small.txt', compressed: 7, uncompressed: 9 }];
    for (const only of ['all', 'count', 'size', 'offset']) {
      const read = await readEntries(buildZip(entries, { zip64: true, only }));
      assert.strictEqual(read.problem, null, only);
      assert.deepStrictEqual(read.entries.map((e) => [e.name, e.uncompressed, e.compressed]),
        [['big.bin', 5 * 1024 * MIB, 1000], ['small.txt', 9, 7]], only);
      assert.deepStrictEqual(read.entries.flatMap(entryFindings).map((f) => [f.rule, f.place]),
        [['zip-ratio', 'entry 1']], only);
    }
  });

test('a central directory that is missing, cut or too large is named', async () => {
  const good = buildZip([{ name: 'a.txt', compressed: 1, uncompressed: 1 },
    { name: 'b.txt', compressed: 1, uncompressed: 1 }]);
  for (const bytes of [good.subarray(0, 40), Buffer.alloc(10)]) {
    assert.deepStrictEqual(await readEntries(bytes),
      { count: 0, read: false, problem: NOT_FOUND, entries: [] });
  }
  // The name length of the second entry runs past the end of the directory.
  const cut = Buffer.from(good);
  const signature = Buffer.from([0x50, 0x4b, 0x01, 0x02]);
  const second = cut.indexOf(signature, cut.indexOf(signature) + 4);
  cut.writeUInt16LE(200, second + 28);
  const read = await readEntries(cut);
  assert.deepStrictEqual([read.count, read.read, read.problem], [1, true,
    'the ZIP central directory could not be read after entry 1']);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt32LE(16 * MIB + 1, 12);
  const size = 16 * MIB + 1 + end.length;
  const virtual = async (position, length) => {
    const out = Buffer.alloc(Math.max(0, Math.min(length, size - position)));
    end.copy(out, Math.max(0, size - end.length - position));
    return out;
  };
  assert.deepStrictEqual(await readZipDirectory(virtual, size, () => {}), { count: 0,
    read: false, problem: 'the ZIP central directory is larger than 16 MiB and was not read' });
});

test('all entries of the directory are read, whatever count the end record gives', async () => {
  const entries = [{ name: 'ok.txt', compressed: 5, uncompressed: 5 },
    { name: '../../evil.txt', compressed: 5, uncompressed: 5 }];
  for (const total of [0, 1, 3]) {
    const read = await readEntries(buildZip(entries, { total }));
    assert.deepStrictEqual([read.count, read.problem], [2, 'the ZIP central directory holds 2 '
      + `entries, but its end record says ${total}`], String(total));
  }
  // 65535 in the end record without a ZIP64 record: the size and the offset are used.
  const plain = await readEntries(buildZip(entries, { total: 0xffff }));
  assert.deepStrictEqual([plain.count, plain.read, plain.problem], [2, true,
    'the ZIP central directory holds 2 entries, but its end record says 65535']);
  await withTempDir(async (dir) => {
    const out = await scanFile(dir, 'a.zip', buildZip(entries, { total: 1 }));
    assert.strictEqual(out.result.verdict, 'warnings');
    assert.deepStrictEqual(out.result.findings.map((f) => [f.rule, f.place]),
      [['zip-path', 'entry 2']]);
    assert.deepStrictEqual(out.coverage.not_examined, [NOT_DECODED, NOT_TEXT, NOT_EXTRACTED,
      'the ZIP central directory holds 2 entries, but its end record says 1']);
  });
});

test('an archive comment and bytes after the archive do not hide the directory', async () => {
  const entries = [{ name: '../evil.txt', compressed: 5, uncompressed: 5 }];
  const commented = buildZip(entries, { comment: '0123456789abcdef0123456789abcdef01234567' });
  const after = Buffer.concat([buildZip(entries), Buffer.from('more bytes')]);
  for (const bytes of [commented, after]) {
    const read = await readEntries(bytes);
    assert.strictEqual(read.problem, null);
    assert.deepStrictEqual(read.entries.map((e) => e.name), ['../evil.txt']);
  }
});

test('a ZIP archive gets its findings and names what was not examined', async () => {
  await withTempDir(async (dir) => {
    const out = await scanFile(dir, 'a.zip', buildZip([
      { name: 'ok.txt', compressed: 5, uncompressed: 5 },
      { name: '../x.txt', compressed: 5, uncompressed: 5 },
      { name: 'bomb.bin', compressed: 2000, uncompressed: 500 * MIB },
    ]));
    assert.strictEqual(out.result.type, 'zip');
    assert.strictEqual(out.result.verdict, 'warnings');
    assert.deepStrictEqual(out.result.findings.map((f) => [f.rule, f.place, f.text]),
      [['zip-path', 'entry 2', '../x.txt'], ['zip-ratio', 'entry 3', 'bomb.bin']]);
    assert.strictEqual(out.coverage.examined, EXAMINED_ZIP);
    assert.deepStrictEqual(out.coverage.not_examined, [NOT_DECODED, NOT_TEXT, NOT_EXTRACTED]);
    const broken = await scanFile(dir, 'b.zip', Buffer.from([0x50, 0x4b, 0x03, 0x04, 1, 2, 3]));
    assert.deepStrictEqual(broken.coverage.not_examined, [NOT_DECODED, NOT_TEXT, NOT_EXTRACTED,
      NOT_FOUND]);
  });
});

test('scanZipArchive keeps 5 findings of each rule and counts the rest', async () => {
  const entries = Array.from({ length: 8 }, () => ({ name: '..', compressed: 0,
    uncompressed: 2 * MIB }));
  const bytes = buildZip(entries);
  const archive = await scanZipArchive(readerOf(bytes), bytes.length);
  assert.deepStrictEqual(archive.findings.map((f) => [f.rule, f.place]), [
    ['zip-path', 'entry 1'], ['zip-ratio', 'entry 1'], ['zip-path', 'entry 2'],
    ['zip-ratio', 'entry 2'], ['zip-path', 'entry 3'], ['zip-ratio', 'entry 3'],
    ['zip-path', 'entry 4'], ['zip-ratio', 'entry 4'], ['zip-path', 'entry 5'],
    ['zip-ratio', 'entry 5']]);
  assert.deepStrictEqual(archive.leftOut, { 'zip-path': 3, 'zip-ratio': 3 });
  assert.deepStrictEqual([archive.count, archive.read, archive.problem], [8, true, null]);
  const limited = limitFindings(archive.findings, archive.leftOut);
  assert.deepStrictEqual(limited.findings.filter((f) => f.place === 'file'), [
    makeFinding('zip-path', 'warning', 'file', 3, 'more findings of this rule are not listed'),
    makeFinding('zip-ratio', 'warning', 'file', 3, 'more findings of this rule are not listed')]);
  assert.strictEqual(limited.truncated, true);
  const one = limitFindings([makeFinding('ip-address', 'fact', 'offset 1', 1, 'x')],
    { 'ip-address': 2 });
  assert.deepStrictEqual(one.findings[1],
    makeFinding('ip-address', 'warning', 'file', 2, 'more findings of this rule are not listed'));
});

test('a ZIP archive with 65000 unsafe entries gives warnings, not an error', async () => {
  const entries = Array.from({ length: 65000 }, () => ({ name: '..', compressed: 0,
    uncompressed: 2 * MIB }));
  await withTempDir(async (dir) => {
    const out = await scanFile(dir, 'many.zip', buildZip(entries));
    assert.strictEqual(out.result.verdict, 'warnings');
    assert.strictEqual(out.result.findings.length, 12);
    assert.deepStrictEqual(out.result.findings.filter((f) => f.place === 'file')
      .map((f) => [f.rule, f.count]), [['zip-path', 64995], ['zip-ratio', 64995]]);
    assert.strictEqual(out.coverage.truncated, true);
  });
});
