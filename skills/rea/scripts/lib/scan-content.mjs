// Content rules of the safety scan: (c) blocks of very high entropy, (d) risky strings and
// (e) hidden characters in UTF-8 text. The caller gives the bytes in order; nothing here reads
// a file, and nothing here keeps more than a few KiB of them.

import { RULE_ORDER, hiddenNote, isHiddenCodePoint, makeFinding } from './scan-common.mjs';

// Rule (c): the bytes are cut into blocks of BLOCK_BYTES from the start. A last, shorter block
// counts when it holds at least MIN_LAST_BLOCK_BYTES. A block has very high entropy at
// ENTROPY_LIMIT bits per byte or more.
export const BLOCK_BYTES = 65536;
export const MIN_LAST_BLOCK_BYTES = 4096;
export const ENTROPY_LIMIT = 7.5;

// Rule (d): a base64 run has at least this many characters of A-Z, a-z, 0-9, + and /, with at
// least one upper-case letter, one lower-case letter and one digit.
export const MIN_BASE64_RUN = 256;

// Rule (d): at most this many different texts of one rule and kind are kept (so that a file
// with millions of different addresses needs little memory); further texts are not counted.
// Warnings and facts are kept apart, so a warning is never lost behind many facts.
export const MAX_KEPT_SIGNS = 1000;

// The coverage line when a text was not kept.
const NOT_KEPT = `more than ${MAX_KEPT_SIGNS} different texts of one rule were found; the rest `
  + 'were not listed or counted';

// No match of STRING_PATTERN is longer than this (each part of the pattern has a fixed
// largest length; the longest is a web address of about 1700 characters), so a match that
// starts this far before the end of the text read so far is complete, and the character after
// it is read too.
const TAIL_CHARS = 2048;

// The text before a match that the look-behind and the version check read.
const CONTEXT_CHARS = 16;

// Rule (d), web addresses: a scheme, a user name part, a host name with at least one full stop,
// a port and a path. No word boundary before the scheme: in many files the length of a string
// comes right before it, and that byte can be a letter or a digit.
const USER = /(?:[a-z0-9._~%!$&*+,;=:-]{1,64}@)?/.source;
const HOST = /[a-z0-9-]{1,63}(?:\.[a-z0-9-]{1,63}){1,8}(?::[0-9]{1,5})?/.source;
const URL_PATH = /(?:[\/?#][a-z0-9\-._~:\/?#[\]@!$&*+,;=%]{0,1000})?/.source;
const WEB = `(?:https?|ftp)://${USER}${HOST}${URL_PATH}`;

// A character that can go on a web address. After a path, such a character after the match
// shows that the pattern cut the address (a very long path, a parenthesis): see isCut.
const ADDRESS_CHAR = /[a-z0-9\-._~:\/?#[\]@!$&*+,;=%(]/i;

// Rule (d), IPv4 addresses: four numbers from 0 to 255 without a leading zero, not inside a
// longer row of numbers and full stops.
const OCTET = /(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])/.source;
const IP = `(?<![0-9.])${OCTET}(?:\\.${OCTET}){3}(?![0-9]|\\.[0-9])`;

// Rule (d), names of functions that write into another process or start code in it.
const INJECT = ['VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread', 'NtCreateThreadEx',
  'RtlCreateUserThread', 'QueueUserAPC', 'NtQueueApcThread', 'SetThreadContext',
  'NtUnmapViewOfSection', 'ZwUnmapViewOfSection', 'NtWriteVirtualMemory', 'SetWindowsHookEx',
  'process_vm_writev', 'task_for_pid', 'mach_vm_write'].join('|');

// Rule (d), commands that download something and run it. Each part ends within the text of
// one command line: the character classes hold only tab and printable ASCII.
const RUNNERS = '(?:ba|da|z|k)?sh|python[23]?|perl|ruby|node';
// curl or wget piped into a shell or an interpreter: also by its path, through env, and
// through sudo with options. No word boundary before curl and wget (see WEB).
const CURL = '(?:curl|wget)\\b[\\t -{}~]{1,200}\\|[\\t ]{0,8}'
  + '(?:sudo(?:[\\t ]{1,8}-[a-z]{1,10}){0,4}[\\t ]{1,8})?(?:(?:/usr)?/bin/)?(?:env[\\t ]{1,8})?'
  + `(?:${RUNNERS})\\b`;
// The output of curl or wget run as code: sh -c "$(curl ...)", eval "$(curl ...)",
// source <(curl ...), . <(curl ...) and bash <(curl ...).
const SUBST = '(?:\\b(?:ba|da|z|k)?sh[\\t ]{1,8}-c|\\beval)[\\t ]{1,8}["\']?\\$\\([\\t ]{0,8}'
  + '(?:curl|wget)\\b'
  + '|(?:\\bsource|(?<![a-z0-9_./-])\\.|\\b(?:ba|da|z|k)?sh)[\\t ]{1,8}<\\([\\t ]{0,8}'
  + '(?:curl|wget)\\b';
const DOWNLOADS = 'downloadstring|downloadfile|downloaddata|invoke-webrequest|'
  + 'invoke-restmethod|iwr|irm|net\\.webclient|start-bitstransfer';
const IEX = `\\b(?:iex|invoke-expression)\\b[\\t -~]{0,200}?\\b(?:${DOWNLOADS})\\b`;
const IEX_PIPE = `\\b(?:${DOWNLOADS})\\b[\\t -~]{0,200}?\\|[\\t ]{0,8}`
  + '(?:iex|invoke-expression)\\b';
const ENCODED = '\\b(?:powershell|pwsh)(?:\\.exe)?\\b[\\t -~]{0,100}?[\\t ][-/]'
  + '(?:e|ec|en|enc[a-z]{0,11})\\b';
const CERTUTIL = '\\bcertutil(?:\\.exe)?\\b[\\t -~]{0,100}?[\\t ][-/]urlcache\\b';
const BITSADMIN = '\\bbitsadmin(?:\\.exe)?\\b[\\t -~]{0,100}?[\\t ][-/]transfer\\b';
const REMOTE = '\\bmshta(?:\\.exe)?[\\t ]{1,8}["\']?(?:https?|javascript|vbscript):'
  + '|\\bregsvr32(?:\\.exe)?\\b[\\t -~]{0,100}?[-/]i:["\']?https?:'
  + '|\\brundll32(?:\\.exe)?[\\t ]{1,8}["\']?javascript:';

// The parts of the string pattern: the group name, the pattern, the rule, and the fixed note
// (for a web address, webKindAndNote gives the note).
const STRING_RULES = [
  ['web', WEB, 'web-address', 'a web address'],
  ['ip', IP, 'ip-address', 'an IPv4 address'],
  ['inject', INJECT, 'injection-name',
    'the name of a function that can write into another process or start code in it'],
  ['curl', CURL, 'download-run', 'a command that downloads a script and runs it at once'],
  ['subst', SUBST, 'download-run', 'a command that runs the output of a download as code'],
  ['iex', IEX, 'download-run', 'a PowerShell command that downloads text and runs it as code'],
  ['iexpipe', IEX_PIPE, 'download-run',
    'a PowerShell command that downloads text and runs it as code'],
  ['encoded', ENCODED, 'download-run',
    'a PowerShell command with an encoded command, which hides the code that it runs'],
  ['certutil', CERTUTIL, 'download-run', 'a certutil command that downloads a file'],
  ['bitsadmin', BITSADMIN, 'download-run', 'a bitsadmin command that downloads a file'],
  ['remote', REMOTE, 'download-run',
    'a command that makes a system program run code from a web address or from script text'],
];

// One pattern for all parts of rule (d); letter case is ignored.
const STRING_PATTERN_SOURCE = STRING_RULES
  .map(([group, source]) => `(?<${group}>${source})`).join('|');

// Hosts of standard names (XML name spaces and document types), not of downloads: web
// addresses on these hosts are not reported.
const SKIPPED_HOSTS = new Set(['www.w3.org', 'schemas.microsoft.com',
  'schemas.openxmlformats.org', 'schemas.xmlsoap.org', 'ns.adobe.com', 'purl.org']);

// Name endings of programs, installers, scripts and links: a web address of such a file is a
// warning. (Not js: almost every web page names script files. Not com: the path of an archive
// address often ends in a server name, such as www.example.com.)
const RISKY_ENDINGS = new Set(['exe', 'dll', 'scr', 'pif', 'cpl', 'msc', 'msi', 'msix',
  'appx', 'lnk', 'bat', 'cmd', 'ps1', 'vbs', 'vbe', 'jse', 'wsf', 'hta', 'jar', 'apk', 'sh',
  'py', 'elf', 'so', 'dylib', 'dmg', 'pkg', 'deb', 'rpm', 'appimage']);

// A version number, not an address: right after `v`, or after `version` and at most two
// characters that are not letters or digits (for example `Version=1.0.0.0`).
const VERSION_BEFORE = /(?:\bv|version[^a-z0-9]{0,2})$/i;

/**
 * The Shannon entropy of the counts of the 256 byte values, in bits per byte.
 * @param {Uint32Array} counts
 * @param {number} total  the sum of the counts
 * @returns {number}
 */
function entropyOfCounts(counts, total) {
  let bits = 0;
  for (let value = 0; value < 256; value++) {
    if (counts[value] > 0) {
      const share = counts[value] / total;
      bits -= share * Math.log2(share);
    }
  }
  return bits;
}

/**
 * The Shannon entropy of the bytes, in bits per byte: from 0 (one value only) to 8 (each of the
 * 256 values equally often). 0 for no bytes.
 * @param {Uint8Array} bytes
 * @returns {number}
 */
export function entropyOf(bytes) {
  if (bytes.length === 0) {
    return 0;
  }
  const counts = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) {
    counts[bytes[i]] += 1;
  }
  return entropyOfCounts(counts, bytes.length);
}

/**
 * The part of a web address between `//` and the path: user name part, host and port.
 * @param {string} address
 * @returns {string}
 */
function authorityOf(address) {
  const rest = address.slice(address.indexOf('//') + 2);
  const end = rest.search(/[\/?#]/);
  return end === -1 ? rest : rest.slice(0, end);
}

/**
 * The host name of a web address that STRING_PATTERN found, in lower case: after the last @ of
 * the user name part, and without the port.
 * @param {string} address
 * @returns {string}
 */
function hostOf(address) {
  const authority = authorityOf(address);
  return authority.slice(authority.lastIndexOf('@') + 1).split(':')[0].toLowerCase();
}

/**
 * The kind and the note of a web address, in this order of the checks: a warning when the
 * last part of its path ends in the name ending of a program, an installer, a script or a link
 * (RISKY_ENDINGS; the query and the fragment are not part of the path); when its host is an
 * IPv4 address whose first number is not 0 or 127 (this computer); when it has a user name
 * part (it can hide the real server name); when `cut` is true (its end was not read). Else a
 * fact: most programs and documents hold web addresses of help pages and of name spaces.
 * @param {string} address
 * @param {boolean} cut  the pattern cut the address, so that its end is not known (isCut)
 * @returns {{kind: 'warning' | 'fact', note: string}}
 */
function webKindAndNote(address, cut) {
  const rest = address.slice(address.indexOf('//') + 2);
  const pathStart = rest.search(/[\/?#]/);
  const urlPath = pathStart === -1 ? '' : rest.slice(pathStart).split(/[?#]/)[0];
  const last = urlPath.slice(urlPath.lastIndexOf('/') + 1);
  const dot = last.lastIndexOf('.');
  if (dot > 0 && RISKY_ENDINGS.has(last.slice(dot + 1).toLowerCase())) {
    return {
      kind: 'warning',
      note: 'a web address of a program or a script: a program can download it and run it',
    };
  }
  const host = hostOf(address);
  const first = Number(host.slice(0, host.indexOf('.')));
  if (/^[0-9]+(?:\.[0-9]+){3}$/.test(host) && first !== 0 && first !== 127) {
    return {
      kind: 'warning',
      note: 'a web address with an IPv4 address in place of a server name',
    };
  }
  if (authorityOf(address).includes('@')) {
    return {
      kind: 'warning',
      note: 'a web address with a user name part, which can hide the real server name',
    };
  }
  if (cut) {
    return {
      kind: 'warning',
      note: 'a web address that is too long or too unusual to read to its end',
    };
  }
  return { kind: 'fact', note: 'a web address' };
}

/**
 * True when the pattern cut a web address, so that its end is not known. After a path, any
 * character that can go on an address shows a cut (ADDRESS_CHAR). After a host and a port,
 * only these do: a full stop with a host character, an underscore, a percent sign or a byte of
 * 0x80 or more; a colon with a digit; or a host character, an underscore, an at sign or a
 * percent sign. A browser reads a label with a non-ASCII letter as part of the host, and it
 * decodes a percent sign with two hex digits in the host. A mark that ends a sentence, or any
 * other character, ends the address. A non-ASCII character right after the host is no cut:
 * it is often a quotation mark.
 * @param {string} address  the matched text, before marks at its end are cut
 * @param {string} next  the two characters after the match ('' at the end of the text)
 * @returns {boolean}
 */
function isCut(address, next) {
  const inPath = /[\/?#]/.test(address.slice(address.indexOf('//') + 2));
  return inPath
    ? ADDRESS_CHAR.test(next.charAt(0))
    : /^(?:\.[a-z0-9\x80-\xff_%-]|:[0-9]|[a-z0-9_@%-])/i.test(next);
}

/**
 * True when an IPv4 match is not reported: its first number is 0, 127 or 255 (this computer,
 * or a mask); it starts with 1.3 or 2.5 (the form of an object identifier of certificates and
 * of network management, for example 2.5.29.17); or the text before it makes it a version
 * number.
 * @param {string} address
 * @param {string} before  the text just before the match
 * @returns {boolean}
 */
function skipAddress(address, before) {
  const [first, second] = address.split('.').map(Number);
  return first === 0 || first === 127 || first === 255 || (first === 1 && second === 3)
    || (first === 2 && second === 5) || VERSION_BEFORE.test(before);
}

/**
 * The character of one UTF-16LE code unit in the stream of wide text: the code unit itself
 * when it is a tab or printable ASCII, else 0 (which no part of the pattern matches).
 * @param {number} low  the byte at the even offset
 * @param {number} high  the byte after it
 * @returns {number}
 */
function wideChar(low, high) {
  if (high === 0 && (low === 0x09 || (low >= 0x20 && low <= 0x7e))) {
    return low;
  }
  return 0;
}

/**
 * Makes the matcher of rule (d) for one stream of characters (the bytes as single characters,
 * or the UTF-16LE characters at even offsets). It finds each match once, as one pass over the
 * whole text would: a match can start in one part and end in a later part.
 * @param {number} stride  bytes for each character: 1 or 2
 * @param {(key: string, rule: string, kind: string, note: string, offset: number,
 *   text: string | null) => void} onSign
 * @returns {{push: (text: string, final: boolean) => void}}
 */
function createStringMatcher(stride, onSign) {
  const pattern = new RegExp(STRING_PATTERN_SOURCE, 'gi');
  let buffer = '';
  let bufferStart = 0;
  let next = 0;
  const run = { length: 0, start: 0, upper: false, lower: false, digit: false };

  function endRun() {
    if (run.length >= MIN_BASE64_RUN && run.upper && run.lower && run.digit) {
      const offset = run.start * stride;
      onSign(`base64-run ${offset}`, 'base64-run', 'warning', `a run of ${run.length} base64 `
        + 'characters: encoded data can hide a program or a command', offset, null);
    }
    run.length = 0;
    run.upper = false;
    run.lower = false;
    run.digit = false;
  }

  function countBase64(text, startIndex) {
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      const upper = c >= 0x41 && c <= 0x5a;
      const lower = c >= 0x61 && c <= 0x7a;
      const digit = c >= 0x30 && c <= 0x39;
      if (upper || lower || digit || c === 0x2b || c === 0x2f) {
        if (run.length === 0) {
          run.start = startIndex + i;
        }
        run.length += 1;
        run.upper = run.upper || upper;
        run.lower = run.lower || lower;
        run.digit = run.digit || digit;
      } else if (run.length > 0) {
        endRun();
      }
    }
  }

  function report(match, at) {
    for (const [group, , rule, note] of STRING_RULES) {
      if (match.groups[group] !== undefined) {
        const web = rule === 'web-address';
        const end = match.index + match[0].length;
        // A full stop, comma, semicolon, colon or exclamation mark at the end of a web address
        // ends the sentence around it, not the address.
        const text = web ? match[0].replace(/[.,;:!]+$/, '') : match[0];
        const before = buffer.slice(Math.max(0, match.index - CONTEXT_CHARS), match.index);
        const skipped = (web && SKIPPED_HOSTS.has(hostOf(text)))
          || (rule === 'ip-address' && skipAddress(text, before));
        if (!skipped) {
          const sign = web
            ? webKindAndNote(text, isCut(match[0], buffer.slice(end, end + 2)))
            : { kind: 'warning', note };
          onSign(`${rule} ${sign.kind} ${text}`, rule, sign.kind, sign.note, at * stride, text);
        }
        return;
      }
    }
  }

  return {
    push(text, final) {
      countBase64(text, bufferStart + buffer.length);
      buffer += text;
      const end = bufferStart + buffer.length;
      const settled = final ? end : end - TAIL_CHARS;
      pattern.lastIndex = next - bufferStart;
      for (let match = pattern.exec(buffer); match !== null; match = pattern.exec(buffer)) {
        const at = bufferStart + match.index;
        if (at >= settled) {
          break;
        }
        report(match, at);
        next = bufferStart + pattern.lastIndex;
      }
      next = Math.max(next, settled);
      const keep = Math.max(bufferStart, next - CONTEXT_CHARS);
      buffer = buffer.slice(keep - bufferStart);
      bufferStart = keep;
      if (final) {
        endRun();
      }
    },
  };
}

/**
 * Makes the scanner of rules (c), (d) and (e). Give it the examined bytes in order with add(),
 * in parts of any size, then call finish() once. The findings do not depend on the size of
 * the parts.
 * - (c) `high-entropy`: one finding when at least one block has very high entropy: the count
 *   of such blocks, at the place of the first one. A warning, or a fact when
 *   `options.compressed` is true (a file type that is compressed by design).
 * - (d) `web-address`, `ip-address`, `injection-name`, `download-run`: one finding for each
 *   different text and kind (ASCII, and UTF-16LE text at even offsets), at its first place,
 *   with the number of places; `base64-run`: one finding for each run. All are warnings, except
 *   a web address that webKindAndNote finds to be a fact; a text that is a fact at one place
 *   and a warning at another gives one finding of each kind. A web address loses a full stop,
 *   comma, semicolon, colon or exclamation mark at its end.
 * - (e) only when `options.text` is true: `hidden-character`, one warning for each different
 *   hidden character (scan-common.mjs HIDDEN_RANGES) in the UTF-8 text, at its first place, with
 *   the number of places. A byte order mark (U+FEFF) at offset 0 is not reported. Bytes that are
 *   not valid UTF-8 (also an overlong form) never count as a character.
 * - At most MAX_KEPT_SIGNS different texts of one rule of (d) and one kind are kept; then
 *   `notExamined` holds one fixed line.
 * @param {{text: boolean, compressed: boolean}} options
 * @returns {{add: (bytes: Uint8Array) => void,
 *   finish: () => {findings: object[], notExamined: string[]}}}  finish gives the findings
 *   (makeFinding), in the order of RULE_ORDER and then of their places, and the lines for
 *   coverage.not_examined
 */
export function createContentScanner({ text, compressed }) {
  let offset = 0;

  const counts = new Uint32Array(256);
  let blockFill = 0;
  let blockStart = 0;
  let blocks = 0;
  let highBlocks = 0;
  let firstHigh = -1;

  const signs = new Map();
  const kept = new Map();
  let notKept = false;
  const onSign = (key, rule, kind, note, at, signText) => {
    const sign = signs.get(key);
    if (sign !== undefined) {
      sign.count += 1;
      sign.at = Math.min(sign.at, at);
      return;
    }
    const bucket = `${rule} ${kind}`;
    const size = kept.get(bucket) ?? 0;
    if (size >= MAX_KEPT_SIGNS) {
      notKept = true;
      return;
    }
    kept.set(bucket, size + 1);
    signs.set(key, { rule, kind, note, at, count: 1, text: signText });
  };
  const bytesMatcher = createStringMatcher(1, onSign);
  const wideMatcher = createStringMatcher(2, onSign);
  let pendingByte = -1;

  const hidden = new Map();
  let need = 0;
  let codePoint = 0;
  let least = 0;
  let charStart = 0;

  function endBlock() {
    blocks += 1;
    if (entropyOfCounts(counts, blockFill) >= ENTROPY_LIMIT) {
      highBlocks += 1;
      if (firstHigh === -1) {
        firstHigh = blockStart;
      }
    }
    counts.fill(0);
    blockStart += blockFill;
    blockFill = 0;
  }

  function addEntropy(bytes) {
    let i = 0;
    while (i < bytes.length) {
      const end = Math.min(bytes.length, i + BLOCK_BYTES - blockFill);
      for (let j = i; j < end; j++) {
        counts[bytes[j]] += 1;
      }
      blockFill += end - i;
      i = end;
      if (blockFill === BLOCK_BYTES) {
        endBlock();
      }
    }
  }

  function addWide(bytes) {
    const chars = Buffer.alloc(Math.ceil((bytes.length + 1) / 2));
    let n = 0;
    let i = 0;
    if (pendingByte !== -1 && bytes.length > 0) {
      chars[n] = wideChar(pendingByte, bytes[0]);
      n += 1;
      i = 1;
      pendingByte = -1;
    }
    for (; i + 1 < bytes.length; i += 2) {
      chars[n] = wideChar(bytes[i], bytes[i + 1]);
      n += 1;
    }
    if (i < bytes.length) {
      pendingByte = bytes[i];
    }
    wideMatcher.push(chars.toString('latin1', 0, n), false);
  }

  function addHidden(bytes) {
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i];
      if (need > 0 && (b & 0xc0) === 0x80) {
        codePoint = (codePoint << 6) | (b & 0x3f);
        need -= 1;
        const valid = need === 0 && codePoint >= least && codePoint <= 0x10ffff
          && (codePoint < 0xd800 || codePoint > 0xdfff);
        if (valid && isHiddenCodePoint(codePoint) && !(codePoint === 0xfeff && charStart === 0)) {
          const seen = hidden.get(codePoint);
          if (seen === undefined) {
            hidden.set(codePoint, { at: charStart, count: 1 });
          } else {
            seen.count += 1;
          }
        }
        continue;
      }
      // Any other byte ends an incomplete character and may start a new one.
      need = 0;
      if (b >= 0xc2 && b <= 0xdf) {
        need = 1;
        codePoint = b & 0x1f;
        least = 0x80;
      } else if (b >= 0xe0 && b <= 0xef) {
        need = 2;
        codePoint = b & 0x0f;
        least = 0x800;
      } else if (b >= 0xf0 && b <= 0xf4) {
        need = 3;
        codePoint = b & 0x07;
        least = 0x10000;
      }
      charStart = offset + i;
    }
  }

  return {
    add(bytes) {
      const view = Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
      addEntropy(view);
      if (text) {
        addHidden(view);
      }
      bytesMatcher.push(view.toString('latin1'), false);
      addWide(view);
      offset += view.length;
    },

    finish() {
      if (blockFill >= MIN_LAST_BLOCK_BYTES) {
        endBlock();
      }
      bytesMatcher.push('', true);
      wideMatcher.push('', true);
      const findings = [];
      if (highBlocks > 0) {
        const note = `${highBlocks} of ${blocks} blocks of 64 KiB have very high entropy `
          + `(at least ${ENTROPY_LIMIT} bits per byte)`
          + (compressed
            ? ', as is normal for a compressed file type'
            : ': signs of packed or encrypted data');
        findings.push(makeFinding('high-entropy', compressed ? 'fact' : 'warning',
          `offset ${firstHigh}`, highBlocks, note));
      }
      const sorted = [...signs.values()].sort((a, b) =>
        (RULE_ORDER.indexOf(a.rule) - RULE_ORDER.indexOf(b.rule)) || (a.at - b.at));
      for (const sign of sorted) {
        findings.push(makeFinding(sign.rule, sign.kind, `offset ${sign.at}`, sign.count,
          sign.note, sign.text));
      }
      const characters = [...hidden].sort((a, b) => a[1].at - b[1].at);
      for (const [hiddenPoint, seen] of characters) {
        findings.push(makeFinding('hidden-character', 'warning', `offset ${seen.at}`,
          seen.count, hiddenNote(hiddenPoint)));
      }
      return { findings, notExamined: notKept ? [NOT_KEPT] : [] };
    },
  };
}
