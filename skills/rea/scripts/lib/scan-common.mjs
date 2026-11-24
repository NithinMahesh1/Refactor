// Shared parts of the safety scan: the finding record, the order of the rules, the limit on
// the number of findings, the hidden characters, and the short, safe form of a text from the
// scanned file. Pure functions; nothing here reads a file.

import { capText } from './limits.mjs';

// The rules of the scan, in the order of their findings in the result.
export const RULE_ORDER = Object.freeze([
  'type-mismatch',
  'program',
  'high-entropy',
  'web-address',
  'ip-address',
  'injection-name',
  'download-run',
  'base64-run',
  'hidden-character',
  'zip-path',
  'zip-ratio',
]);

// At most this many findings of one rule are listed; one more finding counts the rest.
export const MAX_FINDINGS_PER_RULE = 5;

// At most this many characters (UTF-16 code units) of a text from the file are shown.
export const MAX_SHOWN_CHARS = 80;

// The code points with the Unicode property Default_Ignorable_Code_Point (Unicode 17.0), as
// ranges from first to last. Such characters are invisible, and the direction characters among
// them (for example U+202E) change the order in which text is shown: they can hide or reorder
// text. The list is fixed here, so that the result does not depend on the version of Node.js.
export const HIDDEN_RANGES = Object.freeze([
  [0x00ad, 0x00ad], [0x034f, 0x034f], [0x061c, 0x061c], [0x115f, 0x1160],
  [0x17b4, 0x17b5], [0x180b, 0x180f], [0x200b, 0x200f], [0x202a, 0x202e],
  [0x2060, 0x206f], [0x3164, 0x3164], [0xfe00, 0xfe0f], [0xfeff, 0xfeff],
  [0xffa0, 0xffa0], [0xfff0, 0xfff8], [0x1bca0, 0x1bca3], [0x1d173, 0x1d17a],
  [0xe0000, 0xe0fff],
].map((range) => Object.freeze(range)));

// The character that takes the place of a character that is not shown: U+FFFD.
const REPLACEMENT_CHAR = String.fromCharCode(0xfffd);

/**
 * True when the code point is in one of the HIDDEN_RANGES.
 * @param {number} codePoint
 * @returns {boolean}
 */
export function isHiddenCodePoint(codePoint) {
  for (const [first, last] of HIDDEN_RANGES) {
    if (codePoint < first) {
      return false;
    }
    if (codePoint <= last) {
      return true;
    }
  }
  return false;
}

/**
 * True for a control character: U+0000 to U+001F and U+007F to U+009F.
 * @param {number} codePoint
 * @returns {boolean}
 */
export function isControlCodePoint(codePoint) {
  return codePoint <= 0x1f || (codePoint >= 0x7f && codePoint <= 0x9f);
}

/**
 * The code point written as U+ and at least 4 upper-case hex digits, for example U+202E.
 * @param {number} codePoint
 * @returns {string}
 */
export function codePointLabel(codePoint) {
  return 'U+' + codePoint.toString(16).toUpperCase().padStart(4, '0');
}

/**
 * The fixed note of a finding for a hidden character or a control character.
 * @param {number} codePoint
 * @returns {string}
 */
export function hiddenNote(codePoint) {
  if (isControlCodePoint(codePoint)) {
    return `the control character ${codePointLabel(codePoint)} can change how the text around `
      + 'it is shown';
  }
  return `the character ${codePointLabel(codePoint)} is invisible or changes the direction of `
    + 'text, so it can hide or reorder text';
}

/**
 * The form of a text from the file that a finding may show: each control character, each
 * hidden character and each lone surrogate becomes U+FFFD; then the text is cut to
 * MAX_SHOWN_CHARS UTF-16 code units (a cut never splits a surrogate pair).
 * @param {string} text
 * @returns {{text: string, truncated: boolean}}
 */
export function shownText(text) {
  let safe = '';
  for (const char of text) {
    const codePoint = char.codePointAt(0);
    const lone = codePoint >= 0xd800 && codePoint <= 0xdfff;
    safe += lone || isControlCodePoint(codePoint) || isHiddenCodePoint(codePoint)
      ? REPLACEMENT_CHAR
      : char;
  }
  const cut = capText(safe, MAX_SHOWN_CHARS);
  return { text: cut.text, truncated: cut.truncated };
}

/**
 * Makes one finding, with its keys in a fixed order.
 * `note` is fixed text of this repository. `text` is a text from the file, or null; the
 * finding holds its shown form (shownText) and sets text_truncated when it was cut.
 * @param {string} rule  one of RULE_ORDER
 * @param {'warning' | 'fact'} kind
 * @param {string} place  for example 'file', 'name', 'offset 120' or 'entry 3'
 * @param {number} count  the number of places with this sign
 * @param {string} note
 * @param {string | null} [text]
 * @returns {{rule: string, kind: string, place: string, count: number, note: string,
 *   text: string | null, text_truncated: boolean}}
 */
export function makeFinding(rule, kind, place, count, note, text = null) {
  const shown = text === null ? null : shownText(text);
  return {
    rule,
    kind,
    place,
    count,
    note,
    text: shown === null ? null : shown.text,
    text_truncated: shown === null ? false : shown.truncated,
  };
}

/**
 * Puts the findings in the order of RULE_ORDER, with the warnings of a rule before its facts
 * (a stable sort: the order of the findings of one rule and kind stays), and keeps at most
 * MAX_FINDINGS_PER_RULE findings of each rule. For a rule with more, one more finding follows
 * the kept ones: place 'file', count = the number left out, kind 'warning' when a warning was
 * left out, else 'fact'. `leftOut` counts warnings that a caller already left out (for example
 * the ZIP rule, which keeps only the first findings of each rule); they count in that finding.
 * Returns new arrays; the input is not changed.
 * @param {object[]} findings  records from makeFinding
 * @param {Record<string, number>} [leftOut]  for a rule: the number of warnings left out before
 * @returns {{findings: object[], truncated: boolean}}  truncated: a finding was left out
 */
export function limitFindings(findings, leftOut = {}) {
  const rank = (finding) => RULE_ORDER.indexOf(finding.rule) * 2
    + (finding.kind === 'warning' ? 0 : 1);
  const sorted = [...findings].sort((a, b) => rank(a) - rank(b));
  const kept = [];
  let truncated = false;
  let start = 0;
  while (start < sorted.length) {
    let end = start;
    while (end < sorted.length && sorted[end].rule === sorted[start].rule) {
      end += 1;
    }
    const group = sorted.slice(start, end);
    const rule = group[0].rule;
    const before = Object.hasOwn(leftOut, rule) ? leftOut[rule] : 0;
    const left = group.slice(MAX_FINDINGS_PER_RULE);
    for (const finding of group.slice(0, MAX_FINDINGS_PER_RULE)) {
      kept.push(finding);
    }
    if (left.length + before > 0) {
      truncated = true;
      const warning = before > 0 || left.some((finding) => finding.kind === 'warning');
      kept.push(makeFinding(rule, warning ? 'warning' : 'fact', 'file', left.length + before,
        'more findings of this rule are not listed'));
    }
    start = end;
  }
  return { findings: kept, truncated };
}
