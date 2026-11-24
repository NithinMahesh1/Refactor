import { test } from 'node:test';
import assert from 'node:assert/strict';
import { page, capText } from '../skills/rea/scripts/lib/limits.mjs';

test('Default limit', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  const res = page(items);
  assert.deepEqual(res.items, Array.from({ length: 100 }, (_, i) => i));
  assert.strictEqual(res.total, 250);
  assert.strictEqual(res.truncated, true);
  assert.strictEqual(res.next_cursor, '100');
});

test('Limit 1', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  const res = page(items, { limit: 1 });
  assert.deepEqual(res.items, [0]);
  assert.strictEqual(res.next_cursor, '1');
});

test('Limit 1000', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  const res1 = page(items, { limit: 1000 });
  assert.deepEqual(res1.items, items);
  assert.strictEqual(res1.truncated, false);
  assert.strictEqual(res1.next_cursor, null);

  const res2 = page(items, { limit: '1000' });
  assert.deepEqual(res2.items, items);
  assert.strictEqual(res2.truncated, false);
  assert.strictEqual(res2.next_cursor, null);
});

test('Limit 0 fails', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  assert.throws(() => page(items, { limit: 0 }), { code: 'bad_limit' });
  assert.throws(() => page(items, { limit: 1001 }), { code: 'bad_limit' });
  assert.throws(() => page(items, { limit: 'abc' }), { code: 'bad_limit' });
  assert.throws(() => page(items, { limit: 1.5 }), { code: 'bad_limit' });
  assert.throws(() => page(items, { limit: '-1' }), { code: 'bad_limit' });
});

test('Cursor in the middle', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  const res = page(items, { limit: 100, cursor: '200' });
  assert.strictEqual(res.items.length, 50);
  assert.strictEqual(res.items[0], 200);
  assert.strictEqual(res.truncated, false);
  assert.strictEqual(res.next_cursor, null);
});

test('Cursor at the end', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  const res1 = page(items, { cursor: '250' });
  assert.deepEqual(res1.items, []);
  assert.strictEqual(res1.total, 250);
  assert.strictEqual(res1.next_cursor, null);

  const res2 = page(items, { cursor: '999' });
  assert.deepEqual(res2.items, []);
  assert.strictEqual(res2.next_cursor, null);
});

test('Bad cursor fails', () => {
  const items = Array.from({ length: 250 }, (_, i) => i);
  assert.throws(() => page(items, { cursor: '-1' }), { code: 'bad_cursor' });
  assert.throws(() => page(items, { cursor: '1.5' }), { code: 'bad_cursor' });
  assert.throws(() => page(items, { cursor: 'abc' }), { code: 'bad_cursor' });
  assert.throws(() => page(items, { cursor: '' }), { code: 'bad_cursor' });
  assert.throws(() => page(items, { cursor: 5 }), { code: 'bad_cursor' });
});

test('capText under the limit', () => {
  assert.deepEqual(capText('abc', 5), { text: 'abc', truncated: false, omitted_chars: 0 });
});

test('capText at the limit', () => {
  assert.deepEqual(capText('abcde', 5), { text: 'abcde', truncated: false, omitted_chars: 0 });
});

test('capText over the limit', () => {
  assert.deepEqual(capText('abcdefg', 5), { text: 'abcde', truncated: true, omitted_chars: 2 });
});

test('capText never splits a surrogate pair', () => {
  const face = '\u{1F600}';
  assert.deepEqual(capText('ab' + face + 'c', 3),
    { text: 'ab', truncated: true, omitted_chars: 3 });
  assert.deepEqual(capText('ab' + face + 'c', 4),
    { text: 'ab' + face, truncated: true, omitted_chars: 1 });
  assert.deepEqual(capText(face, 1), { text: '', truncated: true, omitted_chars: 2 });
  assert.deepEqual(capText('abc', 0), { text: '', truncated: true, omitted_chars: 3 });
  // A high half that no low half follows is not a pair: the cut stays where it is.
  assert.deepEqual(capText('a\ud83dbc', 2),
    { text: 'a\ud83d', truncated: true, omitted_chars: 2 });
});

test('capText and page refuse a wrong type', () => {
  assert.throws(() => capText(42, 5), { name: 'TypeError', message: 'text must be a string' });
  assert.throws(() => page('abcdef'), { name: 'TypeError', message: 'items must be an array' });
  assert.throws(() => page({ length: 3 }), { name: 'TypeError' });
});

test('capText bad maxChars', () => {
  assert.throws(() => capText('abc', -1), { code: 'bad_limit' });
  assert.throws(() => capText('abc', 1.5), { code: 'bad_limit' });
});
