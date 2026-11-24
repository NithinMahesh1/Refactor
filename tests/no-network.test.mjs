import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
// The endings of the code files that Node.js 22 can load. It loads .mts, .cts and .ts files
// with no flag.
const CODE_FILE = /\.(?:mjs|js|cjs|mts|cts|ts)$/;
// The end of each failure message of the scan: a comment can match a pattern too.
const HINT = ' (if this is a comment, write it with other words)';

/**
 * Lists every code file (CODE_FILE) under `dir`, recursively, as paths relative to ROOT
 * written with '/'.
 * @param {string} dir
 * @returns {string[]}
 */
function listCode(dir) {
  const found = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      found.push(...listCode(full));
    } else if (CODE_FILE.test(entry.name)) {
      found.push(path.relative(ROOT, full).split(path.sep).join('/'));
    }
  }
  return found;
}

const FILES = [
  ...listCode(path.join(ROOT, 'skills', 'rea', 'scripts')),
  ...listCode(path.join(ROOT, 'tools')),
];

// The patterns are built from parts, so that this file holds no import of a network module.
// dns sends queries to a name server, inspector can open a port for a debugger, and cluster
// shares a server port between processes. A module name can be in backticks, can have a
// sub-path (dns/promises) and can have an underscore form (_tls_wrap, _http_client).
const NETWORK_MODULES = ['http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'cluster',
  'inspector'];
const IMPORT_PATTERNS = NETWORK_MODULES.map((name) => ({
  name,
  pattern: new RegExp('(?:\\bfrom|\\bimport|\\brequire)\\s*\\(?\\s*[\'"`](?:node:)?_?'
    + name + '(?:[/_][a-z]+)?[\'"`]'),
}));
// The word fetch, except when a space and a letter follow it (prose in a comment, such as
// "fetch the record"), and fetch after a full stop or = (a property, or a value for a name).
const FETCH_PATTERN = /\bfetch\b(?! +[A-Za-z])|[.=]\s*fetch\b/;
const WEBSOCKET_PATTERN = /\bWebSocket\b/;
// process.getBuiltinModule and createRequire load a module that the import patterns cannot
// see, and so does import() or require() whose argument is not one plain string.
const LOADER_PATTERNS = [
  /getBuiltinModule|createRequire/,
  /\b(?:import|require)\s*\((?!\s*(?:'[^']*'|"[^"]*"|`[^`$]*`)\s*[,)])/,
];

/**
 * Names of the network modules whose import pattern matches `text`.
 * @param {string} text
 * @returns {string[]}
 */
function importedNetworkModules(text) {
  return IMPORT_PATTERNS.filter(({ pattern }) => pattern.test(text)).map(({ name }) => name);
}

/**
 * True when `text` loads a module in a way that the import patterns cannot see.
 * @param {string} text
 * @returns {boolean}
 */
function usesOtherLoader(text) {
  return LOADER_PATTERNS.some((pattern) => pattern.test(text));
}

/**
 * `<file>:<line>` with the first line of `text` that one of `patterns` matches (0: none).
 * @param {string} file
 * @param {string} text
 * @param {RegExp[]} patterns
 * @returns {string}
 */
function place(file, text, patterns) {
  const lines = patterns.map((pattern) => pattern.exec(text))
    .filter((match) => match !== null)
    .map((match) => text.slice(0, match.index).split('\n').length);
  return file + ':' + (lines.length > 0 ? Math.min(...lines) : 0);
}

test('The scan covers the scripts and the tools', () => {
  assert.ok(FILES.includes('skills/rea/scripts/lib/run.mjs'), 'lib/run.mjs is not in the list');
  assert.ok(FILES.includes('tools/check-leaks.mjs'), 'tools/check-leaks.mjs is not in the list');
});

test('The scan reads .mjs, .js, .cjs, .mts, .cts and .ts files', () => {
  for (const name of ['a.mjs', 'a.js', 'a.cjs', 'a.mts', 'a.cts', 'a.ts']) {
    assert.equal(CODE_FILE.test(name), true, name);
  }
  for (const name of ['a.json', 'a.md', 'a.mjs.txt', 'amjs']) {
    assert.equal(CODE_FILE.test(name), false, name);
  }
});

test('No script or tool imports a network module', () => {
  const patterns = IMPORT_PATTERNS.map(({ pattern }) => pattern);
  for (const file of FILES) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.deepEqual(importedNetworkModules(text), [],
      place(file, text, patterns) + ' imports a network module' + HINT);
  }
});

test('No script or tool uses fetch or WebSocket', () => {
  for (const file of FILES) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.equal(FETCH_PATTERN.test(text), false,
      place(file, text, [FETCH_PATTERN]) + ' uses fetch' + HINT);
    assert.equal(WEBSOCKET_PATTERN.test(text), false,
      place(file, text, [WEBSOCKET_PATTERN]) + ' uses WebSocket' + HINT);
  }
});

test('No script or tool loads a module that the import patterns cannot see', () => {
  for (const file of FILES) {
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.equal(usesOtherLoader(text), false, place(file, text, LOADER_PATTERNS)
      + ' loads a module in a way that the import patterns cannot see' + HINT);
  }
});

test('A failure message names the file and the first line that a pattern matches', () => {
  const text = 'const a = 1;\nconst r = await fetch(url);\nconst w = new WebSocket(url);\n';
  assert.equal(place('lib/a.mjs', text, [WEBSOCKET_PATTERN, FETCH_PATTERN]), 'lib/a.mjs:2');
  assert.equal(place('lib/a.mjs', text, [WEBSOCKET_PATTERN]), 'lib/a.mjs:3');
  assert.equal(place('lib/a.mjs', 'const a = 1;\n', [FETCH_PATTERN]), 'lib/a.mjs:0');
});

test('The patterns find each form of a network import', () => {
  const q = '\'';
  assert.deepEqual(importedNetworkModules('import x from ' + q + 'node:net' + q + ';'), ['net']);
  assert.deepEqual(importedNetworkModules('import ' + q + 'node:tls' + q + ';'), ['tls']);
  assert.deepEqual(importedNetworkModules('const h = require(' + q + 'https' + q + ');'),
    ['https']);
  assert.deepEqual(importedNetworkModules('await import(' + q + 'node:http2' + q + ')'),
    ['http2']);
  assert.deepEqual(importedNetworkModules('import { createSocket } from "dgram";'), ['dgram']);
  assert.deepEqual(importedNetworkModules('import { spawn } from ' + q + 'node:child_process'
    + q + ';'), []);
  assert.deepEqual(importedNetworkModules('import fs from ' + q + 'node:fs' + q + ';'), []);
  const bq = '`';
  assert.deepEqual(importedNetworkModules('await import(' + bq + 'node:net' + bq + ')'), ['net']);
  assert.deepEqual(importedNetworkModules('import { lookup } from ' + q + 'node:dns/promises'
    + q + ';'), ['dns']);
  assert.deepEqual(importedNetworkModules('const i = require(' + q + 'inspector' + q + ');'),
    ['inspector']);
  assert.deepEqual(importedNetworkModules('import c from ' + q + 'node:cluster' + q + ';'),
    ['cluster']);
  assert.deepEqual(importedNetworkModules('import n from ' + q + 'netmask' + q + ';'), []);
  assert.deepEqual(importedNetworkModules('import h from ' + q + 'node:http' + q + ';'), ['http']);
  assert.deepEqual(importedNetworkModules('import { connect } from ' + q + 'node:_tls_wrap' + q
    + ';'), ['tls']);
  assert.deepEqual(importedNetworkModules('const c = require(' + q + '_http_client' + q + ');'),
    ['http']);
  assert.deepEqual(importedNetworkModules('import n from ' + q + './net_tools.mjs' + q + ';'), []);
  assert.equal(FETCH_PATTERN.test('const r = await fetch(url);'), true);
  assert.equal(FETCH_PATTERN.test('const prefetch = 1;'), false);
  assert.equal(WEBSOCKET_PATTERN.test('new WebSocket(url)'), true);
});

test('The fetch pattern finds each use of fetch in code, but not "fetch the" in prose', () => {
  const q = '\'';
  assert.equal(FETCH_PATTERN.test('const f = globalThis[' + q + 'fetch' + q + '];'), true);
  assert.equal(FETCH_PATTERN.test('const f = globalThis.fetch;'), true);
  assert.equal(FETCH_PATTERN.test('const f = fetch;'), true);
  assert.equal(FETCH_PATTERN.test('const { fetch } = globalThis;'), true);
  assert.equal(FETCH_PATTERN.test('const pages = await Promise.all(urls.map(fetch));'), true);
  assert.equal(FETCH_PATTERN.test('const r = await fetch.call(globalThis, url);'), true);
  assert.equal(FETCH_PATTERN.test('const r = await fetch?.(url);'), true);
  assert.equal(FETCH_PATTERN.test('const { a, fetch: get } = globalThis;'), true);
  assert.equal(FETCH_PATTERN.test('const r = await fetch (url);'), true);
  assert.equal(FETCH_PATTERN.test('const ok = globalThis.fetch instanceof Function;'), true);
  assert.equal(FETCH_PATTERN.test('const ok = fetch instanceof Function;'), true);
  assert.equal(FETCH_PATTERN.test('const ok = fetcher instanceof Function;'), false);
  assert.equal(FETCH_PATTERN.test('// fetch the record from the cache'), false);
  assert.equal(FETCH_PATTERN.test('// fetch Evidence records'), false);
});

test('The loader patterns find each load that the import patterns cannot see', () => {
  const q = '\'';
  const bq = '`';
  assert.equal(usesOtherLoader('const net = process.getBuiltinModule(name);'), true);
  assert.equal(usesOtherLoader('const require = createRequire(import.meta.url);'), true);
  assert.equal(usesOtherLoader('const m = await import(name);'), true);
  assert.equal(usesOtherLoader('const m = await import (name);'), true);
  assert.equal(usesOtherLoader('const m = require(name);'), true);
  assert.equal(usesOtherLoader('const m = await import(' + q + 'node:' + q + ' + name);'), true);
  assert.equal(usesOtherLoader('const m = require(' + q + 'ne' + q + ' + ' + q + 't' + q + ');'),
    true);
  assert.equal(usesOtherLoader('const m = await import(' + q + 'node:nex' + q + '.replace('
    + q + 'x' + q + ', ' + q + 't' + q + '));'), true);
  assert.equal(usesOtherLoader('const m = await import(' + bq + 'node:${name}' + bq + ');'),
    true);
  assert.equal(usesOtherLoader('const m = await import(' + q + './lib/run.mjs' + q + ');'),
    false);
  assert.equal(usesOtherLoader('const m = await import( "./lib/run.mjs" );'), false);
  assert.equal(usesOtherLoader('const m = await import(' + bq + './lib/run.mjs' + bq + ');'),
    false);
  assert.equal(usesOtherLoader('const fs = require(' + q + 'node:fs' + q + ');'), false);
  assert.equal(usesOtherLoader('const d = await import(' + q + './d.json' + q + ', { with });'),
    false);
  assert.equal(usesOtherLoader('@param {import(' + q + 'node:child_process' + q
    + ').ChildProcess} child'), false);
  assert.equal(usesOtherLoader('const m = reimport(name);'), false);
  assert.equal(usesOtherLoader('const required = 1;'), false);
});
