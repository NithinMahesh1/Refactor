import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = fileURLToPath(new URL('..', import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
// The endings of the code files that Node.js 22 can load. It loads .mts, .cts and .ts files
// with no flag.
const CODE_FILE = /\.(?:mjs|js|cjs|mts|cts|ts)$/;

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

test('package.json has no dependencies of any kind', () => {
  for (const field of ['dependencies', 'devDependencies', 'optionalDependencies',
    'peerDependencies', 'bundleDependencies', 'bundledDependencies', 'workspaces']) {
    assert.equal(pkg[field], undefined, 'package.json must not have ' + field);
  }
});

test('package.json has no install scripts', () => {
  for (const name of ['preinstall', 'install', 'postinstall', 'prepare', 'preprepare',
    'postprepare', 'prepublish', 'prepack', 'postpack']) {
    assert.equal(pkg.scripts?.[name], undefined, 'package.json must not have script ' + name);
  }
});

test('package.json is private, an ES module package, for Node.js 22, version 0.1.0', () => {
  assert.equal(pkg.private, true);
  assert.equal(pkg.type, 'module');
  assert.equal(pkg.engines?.node, '>=22');
  assert.equal(pkg.version, '0.1.0');
  assert.equal(pkg.license, 'MIT');
});

test('npm test runs node --test', () => {
  assert.equal(typeof pkg.scripts?.test, 'string');
  assert.ok(pkg.scripts.test.startsWith('node --test'), pkg.scripts.test);
});

test('npm starts no script by itself, and npm test runs one fixed command', () => {
  assert.deepEqual(Object.keys(pkg.scripts ?? {}), ['test'],
    'package.json must have no script but test (npm starts pre and post scripts by itself)');
  assert.equal(pkg.scripts.test, 'node --test tests/*.test.mjs');
});

test('The repository has no binding.gyp file, which npm builds at install time', () => {
  assert.equal(fs.existsSync(path.join(ROOT, 'binding.gyp')), false);
});

test('The repository has no .npmrc file, which can change the commands that npm starts', () => {
  assert.equal(fs.existsSync(path.join(ROOT, '.npmrc')), false);
});

test('The tool version equals the package version', async () => {
  const url = pathToFileURL(path.join(ROOT, 'skills', 'rea', 'scripts', 'lib', 'evidence.mjs'));
  const { TOOL_VERSION } = await import(url.href);
  assert.equal(TOOL_VERSION, pkg.version);
});

test('The child process scan reads .mjs, .js, .cjs, .mts, .cts and .ts files', () => {
  for (const name of ['a.mjs', 'a.js', 'a.cjs', 'a.mts', 'a.cts', 'a.ts']) {
    assert.equal(CODE_FILE.test(name), true, name);
  }
  for (const name of ['a.json', 'a.md', 'a.mjs.txt', 'amjs']) {
    assert.equal(CODE_FILE.test(name), false, name);
  }
});

test('Only lib/run.mjs imports the child process module', () => {
  const files = [
    ...listCode(path.join(ROOT, 'skills', 'rea', 'scripts')),
    ...listCode(path.join(ROOT, 'tools')),
  ];
  assert.ok(files.includes('skills/rea/scripts/lib/run.mjs'));
  for (const file of files) {
    if (file === 'skills/rea/scripts/lib/run.mjs') {
      continue;
    }
    const text = fs.readFileSync(path.join(ROOT, file), 'utf8');
    assert.equal(/['"](?:node:)?child_process['"]/.test(text), false,
      file + ' must start processes through lib/run.mjs');
  }
});
