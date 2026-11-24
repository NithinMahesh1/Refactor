import assert from 'node:assert/strict';
import test from 'node:test';
import { refuseNetworkPath } from '../skills/rea/scripts/lib/local-path.mjs';

// Each sample path is a JavaScript string: '\\\\host' is the text \\host.
test('refuseNetworkPath refuses a network or device path in any mix of slashes', () => {
  const paths = [
    '\\\\host\\share\\file',
    '//host/share/file',
    '\\\\?\\C:\\file',
    '\\\\.\\pipe\\name',
    '/\\host\\share',
    '\\/host/share',
    '//'
  ];
  for (const p of paths) {
    assert.throws(
      () => refuseNetworkPath(p, 'copy the file to a local folder'),
      (err) => {
        assert.equal(err.code, 'unsafe_path', p);
        assert.equal(
          err.message,
          'network and device paths are not allowed; ' +
            'copy the file to a local folder',
          p
        );
        return true;
      }
    );
  }
});

test('refuseNetworkPath puts the advice into the message, never the path', () => {
  assert.throws(
    () => refuseNetworkPath('//secret-host/share', 'set REFACTOR_CACHE_DIR to a local folder'),
    (err) => {
      assert.equal(
        err.message,
        'network and device paths are not allowed; set REFACTOR_CACHE_DIR to a local folder'
      );
      assert.equal(err.message.includes('secret-host'), false);
      return true;
    }
  );
});

test('refuseNetworkPath accepts local paths', () => {
  const paths = [
    'C:\\Ghidra',
    'C:/Ghidra',
    '/opt/ghidra',
    'relative/folder',
    '.',
    'a//b',
    '\\file',
    '/'
  ];
  for (const p of paths) {
    assert.equal(refuseNetworkPath(p, 'unused advice'), undefined, p);
  }
});
