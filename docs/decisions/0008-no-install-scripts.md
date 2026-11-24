# 8. No install scripts, no published package

[Back to the README](../../README.md)

- Decision: `package.json` has no install scripts and is marked private (`"private": true`), so
  it cannot be published to the npm registry by mistake. Its only script is `npm test`.
- Why: no code runs when you copy or install the repository. A public package name is not
  chosen yet.
- What it means for you: get Refactor from this repository, not from npm. A test checks that
  `package.json` stays this way.
