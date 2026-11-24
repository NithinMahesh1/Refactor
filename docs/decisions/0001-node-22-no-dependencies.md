# 1. Node.js 22, and no dependencies

[Back to the README](../../README.md)

- Decision: the helper scripts and the tools are plain JavaScript modules (`.mjs`) for
  Node.js 22 or later. The project has no runtime dependency and no development dependency.
  The tests use only the built-in modules `node:test` and `node:assert/strict`.
- Why: you need nothing but Node.js. Each line of code that runs is in this repository, where
  you can read it. No third-party package can change the code that runs.
- What it means for you: install Node.js 22 or later. There is nothing to install with npm.
